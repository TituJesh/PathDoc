"""Opt-in, bounded local network context; never report proxy URLs or credentials."""

import ipaddress
import json
import platform
import shutil
import socket
import subprocess
import sys
import tempfile

MAX_OUTPUT = 256 * 1024
MAX_ITEMS = 64


def _command_output(args, timeout=5):
    try:
        # Do not buffer unbounded command output in memory or disclose stderr.
        with tempfile.TemporaryFile() as output:
            result = subprocess.run(args, stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
            output.seek(0)
            data = output.read(MAX_OUTPUT + 1)
        if result.returncode or len(data) > MAX_OUTPUT:
            return None
        return data
    except (OSError, subprocess.TimeoutExpired):
        return None


def _command_json(args, timeout=5):
    data = _command_output(args, timeout)
    try:
        return json.loads(data.decode("utf-8-sig")) if data is not None else None
    except (UnicodeError, ValueError):
        return None


def _ip(value, *, network=False):
    try:
        return str(ipaddress.ip_network(value, strict=False) if network else ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def interfaces():
    try:
        names = socket.if_nameindex()
    except (OSError, AttributeError):
        return {"status": "unavailable", "items": [], "truncated": False, "address_status": "unavailable", "limitations": ["Interface names are unavailable on this platform."]}
    items = [{"index": index, "name": name[:128] if name.isprintable() else "<unprintable>", "addresses": []} for index, name in names[:MAX_ITEMS]]
    by_index = {item["index"]: item for item in items}
    system = platform.system()
    executable = shutil.which("powershell.exe" if system == "Windows" else "ip") if system in ("Windows", "Linux") else None
    if not executable:
        return {"status": "available", "items": items, "truncated": len(names) > MAX_ITEMS, "address_status": "unavailable", "limitations": ["Interface addresses and state are unavailable; names and indexes are shown."]}
    if system == "Windows":
        command = [executable, "-NoProfile", "-NonInteractive", "-Command", "$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new(); @(Get-NetIPAddress -ErrorAction Stop | Select-Object -First 257 InterfaceIndex,IPAddress,PrefixLength) | ConvertTo-Json -Compress"]
    else:
        command = [executable, "-json", "address", "show"]
    data = _command_json(command)
    if not isinstance(data, list):
        return {"status": "available", "items": items, "truncated": len(names) > MAX_ITEMS, "address_status": "unknown", "limitations": ["Interface-address retrieval failed, timed out or returned invalid output; names and indexes are shown."]}
    truncated = len(names) > MAX_ITEMS or len(data) > 256
    for row in data[:256]:
        if not isinstance(row, dict):
            continue
        index = row.get("InterfaceIndex") if system == "Windows" else row.get("ifindex")
        item = by_index.get(index)
        if item is None:
            continue
        values = [row] if system == "Windows" else row.get("addr_info", [])
        if not isinstance(values, list):
            continue
        for value in values[:16]:
            if not isinstance(value, dict):
                continue
            address = _ip(value.get("IPAddress") if system == "Windows" else value.get("local"))
            prefix = value.get("PrefixLength") if system == "Windows" else value.get("prefixlen")
            if address is None or not isinstance(prefix, int) or isinstance(prefix, bool):
                continue
            maximum = 32 if ipaddress.ip_address(address).version == 4 else 128
            if 0 <= prefix <= maximum:
                if len(item["addresses"]) < 16:
                    item["addresses"].append({"address": address, "prefix_length": prefix})
                else:
                    truncated = True
        truncated |= len(values) > 16
    return {"status": "available", "items": items, "truncated": truncated, "address_status": "available", "limitations": ["At most 64 interfaces and 16 addresses per interface are shown; interface state is not collected."]}


def _windows_route_fallback():
    executable = shutil.which("route.exe")
    data = _command_output([executable, "print", "-4"]) if executable else None
    if data is None:
        return None
    rows = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        fields = line.split()
        if len(fields) != 5:
            continue
        destination, mask, gateway, interface, metric = fields
        destination = _ip(f"{destination}/{mask}", network=True)
        interface = _ip(interface)
        if destination is None or interface is None or not metric.isascii() or not metric.isdecimal() or len(metric) > 10:
            continue
        rows.append({"destination": destination, "gateway": _ip(gateway), "interface_index": None, "interface": interface, "metric": int(metric)})
    if not rows:
        return None
    return {"status": "available", "items": rows[:MAX_ITEMS], "truncated": len(rows) > MAX_ITEMS, "limitations": ["Routes are observations, not proof of the path taken by a connection.", "Fallback parses IPv4 route output only; unrecognized or localized rows may be omitted."]}


def routes():
    system = platform.system()
    if system == "Windows":
        executable = shutil.which("powershell.exe")
        command = [executable, "-NoProfile", "-NonInteractive", "-Command", "$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new(); @(Get-NetRoute -ErrorAction Stop | Select-Object -First 65 DestinationPrefix,NextHop,InterfaceIndex,RouteMetric) | ConvertTo-Json -Compress"] if executable else None
    elif system == "Linux":
        executable = shutil.which("ip")
        if not executable:
            return {"status": "unavailable", "items": [], "truncated": False, "limitations": ["The ip utility is unavailable."]}
        command = [executable, "-json", "route", "show", "table", "main"]
    else:
        return {"status": "unavailable", "items": [], "truncated": False, "limitations": ["Route inspection is not implemented on this platform."]}
    data = _command_json(command) if command else None
    if not isinstance(data, list):
        if system == "Windows":
            fallback = _windows_route_fallback()
            if fallback is not None:
                return fallback
        return {"status": "unknown", "items": [], "truncated": False, "limitations": ["The route command failed, timed out, or returned invalid or oversized output."]}
    items = []
    for row in data[:MAX_ITEMS]:
        if not isinstance(row, dict):
            return {"status": "unknown", "items": [], "truncated": False, "limitations": ["The route command returned an unexpected format."]}
        dest = row.get("DestinationPrefix") if system == "Windows" else row.get("dst", "default")
        gateway = row.get("NextHop") if system == "Windows" else row.get("gateway")
        destination = "default" if dest == "default" else _ip(dest, network=True)
        parsed_gateway = _ip(gateway) if gateway else None
        index = row.get("InterfaceIndex") if system == "Windows" else None
        metric = row.get("RouteMetric") if system == "Windows" else row.get("metric")
        device = row.get("dev") if system == "Linux" else None
        items.append({"destination": destination, "gateway": parsed_gateway, "interface_index": index if isinstance(index, int) and not isinstance(index, bool) else None, "interface": device[:128] if isinstance(device, str) and device.isprintable() else None, "metric": metric if isinstance(metric, int) and not isinstance(metric, bool) else None})
    return {"status": "available", "items": items, "truncated": len(data) > MAX_ITEMS, "limitations": ["Routes are observations, not proof of the path taken by a connection.", "Linux reports only IPv4 routes in the main table; Windows reports routes returned by Get-NetRoute."]}


def proxies():
    script = "import json,urllib.request; p=urllib.request.getproxies(); print(json.dumps({k: bool(p.get(k)) for k in ('http','https','all','no')}))"
    data = _command_json([sys.executable, "-c", script], timeout=3)
    if not isinstance(data, dict) or any(type(data.get(k)) is not bool for k in ("http", "https", "all", "no")):
        return {"status": "unknown", "configured": {}, "limitations": ["Proxy discovery failed or timed out."]}
    return {"status": "available", "configured": {k: data[k] for k in ("http", "https", "all", "no")}, "limitations": ["Only whether settings are present is reported; proxy URLs, credentials and bypass entries are omitted.", "Automatic proxy configuration and application-specific settings may not be represented."]}


def hostname():
    try:
        value = socket.gethostname()
        if not value or not value.isprintable():
            raise ValueError("invalid hostname")
        return {"status": "available", "name": value[:253], "truncated": len(value) > 253}
    except (OSError, ValueError):
        return {"status": "unavailable", "name": None, "truncated": False}


def inspect_local_network():
    return {"hostname": hostname(), "interfaces": interfaces(), "routes": routes(), "proxies": proxies()}
