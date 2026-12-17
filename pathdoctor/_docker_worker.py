"""Private, bounded Docker SDK worker. It emits only selected fields."""

import ipaddress
import json
import re
import sys

from ._container_probe import PROBE, RUNNER, WEB_PROBE, WEB_RUNNER


def clean_text(value, limit=128):
    text = str(value or "")[:limit]
    return "".join(ch for ch in text if 32 <= ord(ch) < 127)


def ip(value):
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def inspect_container(container):
    attrs = container.attrs
    host_config = attrs.get("HostConfig") or {}
    settings = attrs.get("NetworkSettings") or {}
    state = attrs.get("State") or {}
    networks = []
    for name, data in list((settings.get("Networks") or {}).items())[:20]:
        data = data or {}
        networks.append({"name": clean_text(name), "ipv4": ip(data.get("IPAddress")), "ipv6": ip(data.get("GlobalIPv6Address")), "gateway": ip(data.get("Gateway")), "ipv6_gateway": ip(data.get("IPv6Gateway"))})
    ports = []
    for name, bindings in list((settings.get("Ports") or {}).items())[:100]:
        if not re.fullmatch(r"[0-9]{1,5}/(?:tcp|udp|sctp)", str(name)):
            continue
        safe_bindings = []
        for binding in (bindings or [])[:20]:
            number = str(binding.get("HostPort") or "")
            safe_bindings.append({"host_ip": ip(binding.get("HostIp")), "host_port": int(number) if number.isdigit() and 1 <= int(number) <= 65535 else None})
        ports.append({"container_port": name, "bindings": safe_bindings})
    dns = [addr for addr in (ip(x) for x in (host_config.get("Dns") or [])[:20]) if addr]
    return {"id": clean_text(attrs.get("Id"), 64), "name": clean_text(attrs.get("Name")).lstrip("/"), "state": clean_text(state.get("Status")), "running": bool(state.get("Running")), "network_mode": clean_text(host_config.get("NetworkMode")), "networks": networks, "dns_servers_configured": dns, "port_mappings": ports, "limitations": ["Configured DNS servers may be empty even when Docker supplies a resolver; inspection does not read /etc/resolv.conf.", "Environment variables, labels, mounts and command arguments are not collected."]}


def execute(client, container, host, port, budget, web=None):
    if web is None:
        args = ["python3", "-I", "-S", "-B", "-c", RUNNER, PROBE, host, str(port), str(max(0.1, budget * 0.6))]
    else:
        args = ["python3", "-I", "-S", "-B", "-c", WEB_RUNNER, WEB_PROBE, str(max(0.1, budget * 0.6)), json.dumps(web, separators=(",", ":"))]
    created = client.api.exec_create(container.id, args, stdout=True, stderr=False, stdin=False, tty=False, privileged=False)
    exec_id = created["Id"]
    stream = client.api.exec_start(exec_id, stream=True, demux=False)
    output = bytearray()
    try:
        for chunk in stream:
            output.extend(chunk)
            if len(output) > 16384:
                return {"error": "output_limit"}
    finally:
        close = getattr(stream, "close", None)
        if close:
            close()
    state = client.api.exec_inspect(exec_id)
    if state.get("Running") or state.get("ExitCode") != 0:
        return {"error": "exec_failed"}
    try:
        data = json.loads(output.decode("utf-8"))
        return data if isinstance(data, dict) else {"error": "invalid_probe_output"}
    except (ValueError, UnicodeError):
        return {"error": "invalid_probe_output"}


def perform(payload, docker):
    client = None
    try:
        client = docker.from_env(timeout=max(0.1, float(payload["timeout"]) * 0.8))
        if payload["action"] == "list":
            containers = client.containers.list(all=False, limit=100)
            return {"status": "ok", "containers": [inspect_container(c) for c in containers[:100]], "limitations": ["At most 100 running containers are returned."]}
        try:
            container = client.containers.get(payload["container"])
        except docker.errors.NotFound:
            return {"status": "error", "error_category": "container_not_found", "message": "Container was not found."}
        info = inspect_container(container)
        if payload["action"] == "inspect":
            return {"status": "ok", "container": info}
        if not info["running"]:
            return {"status": "error", "error_category": "container_not_running", "message": "Container is not running.", "container": info}
        web = payload.get("web") if payload["action"] == "webprobe" else None
        result = execute(client, container, payload.get("host"), payload.get("port"), float(payload["timeout"]), web=web)
        return {"status": "ok", "container": info, "probe": result}
    except docker.errors.APIError as exc:
        code = getattr(exc, "status_code", None)
        category = "permission_denied" if code in (401, 403) else "docker_api_error"
        return {"status": "error", "error_category": category, "message": "Docker API operation failed; verify daemon access, container state, permissions and Python 3 availability."}
    except Exception:
        return {"status": "error", "error_category": "docker_unavailable", "message": "Docker is unavailable or its API could not be reached."}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def main():
    try:
        payload = json.load(sys.stdin)
        try:
            import docker
        except ImportError:
            result = {"status": "error", "error_category": "missing_docker_sdk", "message": "Install the Docker extra to use Docker commands."}
        else:
            result = perform(payload, docker)
        json.dump(result, sys.stdout, separators=(",", ":"))
    except Exception:
        json.dump({"status": "error", "error_category": "worker_error", "message": "Docker diagnostic worker failed."}, sys.stdout)


if __name__ == "__main__":
    main()
