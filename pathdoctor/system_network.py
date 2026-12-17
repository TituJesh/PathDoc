"""Opt-in ICMP and traceroute observations using existing system utilities."""

import ipaddress
import platform
import re
import shutil
import subprocess
import tempfile
import time
import uuid

from . import __version__
from .engine import now
from .models import CheckResult, Confidence, Finding, Report, Request, Status


def _execute(command, timeout):
    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run(command, stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
            code = result.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            code, timed_out = None, True
        except OSError:
            return None, False, b""
        output.seek(0)
        data = output.read(256 * 1024 + 1)
        if len(data) > 256 * 1024:
            return None, False, b""
        return code, timed_out, data


def _hops(data, max_hops):
    hops = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        match = re.match(r"^\s*(\d{1,2})\s+(.*)$", line)
        if not match or not 1 <= int(match.group(1)) <= max_hops:
            continue
        addresses = []
        for token in match.group(2).split():
            try:
                address = str(ipaddress.ip_address(token.strip("()[]")))
            except ValueError:
                continue
            if address not in addresses:
                addresses.append(address)
        hops.append({"hop": int(match.group(1)), "addresses": addresses[:3]})
        if len(hops) == max_hops:
            break
    return hops


def system_probe(kind, host, timeout, max_hops=20):
    """Run only a fixed system utility with validated target and bounded runtime."""
    if kind not in ("ping", "trace") or not 1 <= max_hops <= 20:
        raise ValueError("invalid probe")
    request = Request(target=host, port=1, timeout=timeout)
    if "://" in request.target:
        raise ValueError("expected a hostname or IP address")
    target = request.target.strip("[]")
    system = platform.system()
    binary = "ping" if kind == "ping" else ("tracert" if system == "Windows" else "traceroute")
    executable = shutil.which(binary)
    timestamp, start = now(), time.monotonic()
    observed, error = {}, None
    limitations = ["This observation does not establish TCP or application reachability."]
    if not executable or system not in ("Windows", "Linux", "Darwin"):
        status, error, explanation = Status.SKIPPED, "utility_unavailable", "The required system utility is unavailable or unsupported."
    else:
        try:
            ipv6 = ipaddress.ip_address(target).version == 6
        except ValueError:
            ipv6 = False
        family = ["-6"] if ipv6 else []
        if kind == "ping":
            command = [executable, *family, "-n", "1", "-w", "1000", target] if system == "Windows" else [executable, *family, "-c", "1", "-W", "1000" if system == "Darwin" else "1", target]
        else:
            command = [executable, *family, "-d", "-h", str(max_hops), "-w", "1000", target] if system == "Windows" else [executable, *family, "-n", "-q", "1", "-m", str(max_hops), "-w", "1", target]
        code, timed_out, output = _execute(command, timeout)
        if kind == "trace":
            observed = {"hops": _hops(output, max_hops), "completed": code == 0 and not timed_out}
            limitations.append("Routers may suppress replies or load-balance; displayed hops do not prove the complete packet path.")
            status = Status.WARNING if code is not None or timed_out else Status.UNKNOWN
            error = "timeout" if timed_out else "utility_error" if code is None or code != 0 else None
            explanation = "Traceroute observations are incomplete evidence of a path."
        else:
            reply = code == 0 and (system != "Windows" or bool(re.search(rb"\bTTL\s*=\s*\d+", output, re.IGNORECASE)))
            observed = {"reply_observed": reply}
            limitations.append("ICMP can be filtered; absence of a reply does not prove that the host or service is unavailable.")
            status = Status.PASS if reply else Status.UNKNOWN if timed_out or code is None else Status.WARNING
            error = "timeout" if timed_out else "utility_error" if code is None else None
            explanation = "An ICMP echo reply was observed." if reply else "No ICMP echo reply was confirmed."
    duration = round((time.monotonic()-start)*1000, 3)
    check = CheckResult(check_id=kind, category=kind, target=target, status=status, started_at=timestamp,
                        completed_at=now(), duration_ms=duration, observed=observed, error_category=error,
                        evidence=["check:"+kind], explanation=explanation, limitations=limitations)
    finding = Finding(classification=Confidence.CONFIRMED if status == Status.PASS else Confidence.UNKNOWN,
                      summary=explanation, evidence_check_ids=[kind], reasoning="The system utility reports only this observation; it does not establish an application-level result.")
    return Report(pathdoctor_version=__version__, diagnostic_id=str(uuid.uuid4()), timestamp=timestamp,
                  environment=system, source="local process", destination=target, overall_status=status,
                  checks=[check], findings=[finding], unavailable_checks=[kind] if status in (Status.UNKNOWN, Status.SKIPPED) else [],
                  recommended_next_actions=["Use TCP or application checks from the relevant source when authorized."], duration_ms=duration)
