"""Network operations executed only inside a time-limited worker process."""

import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.rcode
import dns.resolver

from .models import Request


def safe_response_headers(response):
    """Report bounded, selected metadata without copying arbitrary header values."""
    result = {}
    content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
    known_types = {"application/json", "application/xml", "application/octet-stream", "text/plain", "text/html", "text/xml"}
    if content_type:
        result["content_type"] = content_type if content_type in known_types else "other"
    for header, key in (("Content-Length", "content_length"), ("Retry-After", "retry_after_seconds")):
        value = response.getheader(header, "").strip()
        if value.isascii() and value.isdecimal() and len(value) <= 12:
            result[key] = int(value)
    return result


def endpoint(request: Request):
    if "://" in request.target:
        url = urlsplit(request.target)
        return url.hostname, url.port or (443 if url.scheme.lower() == "https" else 80)
    return request.target.strip("[]"), request.port


def safe_target(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def error_kind(exc: Exception) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "certificate_validation_failed"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(exc, socket.gaierror):
        return "resolution_error"
    if isinstance(exc, ConnectionResetError):
        return "connection_reset"
    if isinstance(exc, OSError):
        import errno
        return {errno.ENETUNREACH: "network_unreachable", errno.EHOSTUNREACH: "host_unreachable"}.get(exc.errno, "socket_error")
    return "protocol_error"


def resolve(host, port):
    rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    result = []
    for family, kind, proto, _, address in rows:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        entry = (family, kind, proto, address)
        if entry not in result:
            result.append(entry)
        if len(result) == 4:
            break
    return result


def connect(host, port, timeout):
    attempts = []
    addresses = resolve(host, port)
    if not addresses:
        raise socket.gaierror("no addresses")
    deadline = time.monotonic() + timeout
    for family, kind, proto, address in addresses:
        sock = socket.socket(family, kind, proto)
        started = time.monotonic()
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            sock.settimeout(remaining)
            sock.connect(address)
            attempts.append({"address": address[0], "family": "IPv6" if family == socket.AF_INET6 else "IPv4", "result": "connected", "duration_ms": round((time.monotonic() - started) * 1000, 3)})
            return sock, attempts
        except OSError as exc:
            sock.close()
            attempts.append({"address": address[0], "family": "IPv6" if family == socket.AF_INET6 else "IPv4", "result": error_kind(exc), "duration_ms": round((time.monotonic() - started) * 1000, 3)})
    raise ConnectFailure(attempts)


class ConnectFailure(Exception):
    def __init__(self, attempts):
        self.attempts = attempts


def dns_check(host, port, timeout):
    observed = {"system_addresses": [], "records": {}, "resolver": "system and direct DNS queries"}
    limitations = ["Direct DNS queries may differ from the application's system resolver, hosts file, cache, VPN or search domains.", "At most four system addresses are reported."]
    try:
        observed["system_addresses"] = [x[3][0] for x in resolve(host, port)]
        system_error = None
    except OSError as exc:
        system_error = error_kind(exc)
    try:
        ipaddress.ip_address(host)
        observed["records"] = {"skipped": "target is an IP address"}
    except ValueError:
        resolver = dns.resolver.Resolver()
        observed["nameservers"] = [str(x) for x in resolver.nameservers][:8]
        deadline = time.monotonic() + timeout * 0.6
        for record_type in ("A", "AAAA", "CNAME"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                observed["records"][record_type] = {"status": "not_attempted"}
                continue
            record_started = time.monotonic()
            try:
                answer = resolver.resolve(host, record_type, lifetime=remaining, search=False)
                observed["records"][record_type] = {"status": "answer", "values": [str(x)[:255] for x in list(answer)[:8]]}
            except dns.resolver.NXDOMAIN:
                observed["records"][record_type] = {"status": "nxdomain"}
            except dns.resolver.NoAnswer:
                observed["records"][record_type] = {"status": "no_answer"}
            except dns.resolver.NoNameservers as exc:
                response_codes = set()
                for error in exc.kwargs.get("errors", []):
                    response = error[4] if len(error) > 4 else None
                    if response is not None:
                        response_codes.add(dns.rcode.to_text(response.rcode()))
                observed["records"][record_type] = {"status": "nameservers_failed", "response_codes": sorted(response_codes)}
            except dns.exception.Timeout:
                observed["records"][record_type] = {"status": "timeout"}
            except (dns.exception.DNSException, OSError, ValueError):
                observed["records"][record_type] = {"status": "query_error"}
            observed["records"][record_type]["duration_ms"] = round((time.monotonic() - record_started) * 1000, 3)
    ok = bool(observed["system_addresses"])
    return {"status": "PASS" if ok else "FAIL", "error_category": system_error, "observed": observed, "explanation": "System resolution returned address(es)." if ok else "System resolution did not return a usable address.", "limitations": limitations}


def tcp_check(host, port, timeout):
    sock, attempts = connect(host, port, timeout)
    sock.close()
    return {"status": "PASS", "observed": {"attempts": attempts}, "explanation": "A TCP connection was established."}


def tls_check(host, port, timeout):
    sock, attempts = connect(host, port, timeout)
    try:
        context = ssl.create_default_context()
        with context.wrap_socket(sock, server_hostname=host) as secure:
            cert = secure.getpeercert()
            return {"status": "PASS", "observed": {"attempts": attempts, "protocol": secure.version(), "cipher": secure.cipher()[0], "certificate": {"not_before": cert.get("notBefore"), "not_after": cert.get("notAfter")}}, "explanation": "TLS handshake and certificate validation succeeded.", "limitations": ["Only the validated peer certificate's validity dates are shown; full chain details are not collected."]}
    finally:
        sock.close()


def http_check(request):
    url = request.target
    history = []
    for hop in range(request.max_redirects + 1):
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            return {"status": "WARNING", "error_category": "unsafe_redirect", "observed": {"responses": history}, "explanation": "Redirect destination was rejected."}
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        host = parsed.hostname
        sock, attempts = connect(host, port, request.timeout)
        try:
            if parsed.scheme.lower() == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            authority = safe_target(host, port)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            # Refuse non-ASCII rather than silently changing the requested URL.
            message = f"{request.method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: PathDoc\r\n\r\n".encode("ascii")
            sock.sendall(message)
            response = http.client.HTTPResponse(sock, method=request.method)
            response.begin()
            history.append({"endpoint": safe_target(host, port), "status_code": response.status, "attempts": attempts, "headers": safe_response_headers(response)})
            location = response.getheader("Location")
            status = response.status
            response.close()
        finally:
            sock.close()
        if status in (301, 302, 303, 307, 308) and location:
            if hop >= request.max_redirects:
                return {"status": "WARNING", "error_category": "redirect_limit", "observed": {"responses": history}, "explanation": "Redirect limit reached."}
            url = urljoin(url, location)
            if any(ord(c) < 33 or ord(c) == 127 for c in url):
                return {"status": "WARNING", "error_category": "unsafe_redirect", "observed": {"responses": history}, "explanation": "Redirect destination was rejected."}
            continue
        return {"status": "PASS" if 200 <= status < 400 else "WARNING", "observed": {"responses": history}, "explanation": f"HTTP response status {status} received.", "limitations": ["Only selected bounded response-header metadata is stored; response bodies, URL paths and query strings are omitted.", "Requests are direct and do not use configured proxies."]}
    raise AssertionError("unreachable")


def run_probe(category, request):
    host, port = endpoint(request)
    try:
        if category == "dns":
            return dns_check(host, port, request.timeout)
        if category == "tcp":
            return tcp_check(host, port, request.timeout)
        if category == "tls":
            return tls_check(host, port, request.timeout)
        if category == "http":
            return http_check(request)
        raise ValueError("unknown check")
    except ConnectFailure as exc:
        return {"status": "FAIL", "error_category": exc.attempts[-1]["result"], "observed": {"attempts": exc.attempts}, "explanation": "No attempted address established a TCP connection.", "limitations": ["A connection failure does not identify its root cause."]}
    except (OSError, ValueError, UnicodeError, http.client.HTTPException) as exc:
        observed = {}
        if isinstance(exc, ssl.SSLCertVerificationError):
            code = exc.verify_code
            observed["certificate_verification_code"] = code
            observed["certificate_verification_reason"] = {10: "expired", 62: "hostname_mismatch", 64: "hostname_mismatch"}.get(code, "other_or_unknown")
        return {"status": "FAIL", "error_category": error_kind(exc), "observed": observed, "explanation": "The check could not complete; see the error category.", "limitations": ["The error alone does not identify its root cause."]}
