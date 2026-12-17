"""Constant Python programs passed as argument vectors to Docker exec.

No user-provided value is interpolated into executable source code. The inner
process is killed by the in-container parent on timeout, including when the
system resolver is blocked. The Docker client separately enforces a deadline.
"""

PROBE = r'''
import errno, ipaddress, json, socket, sys, time
host, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
start = time.monotonic()
dns = {"status": "UNKNOWN", "addresses": [], "duration_ms": 0, "error": None, "resolver_file_status": "unavailable", "nameservers": []}
tcp = {"status": "SKIPPED", "attempts": [], "duration_ms": 0, "error": None}
try:
    with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
        lines = f.read(16384).splitlines()
    dns["resolver_file_status"] = "read"
    for line in lines:
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            try:
                address = str(ipaddress.ip_address(fields[1]))
                if address not in dns["nameservers"]:
                    dns["nameservers"].append(address)
            except ValueError:
                pass
        if len(dns["nameservers"]) >= 8:
            break
except OSError:
    pass
try:
    rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = []
    for family, kind, proto, _, address in rows:
        if family in (socket.AF_INET, socket.AF_INET6) and (family, kind, proto, address) not in addresses:
            addresses.append((family, kind, proto, address))
        if len(addresses) >= 4:
            break
    dns["duration_ms"] = round((time.monotonic() - start) * 1000, 3)
    dns["addresses"] = list(dict.fromkeys(item[3][0] for item in addresses))
    dns["status"] = "PASS" if addresses else "FAIL"
    if not addresses:
        dns["error"] = "resolution_error"
except OSError:
    addresses = []
    dns.update(status="FAIL", error="resolution_error", duration_ms=round((time.monotonic()-start)*1000, 3))
if addresses:
    tcp_start = time.monotonic()
    deadline = start + timeout
    tcp["status"] = "FAIL"
    for family, kind, proto, address in addresses:
        if time.monotonic() >= deadline:
            tcp["status"], tcp["error"] = "UNKNOWN", "timeout"
            break
        sock = socket.socket(family, kind, proto)
        attempt_start = time.monotonic()
        try:
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            sock.connect(address)
            result = "connected"
            tcp["status"] = "PASS"
        except OSError as exc:
            if isinstance(exc, socket.timeout): result = "timeout"
            elif isinstance(exc, ConnectionRefusedError): result = "connection_refused"
            elif exc.errno == errno.ENETUNREACH: result = "network_unreachable"
            elif exc.errno == errno.EHOSTUNREACH: result = "host_unreachable"
            else: result = "socket_error"
            tcp["error"] = result
        finally:
            sock.close()
        tcp["attempts"].append({"address": address[0], "family": "IPv6" if family == socket.AF_INET6 else "IPv4", "result": result, "duration_ms": round((time.monotonic()-attempt_start)*1000, 3)})
        if result == "connected":
            tcp["error"] = None
            break
    tcp["duration_ms"] = round((time.monotonic() - tcp_start) * 1000, 3)
print(json.dumps({"dns": dns, "tcp": tcp}, separators=(",", ":")))
'''

RUNNER = r'''
import json, subprocess, sys
source, host, port, budget = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
try:
    p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", source, host, port, str(budget)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=budget, check=False)
    if p.returncode == 0 and len(p.stdout) <= 16384:
        sys.stdout.buffer.write(p.stdout)
    else:
        print(json.dumps({"error": "probe_failed"}))
except subprocess.TimeoutExpired:
    print(json.dumps({"error": "timeout"}))
except Exception:
    print(json.dumps({"error": "probe_failed"}))
'''

WEB_PROBE = r'''
import http.client, json, socket, ssl, sys
from urllib.parse import urljoin, urlsplit
payload = json.loads(sys.argv[1])
url, method, timeout, limit = payload['url'], payload['method'], float(payload['timeout']), int(payload['max_redirects'])
responses, tls = [], {'status': 'SKIPPED', 'protocol': None, 'error': None}
def kind(exc):
    if isinstance(exc, ssl.SSLCertVerificationError): return 'certificate_validation_failed'
    if isinstance(exc, ssl.SSLError): return 'tls_error'
    if isinstance(exc, (socket.timeout, TimeoutError)): return 'timeout'
    if isinstance(exc, ConnectionRefusedError): return 'connection_refused'
    if isinstance(exc, socket.gaierror): return 'resolution_error'
    return 'connection_error'
def headers(resp):
    out = {}
    content_type = resp.getheader('Content-Type', '').split(';', 1)[0].strip().lower()
    types = {'application/json','application/xml','application/octet-stream','text/plain','text/html','text/xml'}
    if content_type: out['content_type'] = content_type if content_type in types else 'other'
    for header, key in (('Content-Length','content_length'),('Retry-After','retry_after_seconds')):
        value = resp.getheader(header, '').strip()
        if value.isascii() and value.isdecimal() and len(value) <= 12: out[key] = int(value)
    return out
error = None
for hop in range(limit+1):
    connection = None
    try:
        if any(ord(c)<33 or ord(c)==127 for c in url): raise ValueError('invalid url')
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ('http','https') or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment: raise ValueError('invalid url')
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme.lower() == 'https' else 80)
        if parsed.scheme.lower() == 'https':
            connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(host, port, timeout=timeout)
        connection.connect()
        if hop == 0 and parsed.scheme.lower() == 'https': tls = {'status':'PASS','protocol':connection.sock.version(),'error':None}
        path = parsed.path or '/'
        if parsed.query: path += '?' + parsed.query
        connection.request(method, path, headers={'User-Agent':'PathDoc','Connection':'close'})
        response = connection.getresponse()
        responses.append({'status_code':response.status,'headers':headers(response)})
        location, status = response.getheader('Location'), response.status
        response.close()
        if status in (301,302,303,307,308) and location:
            if hop >= limit: error='redirect_limit'; break
            url = urljoin(url, location)
            continue
        break
    except (OSError, ValueError, UnicodeError, http.client.HTTPException) as exc:
        error = kind(exc) if isinstance(exc, OSError) else 'unsafe_redirect' if isinstance(exc, ValueError) else kind(exc)
        if hop == 0 and url.lower().startswith('https://') and tls['status'] != 'PASS': tls = {'status':'FAIL','protocol':None,'error':error}
        break
    finally:
        if connection: connection.close()
status = 'WARNING' if error in ('redirect_limit','unsafe_redirect') else 'FAIL' if error else 'PASS' if responses and 200 <= responses[-1]['status_code'] < 400 else 'WARNING'
print(json.dumps({'tls':tls,'http':{'status':status,'error':error,'responses':responses}}, separators=(',',':')))
'''

WEB_RUNNER = r'''
import json, subprocess, sys
source, budget, payload = sys.argv[1], float(sys.argv[2]), sys.argv[3]
try:
    p = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source, payload], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=budget, check=False)
    if p.returncode == 0 and len(p.stdout) <= 16384:
        sys.stdout.buffer.write(p.stdout)
    else:
        print(json.dumps({'error':'probe_failed'}))
except subprocess.TimeoutExpired:
    print(json.dumps({'error':'timeout'}))
except Exception:
    print(json.dumps({'error':'probe_failed'}))
'''
