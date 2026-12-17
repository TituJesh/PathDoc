import json
import subprocess
import sys
import ipaddress
import ssl
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace

import pytest

from pathdoctor import _docker_worker, docker_provider
from pathdoctor.models import Request, Status
from test_docker import FakeContainer


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Set-Cookie", "token=fixture-secret")
            self.end_headers()
        def log_message(self, *args):
            pass
    instance = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.shutdown()
    instance.server_close()
    thread.join()


def test_actual_web_probe_protocol_against_local_http(server, monkeypatch):
    class Api:
        def exec_create(self, container_id, cmd, **kwargs):
            self.cmd = cmd
            return {"Id": "x"}
        def exec_start(self, *args, **kwargs):
            result = subprocess.run([sys.executable] + self.cmd[1:], capture_output=True, timeout=8, check=True)
            return iter([result.stdout])
        def exec_inspect(self, *args):
            return {"Running": False, "ExitCode": 0}
    url = f"http://127.0.0.1:{server.server_port}/private?token=fixture-secret"
    web = {"url": url, "method": "HEAD", "timeout": 5, "max_redirects": 3}
    api = Api()
    result = _docker_worker.execute(SimpleNamespace(api=api), FakeContainer(), None, None, 8, web=web)
    validated = docker_provider.ContainerWebProbe.model_validate(result)
    assert validated.http.status == "PASS"
    assert validated.http.responses[0].headers.content_type == "application/json"
    assert "fixture-secret" not in json.dumps(result)
    assert "/private" not in json.dumps(result)
    monkeypatch.setattr(docker_provider, "docker_operation", lambda *a, **k: {"status": "ok", "container": _docker_worker.inspect_container(FakeContainer()), "probe": result})
    report = docker_provider.diagnose_container("app", Request(target=url, timeout=8))
    assert report.overall_status == Status.PASS
    assert report.checks[-1].check_id == "container.http"
    assert "fixture-secret" not in report.model_dump_json()


def test_web_probe_rejects_invalid_or_fabricated_response(monkeypatch):
    fake = {"tls": {"status": "FAIL", "protocol": None, "error": "certificate_validation_failed"}, "http": {"status": "PASS", "error": None, "responses": [{"status_code": 200, "headers": {"content_type": "application/json"}}]}}
    monkeypatch.setattr(docker_provider, "docker_operation", lambda *a, **k: {"status": "ok", "container": {}, "probe": fake})
    report = docker_provider.diagnose_container("app", Request(target="https://example.test"))
    assert all(c.status == Status.UNKNOWN for c in report.checks if c.category in ("tls", "http"))


def test_web_probe_rejects_untrusted_header_values():
    payload = {"tls": {"status": "SKIPPED", "protocol": None, "error": None}, "http": {"status": "PASS", "error": None, "responses": [{"status_code": 200, "headers": {"content_type": "fixture-secret"}}]}}
    with pytest.raises(ValueError):
        docker_provider.ContainerWebProbe.model_validate(payload)


def test_actual_web_probe_validates_tls_and_rejects_untrusted_cert(tmp_path, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from pathdoctor._container_probe import WEB_PROBE, WEB_RUNNER

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args):
            pass
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PathDoc test")])
    moment = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(moment - timedelta(minutes=1))
        .not_valid_after(moment + timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    instance = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    instance.socket = context.wrap_socket(instance.socket, server_side=True)
    thread = Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    payload = json.dumps({"url": f"https://127.0.0.1:{instance.server_port}/", "method": "HEAD", "timeout": 4, "max_redirects": 0})
    command = [sys.executable, "-I", "-S", "-B", "-c", WEB_RUNNER, WEB_PROBE, "6", payload]
    try:
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
        untrusted = json.loads(subprocess.run(command, capture_output=True, text=True, timeout=10, check=True).stdout)
        assert untrusted["tls"]["error"] == "certificate_validation_failed"
        monkeypatch.setenv("SSL_CERT_FILE", str(cert_path))
        trusted = json.loads(subprocess.run(command, capture_output=True, text=True, timeout=10, check=True).stdout)
        assert trusted["tls"]["status"] == "PASS"
        assert trusted["http"]["status"] == "PASS"
        docker_provider.ContainerWebProbe.model_validate(trusted)
    finally:
        instance.shutdown()
        instance.server_close()
        thread.join()
