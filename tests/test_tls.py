import ipaddress
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pathdoctor.engine import run_check
from pathdoctor.models import Request, Status


@pytest.fixture
def certificate_factory(tmp_path):
    def create(name, *, expired=False, mismatch=False):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PathDoctor test")])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=10))
                .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("elsewhere.test")] if mismatch else [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        cert_path, key_path = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        return cert_path, key_path
    return create


@pytest.fixture
def tls_server():
    servers = []
    def start(cert, key, *, stall=False):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.2)
        done = threading.Event()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        def serve():
            while not done.is_set():
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with client:
                    try:
                        if stall:
                            done.wait(3)
                        else:
                            with context.wrap_socket(client, server_side=True):
                                pass
                    except (ssl.SSLError, OSError):
                        pass
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        servers.append((done, listener, thread))
        return listener.getsockname()[1]
    yield start
    for done, listener, thread in servers:
        done.set()
        listener.close()
        thread.join(timeout=4)


@pytest.mark.parametrize("mode,expected", [
    ("valid", None), ("expired", "expired"), ("mismatch", "hostname_mismatch"), ("untrusted", "other_or_unknown"),
])
def test_local_tls_validation(certificate_factory, tls_server, monkeypatch, mode, expected):
    cert, key = certificate_factory(mode, expired=mode == "expired", mismatch=mode == "mismatch")
    if mode != "untrusted":
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    else:
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    port = tls_server(str(cert), str(key))
    result = run_check("tls", Request(target="127.0.0.1", port=port, timeout=5, tls=True))
    if mode == "valid":
        assert result.status == Status.PASS
        assert result.observed["certificate"]["not_after"]
        assert result.observed["protocol"].startswith("TLS")
    else:
        assert result.status == Status.FAIL
        assert result.error_category == "certificate_validation_failed"
        assert result.observed["certificate_verification_reason"] == expected


def test_tls_handshake_timeout(certificate_factory, tls_server):
    cert, key = certificate_factory("stall")
    port = tls_server(str(cert), str(key), stall=True)
    result = run_check("tls", Request(target="127.0.0.1", port=port, timeout=1, tls=True))
    assert result.status == Status.UNKNOWN
    assert result.error_category == "timeout"


def test_https_does_not_bypass_certificate_validation(certificate_factory, tls_server, monkeypatch):
    cert, key = certificate_factory("https-untrusted")
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    port = tls_server(str(cert), str(key))
    result = run_check("http", Request(target=f"https://127.0.0.1:{port}/", timeout=5))
    assert result.status == Status.FAIL
    assert result.error_category == "certificate_validation_failed"
