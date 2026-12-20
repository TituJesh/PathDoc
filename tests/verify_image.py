"""Verify the built image's real local DNS/TCP/HTTPS and TLS validation.

Usage: python tests/verify_image.py pathdoc:local
The generated certificate and key are disposable test fixtures sent only to
the network-isolated test container, which removes its temporary files on exit.
"""

import ipaddress
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


CONTAINER_TEST = r'''
import ast, hashlib, json, os, re, ssl, subprocess, sys, tempfile, threading, zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from pathdoctor._container_probe import WEB_PROBE, WEB_RUNNER

fixture = json.load(sys.stdin)
assert os.getuid() != 0
assert not Path('/usr/bin/perl').exists()
optparse = Path('/usr/lib/python3.15/optparse.py')
assignments = [node for node in ast.parse(optparse.read_text()).body
               if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == '__copyright__' for target in node.targets)]
assert len(assignments) == 1
expected_notice = ast.literal_eval(assignments[0].value).strip() + '\n'
assert Path('/app/third-party/common-licenses/cpython-optparse-BSD-3-Clause').read_text() == expected_notice
stdlib = Path('/usr/lib/python3.15')
notice_pattern = re.compile(rb'copyright|spdx-license-identifier|licensed under|permission is hereby granted|redistribution and use', re.I)
notice_files = {path.relative_to(stdlib).as_posix(): path.read_bytes()
                for path in stdlib.rglob('*.py') if path.is_file() and not path.is_symlink()
                and notice_pattern.search(path.read_bytes())}
with zipfile.ZipFile('/app/third-party/common-licenses/cpython-stdlib-notices.zip') as notices:
    manifest = json.loads(notices.read('manifest.json'))
    assert set(manifest) == set(notice_files)
    assert set(notices.namelist()) == {'manifest.json'} | {'stdlib/' + name for name in notice_files}
    for name, data in notice_files.items():
        assert notices.read('stdlib/' + name) == data
        assert manifest[name] == hashlib.sha256(data).hexdigest()
trust = ssl.get_default_verify_paths().cafile
assert trust and Path(trust).is_file(), 'system CA bundle unavailable'

class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()
    def log_message(self, *args):
        pass

with tempfile.TemporaryDirectory() as directory:
    cert, key = Path(directory) / 'cert.pem', Path(directory) / 'key.pem'
    cert.write_text(fixture['cert'])
    key.write_text(fixture['key'])
    server = HTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        command = [sys.executable, '-m', 'pathdoctor.cli', 'check',
                   f'https://127.0.0.1:{server.server_port}/', '--json', '--timeout', '10']
        env = os.environ.copy()
        env['SSL_CERT_FILE'] = str(cert)
        trusted = subprocess.run(command, env=env, capture_output=True, text=True, timeout=45)
        report = json.loads(trusted.stdout)
        assert trusted.returncode == 0, (trusted.returncode, trusted.stderr)
        assert [c['status'] for c in report['checks']] == ['PASS'] * 4
        env.pop('SSL_CERT_FILE', None)
        untrusted = subprocess.run(command, env=env, capture_output=True, text=True, timeout=45)
        report = json.loads(untrusted.stdout)
        assert untrusted.returncode == 1
        assert any(c['error_category'] == 'certificate_validation_failed' for c in report['checks'])
        web_payload = json.dumps({'url':f'https://127.0.0.1:{server.server_port}/', 'method':'HEAD', 'timeout':5, 'max_redirects':0})
        web_command = [sys.executable, '-I', '-S', '-B', '-c', WEB_RUNNER, WEB_PROBE, '8', web_payload]
        web_untrusted = json.loads(subprocess.run(web_command, env=env, capture_output=True, text=True, timeout=12, check=True).stdout)
        assert web_untrusted['tls']['error'] == 'certificate_validation_failed'
        env['SSL_CERT_FILE'] = str(cert)
        web_trusted = json.loads(subprocess.run(web_command, env=env, capture_output=True, text=True, timeout=12, check=True).stdout)
        assert web_trusted['tls']['status'] == web_trusted['http']['status'] == 'PASS'
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
print('Image: non-root; no Perl; DNS/TCP/HTTPS and container web TLS passed; untrusted TLS rejected')
'''


def main():
    image = sys.argv[1]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PathDoc image test")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    fixture = {
        "cert": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption()).decode("ascii"),
    }
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--interactive", "--entrypoint", "/usr/bin/python3", image, "-c", CONTAINER_TEST],
        input=json.dumps(fixture), text=True, capture_output=True, timeout=120,
    )
    if result.returncode:
        raise RuntimeError(f"Image verification failed: {result.stderr[-4000:]}")
    print(result.stdout.strip())


if __name__ == "__main__":
    main()
