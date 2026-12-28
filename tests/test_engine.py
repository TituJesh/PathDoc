import json
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from pydantic import ValidationError

from pathdoctor.engine import diagnose, reason, run_check
from pathdoctor.models import CheckResult, Confidence, Request, Status
from pathdoctor.reporting import json_report, markdown_report, terminal_report
from pathdoctor.probes import safe_response_headers


@pytest.fixture
def http_server():
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/final?secret=hidden")
            elif self.path.startswith("/loop"):
                self.send_response(302)
                self.send_header("Location", "/loop")
            elif self.path.startswith("/error"):
                self.send_response(503)
            elif self.path.startswith("/missing"):
                self.send_response(404)
            else:
                self.send_response(200)
            self.send_header("Set-Cookie", "token=supersecret")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", "12")
            self.send_header("Retry-After", "3")
            self.send_header("X-Api-Key", "supersecret")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


def test_live_local_http_redirect_and_redaction(http_server):
    port = http_server.server_address[1]
    report = diagnose(Request(target=f"http://127.0.0.1:{port}/redirect?token=supersecret", timeout=5))
    assert [c.status for c in report.checks] == [Status.PASS, Status.PASS, Status.PASS]
    assert [r["status_code"] for r in report.checks[-1].observed["responses"]] == [302, 200]
    assert report.checks[-1].observed["responses"][0]["headers"] == {"content_type": "application/json", "content_length": 12, "retry_after_seconds": 3}
    for output in (json_report(report), markdown_report(report), terminal_report(report)):
        assert "supersecret" not in output
        assert "hidden" not in output
        assert "/redirect" not in output
    parsed = json.loads(json_report(report))
    assert parsed["schema_version"] == "1.0"
    assert parsed["overall_status"] == "PASS"
    assert all("check_id" in c and "limitations" in c for c in parsed["checks"])
    unicode_report = report.model_copy(update={"destination": "täst.example:80"})
    encoded = json_report(unicode_report)
    encoded.encode("ascii")
    assert json.loads(encoded)["destination"] == "täst.example:80"


def test_http_error_and_redirect_limit(http_server):
    port = http_server.server_address[1]
    error = run_check("http", Request(target=f"http://127.0.0.1:{port}/error"))
    missing = run_check("http", Request(target=f"http://127.0.0.1:{port}/missing"))
    loop = run_check("http", Request(target=f"http://127.0.0.1:{port}/loop", max_redirects=1))
    assert error.status == Status.WARNING
    assert error.observed["responses"][0]["status_code"] == 503
    assert missing.observed["responses"][0]["status_code"] == 404
    assert missing.status == Status.WARNING
    assert loop.error_category == "redirect_limit"
    assert len(loop.observed["responses"]) == 2


def test_http_response_header_allowlist_never_copies_arbitrary_values():
    class Response:
        headers = {"Content-Type": "application/supersecret; token=supersecret", "Content-Length": "supersecret", "Retry-After": "9999999999999", "Set-Cookie": "supersecret"}
        def getheader(self, name, default=None):
            return self.headers.get(name, default)
    assert safe_response_headers(Response()) == {"content_type": "other"}


def test_refused_is_observation_not_root_cause():
    moment = datetime.now(timezone.utc)
    check = CheckResult(check_id="tcp", category="tcp", target="127.0.0.1:1", status=Status.FAIL,
                        error_category="connection_refused", started_at=moment, completed_at=moment, duration_ms=0)
    findings = reason([check])
    assert findings[0].classification == Confidence.CONFIRMED
    assert "which component" in findings[0].reasoning


def test_live_non_listening_port_never_reports_success():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    # Some systems refuse this connection; others let the attempt time out.
    try:
        check = run_check("tcp", Request(target="127.0.0.1", port=port, timeout=5))
    finally:
        listener.close()
    assert check.status in (Status.FAIL, Status.UNKNOWN)
    if check.status == Status.UNKNOWN:
        assert check.error_category == "timeout"
        assert reason([check])[0].classification == Confidence.UNKNOWN


def test_worker_timeout_terminates_and_returns_unknown(monkeypatch):
    real_run = subprocess.run
    def slow_run(args, **kwargs):
        return real_run([sys.executable, "-c", "import time; time.sleep(5)"], **kwargs)
    monkeypatch.setattr("pathdoctor.engine.subprocess.run", slow_run)
    before = time.monotonic()
    result = run_check("tcp", Request(target="127.0.0.1", port=1234, timeout=0.3))
    assert result.status == Status.UNKNOWN
    assert result.error_category == "timeout"
    assert time.monotonic() - before < 3


@pytest.mark.parametrize("kwargs", [
    {"target": "http://user:secret@example.com/"},
    {"target": "example.com", "port": 0},
    {"target": "example.com", "port": 65536},
    {"target": "example.com\r\nInjected:yes", "port": 80},
    {"target": "https://example.com/path#fragment"},
    {"target": "example.com", "port": 80, "timeout": float("nan")},
    {"target": "example.com:443", "port": 80},
    {"target": "bad!hostname", "port": 80},
])
def test_invalid_input(kwargs):
    with pytest.raises(ValidationError):
        Request(**kwargs)


def test_unknown_evidence_never_fabricates_root_cause():
    moment = datetime.now(timezone.utc)
    check = CheckResult(check_id="dns", category="dns", target="example:80", status=Status.UNKNOWN, started_at=moment, completed_at=moment, duration_ms=0)
    findings = reason([check])
    assert findings[0].classification == Confidence.UNKNOWN


def test_correlated_finding_keeps_separate_check_limitations():
    moment = datetime.now(timezone.utc)
    def check(category, status, error=None):
        return CheckResult(check_id=category, category=category, target="example:80", status=status, error_category=error, started_at=moment, completed_at=moment, duration_ms=0)
    findings = reason([check("dns", Status.PASS), check("tcp", Status.FAIL, "timeout")])
    assert findings[0].classification == Confidence.POSSIBLE
    assert findings[0].evidence_check_ids == ["dns", "tcp"]
    assert "independent" in findings[0].reasoning


@pytest.mark.parametrize("dns_status", [Status.FAIL, Status.PASS, Status.UNKNOWN])
def test_tcp_resolution_error_does_not_suggest_network_or_service_cause(dns_status):
    moment = datetime.now(timezone.utc)
    dns_check = CheckResult(check_id="dns", category="dns", target="missing.example:80", status=dns_status,
                            observed={"records": {"A": {"status": "nxdomain"}}},
                            started_at=moment, completed_at=moment, duration_ms=0)
    tcp_check = CheckResult(check_id="tcp", category="tcp", target="missing.example:80", status=Status.FAIL,
                            error_category="resolution_error", started_at=moment, completed_at=moment, duration_ms=0)
    findings = reason([dns_check, tcp_check])
    assert len(findings) == 1
    assert findings[0].classification == Confidence.CONFIRMED
    assert findings[0].evidence_check_ids == ["tcp"]
    assert "name-resolution error" in findings[0].summary
    assert "reachability remains unknown" in findings[0].summary
    assert "routing" not in findings[0].summary.lower()
    assert "differ between checks" in findings[0].reasoning


def test_tcp_resolution_error_in_diagnostic_output(monkeypatch):
    moment = datetime.now(timezone.utc)
    def check(category, request):
        return CheckResult(check_id=category, category=category, target="missing.example:80", status=Status.FAIL,
                           error_category="resolution_error", started_at=moment, completed_at=moment, duration_ms=0,
                           observed={"records": {"A": {"status": "nxdomain"}}} if category == "dns" else {})
    monkeypatch.setattr("pathdoctor.engine.run_check", check)
    report = diagnose(Request(target="missing.example", port=80))
    for output in (terminal_report(report), markdown_report(report), json_report(report)):
        assert "name-resolution error" in output
        assert "Routing, filtering, service availability" not in output


def test_raw_target_does_not_implicitly_run_tls():
    report = diagnose(Request(target="127.0.0.1", port=443, timeout=2))
    assert [c.category for c in report.checks] == ["dns", "tcp"]


def test_http_timeout_is_bounded():
    from threading import Event
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    done = Event()
    def stall():
        client, _ = listener.accept()
        with client:
            done.wait(3)
    thread = Thread(target=stall, daemon=True)
    thread.start()
    try:
        result = run_check("http", Request(target=f"http://127.0.0.1:{listener.getsockname()[1]}/", timeout=1))
        assert result.status == Status.UNKNOWN
        assert result.error_category == "timeout"
    finally:
        done.set()
        listener.close()
        thread.join(4)
