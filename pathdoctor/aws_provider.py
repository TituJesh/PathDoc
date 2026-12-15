"""Bounded AWS adapter and optional current-host connectivity observations."""

import json
import subprocess
import sys
import threading
import time
import uuid

from pydantic import ValidationError

from . import __version__
from .aws_models import AWSRequest
from .engine import now, run_check
from .models import CheckResult, Confidence, Finding, Report, Request, Status


def unavailable_report(request: AWSRequest, category: str, *, started=None, duration_ms=0) -> Report:
    stamp = now()
    messages = {"timeout": "The AWS investigation exceeded its time budget.", "missing_aws_sdk": "The optional AWS SDK is not installed; install the aws extra.", "output_limit": "The AWS result exceeded the output limit and was not returned.", "worker_error": "The AWS diagnostic worker could not complete."}
    check = CheckResult(check_id="aws.execution", category="aws", target=request.db_identifier or "AWS identity", status=Status.UNKNOWN, started_at=started or stamp, completed_at=stamp, duration_ms=duration_ms, error_category=category, explanation=messages.get(category, messages["worker_error"]), limitations=["No infrastructure state or connectivity is inferred from an unavailable investigation."])
    checks = [check]
    unavailable = [check.check_id]
    if request.operation == "diagnose_rds" and request.probe_from_current_host:
        checks.append(CheckResult(check_id="current_host.probe", category="tcp", target="RDS endpoint", status=Status.SKIPPED, started_at=stamp, completed_at=stamp, duration_ms=0, explanation="The AWS investigation did not provide an RDS endpoint; no local probe ran.", limitations=["This does not establish connectivity from the selected EC2 instance."]))
        unavailable.append("current_host.probe")
    return Report(pathdoctor_version=__version__, diagnostic_id=str(uuid.uuid4()), timestamp=started or stamp, environment="AWS configuration", source="AWS credential chain", destination=request.db_identifier or "AWS identity", overall_status=Status.WARNING, checks=checks, findings=[Finding(classification=Confidence.UNKNOWN, summary="AWS configuration and connectivity are not established.", evidence_check_ids=[check.check_id], reasoning="The AWS investigation did not complete.")], unavailable_checks=unavailable, recommended_next_actions=["Review the error category, optional dependency, region and permissions."], duration_ms=duration_ms)


def _run_worker(request: AWSRequest, should_cancel=None):
    started = time.monotonic()
    process = subprocess.Popen([sys.executable, "-m", "pathdoctor._aws_worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    chunks = []
    def read_output():
        chunks.append(process.stdout.read(131073))
    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    cancelled = False
    try:
        process.stdin.write(request.model_dump_json().encode("utf-8") + b"\n")
        process.stdin.flush()
        while process.poll() is None:
            if should_cancel is not None and should_cancel() and not cancelled:
                cancelled = True
                process.stdin.close()
            if time.monotonic() - started >= request.timeout:
                process.kill()
                process.wait()
                raise subprocess.TimeoutExpired("aws worker", request.timeout)
            time.sleep(0.05)
        reader.join(timeout=1)
        if reader.is_alive():
            raise ValueError("AWS worker output did not close")
        if cancelled:
            raise InterruptedError("diagnostic cancelled")
        return process.returncode, chunks[0] if chunks else b""
    finally:
        if process.stdin and not process.stdin.closed:
            process.stdin.close()
        if process.poll() is None:
            process.kill()
            process.wait()
        reader.join(timeout=1)
        if process.stdout:
            process.stdout.close()


def investigate_aws(request: AWSRequest, *, should_cancel=None) -> Report:
    started = now()
    start = time.monotonic()
    def unavailable(category):
        return unavailable_report(request, category, started=started, duration_ms=round((time.monotonic()-start)*1000, 3))
    try:
        returncode, stdout = _run_worker(request, should_cancel)
        if returncode or len(stdout) > 131072:
            return unavailable("worker_error")
        payload = json.loads(stdout)
        if isinstance(payload, dict) and "error" in payload:
            category = payload["error"] if payload["error"] in ("missing_aws_sdk", "output_limit", "worker_error") else "worker_error"
            return unavailable(category)
        report = Report.model_validate(payload)
    except subprocess.TimeoutExpired:
        return unavailable("timeout")
    except InterruptedError:
        raise
    except (OSError, ValueError, ValidationError):
        return unavailable("worker_error")
    if request.operation == "diagnose_rds" and request.probe_from_current_host:
        if should_cancel is not None and should_cancel():
            raise InterruptedError("diagnostic cancelled")
        db = next((c.observed for c in report.checks if c.check_id == "aws.rds_instance" and c.status in (Status.PASS, Status.WARNING)), {})
        endpoint = db.get("endpoint") or {}
        try:
            local = Request(target=endpoint.get("host"), port=endpoint.get("port"), timeout=min(request.timeout, 10))
            if "://" in local.target:
                raise ValueError("invalid endpoint")
        except (ValidationError, ValueError, TypeError):
            stamp = now()
            report.checks.append(CheckResult(check_id="current_host.probe", category="tcp", target="RDS endpoint", status=Status.SKIPPED, started_at=stamp, completed_at=stamp, duration_ms=0, explanation="The RDS endpoint was unavailable or invalid; no local probe ran.", limitations=["This does not establish connectivity from the selected EC2 instance."]))
            report.unavailable_checks.append("current_host.probe")
        else:
            for category in ("dns", "tcp"):
                if should_cancel is not None and should_cancel():
                    raise InterruptedError("diagnostic cancelled")
                check = run_check(category, local)
                check.check_id = "current_host." + category
                check.evidence = ["check:" + check.check_id]
                check.limitations.append("This probe ran from the current host; its identity as the selected EC2 instance was not verified.")
                report.checks.append(check)
                if check.status == Status.FAIL:
                    report.overall_status = Status.FAIL
                if check.status in (Status.UNKNOWN, Status.SKIPPED):
                    report.unavailable_checks.append(check.check_id)
            report.findings.append(Finding(classification=Confidence.UNKNOWN, summary="The current-host probe does not establish connectivity from the selected EC2 instance.", evidence_check_ids=["current_host.dns", "current_host.tcp"], reasoning="The current host was not verified as the selected EC2 instance."))
    report.duration_ms = round((time.monotonic()-start)*1000, 3)
    return report
