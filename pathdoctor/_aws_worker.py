"""Private AWS worker: standard credential chain and read-only API calls."""

import json
import re
import sys
import threading
import time
import uuid

from . import __version__
from .aws_models import AWSRequest
from .engine import now
from .models import Confidence, Finding, Report, Status


def dispatch(request: AWSRequest, session_factory=None, should_cancel=None):
    from botocore.config import Config
    from botocore.exceptions import NoCredentialsError
    from .aws_logic import Collector, findings, investigate, text

    if session_factory is None:
        import boto3
        session_factory = boto3.Session
    started, start = now(), time.monotonic()
    target = request.db_identifier or "AWS identity"
    collector = Collector(target, should_cancel=should_cancel)
    source = db = sg = None
    session = None
    methods = {"env", "shared-credentials-file", "config-file", "assume-role", "assume-role-with-web-identity", "sso", "custom-process", "iam-role", "container-role", "ec2-credentials-file", "boto-config", "explicit", "login"}
    if should_cancel is None or not should_cancel():
        try:
            session = session_factory(region_name=request.region)
        except Exception as exc:
            collector.call("aws.session", None, lambda: (_ for _ in ()).throw(exc), lambda x: x)
    else:
        collector.skipped("aws.session", "The investigation was cancelled before AWS session creation.")
    if session is not None:
        def credentials():
            value = session.get_credentials()
            if value is None:
                raise NoCredentialsError()
            return value
        credential_data = collector.call("aws.credentials", None, credentials, lambda value: {"provider_method": value.method if getattr(value, "method", None) in methods else "other"}, limitations=["The credential chain may invoke configured external processes or metadata providers; credentials and their validity are not exposed."])
        try:
            region = request.region or session.region_name
            if not isinstance(region, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", region):
                region = None
        except Exception:
            region = None
        if region:
            collector.call("aws.region", None, lambda: region, lambda x: {"region": x})
        else:
            collector.skipped("aws.region", "AWS region was not available; specify one explicitly or configure the SDK.")
        if credential_data is not None and region and (should_cancel is None or not should_cancel()):
            config = Config(connect_timeout=max(0.2, min(5, request.timeout / 4)), read_timeout=max(0.2, min(5, request.timeout / 4)), retries={"total_max_attempts": 1, "mode": "standard"})
            try:
                sts = session.client("sts", region_name=region, config=config)
            except Exception as exc:
                collector.call("aws.identity", None, lambda: (_ for _ in ()).throw(exc), lambda x: x)
            else:
                def identity(value):
                    arn = text(value.get("Arn"), 512)
                    if arn and ":assumed-role/" in arn and arn.count("/") >= 2:
                        arn = arn.rsplit("/", 1)[0] + "/[redacted-session]"
                    return {"account_id": text(value.get("Account"), 32), "arn": arn}
                collector.call("aws.identity", None, sts.get_caller_identity, identity, limitations=["Identity is a point-in-time AWS response; it does not establish permission to inspect resources.", "For assumed roles, the session component of the ARN is redacted."])
            if request.operation == "diagnose_rds":
                try:
                    ec2 = session.client("ec2", region_name=region, config=config)
                    rds = session.client("rds", region_name=region, config=config)
                except Exception as exc:
                    collector.call("aws.clients", None, lambda: (_ for _ in ()).throw(exc), lambda x: x)
                else:
                    source, db, sg = investigate(collector, ec2, rds, request.instance_id, request.db_identifier)
        else:
            collector.skipped("aws.identity", "Credentials or region were unavailable.")
    else:
        region = request.region
    if request.operation == "diagnose_rds" and source is None and not any(c.check_id == "aws.ec2_instance" for c in collector.checks):
        for name in ("aws.ec2_instance", "aws.rds_instance", "aws.network_interfaces", "aws.vpcs", "aws.subnets", "aws.security_groups", "aws.route_tables", "aws.network_acls", "aws.vpc_endpoints"):
            collector.skipped(name, "AWS session, credentials, region or clients were unavailable.")
    if request.operation == "diagnose_rds":
        collector.skipped("aws.flow_logs", "VPC Flow Logs are not inspected by this workflow.")
        collector.skipped("aws.ec2_origin_probe", "EC2-origin execution is disabled in this release; no remote command was sent.")
        result_findings = findings(source, db, sg)
        status = Status.WARNING
        actions = ["Review the AWS configuration observations and missing permissions; test from the actual workload when authorized."]
    else:
        identity = next((c for c in collector.checks if c.check_id == "aws.identity"), None)
        status = Status.PASS if identity and identity.status == Status.PASS and all(c.status == Status.PASS for c in collector.checks) else Status.WARNING
        result_findings = [Finding(classification=Confidence.UNKNOWN, summary="Identity discovery does not establish network connectivity or permissions to inspect resources.", evidence_check_ids=["aws.identity"] if identity and identity.status == Status.PASS else [], reasoning="No resource path or connection was tested.")]
        actions = ["Use an explicit EC2 and RDS investigation to inspect selected resources."]
    return Report(pathdoctor_version=__version__, diagnostic_id=str(uuid.uuid4()), timestamp=started, environment="AWS configuration" + (f" ({region})" if region else ""), source="selected EC2 configuration: " + request.instance_id if request.instance_id else "AWS credential chain", destination=target, overall_status=status, checks=collector.checks, findings=result_findings, missing_permissions=collector.missing_permissions, unavailable_checks=[c.check_id for c in collector.checks if c.status in (Status.UNKNOWN, Status.SKIPPED)], recommended_next_actions=actions, duration_ms=round((time.monotonic()-start)*1000, 3))


def main():
    try:
        request = AWSRequest.model_validate(json.loads(sys.stdin.readline()))
        cancelled = threading.Event()
        def watch_stdin():
            try:
                sys.stdin.read()
            finally:
                cancelled.set()
        threading.Thread(target=watch_stdin, daemon=True).start()
        try:
            import boto3  # noqa: F401 - optional dependency check
        except ImportError:
            print('{"error":"missing_aws_sdk"}')
            return
        report = dispatch(request, should_cancel=cancelled.is_set)
        output = report.model_dump_json()
        if len(output.encode("utf-8")) > 131072:
            print('{"error":"output_limit"}')
        else:
            print(output)
    except Exception:
        print('{"error":"worker_error"}')


if __name__ == "__main__":
    main()
