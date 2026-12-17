import json
import subprocess
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError, NoCredentialsError, PartialCredentialsError
from botocore.stub import Stubber
from pydantic import ValidationError
from typer.testing import CliRunner

from pathdoctor import _aws_worker, aws_logic, aws_provider
from pathdoctor.aws_models import AWSRequest
from pathdoctor.cli import app
from pathdoctor.models import CheckResult, Confidence, Status
from pathdoctor.reporting import json_report, markdown_report

INSTANCE = "i-0123456789abcdef0"
DB = "sample-db"
VPC1, VPC2 = "vpc-11111111", "vpc-22222222"
SUB1, SUB2 = "subnet-11111111", "subnet-22222222"
ENI = "eni-11111111"
SG1, SG2 = "sg-11111111", "sg-22222222"
REGION = "us-east-1"


def resources(*, different_vpc=False):
    target_vpc = VPC2 if different_vpc else VPC1
    instance = {"Reservations": [{"Instances": [{"InstanceId": INSTANCE, "VpcId": VPC1, "SubnetId": SUB1, "PrivateIpAddress": "10.0.1.10", "State": {"Name": "running"}, "Tags": [{"Key": "ignored", "Value": "fixture-secret"}], "NetworkInterfaces": [{"NetworkInterfaceId": ENI, "VpcId": VPC1, "SubnetId": SUB1, "PrivateIpAddress": "10.0.1.10", "Groups": [{"GroupId": SG1}]}]}]}]}
    db = {"DBInstances": [{"DBInstanceIdentifier": DB, "DBInstanceStatus": "available", "Engine": "postgres", "MasterUsername": "fixture-secret", "Endpoint": {"Address": "db.example.test", "Port": 5432}, "DBSubnetGroup": {"VpcId": target_vpc, "Subnets": [{"SubnetIdentifier": SUB2}]}, "VpcSecurityGroups": [{"VpcSecurityGroupId": SG2, "Status": "active"}], "PubliclyAccessible": False}]}
    enis = {"NetworkInterfaces": [{"NetworkInterfaceId": ENI, "VpcId": VPC1, "SubnetId": SUB1, "PrivateIpAddress": "10.0.1.10", "Groups": [{"GroupId": SG1}]}]}
    vpc_list = sorted({VPC1, target_vpc})
    vpcs = {"Vpcs": [{"VpcId": x, "CidrBlock": "10.0.0.0/16", "State": "available"} for x in vpc_list]}
    subnets = {"Subnets": [{"SubnetId": SUB1, "VpcId": VPC1, "CidrBlock": "10.0.1.0/24"}, {"SubnetId": SUB2, "VpcId": target_vpc, "CidrBlock": "10.0.2.0/24"}]}
    security = {"SecurityGroups": [{"GroupId": SG1, "VpcId": VPC1, "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}, {"GroupId": SG2, "VpcId": target_vpc, "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": SG1, "Description": "fixture-secret"}]}]}]}
    routes = {"RouteTables": [{"RouteTableId": "rtb-11111111", "VpcId": VPC1, "Associations": [{"Main": True}], "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"}]}]}
    acls = {"NetworkAcls": [{"NetworkAclId": "acl-11111111", "VpcId": VPC1, "Associations": [{"SubnetId": SUB1}], "Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/16", "PortRange": {"From": 5432, "To": 5432}}]}]}
    endpoints = {"VpcEndpoints": [{"VpcEndpointId": "vpce-11111111", "VpcId": VPC1, "VpcEndpointType": "Interface", "ServiceName": "com.amazonaws.us-east-1.example", "State": "available", "SubnetIds": [SUB1], "PolicyDocument": "fixture-secret"}]}
    return instance, db, enis, vpcs, subnets, security, routes, acls, endpoints, vpc_list


def stubbed_session(*, different_vpc=False, denied_security=False, route_token=False):
    raw = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name=REGION)
    ec2, rds, sts = (raw.client(name, region_name=REGION) for name in ("ec2", "rds", "sts"))
    ec2stub, rdsstub, stsstub = Stubber(ec2), Stubber(rds), Stubber(sts)
    instance, db, enis, vpcs, subnets, security, routes, acls, endpoint, vpc_ids = resources(different_vpc=different_vpc)
    if route_token:
        routes["NextToken"] = "more-results"
    stsstub.add_response("get_caller_identity", {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/test-role/session", "UserId": "fixture-secret"}, {})
    ec2stub.add_response("describe_instances", instance, {"InstanceIds": [INSTANCE]})
    rdsstub.add_response("describe_db_instances", db, {"DBInstanceIdentifier": DB})
    ec2stub.add_response("describe_network_interfaces", enis, {"NetworkInterfaceIds": [ENI]})
    ec2stub.add_response("describe_vpcs", vpcs, {"VpcIds": vpc_ids})
    ec2stub.add_response("describe_subnets", subnets, {"SubnetIds": [SUB1, SUB2]})
    if denied_security:
        ec2stub.add_client_error("describe_security_groups", service_error_code="UnauthorizedOperation", service_message="fixture-secret", expected_params={"GroupIds": [SG1, SG2]})
    else:
        ec2stub.add_response("describe_security_groups", security, {"GroupIds": [SG1, SG2]})
    ec2stub.add_response("describe_route_tables", routes, {"Filters": [{"Name": "vpc-id", "Values": vpc_ids}], "MaxResults": 100})
    ec2stub.add_response("describe_network_acls", acls, {"Filters": [{"Name": "association.subnet-id", "Values": [SUB1, SUB2]}], "MaxResults": 100})
    ec2stub.add_response("describe_vpc_endpoints", endpoint, {"Filters": [{"Name": "vpc-id", "Values": vpc_ids}], "MaxResults": 100})
    for stub in (ec2stub, rdsstub, stsstub):
        stub.activate()
    class Session:
        region_name = REGION
        def get_credentials(self):
            return SimpleNamespace(method="explicit", access_key="fixture-secret", secret_key="fixture-secret")
        def client(self, service, **kwargs):
            return {"ec2": ec2, "rds": rds, "sts": sts}[service]
    return Session(), (ec2stub, rdsstub, stsstub)


def test_stubbed_ec2_rds_observations_and_redaction():
    session, stubs = stubbed_session()
    request = AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION)
    report = _aws_worker.dispatch(request, session_factory=lambda **kwargs: session)
    for stub in stubs:
        stub.assert_no_pending_responses()
        stub.deactivate()
    checks = {c.check_id: c for c in report.checks}
    assert report.overall_status == Status.WARNING
    assert checks["aws.ec2_instance"].status == Status.PASS
    assert checks["aws.identity"].observed["arn"].endswith("/[redacted-session]")
    assert checks["aws.rds_instance"].observed["candidate_subnets"] == [SUB2]
    assert checks["aws.network_interfaces"].observed["items"][0]["NetworkInterfaceId"] == ENI
    assert checks["aws.route_tables"].observed["items"][0]["associations"][0]["main"]
    assert checks["aws.network_acls"].observed["items"][0]["entries"][0]["rule_number"] == 100
    assert checks["aws.vpc_endpoints"].observed["items"][0]["VpcEndpointId"] == "vpce-11111111"
    assert checks["aws.flow_logs"].status == Status.SKIPPED
    assert checks["aws.ec2_origin_probe"].status == Status.SKIPPED
    assert any(f.classification == Confidence.CONFIRMED and "ingress rule" in f.summary for f in report.findings)
    assert any(f.classification == Confidence.UNKNOWN for f in report.findings)
    assert "fixture-secret" not in json_report(report)
    assert "fixture-secret" not in markdown_report(report)


def test_different_vpcs_are_observed_not_declared_blocked():
    session, stubs = stubbed_session(different_vpc=True)
    report = _aws_worker.dispatch(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION), session_factory=lambda **kwargs: session)
    assert any("different VPCs" in f.summary and "do not" in f.reasoning for f in report.findings)
    assert all("confirmed blocked" not in f.summary.lower() for f in report.findings)
    for stub in stubs:
        stub.assert_no_pending_responses()
        stub.deactivate()


def test_permission_denied_and_pagination_are_visible():
    session, stubs = stubbed_session(denied_security=True, route_token=True)
    report = _aws_worker.dispatch(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION), session_factory=lambda **kwargs: session)
    checks = {c.check_id: c for c in report.checks}
    assert checks["aws.security_groups"].error_category == "permission_denied"
    assert "ec2:DescribeSecurityGroups" in report.missing_permissions
    assert checks["aws.route_tables"].status == Status.WARNING
    assert checks["aws.route_tables"].observed["truncated"] is True
    assert checks["aws.network_acls"].status == Status.PASS
    assert "fixture-secret" not in json_report(report)
    for stub in stubs:
        stub.assert_no_pending_responses()
        stub.deactivate()


def test_missing_credentials_never_attempts_client_calls():
    session = SimpleNamespace(region_name=REGION, get_credentials=lambda: None, client=MagicMock(side_effect=AssertionError("must not call")))
    report = _aws_worker.dispatch(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION), session_factory=lambda **kwargs: session)
    assert report.checks[0].error_category == "missing_credentials"
    assert "aws.ec2_instance" in report.unavailable_checks
    session.client.assert_not_called()
    assert all(f.classification == Confidence.UNKNOWN for f in report.findings)


def test_real_worker_handles_missing_credentials_without_aws_network(monkeypatch, tmp_path):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_CREDENTIAL_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "missing-config"))
    monkeypatch.setenv("BOTO_CONFIG", str(tmp_path / "missing-boto"))
    report = aws_provider.investigate_aws(AWSRequest(operation="inspect", region=REGION, timeout=10))
    checks = {c.check_id: c for c in report.checks}
    assert checks["aws.credentials"].error_category == "missing_credentials"
    assert checks["aws.identity"].status == Status.SKIPPED
    assert report.overall_status == Status.WARNING


def test_invalid_credentials_do_not_leak_aws_error_message():
    error = ClientError({"Error": {"Code": "InvalidClientTokenId", "Message": "fixture-secret"}}, "GetCallerIdentity")
    sts = SimpleNamespace(get_caller_identity=MagicMock(side_effect=error))
    session = SimpleNamespace(region_name=REGION, get_credentials=lambda: SimpleNamespace(method="env"), client=lambda service, **kwargs: sts)
    report = _aws_worker.dispatch(AWSRequest(operation="inspect", region=REGION), session_factory=lambda **kwargs: session)
    assert report.checks[-1].error_category == "invalid_credentials"
    assert "fixture-secret" not in json_report(report)


def test_identity_access_error_does_not_invent_missing_sts_permission():
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "fixture-secret"}}, "GetCallerIdentity")
    sts = SimpleNamespace(get_caller_identity=MagicMock(side_effect=error))
    session = SimpleNamespace(region_name=REGION, get_credentials=lambda: SimpleNamespace(method="env"), client=lambda service, **kwargs: sts)
    report = _aws_worker.dispatch(AWSRequest(operation="inspect", region=REGION), session_factory=lambda **kwargs: session)
    assert report.checks[-1].error_category == "permission_denied"
    assert "sts:GetCallerIdentity" not in report.missing_permissions


@pytest.mark.parametrize("code,expected", [("AuthFailure", "invalid_credentials"), ("ExpiredToken", "invalid_credentials"), ("AccessDeniedException", "permission_denied"), ("DBInstanceNotFound", "resource_not_found"), ("ThrottlingException", "throttled")])
def test_aws_error_categories(code, expected):
    error = ClientError({"Error": {"Code": code, "Message": "fixture-secret"}}, "TestOperation")
    assert aws_logic.classify(error) == expected
    assert aws_logic.classify(PartialCredentialsError(provider="env", cred_var="AWS_SECRET_ACCESS_KEY")) == "incomplete_credentials"


def test_missing_instance_keeps_rds_observation_and_skips_interfaces():
    ec2 = MagicMock()
    ec2.describe_instances.side_effect = ClientError({"Error": {"Code": "InvalidInstanceID.NotFound", "Message": "fixture-secret"}}, "DescribeInstances")
    rds = MagicMock()
    rds.describe_db_instances.return_value = resources()[1]
    collector = aws_logic.Collector(DB)
    source, db, sg = aws_logic.investigate(collector, ec2, rds, INSTANCE, DB)
    checks = {c.check_id: c for c in collector.checks}
    assert source is None and db["DBInstanceIdentifier"] == DB
    assert checks["aws.ec2_instance"].error_category == "resource_not_found"
    assert checks["aws.network_interfaces"].status == Status.SKIPPED
    assert "fixture-secret" not in str([c.model_dump() for c in collector.checks])


def test_security_group_rule_cap_is_reported_as_truncated():
    rules = [{"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1}] * (aws_logic.MAX_RULES + 1)
    result = aws_logic.security_groups({"SecurityGroups": [{"GroupId": SG1, "IpPermissions": rules}]})
    assert result["truncated"] is True
    assert len(result["items"][0]["ingress"]) == aws_logic.MAX_RULES


@pytest.mark.parametrize("payload", [
    {"operation": "diagnose_rds", "instance_id": "i-notvalid", "db_identifier": DB},
    {"operation": "diagnose_rds", "instance_id": INSTANCE, "db_identifier": "bad--db"},
    {"operation": "diagnose_rds", "instance_id": INSTANCE, "db_identifier": DB, "region": "bad region"},
    {"operation": "diagnose_rds", "instance_id": INSTANCE, "db_identifier": DB, "timeout": 31},
    {"operation": "inspect", "probe_from_current_host": True},
])
def test_aws_input_validation(payload):
    with pytest.raises(ValidationError):
        AWSRequest(**payload)


def test_ec2_origin_execution_cannot_be_enabled_through_aws_request_or_cli(monkeypatch):
    with pytest.raises(ValidationError):
        AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION, probe_from_ec2=True)
    called = []
    monkeypatch.setattr(aws_provider, "investigate_aws", lambda request: called.append(request))
    result = CliRunner().invoke(app, ["aws", "diagnose-rds", "--instance", INSTANCE, "--db", DB, "--region", REGION, "--probe-from-ec2"])
    assert result.exit_code == 2
    assert not called


def test_worker_timeout_and_missing_sdk_are_inconclusive(monkeypatch):
    request = AWSRequest(operation="inspect", timeout=1)
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("fixture-secret", 1)
    monkeypatch.setattr(aws_provider, "_run_worker", timeout)
    report = aws_provider.investigate_aws(request)
    assert report.overall_status == Status.WARNING
    assert report.checks[0].error_category == "timeout"
    assert "fixture-secret" not in json_report(report)
    monkeypatch.setattr(aws_provider, "_run_worker", lambda *a, **k: (0, b'{"error":"missing_aws_sdk"}'))
    assert aws_provider.investigate_aws(request).checks[0].error_category == "missing_aws_sdk"
    with_probe = AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION, probe_from_current_host=True)
    assert aws_provider.investigate_aws(with_probe).checks[-1].check_id == "current_host.probe"
    assert aws_provider.investigate_aws(with_probe).checks[-1].status == Status.SKIPPED


def test_real_aws_worker_timeout_terminates_process(monkeypatch):
    import sys
    import time
    real_popen = subprocess.Popen
    processes = []
    def spawn(*args, **kwargs):
        process = real_popen([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)
        processes.append(process)
        return process
    monkeypatch.setattr(aws_provider.subprocess, "Popen", spawn)
    start = time.monotonic()
    result = aws_provider.investigate_aws(AWSRequest(operation="inspect", timeout=0.5))
    assert result.checks[0].error_category == "timeout"
    assert processes[0].poll() is not None
    assert time.monotonic() - start < 3


def test_worker_cooperatively_stops_after_cancel(monkeypatch):
    import sys
    import threading
    real_popen = subprocess.Popen
    processes = []
    def spawn(*args, **kwargs):
        code = "import sys; sys.stdin.readline(); sys.stdin.read(); print('{}')"
        process = real_popen([sys.executable, "-c", code], **kwargs)
        processes.append(process)
        return process
    monkeypatch.setattr(aws_provider.subprocess, "Popen", spawn)
    cancel = threading.Event()
    timer = threading.Timer(0.3, cancel.set)
    timer.start()
    try:
        with pytest.raises(InterruptedError):
            aws_provider.investigate_aws(AWSRequest(operation="inspect", timeout=3), should_cancel=cancel.is_set)
    finally:
        timer.join()
    assert processes[0].poll() is not None


def test_cancellation_skips_subsequent_aws_calls():
    cancelled = False
    calls = []
    def first():
        nonlocal cancelled
        calls.append("first")
        cancelled = True
        return {"value": 1}
    collector = aws_logic.Collector("test", should_cancel=lambda: cancelled)
    collector.call("aws.first", None, first, lambda x: x)
    collector.call("aws.second", None, lambda: calls.append("second"), lambda x: {})
    assert calls == ["first"]
    assert collector.checks[-1].status == Status.SKIPPED


def test_current_host_probe_is_opt_in_and_not_attributed_to_ec2(monkeypatch):
    session, stubs = stubbed_session()
    base = _aws_worker.dispatch(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION), session_factory=lambda **kwargs: session)
    monkeypatch.setattr(aws_provider, "_run_worker", lambda *a, **k: (0, base.model_dump_json().encode()))
    calls = []
    stamp = datetime.now(timezone.utc)
    def fake_check(category, request):
        calls.append(category)
        return CheckResult(check_id=category, category=category, target="db.example.test:5432", status=Status.PASS, started_at=stamp, completed_at=stamp, duration_ms=0)
    monkeypatch.setattr(aws_provider, "run_check", fake_check)
    request = AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION)
    assert not any(c.check_id.startswith("current_host") for c in aws_provider.investigate_aws(request).checks)
    assert calls == []
    report = aws_provider.investigate_aws(request.model_copy(update={"probe_from_current_host": True}))
    assert calls == ["dns", "tcp"]
    assert all("not verified" in c.limitations[-1] for c in report.checks if c.check_id.startswith("current_host."))
    assert report.overall_status == Status.WARNING
    for stub in stubs:
        stub.deactivate()


def test_probe_is_skipped_when_rds_endpoint_is_missing(monkeypatch):
    session, stubs = stubbed_session()
    base = _aws_worker.dispatch(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION), session_factory=lambda **kwargs: session)
    db_check = next(c for c in base.checks if c.check_id == "aws.rds_instance")
    db_check.observed["endpoint"] = {"host": None, "port": None}
    monkeypatch.setattr(aws_provider, "_run_worker", lambda *a, **k: (0, base.model_dump_json().encode()))
    monkeypatch.setattr(aws_provider, "run_check", lambda *a, **k: pytest.fail("No current-host probe should run"))
    report = aws_provider.investigate_aws(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION, probe_from_current_host=True))
    assert report.checks[-1].check_id == "current_host.probe"
    assert report.checks[-1].status == Status.SKIPPED
    for stub in stubs:
        stub.deactivate()


def test_failed_current_host_probe_does_not_claim_ec2_failure(monkeypatch):
    session, stubs = stubbed_session()
    base = _aws_worker.dispatch(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION), session_factory=lambda **kwargs: session)
    monkeypatch.setattr(aws_provider, "_run_worker", lambda *a, **k: (0, base.model_dump_json().encode()))
    stamp = datetime.now(timezone.utc)
    def fake_check(category, request):
        return CheckResult(check_id=category, category=category, target="db.example.test:5432", status=Status.FAIL if category == "tcp" else Status.PASS, started_at=stamp, completed_at=stamp, duration_ms=0)
    monkeypatch.setattr(aws_provider, "run_check", fake_check)
    report = aws_provider.investigate_aws(AWSRequest(operation="diagnose_rds", instance_id=INSTANCE, db_identifier=DB, region=REGION, probe_from_current_host=True))
    assert report.overall_status == Status.FAIL
    assert next(c for c in report.checks if c.check_id == "current_host.tcp").status == Status.FAIL
    assert any("not establish connectivity from the selected EC2" in f.summary for f in report.findings)
    for stub in stubs:
        stub.deactivate()


def test_cli_aws_invalid_input_and_missing_sdk(monkeypatch):
    runner = CliRunner()
    invalid = runner.invoke(app, ["aws", "diagnose-rds", "--instance", "secret", "--db", DB, "--json"])
    assert invalid.exit_code == 2
    assert "secret" not in invalid.output
    monkeypatch.setattr(aws_provider, "_run_worker", lambda *a, **k: (0, b'{"error":"missing_aws_sdk"}'))
    missing = runner.invoke(app, ["aws", "inspect", "--region", REGION, "--json"])
    assert missing.exit_code == 1
    assert json.loads(missing.stdout)["checks"][0]["error_category"] == "missing_aws_sdk"
