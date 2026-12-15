"""AWS read-only observation logic, with SDK clients injected for testing."""

import re
import time
from typing import Any

from botocore.exceptions import (
    BotoCoreError, ClientError, ConnectTimeoutError, CredentialRetrievalError,
    EndpointConnectionError, NoCredentialsError, PartialCredentialsError, ReadTimeoutError,
)

from .engine import now
from .models import CheckResult, Confidence, Finding, Status

MAX_IDS = 30
MAX_ITEMS = 100
MAX_RULES = 50


def text(value, limit=256):
    if not isinstance(value, str):
        return None
    return "".join(c for c in value[:limit] if 32 <= ord(c) < 127)


def simple(item: dict, fields: tuple[str, ...]):
    return {field: text(item.get(field)) for field in fields if item.get(field) is not None}


def groups(items):
    return [text(g.get("GroupId"), 64) for g in (items or [])[:MAX_IDS] if g.get("GroupId")]


def source_instance(response):
    items = [i for r in response.get("Reservations", []) for i in r.get("Instances", [])]
    if len(items) != 1:
        raise ResourceMissing()
    i = items[0]
    interfaces = []
    for eni in (i.get("NetworkInterfaces") or [])[:MAX_IDS]:
        interfaces.append({**simple(eni, ("NetworkInterfaceId", "VpcId", "SubnetId", "PrivateIpAddress", "Status")), "group_ids": groups(eni.get("Groups"))})
    return {**simple(i, ("InstanceId", "VpcId", "SubnetId", "PrivateIpAddress")), "state": text((i.get("State") or {}).get("Name")), "interfaces": interfaces, "interfaces_truncated": len(i.get("NetworkInterfaces") or []) > MAX_IDS or any(len(eni.get("Groups") or []) > MAX_IDS for eni in (i.get("NetworkInterfaces") or [])[:MAX_IDS])}


def database(response):
    items = response.get("DBInstances", [])
    if len(items) != 1:
        raise ResourceMissing()
    db = items[0]
    subnet_group = db.get("DBSubnetGroup") or {}
    subnets = [text(s.get("SubnetIdentifier"), 64) for s in (subnet_group.get("Subnets") or [])[:MAX_IDS] if s.get("SubnetIdentifier")]
    endpoint = db.get("Endpoint") or {}
    port = endpoint.get("Port")
    return {**simple(db, ("DBInstanceIdentifier", "DBInstanceStatus", "Engine")), "vpc_id": text(subnet_group.get("VpcId"), 64), "candidate_subnets": subnets, "subnets_truncated": len(subnet_group.get("Subnets") or []) > MAX_IDS, "security_groups": [{"id": text(x.get("VpcSecurityGroupId"), 64), "status": text(x.get("Status"), 32)} for x in (db.get("VpcSecurityGroups") or [])[:MAX_IDS]], "security_groups_truncated": len(db.get("VpcSecurityGroups") or []) > MAX_IDS, "endpoint": {"host": text(endpoint.get("Address"), 253), "port": port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else None}, "publicly_accessible": db.get("PubliclyAccessible") if isinstance(db.get("PubliclyAccessible"), bool) else None, "multi_az": db.get("MultiAZ") if isinstance(db.get("MultiAZ"), bool) else None}


def network_interfaces(response):
    result = []
    for eni in (response.get("NetworkInterfaces") or [])[:MAX_ITEMS]:
        result.append({**simple(eni, ("NetworkInterfaceId", "VpcId", "SubnetId", "Status", "PrivateIpAddress")), "group_ids": groups(eni.get("Groups")), "private_ipv4": [text(p.get("PrivateIpAddress"), 64) for p in (eni.get("PrivateIpAddresses") or [])[:MAX_IDS] if p.get("PrivateIpAddress")], "ipv6": [text(p.get("Ipv6Address"), 64) for p in (eni.get("Ipv6Addresses") or [])[:MAX_IDS] if p.get("Ipv6Address")]})
    limited = any(any(len(eni.get(key) or []) > MAX_IDS for key in ("Groups", "PrivateIpAddresses", "Ipv6Addresses")) for eni in (response.get("NetworkInterfaces") or [])[:MAX_ITEMS])
    return {"items": result, "truncated": limited or len(response.get("NetworkInterfaces") or []) > MAX_ITEMS or bool(response.get("NextToken"))}


def vpcs(response):
    items = response.get("Vpcs") or []
    return {"items": [simple(v, ("VpcId", "CidrBlock", "State")) for v in items[:MAX_ITEMS]], "truncated": len(items) > MAX_ITEMS or bool(response.get("NextToken"))}


def subnets(response):
    items = response.get("Subnets") or []
    return {"items": [simple(s, ("SubnetId", "VpcId", "CidrBlock", "State", "AvailabilityZone")) for s in items[:MAX_ITEMS]], "truncated": len(items) > MAX_ITEMS or bool(response.get("NextToken"))}


def permissions(items):
    result = []
    for p in (items or [])[:MAX_RULES]:
        result.append({"protocol": text(str(p.get("IpProtocol")), 16) if p.get("IpProtocol") is not None else None, "from_port": p.get("FromPort"), "to_port": p.get("ToPort"), "source_group_ids": [text(g.get("GroupId"), 64) for g in (p.get("UserIdGroupPairs") or [])[:MAX_IDS] if g.get("GroupId")], "ipv4_cidrs": [text(x.get("CidrIp"), 64) for x in (p.get("IpRanges") or [])[:MAX_IDS] if x.get("CidrIp")], "ipv6_cidrs": [text(x.get("CidrIpv6"), 64) for x in (p.get("Ipv6Ranges") or [])[:MAX_IDS] if x.get("CidrIpv6")], "prefix_list_ids": [text(x.get("PrefixListId"), 64) for x in (p.get("PrefixListIds") or [])[:MAX_IDS] if x.get("PrefixListId")]})
    return result


def security_groups(response):
    items = response.get("SecurityGroups") or []
    result = []
    truncated = len(items) > MAX_ITEMS or bool(response.get("NextToken"))
    for g in items[:MAX_ITEMS]:
        ingress, egress = g.get("IpPermissions") or [], g.get("IpPermissionsEgress") or []
        truncated |= len(ingress) > MAX_RULES or len(egress) > MAX_RULES
        for rule in ingress[:MAX_RULES] + egress[:MAX_RULES]:
            truncated |= any(len(rule.get(key) or []) > MAX_IDS for key in ("UserIdGroupPairs", "IpRanges", "Ipv6Ranges", "PrefixListIds"))
        result.append({**simple(g, ("GroupId", "VpcId")), "ingress": permissions(ingress), "egress": permissions(egress)})
    return {"items": result, "truncated": bool(truncated)}


def route_tables(response):
    items = response.get("RouteTables") or []
    truncated = len(items) > MAX_ITEMS or bool(response.get("NextToken"))
    result = []
    for table in items[:MAX_ITEMS]:
        routes = table.get("Routes") or []
        associations = table.get("Associations") or []
        truncated |= len(routes) > MAX_RULES or len(associations) > MAX_IDS
        result.append({**simple(table, ("RouteTableId", "VpcId")), "associations": [{"subnet_id": text(a.get("SubnetId"), 64), "main": bool(a.get("Main", False))} for a in associations[:MAX_IDS]], "routes": [simple(r, ("DestinationCidrBlock", "DestinationIpv6CidrBlock", "DestinationPrefixListId", "GatewayId", "NatGatewayId", "TransitGatewayId", "VpcPeeringConnectionId", "NetworkInterfaceId", "State", "Origin")) for r in routes[:MAX_RULES]]})
    return {"items": result, "truncated": bool(truncated)}


def network_acls(response):
    items = response.get("NetworkAcls") or []
    truncated = len(items) > MAX_ITEMS or bool(response.get("NextToken"))
    result = []
    for acl in items[:MAX_ITEMS]:
        entries, associations = acl.get("Entries") or [], acl.get("Associations") or []
        truncated |= len(entries) > MAX_RULES or len(associations) > MAX_IDS
        rules = []
        for rule in entries[:MAX_RULES]:
            ports = rule.get("PortRange") or {}
            rules.append({**simple(rule, ("Protocol", "RuleAction", "CidrBlock", "Ipv6CidrBlock")), "rule_number": rule.get("RuleNumber"), "egress": rule.get("Egress"), "port_from": ports.get("From"), "port_to": ports.get("To")})
        result.append({**simple(acl, ("NetworkAclId", "VpcId")), "subnet_ids": [text(a.get("SubnetId"), 64) for a in associations[:MAX_IDS] if a.get("SubnetId")], "entries": rules})
    return {"items": result, "truncated": bool(truncated)}


def endpoints(response):
    items = response.get("VpcEndpoints") or []
    truncated = len(items) > MAX_ITEMS or bool(response.get("NextToken"))
    result = []
    for ep in items[:MAX_ITEMS]:
        truncated |= len(ep.get("SubnetIds") or []) > MAX_IDS
        result.append({**simple(ep, ("VpcEndpointId", "VpcId", "VpcEndpointType", "ServiceName", "State")), "subnet_ids": [text(s, 64) for s in (ep.get("SubnetIds") or [])[:MAX_IDS]]})
    return {"items": result, "truncated": bool(truncated)}


class ResourceMissing(Exception):
    pass


def classify(exc: Exception):
    if isinstance(exc, NoCredentialsError):
        return "missing_credentials"
    if isinstance(exc, PartialCredentialsError):
        return "incomplete_credentials"
    if isinstance(exc, CredentialRetrievalError):
        return "credential_retrieval_failed"
    if isinstance(exc, (ConnectTimeoutError, ReadTimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, EndpointConnectionError):
        return "endpoint_unavailable"
    if isinstance(exc, ResourceMissing):
        return "resource_not_found"
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException"}:
            return "permission_denied"
        if code in {"InvalidClientTokenId", "InvalidAccessKeyId", "ExpiredToken", "ExpiredTokenException", "UnrecognizedClientException", "SignatureDoesNotMatch", "AuthFailure"}:
            return "invalid_credentials"
        if code in {"InvalidInstanceID.NotFound", "DBInstanceNotFound", "DBInstanceNotFoundFault", "InvalidGroup.NotFound", "InvalidNetworkInterfaceID.NotFound"}:
            return "resource_not_found"
        if code in {"Throttling", "ThrottlingException", "RequestLimitExceeded"}:
            return "throttled"
        return "aws_api_error"
    if isinstance(exc, BotoCoreError):
        return "aws_sdk_error"
    return "operation_error"


class Collector:
    def __init__(self, target, should_cancel=None):
        self.target = target
        self.should_cancel = should_cancel
        self.checks = []
        self.missing_permissions = []

    def call(self, name, permission, operation, transform, *, limitations=()):
        if self.should_cancel is not None and self.should_cancel():
            self.skipped(name, "The investigation was cancelled before this AWS operation.")
            return None
        started = now()
        start = time.monotonic()
        try:
            data = transform(operation())
            truncated = bool(data.get("truncated")) if isinstance(data, dict) else False
            status = Status.WARNING if truncated else Status.PASS
            error = None
            explanation = "AWS API returned configuration observations." if not truncated else "AWS API observations are incomplete because results were bounded."
            if isinstance(data, dict) and (data.get("interfaces_truncated") or data.get("subnets_truncated") or data.get("security_groups_truncated")):
                status, explanation = Status.WARNING, "AWS API observations are incomplete because results were bounded."
        except Exception as exc:
            data, status, error = {}, Status.UNKNOWN, classify(exc)
            explanation = "AWS observation could not be completed; see the error category."
            if error == "permission_denied" and permission:
                self.missing_permissions.append(permission)
        self.checks.append(CheckResult(check_id=name, category="aws", target=self.target, status=status, started_at=started, completed_at=now(), duration_ms=round((time.monotonic()-start)*1000, 3), observed=data, error_category=error, evidence=["check:"+name], explanation=explanation, limitations=list(limitations), suggested_next_steps=["Review AWS permissions, region and resource identifiers."] if status == Status.UNKNOWN else []))
        return data if status != Status.UNKNOWN else None

    def skipped(self, name, why):
        stamp = now()
        self.checks.append(CheckResult(check_id=name, category="aws", target=self.target, status=Status.SKIPPED, started_at=stamp, completed_at=stamp, duration_ms=0, explanation=why, limitations=["No AWS configuration was inferred for this unavailable observation."]))


def _ids(values):
    return sorted({v for v in values if isinstance(v, str) and v})


def investigate(collector: Collector, ec2: Any, rds: Any, instance_id: str, db_identifier: str):
    source = collector.call("aws.ec2_instance", "ec2:DescribeInstances", lambda: ec2.describe_instances(InstanceIds=[instance_id]), source_instance, limitations=["The configured instance is not proof of the network source used by an application."])
    db = collector.call("aws.rds_instance", "rds:DescribeDBInstances", lambda: rds.describe_db_instances(DBInstanceIdentifier=db_identifier), database, limitations=["DB subnet-group members are candidate subnets; this response does not identify the active DB network interface."])
    enis = _ids(x.get("NetworkInterfaceId") for x in (source or {}).get("interfaces", []))
    eni_data = collector.call("aws.network_interfaces", "ec2:DescribeNetworkInterfaces", lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=enis[:MAX_IDS]), network_interfaces) if enis else None
    if not enis:
        collector.skipped("aws.network_interfaces", "Source interface identifiers were unavailable.")
    vpc_ids = _ids([(source or {}).get("VpcId"), (db or {}).get("vpc_id")] + [e.get("VpcId") for e in (eni_data or {}).get("items", [])])
    subnet_ids = _ids([(source or {}).get("SubnetId")] + [(x.get("SubnetId")) for x in (source or {}).get("interfaces", [])] + [x.get("SubnetId") for x in (eni_data or {}).get("items", [])] + (db or {}).get("candidate_subnets", []))
    group_ids = _ids([g for x in (source or {}).get("interfaces", []) for g in x.get("group_ids", [])] + [g for x in (eni_data or {}).get("items", []) for g in x.get("group_ids", [])] + [g.get("id") for g in (db or {}).get("security_groups", [])])
    def record(name, ids, permission, fn, transform, limitations=()):
        if not ids:
            collector.skipped(name, "Required resource identifiers were unavailable.")
            return None
        result = collector.call(name, permission, lambda: fn(ids[:MAX_IDS]), transform, limitations=limitations)
        if len(ids) > MAX_IDS and result is not None:
            check = collector.checks[-1]
            check.status = Status.WARNING
            check.limitations.append("Some resource identifiers were omitted due to the safety limit.")
        return result
    record("aws.vpcs", vpc_ids, "ec2:DescribeVpcs", lambda x: ec2.describe_vpcs(VpcIds=x), vpcs)
    record("aws.subnets", subnet_ids, "ec2:DescribeSubnets", lambda x: ec2.describe_subnets(SubnetIds=x), subnets, limitations=["RDS subnet-group membership does not establish which subnet currently hosts the database."])
    sg = record("aws.security_groups", group_ids, "ec2:DescribeSecurityGroups", lambda x: ec2.describe_security_groups(GroupIds=x), security_groups, limitations=["Security group rules are configuration observations and do not prove packet delivery."])
    record("aws.route_tables", vpc_ids, "ec2:DescribeRouteTables", lambda x: ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": x}], MaxResults=100), route_tables, limitations=["Only the first page is inspected; routes alone do not establish the selected packet path.", "Subnet associations may be implicit through the VPC main route table."])
    record("aws.network_acls", subnet_ids, "ec2:DescribeNetworkAcls", lambda x: ec2.describe_network_acls(Filters=[{"Name": "association.subnet-id", "Values": x}], MaxResults=100), network_acls, limitations=["Network ACLs are stateless; request and return traffic require separate consideration.", "RDS candidate subnets are not proof of the active subnet."])
    record("aws.vpc_endpoints", vpc_ids, "ec2:DescribeVpcEndpoints", lambda x: ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": x}], MaxResults=100), endpoints, limitations=["VPC endpoints are listed as context, not proof that database traffic uses an endpoint."])
    return source, db, sg


def findings(source, db, sg):
    result = []
    if source and db and source.get("VpcId") and db.get("vpc_id") and source["VpcId"] != db["vpc_id"]:
        result.append(Finding(classification=Confidence.CONFIRMED, summary="The observed EC2 instance and RDS subnet group reference different VPCs.", evidence_check_ids=["aws.ec2_instance", "aws.rds_instance"], reasoning="Different VPCs do not by themselves prove that connectivity is blocked; routing, peering and other mechanisms may exist."))
    if source and source.get("state") in {"stopped", "stopping", "terminated", "shutting-down"}:
        result.append(Finding(classification=Confidence.CONFIRMED, summary="The EC2 API reported the instance in state " + source["state"] + ".", evidence_check_ids=["aws.ec2_instance"], reasoning="This is a point-in-time configuration observation, not a packet-delivery test."))
    if source and db and sg and db.get("endpoint", {}).get("port"):
        source_groups = {g for interface in source.get("interfaces", []) for g in interface.get("group_ids", [])}
        db_groups = {g["id"] for g in db.get("security_groups", []) if g.get("id") and g.get("status") == "active"}
        port = db["endpoint"]["port"]
        for group in sg.get("items", []):
            if group.get("GroupId") not in db_groups:
                continue
            for rule in group.get("ingress", []):
                proto = rule.get("protocol")
                ports_match = proto == "-1" or (proto in ("tcp", "6") and isinstance(rule.get("from_port"), int) and isinstance(rule.get("to_port"), int) and rule["from_port"] <= port <= rule["to_port"])
                if ports_match and source_groups.intersection(rule.get("source_group_ids", [])):
                    result.append(Finding(classification=Confidence.CONFIRMED, summary="An observed RDS security-group ingress rule references a group on a listed EC2 interface for the database port.", evidence_check_ids=["aws.ec2_instance", "aws.rds_instance", "aws.security_groups"], reasoning="This is only a rule observation; the actual source interface, routing, ACLs, other controls and packet delivery remain unverified."))
                    return result + [Finding(classification=Confidence.UNKNOWN, summary="Connectivity from the selected EC2 instance to RDS has not been established.", evidence_check_ids=["aws.ec2_instance", "aws.rds_instance"], reasoning="AWS configuration observations alone do not prove a live connection.")]
    result.append(Finding(classification=Confidence.UNKNOWN, summary="Connectivity from the selected EC2 instance to RDS has not been established.", evidence_check_ids=[x for x, item in (("aws.ec2_instance", source), ("aws.rds_instance", db)) if item], reasoning="AWS configuration observations alone do not prove a live connection."))
    return result
