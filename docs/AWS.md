# AWS diagnostics

The optional AWS adapter uses Boto3 to inspect a selected EC2 instance and RDS DB instance. Install it from the checkout with `python -m pip install ".[aws]"`; use `.[aws,mcp]` for AWS tools over MCP. Local, Docker and MCP diagnostics remain usable without Boto3 or AWS credentials.

The workflow has been tested with mocked AWS API responses, controlled local fixtures and one authorized non-production live configuration check on 2026-12-17. The live run read the chosen EC2, RDS and networking configuration without missing permissions and returned WARNING because Flow Logs and an EC2-origin probe were unavailable. No network connectivity probe was attempted. This single account and resource configuration does not establish behavior across other accounts or configurations; validate your own environment before relying on it operationally.

## Commands

Replace the example identifiers and region with your own authorized resources:

```console
pathdoc aws inspect --region us-east-1
pathdoc aws diagnose-rds --instance i-0123456789abcdef0 --db sample-db --region us-east-1 --json
pathdoc aws diagnose-rds --instance i-0123456789abcdef0 --db sample-db --region us-east-1 --format markdown
```

`inspect` discovers the standard credential provider, resolved region and STS caller identity. `diagnose-rds` reads the selected EC2 instance, its network interfaces, the RDS DB instance and subnet group, and relevant VPC, subnet, security-group, route-table, network ACL and VPC endpoint configuration. The DB identifier is a DB instance identifier, not a cluster identifier or ARN. Both resources are looked up in the same chosen region and credentials context. A missing result in that region does not prove the resource does not exist elsewhere.

By default there is no live connection probe. To additionally probe the RDS endpoint from the **current machine**, add `--probe-from-current-host`. Those results are labeled `current_host.dns` and `current_host.tcp`; PathDoc does not verify that this machine is the selected EC2 instance. A failed current-host check can make the overall report FAIL, but it does not prove an EC2-origin failure. EC2-origin execution is disabled in this release and is reported as skipped. VPC Flow Logs and AWS Reachability Analyzer are not inspected.

The AWS `--timeout` is the total configuration-worker budget, greater than zero and at most 30 seconds. A requested current-host DNS and TCP probe each receive up to the smaller of the AWS timeout and 10 seconds, so the total workflow can take longer. SDK service requests use bounded connect/read timeouts and one total attempt; credential providers have their own behavior and the worker's overall deadline also applies.

## Credentials, permissions and privacy

PathDoc uses the [standard Boto3 credential chain](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html), including configured profiles, role assumption, external credential processes and metadata providers when applicable. These providers may contact AWS or other configured endpoints, run a local process, or require interactive authentication. PathDoc does not ask for, print or persist access keys, session tokens or database passwords. A timed-out credential helper or remote process may not terminate immediately.

The following actions correspond to individual observations; grant only the capabilities needed for your investigation:

| Observation | AWS action |
| --- | --- |
| Caller identity | `sts:GetCallerIdentity` (AWS states no explicit permission is required) |
| EC2 instance | `ec2:DescribeInstances` |
| EC2 network interfaces | `ec2:DescribeNetworkInterfaces` |
| RDS instance, endpoint and subnet group | `rds:DescribeDBInstances` |
| VPCs | `ec2:DescribeVpcs` |
| Subnets | `ec2:DescribeSubnets` |
| Security groups | `ec2:DescribeSecurityGroups` |
| Route tables | `ec2:DescribeRouteTables` |
| Network ACLs | `ec2:DescribeNetworkAcls` |
| VPC endpoints | `ec2:DescribeVpcEndpoints` |

Credential providers such as role assumption can require separate permissions and trust configuration. A denied operation is recorded as unavailable, with its action in `missing_permissions` where AWS identifies an authorization denial. [AWS notes](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-permissions.html) that support for resource-level permissions varies; consult the [EC2](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html) and [RDS](https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html) authorization references for policy resources and conditions. `GetCallerIdentity` behavior is documented by [AWS STS](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

Reports include account and principal information, resource IDs, addresses, routes and security configuration. Assumed-role session names are redacted, and API error messages, tags and descriptions are not copied. Other identifiers can still be sensitive; review reports before sharing. Only selected response fields are retained; the tool does not retrieve DB passwords, mutate AWS resources or create Reachability Analyzer resources.

## Interpretation limits

- A successful AWS API observation means configuration was retrieved; it is not proof that packets can reach the database. The workflow stays WARNING/inconclusive unless a current-host check fails, in which case it is FAIL for that observed check.
- RDS subnet-group members are **candidate** subnets, not identification of the DB's current network interface or active subnet. Multiple source interfaces, proxies, DNS, NAT and failover can alter the actual path.
- A matching security-group reference is reported only as a configuration observation. Missing matches are not declared blockers. Different VPC IDs do not prove disconnection; routing, peering or transit mechanisms may exist.
- Route tables and ACLs are shown without a complete route or packet-delivery proof. A subnet may use its VPC's [main route table implicitly](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html); [network ACLs are stateless](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html).
- API results are bounded: up to 30 selected identifiers, 100 returned resources on the first page, and 50 rules or routes per resource. A truncation or AWS continuation token marks the observation incomplete; the token itself is not retained. No absence conclusion is drawn from incomplete results. Large results may exceed the report-size limit and return an inconclusive error.
- CloudWatch, flow logs, reachability analysis, cross-account correlation and EC2-origin execution are not implemented. Credentials or permission failures, missing resources, timeouts and unsupported configurations remain UNKNOWN or SKIPPED.
