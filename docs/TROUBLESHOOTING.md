# Troubleshooting with PathDoc

These workflows use your own authorized systems and do not imply a particular result. Replace examples with actual identifiers. Checks contact the targets, and HTTP redirects can contact additional hosts. Inspect and sanitize JSON or Markdown reports before sharing them.

## First local check

Start a local HTTP server in one terminal with `python -m http.server 8765 --bind 127.0.0.1`, then in another run:

```console
pathdoc check http://127.0.0.1:8765/ --json
```

The report records DNS, TCP and HTTP observations independently. Stop the test server when finished. A PASS only describes this endpoint, source and time.

## Container cannot reach PostgreSQL

Install the Docker extra and select a non-production running container with Python 3:

```console
pathdoc docker inspect my-api --json
pathdoc docker compare my-api postgres:5432 --format markdown
```

Compare host and container DNS addresses and TCP attempts, then inspect network attachments. Container and host loopback refer to different namespaces; differences alone do not prove a root cause. The probe runs as the container's configured exec user, which may not match the application process.

## DNS differs between host and container

Run the same `docker compare` command using the real hostname and port. Look at each source's system addresses and the container's resolver-file observation. A missing resolver file or different DNS result is not proof of an application DNS failure; caches, search domains and runtime behavior can differ.

## HTTPS certificate validation fails

Run `pathdoc check https://service.example.com --json` against an authorized endpoint. Inspect the TLS check's error category and verification reason. Check the actual hostname, certificate validity and system trust configuration; PathDoc does not disable certificate validation or display the full certificate chain. Failure can also occur in a separate HTTP check.

## Connection times out

Run `pathdoc check service.example.com:5432 --timeout 10 --json`. Review DNS addresses and individual TCP attempts. A timeout is evidence that the check did not complete in its budget; routing, filtering, an unavailable service, address choice and startup overhead are possibilities, not established causes. Repeat from the relevant environment where permitted.

## EC2 to RDS

In an authorized non-production account, configure the standard AWS credential chain, install `.[aws]`, and run:

```console
pathdoc aws diagnose-rds --instance i-0123456789abcdef0 --db sample-db --region us-east-1 --json
```

Review missing permissions, security groups, route tables and ACL observations. DB subnet-group members are candidates; they do not identify the active DB subnet. AWS configuration does not establish packet delivery. `--probe-from-current-host` adds a real local DNS/TCP probe but does not verify that the host is the selected EC2 instance. The [AWS guide](AWS.md) describes one authorized live configuration check without a network probe.

## Agent investigation over MCP

Configure a trusted local MCP client as described in [MCP.md](MCP.md), explicitly authorize the target, and have it call `diagnose_docker_connection` with a container name, host, port and `compare: true`. Review the returned checks and limitations; `get_diagnostic_report` retrieves the report only while it remains in the same server's temporary cache. Named client applications have not been independently validated.

## Run the CLI in a local image

From the repository root, build the core CLI and check its help.

```console
docker build -t pathdoc:local .
docker run --rm pathdoc:local --help
```

The image runs as a non-root user and excludes the optional Docker, AWS and MCP dependencies. Its `localhost` refers to the new container. To test from an existing application container, use [Docker diagnostics](../README.md#docker-diagnostics) instead. Before distribution, review [image security and licensing](IMAGE_SECURITY.md) and [source and library replacement instructions](LGPL_RELINKING.md).
