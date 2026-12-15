# PathDoc

Stop guessing. Start diagnosing.

PathDoc is an early-stage connectivity diagnostic tool. It checks DNS, TCP and, when requested, TLS and HTTP, then reports the observations and conservative findings. A Docker adapter can inspect containers and execute DNS/TCP probes inside compatible running containers. An optional AWS adapter reads selected EC2 and RDS configuration, and a local MCP server exposes these capabilities to compatible clients. Local diagnostics work without an AI API or cloud credentials. No package has been published.

## Install from this checkout

Python 3.11 or later is required by the package metadata. Automated checks have run on Windows with Python 3.14 and in a Linux amd64 container with Python 3.12; other combinations are not yet verified. Create and activate a virtual environment, then from this directory:

```console
python -m pip install .
pathdoc --help
pathdoc doctor
```

The package is not published. `pip install pathdoc`, `uv tool install pathdoc` and registry-hosted container instructions are not yet available. Do not rely on any separately published package with this name being this project.

The distribution and preferred command are named `pathdoc`. The earlier `pathdoctor` command remains available as an alias, and the Python import, existing `PATHDOCTOR_` environment variables and report field names remain unchanged for compatibility.

## Run a check

```console
pathdoc check example.com:443 --tls
pathdoc check https://example.com --timeout 10
pathdoc check 127.0.0.1:5432 --json
pathdoc check "[::1]:5432" --format markdown
```

For example, a real local test against a temporary TCP listener returned this excerpt (the port varies):

```text
PathDoc: 127.0.0.1:58648 - PASS
CONFIRMED: A TCP connection was established from the local environment.
```

Use systems you are authorized to test. A URL triggers HTTP HEAD by default; use `--method GET` only when appropriate. Even these methods may cause server-side effects. Redirects (up to three by default) can contact other hosts; set `--max-redirects 0` to prevent following them. A raw host and port triggers DNS and TCP; `--tls` adds a TLS check. Checks run separately and may use different addresses or paths. The per-check timeout includes worker startup, so a run can take several times the configured timeout. An inconclusive timeout does not establish a root cause.

`--json` is equivalent to `--format json`; `--format markdown` produces a shareable report. Reports are written to standard output only and are not automatically saved. Redirect output to a file if needed and review it before sharing: although URLs' paths, queries, credentials and HTTP bodies are omitted, hostnames, addresses, DNS answers and timestamps may be sensitive. CLI validation errors do not echo a rejected target. Direct library users should not log raw Pydantic validation errors, which can include input values.

The check command exits **0** for an overall PASS, **1** for FAIL or WARNING/inconclusive results, and **2** for invalid CLI usage or input. JSON results are still printed for non-passing checks. `PATHDOCTOR_TIMEOUT` and `PATHDOCTOR_MAX_REDIRECTS` set defaults; explicit options take precedence. Invalid values are rejected. There is no configuration file, telemetry or report database. MCP reports can be retrieved temporarily from the server's memory.

## Docker diagnostics

Install the optional Docker SDK from this checkout: `python -m pip install ".[docker]"`. Core local checks work without it. The following commands use a Docker daemon reachable through the Docker SDK's environment configuration:

```console
pathdoc docker list
pathdoc docker inspect my-api --json
pathdoc docker check my-api postgres:5432
pathdoc docker compare my-api postgres:5432 --format markdown
```

`list` shows up to 100 running containers. `inspect` includes selected network mode, attachments, addresses, gateways, configured DNS servers and port mappings; it omits environment variables, labels, mounts and container commands. `check` executes a fixed Python 3 program inside the selected running container to query its system resolver and try TCP; `compare` also runs independent local checks. In-container Python must already be available as `python3` and support isolated mode and `subprocess.run`. No packages are installed into the container, and no containers or networks are created, removed or reconfigured. The probe runs as the container's configured exec user, can contact the specified target, and may have side effects on the target. URLs, TLS and HTTP probes are not supported by the Docker commands.

Access to a Docker daemon is highly privileged; use only trusted daemons and containers. The Docker SDK uses its environment configuration (for example `DOCKER_HOST`), which may differ from the Docker CLI's active context. A remote daemon means the container is remote even though the host comparison runs on the machine running PathDoc. `--timeout` bounds the host-side Docker call; an in-container watchdog also bounds its child probe after it starts. If the daemon or host fails while creating or starting an exec, PathDoc cannot guarantee immediate termination of a remote process. The tool never silently falls back to the host when container execution is unavailable.

The Python probe's user, resolver, runtime and environment can differ from the application's. It reports up to four resolved addresses and, when readable, nameservers from `/etc/resolv.conf`; that file does not prove which resolver the application used. Host and container checks run at different times and may resolve different addresses. In particular, loopback addresses usually refer to different network namespaces. Network names, addresses and container names are sensitive; inspect reports before sharing. Docker availability and compatibility depend on the actual daemon, container and permissions. Automated SDK tests use mocks; a live check was also run against one Python-equipped test container. Other container and platform combinations remain unverified.

## MCP integration

Install `python -m pip install ".[mcp]"` from the checkout and configure a local MCP client to launch `pathdoc mcp`. The server uses stdio and exposes the implemented local, Docker and AWS diagnostics. The official MCP SDK transport has been tested; named third-party clients have not. See [MCP setup and security](docs/MCP.md) for client configuration examples, timeouts, permissions and temporary report retention.

## AWS diagnostics

Install `python -m pip install ".[aws]"` to use the optional, read-only AWS adapter. `pathdoc aws inspect --region us-east-1` discovers the caller identity, and `pathdoc aws diagnose-rds --instance <instance-id> --db <db-identifier> --region us-east-1` inspects selected EC2-to-RDS configuration. AWS configuration does not prove connectivity, and an optional current-host probe is not verified as originating from the selected EC2 instance. AWS API behavior has been tested with mocked responses, not a live account. See [AWS diagnostics](docs/AWS.md) for permissions and limits.

## Inspect prerequisites

`pathdoc doctor` checks required Python modules, Python and PathDoc versions, OS, local `localhost` resolution and presence of optional modules. The CLI itself requires its startup dependencies (including Typer, Rich and Pydantic), so it cannot run doctor if those are broken or absent. It does not prove external DNS, general Internet access, Docker daemon access or AWS credentials. External checks are opt-in:

```console
pathdoc doctor --network example.com:443
pathdoc doctor --docker
pathdoc doctor --aws-credentials
pathdoc doctor --json
```

The network probe contacts only the selected target and cannot establish general connectivity. `--docker` contacts the configured daemon, which may be remote. `--aws-credentials` requires separately installed Boto3 and invokes its credential chain, which may run configured credential processes or contact configured providers; EC2 metadata is excluded. It reports only whether a provider returned credentials, not validity or IAM permissions. Optional dependencies and failed opt-in checks do not make `doctor` fail; its exit status reflects required dependencies and the Python baseline.

## Limitations and development

HTTP ignores configured proxies and does not store response bodies or headers. TLS validation uses system trust; certificate-chain detail is limited. The resolver, application, network namespace, and timing can differ from those of the application being investigated. Local tests do not prove Docker or AWS reachability. See the [architecture](docs/ARCHITECTURE.md) for details.

For practical investigations, see the [troubleshooting guide](docs/TROUBLESHOOTING.md). Contributors can follow [CONTRIBUTING.md](CONTRIBUTING.md); report vulnerabilities using [SECURITY.md](SECURITY.md) and follow the [community conduct](CODE_OF_CONDUCT.md). The [release checklist](docs/RELEASE_CHECKLIST.md) records outstanding validation and the roadmap.

## Local container build

The repository includes a local, core-only image; no image has been published. From the checkout, run `docker build -t pathdoc:local .` and `docker run --rm pathdoc:local --help`. The container runs as a non-root user and does not include the optional Docker, AWS or MCP dependencies. A probe runs from the new container's network namespace: its `localhost` is not the host or another application container. This is separate from the Docker adapter described above.

The image uses pinned Python builder and minimal runtime digests. Its final runtime contains no Perl, shell or package manager. Scan each built image before using it; see the [release checklist](docs/RELEASE_CHECKLIST.md) and [image license and attestation review](docs/IMAGE_SECURITY.md) for current findings and build-stage limitations.

## License

[MIT](LICENSE).
