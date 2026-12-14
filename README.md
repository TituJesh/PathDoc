# PathDoctor

Stop guessing. Start diagnosing.

PathDoctor is an early-stage connectivity diagnostic tool. It checks DNS, TCP and, when requested, TLS and HTTP, then reports the observations and conservative findings. A Docker adapter can inspect containers and execute DNS/TCP probes inside compatible running containers. An optional local MCP server exposes these capabilities to compatible clients. It works without an AI API or cloud credentials. AWS integration is planned but **not implemented**. No package has been published.

## Install from this checkout

Python 3.11 or later is required by the package metadata. So far, the automated checks and clean installation have been run only on Windows with Python 3.14; other combinations are not yet verified. Create and activate a virtual environment, then from this directory:

```console
python -m pip install .
pathdoctor --help
pathdoctor doctor
```

The package is not published. `pip install pathdoctor`, `uv tool install pathdoctor` and registry-hosted container instructions are not yet available. Do not rely on any separately published package with this name being this project.

## Run a check

```console
pathdoctor check example.com:443 --tls
pathdoctor check https://example.com --timeout 10
pathdoctor check 127.0.0.1:5432 --json
pathdoctor check "[::1]:5432" --format markdown
```

Use systems you are authorized to test. A URL triggers HTTP HEAD by default; use `--method GET` only when appropriate. Even these methods may cause server-side effects. Redirects (up to three by default) can contact other hosts; set `--max-redirects 0` to prevent following them. A raw host and port triggers DNS and TCP; `--tls` adds a TLS check. Checks run separately and may use different addresses or paths. The per-check timeout includes worker startup, so a run can take several times the configured timeout. An inconclusive timeout does not establish a root cause.

`--json` is equivalent to `--format json`; `--format markdown` produces a shareable report. Reports are written to standard output only and are not automatically saved. Redirect output to a file if needed and review it before sharing: although URLs' paths, queries, credentials and HTTP bodies are omitted, hostnames, addresses, DNS answers and timestamps may be sensitive. CLI validation errors do not echo a rejected target. Direct library users should not log raw Pydantic validation errors, which can include input values.

The check command exits **0** for an overall PASS, **1** for FAIL or WARNING/inconclusive results, and **2** for invalid CLI usage or input. JSON results are still printed for non-passing checks. `PATHDOCTOR_TIMEOUT` and `PATHDOCTOR_MAX_REDIRECTS` set defaults; explicit options take precedence. Invalid values are rejected. There is no configuration file, telemetry or report database. MCP reports can be retrieved temporarily from the server's memory.

## Docker diagnostics

Install the optional Docker SDK from this checkout: `python -m pip install ".[docker]"`. Core local checks work without it. The following commands use a Docker daemon reachable through the Docker SDK's environment configuration:

```console
pathdoctor docker list
pathdoctor docker inspect my-api --json
pathdoctor docker check my-api postgres:5432
pathdoctor docker compare my-api postgres:5432 --format markdown
```

`list` shows up to 100 running containers. `inspect` includes selected network mode, attachments, addresses, gateways, configured DNS servers and port mappings; it omits environment variables, labels, mounts and container commands. `check` executes a fixed Python 3 program inside the selected running container to query its system resolver and try TCP; `compare` also runs independent local checks. In-container Python must already be available as `python3` and support isolated mode and `subprocess.run`. No packages are installed into the container, and no containers or networks are created, removed or reconfigured. The probe runs as the container's configured exec user, can contact the specified target, and may have side effects on the target. URLs, TLS and HTTP probes are not supported by the Docker commands.

Access to a Docker daemon is highly privileged; use only trusted daemons and containers. The Docker SDK uses its environment configuration (for example `DOCKER_HOST`), which may differ from the Docker CLI's active context. A remote daemon means the container is remote even though the host comparison runs on the machine running PathDoctor. `--timeout` bounds the host-side Docker call; an in-container watchdog also bounds its child probe after it starts. If the daemon or host fails while creating or starting an exec, PathDoctor cannot guarantee immediate termination of a remote process. The tool never silently falls back to the host when container execution is unavailable.

The Python probe's user, resolver, runtime and environment can differ from the application's. It reports up to four resolved addresses and, when readable, nameservers from `/etc/resolv.conf`; that file does not prove which resolver the application used. Host and container checks run at different times and may resolve different addresses. In particular, loopback addresses usually refer to different network namespaces. Network names, addresses and container names are sensitive; inspect reports before sharing. Docker availability and compatibility depend on the actual daemon, container and permissions. Automated SDK tests use mocks; a live check was also run against one Python-equipped test container. Other container and platform combinations remain unverified.

## MCP integration

Install `python -m pip install ".[mcp]"` from the checkout and configure a local MCP client to launch `pathdoctor mcp`. The server uses stdio and exposes the implemented local and Docker diagnostics. The official MCP SDK transport has been tested; named third-party clients have not. See [MCP setup and security](docs/MCP.md) for client configuration examples, timeouts, permissions and temporary report retention.

## Inspect prerequisites

`pathdoctor doctor` checks required Python modules, Python and PathDoctor versions, OS, local `localhost` resolution and presence of optional modules. The CLI itself requires its startup dependencies (including Typer, Rich and Pydantic), so it cannot run doctor if those are broken or absent. It does not prove external DNS, general Internet access, Docker daemon access or AWS credentials. External checks are opt-in:

```console
pathdoctor doctor --network example.com:443
pathdoctor doctor --docker
pathdoctor doctor --aws-credentials
pathdoctor doctor --json
```

The network probe contacts only the selected target and cannot establish general connectivity. `--docker` contacts the configured daemon, which may be remote. `--aws-credentials` requires separately installed Boto3 and invokes its credential chain, which may run configured credential processes or contact configured providers; EC2 metadata is excluded. It reports only whether a provider returned credentials, not validity or IAM permissions. Optional dependencies and failed opt-in checks do not make `doctor` fail; its exit status reflects required dependencies and the Python baseline.

## Limitations and development

HTTP ignores configured proxies and does not store response bodies or headers. TLS validation uses system trust; certificate-chain detail is limited. The resolver, application, network namespace, and timing can differ from those of the application being investigated. Local tests do not prove Docker or AWS reachability. See the [architecture](docs/ARCHITECTURE.md) for details.

For development, create a virtual environment, install `python -m pip install -r requirements-dev.txt`, and run `python -m pytest`. Public package release, cross-platform validation, security review and community documentation are future work.

## License

[MIT](LICENSE).
