# Contributing to PathDoc

Thanks for helping improve connectivity diagnostics. For larger changes, open an issue first so the scope and evidence can be discussed. Small documentation and test fixes can go straight to a pull request. See [SECURITY.md](SECURITY.md) for vulnerabilities; do not put sensitive details in a public issue.

## Local setup

Use Python 3.11 or newer and Git. From a checkout, create and activate a virtual environment, then run:

```console
python -m pip install --require-hashes -r requirements-lock.txt
python -m pip install --no-deps --no-build-isolation -e .
python -m pytest -q -rs
```

The lock covers core, Docker, AWS, MCP and development dependencies. Tests do not need cloud credentials. Two live Docker tests are opt-in: set `PATHDOCTOR_DOCKER_TEST_CONTAINER` to an existing running test container with Python 3. They execute a bounded DNS/TCP probe inside it. Do not point them at a production workload. See [README](README.md#docker-diagnostics) for Docker permissions and limitations.

Run `python -m build --no-isolation` to create a wheel and source archive. To update both hash locks, use `uv pip compile` with the commands recorded in their first lines, review the changes and test them. Lock files record selected dependency versions and available distribution hashes; they do not freeze Python, operating-system packages or an entire environment.

## Changes and reviews

- Keep checks bounded, validate untrusted inputs, preserve redaction and show missing evidence as unknown.
- Include tests for meaningful behavior and describe actual results, affected platforms and any mocks.
- Keep reports and logs free of credentials, tokens, private addresses and real customer data. Review issue attachments before sharing.
- Avoid breaking the documented JSON fields and compatibility command without discussing a migration.
- Use the bug or feature templates where appropriate. A useful first contribution is improving a documented limitation or adding a regression test for a reproducible bug.

CI is configured for multiple operating systems and Python versions, but it is not a support claim until those jobs actually pass. See [release checks](docs/RELEASE_CHECKLIST.md) for pending validation.
