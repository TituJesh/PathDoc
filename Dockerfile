# The builder and runtime both use Python 3.15 on compatible glibc systems.
# Pin both images; refresh the digests and rescan before release.
FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS dependencies
COPY requirements-container.txt /tmp/requirements-container.txt
RUN python -m pip install --no-cache-dir --require-hashes \
    --target /dependencies -r /tmp/requirements-container.txt

# The minimal runtime does not include Perl, pip, a shell, or package managers.
FROM cgr.dev/chainguard/python@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/dependencies
WORKDIR /app
COPY --from=dependencies /dependencies /app/dependencies
COPY --from=dependencies /usr/share/common-licenses /app/third-party/common-licenses
COPY pathdoctor/ /app/pathdoctor/
COPY LICENSE /app/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3", "-m", "pathdoctor.cli"]
CMD ["--help"]
