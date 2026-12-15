# The builder and runtime both use Python 3.13 on Debian 13.
# Pin both images; refresh the digests and rescan before release.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS dependencies
COPY requirements-container.txt /tmp/requirements-container.txt
RUN python -m pip install --no-cache-dir --require-hashes \
    --target /dependencies -r /tmp/requirements-container.txt

# The minimal runtime does not include Perl, pip, a shell, or package managers.
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/dependencies
WORKDIR /app
COPY --from=dependencies /dependencies /app/dependencies
COPY pathdoctor/ /app/pathdoctor/
COPY LICENSE /app/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3", "-m", "pathdoctor.cli"]
CMD ["--help"]
