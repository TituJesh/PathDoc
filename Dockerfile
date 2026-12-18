# The builder and runtime both use Python 3.15 on Wolfi.
# Pin both images; refresh the digests and rescan before release.
FROM cgr.dev/chainguard/python@sha256:7987572490c3fd25cff98c4eb1ed5b5c55ff242a903317b46457f819fff3907c AS dependencies
COPY requirements-container.txt /tmp/requirements-container.txt
RUN python -m pip install --no-cache-dir --require-hashes \
    --target /tmp/dependencies -r /tmp/requirements-container.txt

# The minimal runtime does not include Perl, pip, a shell, or package managers.
FROM cgr.dev/chainguard/python@sha256:13cbd50081a43ebafdd75a287f6a05de939b11dc2bd21f1ecfbe269d58fb8776
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/dependencies
WORKDIR /app
COPY --from=dependencies /tmp/dependencies /app/dependencies
COPY licenses/common/ /app/third-party/common-licenses/
COPY licenses/NOTICE.md /app/third-party/NOTICE.md
COPY licenses/upstream-notices.zip /app/third-party/upstream-notices.zip
COPY licenses/runtime-inventory.json /app/third-party/runtime-inventory.json
COPY pathdoctor/ /app/pathdoctor/
COPY LICENSE /app/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3", "-m", "pathdoctor.cli"]
CMD ["--help"]
