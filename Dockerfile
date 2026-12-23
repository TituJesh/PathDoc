# The builder and runtime both use Python 3.15 on Wolfi.
# Pin both images; refresh the digests and rescan before release.
FROM cgr.dev/chainguard/python@sha256:c0762e152bcd40a4e5320124fc00634cbaf170f9a76b52bde279801f0aad77cd AS dependencies
COPY requirements-container.txt /tmp/requirements-container.txt
RUN python -m pip install --no-cache-dir --require-hashes \
    --target /tmp/dependencies -r /tmp/requirements-container.txt

# The minimal runtime does not include Perl, pip, a shell, or package managers.
FROM cgr.dev/chainguard/python@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f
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
