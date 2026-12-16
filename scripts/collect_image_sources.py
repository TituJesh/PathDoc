"""Collect upstream sources recorded for a reviewed image inventory.

The resulting files and hashes are evidence for review, not proof that patches,
build scripts, copyright notices or legal distribution obligations are complete.
"""

import argparse
import hashlib
import json
import re
import shutil
import ssl
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path


MAX_DOWNLOAD = 400 * 1024 * 1024
USER_AGENT = "PathDoc-source-review/1"


def inventory_sha256(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class HTTPSRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Refusing a non-HTTPS or credential-bearing redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener():
    return urllib.request.build_opener(HTTPSRedirects(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def open_url(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Expected an HTTPS URL without credentials")
    return opener().open(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=45)


def fetch(url, destination: Path, expected_sha256=None):
    digest = hashlib.sha256()
    size = 0
    temporary = destination.with_name(destination.name + ".part")
    created = False
    try:
        with open_url(url) as response, temporary.open("xb") as output:
            created = True
            resolved = urllib.parse.urlsplit(response.geturl())
            final_url = urllib.parse.urlunsplit((resolved.scheme, resolved.netloc, resolved.path, "", ""))
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ValueError("Source archive exceeds the size limit")
                digest.update(chunk)
                output.write(chunk)
        actual = digest.hexdigest()
        if expected_sha256 and actual != expected_sha256:
            raise ValueError("Source archive SHA-256 differs from PyPI metadata")
        with temporary.open("rb") as source:
            signature = source.read(4)
        if not (signature.startswith(b"\x1f\x8b") or signature.startswith(b"PK\x03\x04")):
            raise ValueError("Source response is not a recognized gzip or ZIP archive")
        destination_created = False
        try:
            with temporary.open("rb") as source, destination.open("xb") as target:
                destination_created = True
                shutil.copyfileobj(source, target, 1024 * 1024)
        except Exception:
            if destination_created:
                destination.unlink(missing_ok=True)
            raise
        return {"url": url, "resolved_url": final_url, "file": destination.name,
                "sha256": actual, "size": size,
                "expected_sha256": expected_sha256}
    finally:
        if created:
            temporary.unlink(missing_ok=True)


def pypi_source(name, version):
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) or not re.fullmatch(r"[a-zA-Z0-9.!+_-]+", version):
        raise ValueError("Invalid Python package name or version")
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with open_url(url) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("PyPI metadata is too large")
    data = json.loads(raw)
    if data.get("info", {}).get("version") != version:
        raise ValueError("PyPI returned a different package version")
    found_name = re.sub(r"[-_.]+", "-", data.get("info", {}).get("name", "")).lower()
    if found_name != re.sub(r"[-_.]+", "-", name).lower():
        raise ValueError("PyPI returned a different package name")
    sources = [item for item in data.get("urls", []) if item.get("packagetype") == "sdist"]
    if len(sources) != 1:
        raise ValueError("Expected exactly one source distribution")
    item = sources[0]
    sha256 = item.get("digests", {}).get("sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("PyPI source distribution has no valid SHA-256")
    return item["url"], sha256


def collect(inventory_path: Path, output: Path):
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output directory must be empty")
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))["packages"]
    source_packages = defaultdict(list)
    missing = []
    for name, record in sorted(inventory["wolfi"].items()):
        if not record["sources"]:
            missing.append(name)
        for url in record["sources"]:
            source_packages[url].append(name)
    tasks = []
    for url, names in sorted(source_packages.items()):
        suffix = ".zip" if urllib.parse.urlsplit(url).path.endswith(".zip") else ".tar.gz"
        filename = "wolfi-" + hashlib.sha256(url.encode()).hexdigest()[:20] + suffix
        tasks.append(("wolfi", url, names, filename, None))
    for name, record in sorted(inventory["python"].items()):
        url, expected = pypi_source(name, record["version"])
        suffix = ".zip" if urllib.parse.urlsplit(url).path.endswith(".zip") else ".tar.gz"
        filename = "python-" + hashlib.sha256((name + "@" + record["version"]).encode()).hexdigest()[:20] + suffix
        tasks.append(("python", url, [name], filename, expected))
    output.mkdir(parents=True, exist_ok=True)

    def download(task):
        ecosystem, url, names, filename, expected = task
        result = fetch(url, output / filename, expected)
        result.update({"ecosystem": ecosystem, "packages": names})
        print(f"Collected {ecosystem} source: {', '.join(names)}", flush=True)
        return result

    with ThreadPoolExecutor(max_workers=4) as executor:
        files = list(executor.map(download, tasks))
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inventory_digest_format": "canonical-json-v1",
        "inventory_sha256": inventory_sha256(inventory_path),
        "missing_wolfi_source_urls": missing,
        "limitations": ["Wolfi source hashes were calculated after download; no independent source checksum was supplied by this inventory.",
                        "Build recipes, patches, complete notices and distribution obligations require separate review."],
        "files": files,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path, help="new or empty output directory")
    args = parser.parse_args()
    manifest = collect(args.inventory, args.output)
    print(f"Collected {len(manifest['files'])} archives; {len(manifest['missing_wolfi_source_urls'])} Wolfi packages had no source URL. Review remains required.")


if __name__ == "__main__":
    main()
