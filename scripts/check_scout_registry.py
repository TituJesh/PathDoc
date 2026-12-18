"""Evaluate Scout's attestation policy using a temporary localhost registry.

Docker, Docker Scout and ORAS are required. The registry's host port is bound
to loopback and the container is stopped afterward. Other containers sharing
its Docker network may be able to reach it. This checks presence, not signatures.
"""

import argparse
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    from .check_scout_attestations import extract_oci
    from .verify_oci_attestations import verify_archive
except ImportError:
    from check_scout_attestations import extract_oci
    from verify_oci_attestations import verify_archive


REGISTRY = "registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
REQUIRED = {"https://slsa.dev/provenance/v1", "https://spdx.dev/Document"}


def check_policy(results):
    policy = results.get("supply-chain-attestations", {})
    required = policy.get("bindings", {}).get("required_attestations", [])
    if policy.get("pass") is not True or not REQUIRED <= set(required):
        raise ValueError("Scout did not pass the required SBOM and provenance policy")
    return sorted(name for name, value in results.items()
                  if name != "supply-chain-attestations" and value.get("pass") is not True)


def image_platforms(index, verified_digests):
    platforms = {}
    for item in index.get("manifests", []):
        digest = item.get("digest")
        if digest not in verified_digests:
            continue
        platform = item.get("platform") or {}
        os_name, arch = platform.get("os", ""), platform.get("architecture", "")
        if not re.fullmatch(r"[a-z0-9]+", os_name) or not re.fullmatch(r"[a-z0-9_]+", arch):
            raise ValueError("Invalid image platform")
        name = f"{os_name}/{arch}"
        if name in platforms or digest in platforms.values():
            raise ValueError("Duplicate image platform")
        platforms[name] = digest
    if set(platforms.values()) != verified_digests:
        raise ValueError("Image platform metadata does not match verified images")
    return platforms


def run(command, *, env=None, timeout=180):
    result = subprocess.run(command, text=True, encoding="utf-8", errors="replace",
                            capture_output=True, env=env, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"Command failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--oras", default="oras", help="path to the ORAS executable")
    parser.add_argument("--policy-config", type=Path, help="optional Scout policy configuration")
    args = parser.parse_args()
    findings = verify_archive(args.archive)
    image_digests = {digest for digest, _ in findings}
    with tempfile.TemporaryDirectory(prefix="pathdoc-registry-") as temporary:
        root = Path(temporary)
        layout = root / "layout"
        layout.mkdir()
        extract_oci(args.archive, layout)
        index = json.loads((layout / "index.json").read_text(encoding="utf-8"))
        entries = index.get("manifests", [])
        if len(entries) != 1 or entries[0].get("mediaType") != "application/vnd.oci.image.index.v1+json":
            raise ValueError("Expected one OCI image index in the archive")
        index_digest = entries[0].get("digest", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", index_digest):
            raise ValueError("Invalid OCI image index digest")
        image_index = json.loads((layout / "blobs" / "sha256" / index_digest[7:]).read_text(encoding="utf-8"))
        platforms = image_platforms(image_index, image_digests)
        registry = run(["docker", "run", "-d", "--rm", "-p", "127.0.0.1::5000", REGISTRY]).strip()
        if not re.fullmatch(r"[0-9a-f]{64}", registry):
            raise ValueError("Docker did not return a valid temporary registry ID")
        try:
            binding = run(["docker", "port", registry, "5000/tcp"]).strip()
            if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", binding):
                raise ValueError("Registry is not bound only to an IPv4 loopback address")
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for attempt in range(15):
                try:
                    with client.open(f"http://{binding}/v2/", timeout=2) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    pass
                if attempt == 14:
                    raise RuntimeError("Temporary localhost registry did not become ready")
                time.sleep(1)
            env = os.environ.copy()
            env["DOCKER_CONFIG"] = str(root / "empty-docker-config")
            (root / "empty-docker-config").mkdir()
            copied = run([args.oras, "cp", "--no-tty", "--from-oci-layout", "--to-plain-http",
                          layout.as_posix() + "@" + index_digest,
                          binding + "/pathdoc-review:local"], env=env)
            if index_digest not in copied:
                raise ValueError("Registry copy did not report the verified OCI index digest")
            scout_env = os.environ.copy()
            scout_env["DOCKER_SCOUT_CACHE_DIR"] = str(root / "scout-cache")
            for platform, image_digest in sorted(platforms.items()):
                output = root / (platform.replace("/", "-") + "-policy.json")
                command = ["docker", "scout", "policy", "--exit-code", "--result-file", str(output), "--platform", platform]
                if args.policy_config:
                    command += ["--policy-config", str(args.policy_config.resolve())]
                command += ["registry://" + binding + "/pathdoc-review:local"]
                result = subprocess.run(command,
                                        text=True, encoding="utf-8", errors="replace", capture_output=True,
                                        env=scout_env, timeout=180, check=False)
                if result.returncode not in (0, 2) or not output.is_file():
                    raise RuntimeError(f"Scout policy evaluation failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
                if not any(digest[7:19] in result.stdout + result.stderr for digest in (image_digest, index_digest)):
                    raise ValueError("Scout output does not identify the copied image")
                failures = check_policy(json.loads(output.read_text(encoding="utf-8")))
                print(f"Scout's SBOM and provenance presence policy passed for {platform}; signatures were not verified.")
                print("Other policies not passing:", ", ".join(failures) if failures else "none")
        finally:
            cleanup = subprocess.run(["docker", "stop", registry], capture_output=True, text=True, timeout=30, check=False)
            if cleanup.returncode:
                raise RuntimeError(f"Could not stop temporary registry {registry}: {cleanup.stderr}")


if __name__ == "__main__":
    main()
