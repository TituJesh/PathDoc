"""Compare image license metadata to the versioned review inventory.

This detects metadata changes; it does not determine legal compliance or
prove that upstream notices and source offers are complete.
"""

import argparse
import email
import json
import zipfile
from pathlib import Path


def inventory(notice_archive: Path):
    wolfi, python = {}, {}
    with zipfile.ZipFile(notice_archive) as archive:
        for name in archive.namelist():
            if name.startswith("var/lib/db/sbom/") and name.endswith(".spdx.json"):
                document = json.loads(archive.read(name))
                packages = [p for p in document.get("packages", [])
                            if p.get("primaryPackagePurpose") == "APPLICATION"
                            and p.get("SPDXID", "").startswith("SPDXRef-Package-apk-")]
                if len(packages) != 1:
                    raise ValueError(f"Expected one Wolfi package in {name}")
                package = packages[0]
                package_name = package.get("name")
                if not package_name or package_name in wolfi:
                    raise ValueError(f"Missing or duplicate Wolfi package in {name}")
                source_ids = {r.get("relatedSpdxElement") for r in document.get("relationships", [])
                              if r.get("spdxElementId") == package["SPDXID"]
                              and r.get("relationshipType") == "GENERATED_FROM"}
                sources = sorted({p["downloadLocation"] for p in document.get("packages", [])
                                  if p.get("SPDXID") in source_ids and p.get("primaryPackagePurpose") == "SOURCE"
                                  and p.get("downloadLocation", "").startswith("https://")})
                wolfi[package_name] = {"version": package.get("versionInfo", "NOASSERTION"),
                                       "license": package.get("licenseDeclared", "NOASSERTION"),
                                       "sources": sources}
            elif name.startswith("app/dependencies/") and name.endswith(".dist-info/METADATA"):
                metadata = email.message_from_bytes(archive.read(name))
                package_name = (metadata.get("Name") or "").lower().replace("_", "-")
                if not package_name or package_name in python:
                    raise ValueError(f"Missing or duplicate Python package in {name}")
                python[package_name] = {"version": metadata.get("Version", "NOASSERTION"),
                                        "license": metadata.get("License-Expression") or metadata.get("License") or "NOASSERTION"}
    if not wolfi or not python:
        raise ValueError("Expected Wolfi and Python package metadata are missing")
    return {"wolfi": dict(sorted(wolfi.items())), "python": dict(sorted(python.items()))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("notices", type=Path)
    parser.add_argument("baseline", type=Path)
    args = parser.parse_args()
    expected = json.loads(args.baseline.read_text(encoding="utf-8"))["packages"]
    observed = inventory(args.notices)
    for ecosystem in ("wolfi", "python"):
        names = set(expected[ecosystem]) | set(observed[ecosystem])
        changed = sorted(n for n in names if expected[ecosystem].get(n) != observed[ecosystem].get(n))
        if changed:
            raise ValueError(f"{ecosystem} package/license/source metadata changed; review: {', '.join(changed)}")
    print(f"Image license inventory matches {len(observed['wolfi'])} Wolfi and {len(observed['python'])} Python package records; legal review remains separate.")


if __name__ == "__main__":
    main()
