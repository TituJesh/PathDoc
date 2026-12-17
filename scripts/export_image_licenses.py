"""Export license and copyright files present in a local PathDoc image.

The archive contains what is present in the image; completeness and legal
obligations still require human review.
"""

import argparse
import io
import subprocess
import zipfile
from pathlib import Path


IMAGE_SCRIPT = r'''
import io, sys, zipfile
from pathlib import Path
paths = {Path('/app/LICENSE'), Path('/app/third-party/NOTICE.md'), Path('/app/third-party/runtime-inventory.json'), Path('/app/third-party/upstream-notices.zip')}
paths.update(Path('/usr/share/common-licenses').glob('*'))
paths.update(Path('/usr/share/doc').glob('*/copyright'))
paths.update(Path('/app/third-party/common-licenses').glob('*'))
paths.update(Path('/var/lib/db/sbom').glob('*.spdx.json'))
for dist in Path('/app/dependencies').glob('*.dist-info'):
    for pattern in ('METADATA', 'LICENSE*', 'COPYING*', 'NOTICE*', 'licenses/**/*'):
        paths.update(dist.glob(pattern))
buffer = io.BytesIO()
with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
    for path in sorted(paths):
        if path.is_file():
            archive.writestr(str(path).lstrip('/'), path.read_bytes())
sys.stdout.buffer.write(buffer.getvalue())
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "/usr/bin/python3", args.image, "-c", IMAGE_SCRIPT],
        capture_output=True, timeout=60, check=True,
    )
    with zipfile.ZipFile(io.BytesIO(result.stdout)) as archive:
        names = archive.namelist()
        debian_notices = any(n.startswith("usr/share/doc/") and n.endswith("/copyright") for n in names)
        wolfi_notices = (any(n.startswith("var/lib/db/sbom/") and n.endswith(".spdx.json") for n in names)
                         and "app/third-party/common-licenses/GPL-1" in names
                         and "app/third-party/common-licenses/GPL-2" in names
                         and "app/third-party/common-licenses/GPL-3" in names
                         and "app/third-party/common-licenses/GCC-exception-3.1" in names
                         and "app/third-party/common-licenses/LGPL-2.1" in names
                         and "app/third-party/common-licenses/MPL-2.0" in names)
        if "app/LICENSE" not in names or not (debian_notices or wolfi_notices):
            raise ValueError("Expected image license notices are missing")
        count = len(names)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(result.stdout)
    print(f"Exported {count} image license/copyright files; review for completeness before distribution.")


if __name__ == "__main__":
    main()
