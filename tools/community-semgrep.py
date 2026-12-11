#!/usr/bin/env python3
"""Run upstream C# security checks without transmitting source to a registry."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

REVISION = "8eb1ac1eaf0926a8b0434a68552f74edcda40db4"
DIGEST = "8ed3ded7ad8380329d56ac54885f25654b08bf70db3027523c14d8dc7fcfd8c2"


def install(directory):
    url = f"https://codeload.github.com/semgrep/semgrep-rules/tar.gz/{REVISION}"
    with urllib.request.urlopen(url, timeout=90) as response:
        data = response.read(64 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise SystemExit("Upstream rule archive checksum mismatch")
    prefixes = tuple(f"semgrep-rules-{REVISION}/csharp/{area}/security/"
                     for area in ("dotnet", "lang"))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for item in archive:
            if item.isfile() and item.name.startswith(prefixes) and item.name.endswith(".yaml"):
                path = directory / Path(item.name).name
                with path.open("xb") as stream:
                    stream.write(archive.extractfile(item).read())
    count = len(list(directory.glob("*.yaml")))
    if count != 47:
        raise SystemExit(f"Unexpected rule inventory ({count})")
    print(f"Loaded {count} upstream C# security policies at {REVISION}")


if __name__ == "__main__":
    target = Path(sys.argv[1]).resolve(strict=True)
    if not list(target.rglob("*.cs")):
        raise SystemExit("Missing application sources")
    with tempfile.TemporaryDirectory() as tmp:
        install(Path(tmp))
        subprocess.run(["semgrep", "scan", "--config", tmp, "--metrics", "off",
                        "--disable-version-check", "--strict", "--error", "--no-git-ignore",
                        "--disable-nosem", str(target)], check=True)
