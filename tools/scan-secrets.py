#!/usr/bin/env python3
"""Scan an export, public Git history or saved image without logging credentials."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import urllib.request

VERSION = "3.100.1"
SHA256 = "b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69"
URL = (f"https://github.com/trufflesecurity/trufflehog/releases/download/v{VERSION}/"
       f"trufflehog_{VERSION}_linux_amd64.tar.gz")
POLICY = Path(__file__).resolve().parents[1] / "security/trufflehog.json"


def install(directory):
    with urllib.request.urlopen(URL, timeout=90) as response:
        data = response.read(128 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("TruffleHog archive checksum mismatch")
    binary = directory / "trufflehog"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.getmember("trufflehog")
        if not member.isfile():
            raise SystemExit("Unexpected scanner archive")
        binary.write_bytes(archive.extractfile(member).read())
    binary.chmod(0o700)
    return binary


def check(result, kind, target, extra=()):
    if result.returncode:
        raise SystemExit(f"{kind} scanner failed ({result.returncode})")
    logs = [json.loads(line) for line in result.stderr.splitlines() if line.strip()]
    summaries = [entry for entry in logs if entry.get("msg") == "finished scanning"]
    if len(summaries) != 1 or summaries[0].get("bytes", 0) <= 0 or any(
            entry.get("level") in {"error", "fatal"} for entry in logs):
        raise SystemExit(f"{kind} scan incomplete")
    rules = json.loads(POLICY.read_text(encoding="utf-8"))
    blocked = reviewed = 0
    for line in result.stdout.splitlines():
        finding = json.loads(line)
        source = finding["SourceMetadata"]["Data"][kind]
        path = source["file"]
        if kind == "Filesystem":
            path = Path(path).resolve().relative_to(target).as_posix()
        fingerprint = hashlib.sha256(finding["Raw"].encode()).hexdigest()
        key = [finding["DetectorName"], path, fingerprint]
        if finding["Verified"] is False and (key in rules["image" if kind == "Docker" else "source"]
                                             or (kind == "Docker" and key in extra)):
            reviewed += 1
        else:
            blocked += 1
            print(f"{kind} unreviewed detector {finding['DetectorName']} at line {source.get('line', 0)}")
    summary = summaries[0]
    if reviewed + blocked != summary["verified_secrets"] + summary["unverified_secrets"]:
        raise SystemExit(f"{kind} inconsistent scanner output")
    print(f"{kind} scanned {summary['bytes']} bytes, reviewed {reviewed}, blocked {blocked}")
    if blocked:
        raise SystemExit("Secret scan blocked publication")


def scan(binary, kind, target, extra=()):
    target = target.resolve(strict=True)
    if kind == "Git":
        args = ["git", target.as_uri(), "--branch=HEAD"]
    elif kind == "Docker":
        args = ["docker", "--image=" + target.as_uri()]
    else:
        args = ["filesystem", str(target)]
    result = subprocess.run([str(binary), *args, "--no-update", "--no-verification",
                             "--fail-on-scan-errors", "--json"], capture_output=True, timeout=900)
    try:
        check(result, kind, target, extra)
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        raise SystemExit(f"{kind} malformed scanner output") from None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path)
    parser.add_argument("--git", type=Path)
    parser.add_argument("--image", action="append", type=Path, default=[])
    options = parser.parse_args()
    if not (options.source or options.git or options.image):
        parser.error("at least one scan target required")
    with tempfile.TemporaryDirectory() as tmp:
        binary = install(Path(tmp))
        if options.source:
            scan(binary, "Filesystem", options.source)
        if options.git:
            scan(binary, "Git", options.git)
        for image in options.image:
            scan(binary, "Docker", image)


if __name__ == "__main__":
    main()
