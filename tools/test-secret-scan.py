"""Regression checks for output handling, exceptions and release ordering."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
scanner = runpy.run_path(str(ROOT / "tools/scan-secrets.py"))
check = scanner["check"]


def report(findings, **changes):
    summary = dict(msg="finished scanning", bytes=123, verified_secrets=0,
                   unverified_secrets=len(findings))
    summary.update(changes)
    return SimpleNamespace(returncode=0, stderr=json.dumps(summary),
                           stdout="\n".join(map(json.dumps, findings)))


class Tests(unittest.TestCase):
    def test_incomplete(self):
        for result in (report([], bytes=0), report([], unverified_secrets=1),
                       SimpleNamespace(returncode=1), SimpleNamespace(returncode=0, stderr="")):
            with self.assertRaises(SystemExit):
                check(result, "Git", ROOT)

    def test_new_value_in_reviewed_file(self):
        for kind in ("Docker", "Git", "Filesystem"):
            detector, path, _ = json.loads(scanner["POLICY"].read_text())[
                "image" if kind == "Docker" else "source"][0]
            if kind == "Filesystem":
                path = str(ROOT / path)
            value = "synthetic-secret-for-output-test"
            finding = dict(DetectorName=detector, Raw=value, Verified=False,
                           SourceMetadata={"Data": {kind: {"file": path}}})
            output = io.StringIO()
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(output):
                check(report([finding]), kind, ROOT)
            self.assertNotIn(value, output.getvalue())

    def test_exact_exceptions_only(self):
        key = "fixture"
        path = "fixture.json"
        rule = ["Sample", path, hashlib.sha256(key.encode()).hexdigest()]
        finding = dict(DetectorName="Sample", Raw=key, Verified=False,
                       SourceMetadata={"Data": {"Git": {"file": path}}})
        from unittest.mock import patch
        with patch.object(Path, "read_text", return_value=json.dumps({"source": [rule]})):
            check(report([finding]), "Git", ROOT)
            finding["Verified"] = True
            with self.assertRaises(SystemExit):
                check(report([finding]), "Git", ROOT)
            finding["Verified"] = False
            finding["SourceMetadata"]["Data"]["Git"]["file"] = "other"
            with self.assertRaises(SystemExit):
                check(report([finding]), "Git", ROOT)

    def test_workflows(self):
        workflows = ROOT / ".github/workflows"
        flow = (workflows / "container.yml").read_text()
        self.assertLess(flow.index("scan-secrets.py --git"), flow.index("Build tested image"))
        self.assertLess(flow.index("docker save"), flow.index("scan-secrets.py --image"))
        self.assertLess(flow.index("scan-secrets.py --image"), flow.index("Log in to Docker Hub"))
        daily = (workflows / "security-rescan.yml").read_text()
        for token in ("cron:", "workflow_dispatch:", "contents: read", "scan source",
                      "image --image-src remote", "HIGH,CRITICAL", "--exit-code 1", ":latest"):
            self.assertIn(token, daily)
        self.assertNotIn("secrets.", daily)
        self.assertNotIn(": write", daily)
        self.assertNotIn("continue-on-error", daily)


if __name__ == "__main__":
    unittest.main()
