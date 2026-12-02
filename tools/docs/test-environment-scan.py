"""Regression: an unsupported/empty package scan must not pass as clean."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import sys

# Tests run inside the immutable public snapshot before manifest verification.
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location('coverage', Path(__file__).with_name('check-environment-scan.py'))
coverage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coverage)


class CoverageTests(unittest.TestCase):
    def verify(self, report, kind='python'):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.json'
            path.write_text(json.dumps(report))
            return coverage.verify(path, kind)

    def test_unknown_os_empty_report_rejected(self):
        with self.assertRaises(ValueError):
            self.verify({'Metadata': {'OS': {'Family': 'none'}}, 'Results': []})

    def test_os_only_report_cannot_hide_missing_python_analysis(self):
        with self.assertRaisesRegex(ValueError, 'dependency analysis'):
            self.verify({'Metadata': {'OS': {'Family': 'ubuntu'}}, 'Results': [
                {'Class': 'os-pkgs', 'Packages': [{'Name': str(i), 'Version': '1'} for i in range(60)]}]})

    def test_complete_observed_inventory_accepted(self):
        result = self.verify({'Metadata': {'OS': {'Family': 'ubuntu'}}, 'Results': [
            {'Class': 'os-pkgs', 'Packages': [{'Name': str(i), 'Version': '1'} for i in range(60)]},
            {'Class': 'lang-pkgs', 'Packages': [{'Name': 'mkdocs-material', 'Version': '9.8.1',
              'FilePath': 'opt/docs-venv/lib/python3.12/site-packages/mkdocs_material.dist-info/METADATA'}]}]})
        self.assertEqual(result, (60, 61))

    def test_mermaid_without_installer_observation_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Documentation installer'):
            self.verify({'Metadata': {'OS': {'Family': 'alpine'}}, 'Results': [
                {'Class': 'os-pkgs', 'Packages': [{'Name': str(i), 'Version': '1'} for i in range(60)]},
                {'Class': 'lang-pkgs', 'Packages': [{'Name': '@mermaid-js/mermaid-cli', 'Version': '12.2.0',
                  'FilePath': 'opt/docs-node/node_modules/@mermaid-js/mermaid-cli/package.json'}]}]}, 'node')


if __name__ == '__main__':
    unittest.main()
