"""Run with: python3 -m unittest discover tests"""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import fixtures

REPO = Path(__file__).resolve().parent.parent
AUDIT = REPO / "skills/mobile-security-audit"
FIX = REPO / "skills/mobile-security-fix"


def scan(root, *args):
    out = subprocess.run(
        [sys.executable, str(AUDIT / "scripts/scan.py"), str(root), *args],
        capture_output=True, text=True, check=True,
    ).stdout
    return json.loads(out), out


class ScannerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_vulnerable_project(self):
        fixtures.write(fixtures.VULNERABLE, self.root)
        result, _ = scan(self.root)
        self.assertEqual(result["stacks"], ["android", "flutter", "ios"])
        expected = {
            "SEC-1", "SEC-2", "SEC-3", "SRV-2", "DATA-1", "DATA-2", "DATA-3", "DATA-4", "NET-1", "NET-2",
            "NET-4", "SIGN-1", "SIGN-2", "REV-1", "REV-2", "PLAT-2", "PLAT-3", "PLAT-4", "PLAT-5", "DEP-1",
        }
        self.assertEqual(expected - set(result["lead_counts"]), set())
        self.assertFalse(result["signals"]["secure_storage"])

    def test_evidence_points_at_the_right_line(self):
        fixtures.write(fixtures.VULNERABLE, self.root)
        result, _ = scan(self.root)
        lines = fixtures.VULNERABLE["lib/api.dart"].splitlines()
        hits = [l["line"] for l in result["leads"] if l["check"] == "NET-2"]
        self.assertEqual(len(hits), 1)
        self.assertIn("badCertificateCallback", lines[hits[0] - 1])

    def test_secrets_are_masked(self):
        fixtures.write(fixtures.VULNERABLE, self.root)
        _, out = scan(self.root)
        for secret in (fixtures.STRIPE, fixtures.GOOGLE, fixtures.PASSWORD):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret[5:], out)

    def test_clean_project_has_no_leads(self):
        fixtures.write(fixtures.CLEAN, self.root)
        result, _ = scan(self.root)
        self.assertEqual(result["leads"], [])
        self.assertTrue(result["signals"]["secure_storage"])
        self.assertTrue(result["signals"]["dart_obfuscation"])

    def test_scan_does_not_change_the_project(self):
        fixtures.write(fixtures.VULNERABLE, self.root)
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        scan(self.root)
        after = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_cap_keeps_the_total_visible(self):
        (self.root / "a.dart").write_text("print(token);\n" * 40)
        result, _ = scan(self.root, "--max-per-check", "5")
        self.assertEqual(len(result["leads"]), 5)
        self.assertEqual(result["lead_counts"]["DATA-3"], 40)


class SkillFilesTest(unittest.TestCase):
    def test_every_id_exists_in_the_catalog(self):
        rx = re.compile(r"\b(?:SRV|SEC|DATA|NET|SIGN|REV|RUN|AUTH|PLAT|DEP)-\d\b")
        catalog_text = (AUDIT / "references/checks.md").read_text()
        catalog = set(re.findall(r"^\*\*([A-Z]+-\d) ", catalog_text, re.M))
        self.assertEqual(len(catalog), 35)
        for path in [*REPO.glob("skills/**/*.md"), *REPO.glob("skills/**/*.py")]:
            text = re.sub(r"MASVS-[A-Z]+-\d", "", path.read_text())
            self.assertEqual(set(rx.findall(text)) - catalog, set(), path)

    def test_every_check_has_a_fix(self):
        rx = re.compile(r"\b(?:SRV|SEC|DATA|NET|SIGN|REV|RUN|AUTH|PLAT|DEP)-\d\b")
        catalog = set(re.findall(r"^\*\*([A-Z]+-\d) ", (AUDIT / "references/checks.md").read_text(), re.M))
        covered = set()
        for path in FIX.rglob("*.md"):
            covered |= set(rx.findall(path.read_text()))
        self.assertEqual(catalog - covered, set())

    def test_frontmatter_and_links(self):
        for skill in (AUDIT, FIX):
            text = (skill / "SKILL.md").read_text()
            self.assertIn(f"name: {skill.name}\n", text)
            self.assertLessEqual(len(re.search(r"^description: (.*)$", text, re.M)[1]), 1024)
            for link in re.findall(r"\]\((references/[^)#]+)", text):
                self.assertTrue((skill / link).exists(), link)


if __name__ == "__main__":
    unittest.main()
