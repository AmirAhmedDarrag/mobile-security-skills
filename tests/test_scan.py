"""Run with: python3 -m unittest discover tests"""
import importlib.util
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


class SlowGitLog:
    """Stand in for the subprocess module, with a `git log` that never finishes."""

    def __init__(self, real):
        self.real = real

    def __getattr__(self, name):
        return getattr(self.real, name)

    def Popen(self, command, **kwargs):
        return self.real.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)


class HistoryTest(unittest.TestCase):
    LIVE = fixtures.STRIPE
    TEST = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
    SAMPLE = "AKIA" + "IOSFODNN7" + "EXAMPLE"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "app"
        self.root.mkdir()
        self.git("init", "-q")
        self.git("checkout", "-q", "-b", "main")
        self.commit({"README.md": "app\n"})

    def git(self, *args):
        config = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "-C", str(self.root), *config, *args], check=True, capture_output=True)

    def commit(self, files):
        """Write files, or delete those whose content is None, and commit."""
        for name, content in files.items():
            path = self.root / name
            if content is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
        self.git("add", "-A")
        self.git("commit", "-qm", "x")

    def history(self, root=None, *args):
        result, out = scan(root or self.root, *args)
        return [l for l in result["leads"] if "commit" in l], result, out

    def test_deleted_live_key_is_found_and_masked(self):
        self.commit({"lib/pay.dart": f"// pay\nconst key = '{self.LIVE}';\n"})
        self.commit({"lib/pay.dart": "// pay\n"})
        leads, _, out = self.history()
        self.assertEqual([(l["check"], l["file"], l["line"]) for l in leads], [("SEC-3", "lib/pay.dart", 2)])
        self.assertNotIn("key_type", leads[0])
        self.assertNotIn(self.LIVE[5:], out)

    def test_key_from_a_merged_and_deleted_branch(self):
        self.git("checkout", "-q", "-b", "side")
        self.commit({"lib/a.dart": f"const key = '{self.LIVE}';\n"})
        self.commit({"lib/a.dart": None})
        self.git("checkout", "-q", "main")
        self.commit({"lib/b.dart": "// b\n"})
        self.git("merge", "-q", "--no-ff", "-m", "m", "side")
        self.git("branch", "-D", "side")
        self.assertEqual([l["file"] for l in self.history()[0]], ["lib/a.dart"])

    def test_test_and_sample_keys_are_labelled_not_hidden(self):
        self.commit({"lib/a.dart": f"const a = '{self.TEST}';\nconst b = '{self.SAMPLE}';\n"})
        result, _ = scan(self.root)
        self.assertEqual({l["key_type"] for l in result["leads"]}, {"provider test key", "documentation sample"})
        self.commit({"lib/a.dart": None})
        self.assertEqual({l["key_type"] for l in self.history()[0]}, {"provider test key", "documentation sample"})

    def test_a_live_key_next_to_a_test_key_is_not_labelled(self):
        self.commit({"lib/a.dart": f"const keys = ['{self.TEST}', '{self.LIVE}'];\n"})
        result, _ = scan(self.root)
        self.assertEqual([l.get("key_type") for l in result["leads"]], [None])

    def test_deleted_sensitive_files(self):
        names = [".env.production", "cert.p12", ".env.example"]
        self.commit({n: "A=1\n" for n in names})
        self.commit({n: None for n in names})
        self.assertEqual({(l["check"], l["file"]) for l in self.history()[0]}, {("SEC-3", ".env.production"), ("SIGN-1", "cert.p12")})

    def test_shipping_path_wins_over_test_path(self):
        self.commit({"test/a.dart": f"const k = '{self.LIVE}';\n"})
        self.commit({"lib/a.dart": f"const k = '{self.LIVE}';\n"})
        self.commit({"test/a.dart": None, "lib/a.dart": None})
        leads = self.history()[0]
        self.assertEqual([l["file"] for l in leads], ["lib/a.dart"])
        self.assertNotIn("context", leads[0])

    def test_key_still_in_a_tracked_file_is_reported_once(self):
        self.commit({"lib/a.dart": f"const k = '{self.LIVE}';\n"})
        leads, result, _ = self.history()
        self.assertEqual((leads, result["lead_counts"]), ([], {"SEC-1": 1}))

    def test_key_now_only_in_an_untracked_file_is_still_reported(self):
        self.commit({".env": f"STRIPE={self.LIVE}\n"})
        self.git("rm", "-q", "--cached", ".env")
        self.git("commit", "-qm", "x")
        self.assertIn(("SEC-3", 1), {(l["check"], l["line"]) for l in self.history()[0]})

    def test_app_in_a_subfolder(self):
        self.commit({"mobile/lib/a.dart": f"const k = '{self.LIVE}';\n", "mobile/b.dart": "", "web/a.js": f"k = '{self.LIVE}x'\n"})
        self.commit({"mobile/lib/a.dart": None, "web/a.js": None})
        self.assertEqual([l["file"] for l in self.history(self.root / "mobile")[0]], ["lib/a.dart"])

    def test_cap_does_not_hide_a_live_key_behind_test_keys(self):
        self.commit({"lib/a.dart": "".join(f"const k{i} = '{self.TEST}{i:02}';\n" for i in range(30)), "lib/z.dart": f"const k = '{self.LIVE}';\n"})
        self.commit({"lib/a.dart": None, "lib/z.dart": None})
        leads, result, _ = self.history(None, "--max-per-check", "5")
        self.assertEqual((leads[0]["file"], result["lead_counts"]["SEC-3"]), ("lib/z.dart", 31))

    def test_one_line_private_key_is_masked(self):
        pem = "-----BEGIN " + "PRIVATE KEY-----" + "MIIBODY123"
        self.commit({"lib/a.dart": f"const pem = '{pem}';\n"})
        self.assertNotIn("MIIBODY", self.history()[2])
        self.commit({"lib/a.dart": None})
        leads, _, out = self.history()
        self.assertEqual(len(leads), 1)
        self.assertNotIn("MIIBODY", out)

    def test_clean_project_has_no_history_leads(self):
        fixtures.write(fixtures.CLEAN, self.root)
        self.commit({})
        _, result, _ = self.history()
        self.assertEqual((result["leads"], result["notes"]), ([], []))

    def test_key_moved_from_shipping_code_to_a_test(self):
        self.commit({"lib/a.dart": f"const k = '{self.LIVE}';\n"})
        self.commit({"lib/a.dart": None, "test/a.dart": f"const k = '{self.LIVE}';\n"})
        leads = self.history()[0]
        self.assertEqual([l["file"] for l in leads], ["lib/a.dart"])
        self.assertNotIn("context", leads[0])

    def test_replaced_private_key_is_reported(self):
        for body in ("OLDBODY", "NEWBODY"):
            self.commit({"sa.json": '{"private_key": "-----BEGIN ' + f'PRIVATE KEY-----{body}"}}\n'})
        leads, _, out = self.history()
        self.assertEqual([(l["check"], l["file"]) for l in leads], [("SEC-3", "sa.json")])
        self.assertNotIn("BODY", out)

    def test_running_out_of_time_keeps_the_current_leads(self):
        self.commit({"lib/a.dart": f"const k = '{self.LIVE}';\n"})
        spec = importlib.util.spec_from_file_location("scan_module", AUDIT / "scripts/scan.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.HISTORY_SECONDS = 0
        module.subprocess = SlowGitLog(subprocess)
        run = module.Scan(self.root.resolve(), 25)
        run.run()
        result = run.result()
        self.assertEqual([l["check"] for l in result["leads"]], ["SEC-1"])
        self.assertEqual([n for n in result["notes"] if "stopped after" in n], ["history incomplete: stopped after 0 seconds"])

    def test_shallow_clone_is_reported(self):
        self.commit({"lib/a.dart": "// a\n"})
        clone = self.root.parent / "clone"
        subprocess.run(["git", "clone", "-q", "--depth", "1", self.root.as_uri(), str(clone)], check=True, capture_output=True)
        self.assertTrue(any("shallow" in n for n in self.history(clone)[1]["notes"]))

    def test_partial_clone_is_skipped_with_a_note(self):
        self.git("config", "remote.origin.promisor", "true")
        self.assertTrue(any("partial clone" in n for n in self.history()[1]["notes"]))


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
