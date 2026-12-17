"""Uji unit scripts/export_static_site.py (ekspor pratinjau statis GitHub Pages)."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nfp.agent import run_triage
from nfp.protect import CustodyLog
from nfp.report import load_case, write_pdf, write_timeline

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_exporter():
    script = REPO_ROOT / "scripts" / "export_static_site.py"
    spec = importlib.util.spec_from_file_location("_nfp_export_static", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExportStaticSiteTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_sanitize_public_payload_strips_local_paths_secrets_and_emails(self):
        exp = _load_exporter()
        dirty = {
            "username": "5027241036@student.its.ac.id",
            "path": r"C:\Users\arya4\network-forensics\cases\demo\sample.pcap",
            "path_bare": r"C:\Users\arya4",
            "posix": "/home/analyst/repo/cases/demo.pcap",
            "posix_bare": "/home/analyst",
            "log": "Authorization: Bearer secretXYZ123456 AccountKey=AAA== sig=BBB user=5027241036@student.its.ac.id",
        }
        clean = exp.sanitize_public_payload(dirty)
        self.assertEqual(clean["username"], "Kelompok 3 ITS (@student.its.ac.id)")
        self.assertNotIn("arya4", clean["path"])
        self.assertEqual(clean["path_bare"], "<workspace>")
        self.assertNotIn("analyst", clean["posix"])
        self.assertEqual(clean["posix_bare"], "<workspace>")
        self.assertNotIn("5027241036@", clean["log"])
        self.assertIn("kelompok3@student.its.ac.id", clean["log"])
        self.assertNotIn("secretXYZ123456", clean["log"])
        self.assertNotIn("AAA==", clean["log"])
        self.assertIn("[REDACTED]", clean["log"])

    def test_export_static_site_bundle_structure_and_flag_injection(self):
        from scripts.demo_agent import make_case

        exp = _load_exporter()
        cases_dir = self.root / "cases"
        cdir = make_case(cases_dir / "preview-5b")
        pcap = cdir / "sample.pcap"
        pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 40)
        log = CustodyLog(cdir)
        log.register_evidence(pcap, detail="pcap")
        log.register_artifact(cdir, module="fixture")
        run_triage(cdir, cdir, ai_mode="off", custody=log)
        loaded = load_case(cdir)
        write_timeline(loaded, cdir)
        write_pdf(loaded, cdir)

        out_dir = self.root / "dist-pages"
        with mock.patch.object(
            exp,
            "probe_ollama",
            return_value={"online": False, "models": [], "active_default": "", "error": None},
        ):
            summary = exp.export_static_site(cases_dir, out_dir, include_azure=False)

        self.assertEqual(summary["cases_exported"], ["preview-5b"])
        self.assertTrue((out_dir / ".nojekyll").is_file())
        self.assertTrue((out_dir / "static" / "styles.css").is_file())
        self.assertTrue((out_dir / "static" / "app.js").is_file())
        self.assertTrue((out_dir / "static" / "logos" / "its.png").is_file())
        self.assertTrue((out_dir / "static" / "logos" / "azure.svg").is_file())
        self.assertTrue((out_dir / "static" / "fonts" / "GoogleSans-Regular.ttf").is_file())
        self.assertTrue((out_dir / "static" / "fonts" / "GoogleSansCode-Regular.ttf").is_file())

        html = (out_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("<script>window.NFP_STATIC_MODE = true;</script>", html)
        self.assertLess(html.index("window.NFP_STATIC_MODE"), html.index('src="static/app.js"'))

        for rel in (
            "data/status.json",
            "data/cases.json",
            "data/azure-cases.json",
            "data/azure-workbench.json",
            "data/cases/preview-5b.json",
            "artifacts/preview-5b/report.pdf",
            "artifacts/preview-5b/timeline.html",
        ):
            self.assertTrue((out_dir / rel).is_file(), f"Missing exported file: {rel}")

        detail = json.loads((out_dir / "data" / "cases" / "preview-5b.json").read_text(encoding="utf-8"))
        self.assertEqual(detail["report"]["pdf_url"], "./artifacts/preview-5b/report.pdf")
        self.assertEqual(detail["report"]["html_url"], "./artifacts/preview-5b/timeline.html")
        self.assertNotIn("C:\\Users\\", json.dumps(detail))

    def test_export_static_site_sanitizes_azure_run_log_emails_and_bare_home_paths(self):
        """Regression V3 Major #2: azure/run.log dengan email pribadi & C:\\Users\\arya4 tanpa trailing slash wajib tersensor."""
        exp = _load_exporter()
        cases_dir = self.root / "cases_az"
        az_case = cases_dir / "azure-arya-5b-quickstart" / "azure"
        az_case.mkdir(parents=True)
        (az_case / "run.json").write_text(
            json.dumps({"case_id": "arya-5b-quickstart", "operator": "5027241036@student.its.ac.id"}),
            encoding="utf-8",
        )
        (az_case / "run.log").write_text(
            "operator=5027241036@student.its.ac.id\n"
            "home=C:\\Users\\arya4\n"
            "posix=/home/arya4\n",
            encoding="utf-8",
        )

        out_dir = self.root / "dist-pages-az"
        with mock.patch.object(
            exp,
            "probe_ollama",
            return_value={"online": False, "models": [], "active_default": "", "error": None},
        ):
            exp.export_static_site(cases_dir, out_dir, include_azure=False)

        exported_text = (out_dir / "data" / "cases" / "azure-arya-5b-quickstart.json").read_text(encoding="utf-8")
        self.assertNotIn("5027241036@", exported_text)
        self.assertNotIn("C:\\\\Users\\\\arya4", exported_text)
        self.assertNotIn("/home/arya4", exported_text)
        self.assertIn("<workspace>", exported_text)
        self.assertIn("kelompok3@student.its.ac.id", exported_text)


if __name__ == "__main__":
    unittest.main()
