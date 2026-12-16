"""Tes opsional pada tree gabungan 5b, Protect dan Report dengan CLI bersama."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from nfp.agent import run_triage, verify_handoff
from scripts.demo_agent import make_case

try:
    from nfp.cli import main
    from nfp.protect import CustodyLog, verify_case
    from nfp.report import load_case
except ModuleNotFoundError as exc:
    if exc.name not in ("nfp.cli", "nfp.protect", "nfp.report"):
        raise
    main = None


@unittest.skipUnless(main, "Perlu CLI gabungan dengan Modul 2 dan 5.")
class TeamTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = make_case(self.root / "case")
        evidence = self.root / "input.txt"
        evidence.write_text("Synthetic fixture for module handoff only.")
        self.log = CustodyLog(self.case)
        self.log.register_evidence(evidence)
        self.log.register_artifact(self.case, module="fixture")

    def command(self, name, *flags):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main([name, "--case", str(self.case), *flags])

    def test_shared_cli_and_custody(self):
        self.assertEqual(self.command("triage", "--ai-mode", "off", "--register"), 0)
        report = verify_handoff(self.case)
        self.assertEqual(len(report["findings"]), 4)
        self.assertEqual(sum(f["verified"] for f in load_case(self.case).agent_findings), 3)
        self.assertEqual(self.command("report"), 0)
        head = CustodyLog(self.case).close()
        self.assertEqual(self.command("ask", "--query", "paket nomor 5", "--ai-mode", "off"), 0)
        self.assertEqual(self.command("triage", "--register", "--ai-mode", "off"), 2)
        self.assertEqual(self.command("verify", "--head", head), 0)
        self.assertEqual(verify_handoff(self.case, expected_head=head), report)
        self.assertFalse(verify_case(self.case, expected_head=head).warnings)
        self.assertTrue((self.case / "report.pdf").read_bytes().startswith(b"%PDF"))
        self.assertIn("A-01", (self.case / "timeline.html").read_text(encoding="utf8"))
        with (self.case / "agent_trace.jsonl").open("ab") as f:
            f.write(b" ")
        with self.assertRaisesRegex(ValueError, "agent_trace"):
            verify_handoff(self.case, expected_head=head)

    def test_stale_detector_input_blocks_registration(self):
        with (self.case / "alerts.json").open("ab") as f:
            f.write(b" ")
        with self.assertRaisesRegex(ValueError, "alerts.json"):
            run_triage(self.case, self.case, custody=self.log, ai_mode="off")
        self.assertFalse((self.case / "agent_trace.jsonl").exists())

    def test_replay_rejects_forged_claim_even_if_registered_again(self):
        run_triage(self.case, self.case, custody=self.log, ai_mode="off")
        path = self.case / "agent_findings.json"
        data = json.loads(path.read_bytes())
        data["findings"][0]["claim"] = "Tidak ada insiden"
        path.write_text(json.dumps(data), encoding="utf8")
        self.log.register_artifact(path, module="agent")
        with self.assertRaisesRegex(ValueError, "narasi"):
            verify_handoff(self.case, expected_head=self.log.head)

    def test_replay_rejects_deleted_findings(self):
        run_triage(self.case, self.case, custody=self.log, ai_mode="off")
        path = self.case / "agent_findings.json"
        report = json.loads(path.read_bytes())
        report["findings"] = []
        path.write_text(json.dumps(report), encoding="utf8")
        self.log.register_artifact(path, module="agent")
        with self.assertRaisesRegex(ValueError, "trace"):
            verify_handoff(self.case, expected_head=self.log.head)
