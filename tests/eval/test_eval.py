"""Uji harness evaluasi Modul 4: pembangkitan PCAP sintetis, metrik TP/FP/FN/F1, dan kompatibilitas L5b/M5."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

EVAL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(EVAL_DIR))

from evaluate import evaluate_all, evaluate_case  # noqa: E402
from generate_pcap import generate_c2_beacon_case, generate_dns_tunneling_case  # noqa: E402
from nfp.agent import run_triage  # noqa: E402
from nfp.detect import load_config, run_detectors, write_alerts  # noqa: E402
from nfp.report import load_case  # noqa: E402


class EvalHarnessTest(unittest.TestCase):
    def test_synthetic_pcaps_and_answer_key_evaluation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b = generate_c2_beacon_case(root / "c2_beacon")
            d = generate_dns_tunneling_case(root / "dns_tunneling")

            for info in (b, d):
                raw = info["pcap"].read_bytes()
                magic = struct.unpack("<I", raw[:4])[0]
                self.assertEqual(magic, 0xA1B2C3D4)

            cfg_path = EVAL_DIR.parents[1] / "rules" / "detectors.json"
            ok, results = evaluate_all(root, EVAL_DIR / "answer_key.yaml", cfg_path)
            self.assertTrue(ok)
            self.assertEqual(len(results), 2)
            for r in results:
                self.assertEqual(r["missed"], [])
                self.assertEqual(r["unexpected_fps"], [])
                self.assertEqual(r["tp"], 1)
                self.assertEqual(r["fp"], 0)
                self.assertEqual(r["fn"], 0)
                self.assertEqual(r["f1"], 1.0)

            # Buktikan kasus sintetis lulus Detect -> L5b Triage -> Report load_case
            cfg = load_config(cfg_path)
            for name in ("c2_beacon", "dns_tunneling"):
                cdir = root / name
                alerts = run_detectors(cdir, config=cfg)
                self.assertEqual(len(alerts), 1)
                self.assertTrue(alerts[0]["frame_number"])
                write_alerts(alerts, cdir / "alerts.json")
                triage = run_triage(cdir, root / f"{name}_5b", ai_mode="off")
                self.assertEqual(sum(f["verified"] for f in triage["findings"]), 1)
                loaded = load_case(cdir)
                self.assertEqual(len(loaded.alerts), 1)

    def test_unexpected_fp_fails_and_documented_fp_reconciles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generate_c2_beacon_case(root / "c2_beacon")
            cfg = load_config(EVAL_DIR.parents[1] / "rules" / "detectors.json")

            # Tanpa expected alert -> alert C2 dianggap unexpected FP
            res_fp = evaluate_case(root / "c2_beacon", [], cfg, {})
            self.assertEqual(res_fp["tp"], 0)
            self.assertEqual(res_fp["fp"], 1)
            self.assertEqual(len(res_fp["unexpected_fps"]), 1)

            # Bila didokumentasikan sebagai FP -> unexpected_fps menjadi 0
            res_doc = evaluate_case(
                root / "c2_beacon",
                [],
                cfg,
                {},
                documented_fps=[{"type": "c2_beacon", "src": "10.11.4.101"}],
            )
            self.assertEqual(res_doc["fp"], 0)
            self.assertEqual(len(res_doc["documented_fps"]), 1)


if __name__ == "__main__":
    unittest.main()
