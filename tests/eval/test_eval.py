"""Uji harness evaluasi Modul 4: pembangkitan PCAP sintetis dan pencocokan answer_key.yaml."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

EVAL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(EVAL_DIR))

from evaluate import evaluate_all  # noqa: E402
from generate_pcap import generate_c2_beacon_case, generate_dns_tunneling_case  # noqa: E402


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

            ok, results = evaluate_all(
                root,
                EVAL_DIR / "answer_key.yaml",
                EVAL_DIR.parents[1] / "rules" / "detectors.json",
            )
            self.assertTrue(ok)
            self.assertEqual(len(results), 2)
            self.assertEqual(results[0]["missed"], [])
            self.assertEqual(results[1]["missed"], [])


if __name__ == "__main__":
    unittest.main()

