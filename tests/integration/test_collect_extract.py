"""Uji integrasi Modul 1 + 3 dengan Zeek dan tshark sungguhan (U-01, U-03, U-04, U-05 dan serah terima 5b).

Butuh zeek, tshark, capinfos, dan openssl di PATH; tanpa itu uji ditandai skipped. Cara termudah
menjalankannya di image worker, lihat docs/m1-m3-collect-extract.md:
    PYTHONPATH=src python -m unittest discover -s tests/integration -p "test_collect_extract.py" -v
"""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
import pcapgen  # noqa: E402

from nfp.agent import CaseTools, run_triage  # noqa: E402
from nfp.collect import collect  # noqa: E402
from nfp.detect import run_detectors  # noqa: E402
from nfp.extract import extract  # noqa: E402
from nfp.extract.common import ns_utc, zeek_ns  # noqa: E402
from nfp.protect import verify_case  # noqa: E402

TOOLS = ("zeek", "tshark", "capinfos", "openssl")
MISSING = [t for t in TOOLS if not shutil.which(t)]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipIf(MISSING, f"alat tidak tersedia: {', '.join(MISSING)}")
class CollectExtractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name).resolve()
        ev = cls.root / "bukti"
        ev.mkdir()
        cert, key = pcapgen.make_cert(cls.root)
        cls.keylog = ev / "sslkeys.log"
        tls = pcapgen.tls_packets(cert, key, cls.keylog)
        cls.plain = pcapgen.write_pcap(ev / "tanpa-keylog.pcap", extra=tls)
        cls.dsb = pcapgen.write_pcapng(ev / "dsb.pcapng", keylog=cls.keylog.read_bytes(), extra=tls)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_case(self, name, pcap, keylog=None):
        case = self.root / name
        before = sha256(pcap.read_bytes())
        manifest, log = collect(pcap, case, keylog=keylog)
        summary = extract(case, log=log)
        head = log.close()
        self.assertEqual(sha256(pcap.read_bytes()), before)  # U-01
        result = verify_case(case, expected_head=head)
        self.assertEqual(result.status, "LULUS", result.problems)
        self.assertEqual(result.warnings, [])  # semua berkas kasus tercatat di custody.jsonl
        return case, manifest, summary

    def objects(self, case):
        return json.loads((case / "http_objects" / "index.json").read_text())

    def test_u04_without_keylog(self):
        case, manifest, s = self.run_case("tanpa-keylog", self.plain)
        self.assertEqual(manifest["keylog_status"], "tidak ada")
        self.assertTrue(manifest["capinfos"]["match"])
        self.assertTrue(s["consistency"]["match"])
        self.assertEqual(s["packets"]["frames"], manifest["packet_count"])
        self.assertEqual(s["packets"]["decrypted_frames"], 0)
        names = {t["server_name"]: t["decrypted"] for t in s["tls_sessions"]}
        self.assertEqual(names, {pcapgen.TLS_SNI: False, pcapgen.TLS_HOST: False})
        for log in ("conn", "dns", "http", "ssl", "files"):
            self.assertTrue((case / "zeek" / f"{log}.log").is_file())
        conns = [json.loads(x) for x in (case / "zeek" / "conn.log").read_text().splitlines()]
        self.assertTrue(all(isinstance(c["ts"], float) for c in conns))  # kontrak dengan Detect: epoch
        objs = self.objects(case)
        self.assertEqual([o["filename"] for o in objs], ["payload.bin"])
        self.assertEqual(objs[0]["sha256"], sha256(pcapgen.HTTP_BODY))
        stored = case / objs[0]["stored_as"]
        self.assertTrue(stored.name.endswith(".bin.quarantine"))
        self.assertEqual(stored.stat().st_mode & 0o777, 0o444)
        hosts = json.loads((case / "hosts.json").read_text())
        client = next(h for h in hosts if h["ip"] == pcapgen.CLIENT_IP)
        self.assertEqual((client["hostname"], client["username"], client["mac"]),
                         (pcapgen.HOSTNAME, pcapgen.USERNAME, pcapgen.CLIENT_MAC))

    def test_u03_external_keylog_and_dsb(self):
        for name, pcap, keylog, status in (("keylog-eksternal", self.plain, self.keylog, "eksternal"),
                                           ("dsb", self.dsb, None, "tertanam (DSB)")):
            with self.subTest(name):
                case, manifest, s = self.run_case(name, pcap, keylog)
                self.assertEqual(manifest["keylog_status"], status)
                names = {t["server_name"]: t["decrypted"] for t in s["tls_sessions"]}
                self.assertEqual(names, {pcapgen.TLS_SNI: False, pcapgen.TLS_HOST: True})
                secret = next(o for o in self.objects(case) if o["filename"] == "rahasia.txt")
                self.assertTrue(secret["decrypted"])
                self.assertEqual(secret["sha256"], sha256(pcapgen.TLS_BODY))
                self.assertIn(pcapgen.TLS_HOST + pcapgen.TLS_URI, secret["uri"])
                self.assertIsNotNone(secret["zeek_uid"])

    def test_deterministic_uids_and_agent_handoff(self):
        a, _, _ = self.run_case("ulang-a", self.plain)
        b, _, _ = self.run_case("ulang-b", self.plain)
        uids = [[json.loads(x)["uid"] for x in (c / "zeek" / "conn.log").read_text().splitlines()] for c in (a, b)]
        self.assertEqual(uids[0], uids[1])  # zeek -D

        case = self.root / "serah-terima"
        shutil.copytree(a, case)
        http = json.loads((case / "zeek" / "http.log").read_text().splitlines()[0])
        obj = self.objects(case)[0]
        alerts = [{"alert_id": "UJI-1", "type": "executable_download", "severity": "high", "score": 80,
                   "src": pcapgen.CLIENT_IP, "dst": f"{pcapgen.WEB_IP}:80", "start_utc": ns_utc(zeek_ns(http["ts"])),
                   "end_utc": obj["ts_utc"], "reasons": ["uji serah terima"], "zeek_uid": [http["uid"]],
                   "frame_number": [11, obj["frame_number"]]}]
        (case / "alerts.json").write_text(json.dumps(alerts))
        tools = CaseTools(case)
        self.assertEqual(tools.lookup_packets(zeek_uid=http["uid"])["frame_number"], list(range(8, 18)))
        self.assertEqual([h["ip"] for h in tools.get_host_profile(pcapgen.HOSTNAME)], [pcapgen.CLIENT_IP])
        result = run_triage(case, self.root / "sesi", ai_mode="off")
        self.assertTrue(result["findings"] and all(f["verified"] for f in result["findings"]))

    def test_detect_handoff(self):
        """Modul 4 membaca keluaran Extract: alert punya waktu, uid, dan frame."""
        case, _, _ = self.run_case("serah-terima-detect", self.plain)
        alerts = run_detectors(case)
        download = [a for a in alerts if a["type"] == "executable_download"]
        self.assertEqual(len(download), 1, alerts)
        self.assertTrue(download[0]["start_utc"].endswith("Z"))
        self.assertTrue(download[0]["zeek_uid"])
        self.assertIn(11, download[0]["frame_number"])


if __name__ == "__main__":
    unittest.main()
