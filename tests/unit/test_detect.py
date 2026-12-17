"""Uji unit Modul 4 (Detect): konfigurasi eksternal, 4 detektor, allowlist, dan alerts.json."""
from contextlib import closing
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nfp.detect import load_config, run_detectors, write_alerts


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


class DetectTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.case = Path(tmp.name) / "kasus"
        (self.case / "zeek").mkdir(parents=True)

    def test_load_rules_detectors_json(self):
        repo_cfg = Path(__file__).resolve().parents[2] / "rules" / "detectors.json"
        cfg = load_config(repo_cfg)
        self.assertEqual(cfg.c2_beacon.min_connections, 8)
        self.assertAlmostEqual(cfg.c2_beacon.max_cv, 0.20)
        self.assertEqual(cfg.dns_tunneling.min_unique_subdomains, 100)

    def test_c2_beacon_and_sqlite_frames(self):
        conns = [
            {
                "ts": 1700000000 + i * 60,
                "uid": f"Cbeacon{i}",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "198.51.100.23",
                "id.resp_p": 443,
                "orig_bytes": 120,
                "resp_bytes": 240,
            }
            for i in range(10)
        ]
        _write_jsonl(self.case / "zeek" / "conn.log", conns)

        db = self.case / "packets.sqlite"
        with closing(sqlite3.connect(db)) as c:
            c.execute("CREATE TABLE packets (frame_number INTEGER, zeek_uid TEXT)")
            c.execute("INSERT INTO packets VALUES (101, 'Cbeacon0'), (205, 'Cbeacon1')")
            c.commit()

        alerts = run_detectors(self.case)
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a["alert_id"], "A-0001")
        self.assertEqual(a["type"], "c2_beacon")
        self.assertEqual(a["frame_number"], [101, 205])
        self.assertIn("T1071.001", a["attack"])

    def test_dns_tunneling(self):
        dns = [
            {
                "ts": 1700000000 + i,
                "uid": f"Cdns{i}",
                "id.orig_h": "10.0.0.9",
                "id.resp_h": "10.0.0.1",
                "id.resp_p": 53,
                "query": f"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8{i:03d}.tunnel.example",
                "qtype_name": "TXT",
            }
            for i in range(110)
        ]
        _write_jsonl(self.case / "zeek" / "dns.log", dns)

        alerts = run_detectors(self.case)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "dns_tunneling")
        self.assertEqual(alerts[0]["attack"], ["T1071.004"])

    def test_data_exfiltration_and_allowlist(self):
        _write_jsonl(
            self.case / "zeek" / "conn.log",
            [
                {
                    "ts": 1700000000,
                    "uid": "Cexfil1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "198.51.100.77",
                    "id.resp_p": 443,
                    "orig_bytes": 5_000_000,
                    "resp_bytes": 10_000,
                }
            ],
        )
        alerts = run_detectors(self.case)
        self.assertEqual([a["type"] for a in alerts], ["data_exfiltration"])

        cfg = load_config()
        cfg.allowlist.ips = ["198.51.100.77"]
        self.assertEqual(run_detectors(self.case, cfg), [])

    def test_exec_download_and_tls_anomaly_and_write_alerts(self):
        _write_jsonl(
            self.case / "zeek" / "http.log",
            [
                {
                    "ts": 1700000100,
                    "uid": "Chttp1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "203.0.113.50",
                    "id.resp_p": 80,
                    "host": "unduh.example",
                    "uri": "/pembaruan.exe",
                }
            ],
        )
        _write_jsonl(
            self.case / "zeek" / "files.log",
            [
                {
                    "ts": 1700000101,
                    "conn_uids": ["Chttp1"],
                    "mime_type": "application/x-dosexec",
                    "filename": "pembaruan.exe",
                    "sha256": "deadbeef",
                }
            ],
        )
        _write_jsonl(
            self.case / "zeek" / "ssl.log",
            [
                {
                    "ts": 1700000200,
                    "uid": "Css1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "198.51.100.23",
                    "id.resp_p": 443,
                    "validation_status": "self signed certificate",
                }
            ],
        )

        alerts = run_detectors(self.case)
        types = {a["type"] for a in alerts}
        self.assertEqual(types, {"executable_download", "tls_anomaly"})

        out = write_alerts(alerts, self.case / "alerts.json")
        loaded = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(loaded), 2)
        for item in loaded:
            self.assertIn("alert_id", item)
            self.assertIn("zeek_uid", item)
            self.assertIn("frame_number", item)

    def test_http_post_exfiltration(self):
        _write_jsonl(
            self.case / "zeek" / "http.log",
            [
                {
                    "ts": 1700000300,
                    "uid": "Cpost1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "198.51.100.88",
                    "id.resp_p": 8080,
                    "method": "POST",
                    "host": "drop.example",
                    "request_body_len": 800_000,
                }
            ],
        )
        alerts = run_detectors(self.case)
        self.assertEqual([a["type"] for a in alerts], ["data_exfiltration"])
        self.assertIn("HTTP POST", alerts[0]["reasons"][0])

    def test_tls_sni_mismatch_and_ja4_watchlist_and_dot_frame_col(self):
        _write_jsonl(
            self.case / "zeek" / "ssl.log",
            [
                {
                    "ts": 1700000400,
                    "uid": "Cja4",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "198.51.100.99",
                    "id.resp_p": 443,
                    "server_name": "cdn.example",
                    "validation_status": "hostname mismatch",
                    "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
                }
            ],
        )
        db = self.case / "packets.sqlite"
        with closing(sqlite3.connect(db)) as c:
            c.execute('CREATE TABLE packets ("frame.number" INTEGER, zeek_uid TEXT)')
            c.execute("INSERT INTO packets VALUES (777, 'Cja4')")
            c.commit()

        watchlist = {"t13d1516h2_8daaf6152771_02713d6af862": "Cobalt Strike"}
        alerts = run_detectors(self.case, ja4_watchlist=watchlist)
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a["type"], "tls_anomaly")
        self.assertEqual(a["severity"], "high")
        self.assertEqual(a["frame_number"], [777])
        self.assertTrue(any("tidak cocok dengan SNI" in r for r in a["reasons"]))
        self.assertTrue(any("Cobalt Strike" in r for r in a["reasons"]))


if __name__ == "__main__":
    unittest.main()
