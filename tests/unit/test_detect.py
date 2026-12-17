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

    def test_ja4_watchlist_excludes_chrome_ja4(self):
        wl_path = Path(__file__).resolve().parents[2] / "rules" / "ja4_watchlist.json"
        entries = json.loads(wl_path.read_text(encoding="utf-8"))
        ja4s = {e["ja4"] for e in entries}
        self.assertNotIn("t13d1516h2_8daaf6152771_02713d6af862", ja4s)
        self.assertTrue(ja4s)

    def test_config_filters_unknown_keys_and_validates_ranges(self):
        cfg_file = self.case / "detectors.json"
        cfg_file.write_text(
            json.dumps({"_comment": "metadata", "c2_beacon": {"_comment": "ok", "min_connections": 6}}),
            encoding="utf-8",
        )
        cfg = load_config(cfg_file)
        self.assertEqual(cfg.c2_beacon.min_connections, 6)

        cfg_file.write_text(json.dumps({"c2_beacon": {"min_connections": 1}}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_config(cfg_file)

    def test_c2_beacon_hardening_burst_private_ports_allowlist_and_duration(self):
        # Burst timestamp identik (CV=0.0 palsu) tidak boleh memicu beacon
        burst = [
            {
                "ts": 1700000000.123456,
                "duration": 0.5,
                "uid": f"Cburst{i}",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "198.51.100.23",
                "id.resp_p": 443,
                "orig_bytes": 100,
                "resp_bytes": 100,
            }
            for i in range(10)
        ]
        # Tujuan RFC1918 & port infra (123 NTP) harus dikecualikan secara default
        private_ntp = [
            {
                "ts": 1700000000 + i * 30,
                "duration": 1.25,
                "uid": f"Cntp{i}",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "10.0.0.1",
                "id.resp_p": 123,
                "orig_bytes": 48,
                "resp_bytes": 48,
            }
            for i in range(10)
        ]
        # Beacon IPv6 nyata dengan durasi & mikrodetik
        v6_beacon = [
            {
                "ts": 1700000000.25 + i * 60,
                "duration": 2.5,
                "uid": f"Cv6{i}",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "2001:db8::99",
                "id.resp_p": 8443,
                "orig_bytes": 128,
                "resp_bytes": 256,
            }
            for i in range(9)
        ]
        _write_jsonl(self.case / "zeek" / "conn.log", burst + private_ntp + v6_beacon)
        alerts = run_detectors(self.case)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["dst"], "[2001:db8::99]:8443")
        # end_utc harus memperhitungkan ts + duration (540 + 2.5 = 542.75)
        self.assertTrue(alerts[0]["start_utc"].endswith(".250000Z"))
        self.assertTrue(alerts[0]["end_utc"].endswith(".750000Z"))

        # Allowlist domain via IP->domain map dari ssl.log menekan beacon
        _write_jsonl(
            self.case / "zeek" / "ssl.log",
            [{"ts": 1700000000.25, "uid": "Cv60", "id.orig_h": "10.0.0.5", "id.resp_h": "2001:db8::99", "id.resp_p": 8443, "server_name": "safe.example"}],
        )
        cfg = load_config()
        cfg.allowlist.domains = ["safe.example"]
        self.assertEqual(run_detectors(self.case, cfg), [])

    def test_dns_tunneling_hardening_min_queries_arpa_multi_suffix_and_allowlist(self):
        # Hanya 3 kueri (< min_queries=10) + kueri .in-addr.arpa dan .local -> tidak boleh alert
        noise = [
            {"ts": 1700000000 + i, "uid": f"Clow{i}", "id.orig_h": "10.0.0.9", "id.resp_h": "10.0.0.1", "id.resp_p": 53,
             "query": f"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8{i}.short.example.", "qtype_name": "TXT"}
            for i in range(3)
        ] + [
            {"ts": 1700000100 + i, "uid": f"Carpa{i}", "id.orig_h": "10.0.0.9", "id.resp_h": "10.0.0.1", "id.resp_p": 53,
             "query": f"x{i:03d}a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2.1.0.0.10.in-addr.arpa.", "qtype_name": "TXT"}
            for i in range(20)
        ]
        # Tunnel di bawah multi-part suffix co.id (15 kueri panjang & TXT)
        tunnel = [
            {"ts": 1700000200 + i, "uid": f"Ccid{i}", "id.orig_h": "10.0.0.9", "id.resp_h": "10.0.0.1", "id.resp_p": 53,
             "query": f"k9x8v7b6n5m4q3w2e1r0t9y8u7i6o5p4a3s2{i:02d}.exfil.co.id.", "qtype_name": "TXT"}
            for i in range(15)
        ]
        _write_jsonl(self.case / "zeek" / "dns.log", noise + tunnel)
        alerts = run_detectors(self.case)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "dns_tunneling")

        cfg = load_config()
        cfg.allowlist.domains = ["exfil.co.id"]
        self.assertEqual(run_detectors(self.case, cfg), [])

    def test_exfiltration_post_only_does_not_pull_get_uids_and_internal_filtered(self):
        _write_jsonl(
            self.case / "zeek" / "conn.log",
            [
                {"ts": 1700000000, "uid": "Cget1", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.88", "id.resp_p": 8080, "orig_bytes": 200, "resp_bytes": 5000},
                {"ts": 1700000010, "uid": "Cpost1", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.88", "id.resp_p": 8080, "orig_bytes": 700_000, "resp_bytes": 1000},
                # Transfer besar internal (RFC1918) tidak boleh trigger saat only_external=True
                {"ts": 1700000020, "uid": "Clan1", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.20", "id.resp_p": 445, "orig_bytes": 5_000_000, "resp_bytes": 1000},
            ],
        )
        _write_jsonl(
            self.case / "zeek" / "http.log",
            [
                {"ts": 1700000010, "uid": "Cpost1", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.88", "id.resp_p": 8080, "method": "POST", "host": "drop.example", "request_body_len": 700_000},
            ],
        )
        alerts = run_detectors(self.case)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["zeek_uid"], ["Cpost1"])
        self.assertTrue(any("tujuan jarang" in r for r in alerts[0]["reasons"]))

    def test_decrypted_http_objects_openssl3_tls_grouping_and_5tuple_sqlite_fallback(self):
        _write_jsonl(
            self.case / "zeek" / "conn.log",
            [
                {"ts": 1700000500.0, "duration": 2.0, "uid": "Chttps1", "id.orig_h": "10.0.0.5", "id.orig_p": 55000, "id.resp_h": "198.51.100.44", "id.resp_p": 443, "proto": "tcp"},
                {"ts": 1700000510.0, "duration": 1.0, "uid": "Ctls1", "id.orig_h": "10.0.0.5", "id.orig_p": 55001, "id.resp_h": "198.51.100.44", "id.resp_p": 443, "proto": "tcp"},
                {"ts": 1700000520.0, "duration": 1.0, "uid": "Ctls2", "id.orig_h": "10.0.0.5", "id.orig_p": 55002, "id.resp_h": "198.51.100.44", "id.resp_p": 443, "proto": "tcp"},
            ],
        )
        # Objek unduhan HTTPS terdekripsi di http_objects/index.json
        (self.case / "http_objects").mkdir()
        (self.case / "http_objects" / "index.json").write_text(
            json.dumps([{"zeek_uid": "Chttps1", "filename": "stage2.exe", "mime_type": "application/x-dosexec", "sha256": "a" * 64, "decrypted_tls": True}]),
            encoding="utf-8",
        )
        # OpenSSL 3 "self-signed", CN mismatch, dan pengelompokan alert TLS pada tuple (src, dst, port) sama
        # Plus handshake gagal (established=False) dengan SNI kosong tidak boleh memicu alert
        _write_jsonl(
            self.case / "zeek" / "ssl.log",
            [
                {"ts": 1700000510.0, "uid": "Ctls1", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.44", "id.resp_p": 443, "server_name": "bank.example", "subject": "CN=evil.example", "validation_status": "self-signed certificate"},
                {"ts": 1700000520.0, "uid": "Ctls2", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.44", "id.resp_p": 443, "server_name": "bank.example", "validation_status": "certificate has expired"},
                {"ts": 1700000530.0, "uid": "Cunest", "id.orig_h": "10.0.0.5", "id.resp_h": "198.51.100.55", "id.resp_p": 443, "established": False},
            ],
        )
        # SQLite TANPA kolom zeek_uid -> harus memakai fallback 5-tuple + waktu!
        db = self.case / "packets.sqlite"
        with closing(sqlite3.connect(db)) as c:
            c.execute("CREATE TABLE packets (frame_number INTEGER, ts_utc TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER, proto TEXT)")
            c.execute("INSERT INTO packets VALUES (42, '2023-11-14T22:21:41Z', '198.51.100.44', '10.0.0.5', 443, 55000, 'tcp')")
            c.commit()

        alerts = run_detectors(self.case)
        by_type = {a["type"]: a for a in alerts}
        self.assertEqual(len(alerts), 2)
        self.assertEqual(by_type["executable_download"]["frame_number"], [42])
        self.assertEqual(by_type["executable_download"]["dst"], "198.51.100.44:443")
        # TLS harus digabung menjadi 1 alert untuk (10.0.0.5, 198.51.100.44, 443)
        self.assertEqual(by_type["tls_anomaly"]["zeek_uid"], ["Ctls1", "Ctls2"])
        self.assertTrue(any("self-signed" in r for r in by_type["tls_anomaly"]["reasons"]))
        self.assertTrue(any("expired" in r for r in by_type["tls_anomaly"]["reasons"]))
        self.assertTrue(any("tidak cocok dengan SNI" in r for r in by_type["tls_anomaly"]["reasons"]))

    def test_dns_tunneling_excludes_active_directory_srv_queries(self):
        ad_srv = [
            {
                "ts": 1700001000 + i,
                "uid": f"Csrv{i}",
                "id.orig_h": "10.7.10.47",
                "id.resp_h": "10.7.10.9",
                "id.resp_p": 53,
                "query": f"_ldap._tcp.Default-First-Site-Name-{i:02d}._sites.dc._msdcs.coolweathercoat.com",
                "qtype_name": "SRV",
            }
            for i in range(15)
        ] + [
            {
                "ts": 1700001100 + i,
                "uid": f"Cmsdcs{i}",
                "id.orig_h": "10.7.10.47",
                "id.resp_h": "10.7.10.9",
                "id.resp_p": 53,
                "query": f"k9x8v7b6n5m4q3w2e1r0t9y8u7i6o5p4a3s2{i:02d}._msdcs.coolweathercoat.com",
                "qtype_name": "A",
            }
            for i in range(12)
        ]
        _write_jsonl(self.case / "zeek" / "dns.log", ad_srv)
        self.assertEqual(run_detectors(self.case), [])

    def test_http_c2_patterns_and_windows_update_true_negative(self):
        _write_jsonl(
            self.case / "zeek" / "http.log",
            [
                # Pola 1: Direct-IP C2 POST (CTU-13)
                {
                    "ts": 1700002000.0,
                    "uid": "Cctu1",
                    "id.orig_h": "192.168.1.108",
                    "id.resp_h": "45.9.74.78",
                    "id.resp_p": 80,
                    "method": "POST",
                    "host": "45.9.74.78",
                    "uri": "/c2sock",
                    "user_agent": "TeslaBrowser/5.5",
                },
                # Pola 2: PowerShell UA + recon AV (Unit 42)
                {
                    "ts": 1700002010.0,
                    "uid": "Cu42a",
                    "id.orig_h": "10.7.10.47",
                    "id.resp_h": "195.161.114.3",
                    "id.resp_p": 80,
                    "method": "GET",
                    "host": "623start.site",
                    "uri": "/?status=start&av=Windows%20Defender",
                    "user_agent": "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.3031",
                },
                # Pola 3: Masqueraded .jpg dengan UA kosong + text/html (Unit 42)
                {
                    "ts": 1700002020.0,
                    "uid": "Cu42b",
                    "id.orig_h": "10.7.10.47",
                    "id.resp_h": "92.118.151.9",
                    "id.resp_p": 80,
                    "method": "GET",
                    "host": "guiatelefonos.com",
                    "uri": "/data/czx.jpg",
                    "user_agent": "",
                    "resp_fuids": ["Fjpg1"],
                },
                # True Negative: Windows Update BITS (M57-Patents)
                {
                    "ts": 1700002030.0,
                    "uid": "Cm57",
                    "id.orig_h": "192.168.1.105",
                    "id.resp_h": "208.111.129.62",
                    "id.resp_p": 80,
                    "method": "GET",
                    "host": "download.windowsupdate.com",
                    "uri": "/msdownload/update/software/secu/windows6.0.psf",
                    "user_agent": "Microsoft BITS/7.0",
                },
                # True Negative: Browser normal mengunduh .jpg valid image/jpeg
                {
                    "ts": 1700002040.0,
                    "uid": "Cokimg",
                    "id.orig_h": "10.7.10.47",
                    "id.resp_h": "93.184.216.34",
                    "id.resp_p": 80,
                    "method": "GET",
                    "host": "cdn.example.org",
                    "uri": "/static/banner.jpg",
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
                    "resp_fuids": ["Fokimg"],
                },
            ],
        )
        _write_jsonl(
            self.case / "zeek" / "files.log",
            [
                {"ts": 1700002020.1, "fuid": "Fjpg1", "conn_uids": ["Cu42b"], "mime_type": "text/html", "filename": "czx.jpg"},
                {"ts": 1700002040.1, "fuid": "Fokimg", "conn_uids": ["Cokimg"], "mime_type": "image/jpeg", "filename": "banner.jpg"},
            ],
        )

        alerts = run_detectors(self.case)
        self.assertEqual(len(alerts), 3)
        by_dst = {a["dst"]: a for a in alerts}
        self.assertIn("45.9.74.78:80", by_dst)
        self.assertEqual(by_dst["45.9.74.78:80"]["type"], "http_c2")
        self.assertEqual(by_dst["45.9.74.78:80"]["score"], 82)
        self.assertEqual(by_dst["45.9.74.78:80"]["attack"], ["T1071.001"])

        self.assertIn("195.161.114.3:80", by_dst)
        self.assertEqual(by_dst["195.161.114.3:80"]["score"], 85)
        self.assertEqual(by_dst["195.161.114.3:80"]["attack"], ["T1071.001", "T1059.001"])

        self.assertIn("92.118.151.9:80", by_dst)
        self.assertEqual(by_dst["92.118.151.9:80"]["score"], 78)
        self.assertEqual(by_dst["92.118.151.9:80"]["attack"], ["T1105", "T1036"])

        # Windows Update & normal image download tidak memicu alert
        self.assertNotIn("208.111.129.62:80", by_dst)
        self.assertNotIn("93.184.216.34:80", by_dst)

    def test_http_c2_handles_malformed_port_and_non_list_fuids_uids(self):
        """Regression V3 Major #1: id.resp_p non-int ('-'/'') & resp_fuids/conn_uids bukan list tidak boleh crash."""
        _write_jsonl(
            self.case / "zeek" / "http.log",
            [
                {
                    "ts": 1700003000.0,
                    "uid": "C1",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "45.9.74.78",
                    "id.resp_p": "-",
                    "method": "POST",
                    "host": "45.9.74.78",
                    "uri": "/c2sock",
                    "user_agent": "CustomBot/1.0",
                    "resp_fuids": 999,
                },
                {
                    "ts": 1700003010.0,
                    "uid": "C2",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "92.118.151.9",
                    "id.resp_p": "",
                    "method": "GET",
                    "host": "guiatelefonos.com",
                    "uri": "/data/pic.jpg",
                    "user_agent": "",
                    "resp_fuids": "Fsingle",
                },
                {
                    "ts": 1700003020.0,
                    "uid": "C3",
                    "id.orig_h": "10.0.0.5",
                    "id.resp_h": "195.161.114.3",
                    "id.resp_p": True,
                    "method": "GET",
                    "host": "623start.site",
                    "uri": "/?status=start",
                    "user_agent": "WindowsPowerShell/5.1",
                },
            ],
        )
        _write_jsonl(
            self.case / "zeek" / "files.log",
            [
                {"ts": 1700003000.1, "fuid": "Fbad", "conn_uids": 42, "mime_type": "text/html", "filename": "x.bin"},
                {"ts": 1700003010.1, "fuid": "Fsingle", "conn_uids": "C2", "mime_type": "text/html", "filename": "pic.jpg"},
            ],
        )

        alerts = run_detectors(self.case)
        by_dst = {a["dst"]: a for a in alerts}
        self.assertEqual(len(alerts), 3)
        self.assertIn("45.9.74.78:80", by_dst)
        self.assertIn("92.118.151.9:80", by_dst)
        self.assertIn("195.161.114.3:80", by_dst)
        self.assertTrue(any("text/html" in r for r in by_dst["92.118.151.9:80"]["reasons"]))


if __name__ == "__main__":
    unittest.main()
