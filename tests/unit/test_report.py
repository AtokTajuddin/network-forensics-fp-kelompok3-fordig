"""Uji Modul 5: pembacaan kontrak data, posisi linimasa, timeline.html, dan report.pdf."""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nfp.cli import main
from nfp.protect import CustodyLog, verify_case
from nfp.report import ReportError, load_case, write_pdf, write_timeline
from nfp.report.data import host_ip, wireshark_filter
from nfp.report.pdf import safe
from nfp.report.timeline import build_chart

FIXTURE = Path(__file__).parents[1] / "fixtures" / "kasus_contoh"


class ReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.pcap = self.root / "contoh-sintetis.pcap"
        self.pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + bytes(5000))
        self.case = self.root / "kasus"
        shutil.copytree(FIXTURE, self.case)
        self.log = CustodyLog(self.case)
        self.sha = self.log.register_evidence(self.pcap, detail="pcap")
        self.log.register_artifact(self.case, module="fixture")

    def set_alert(self, **changes):
        alerts = json.loads((self.case / "alerts.json").read_text(encoding="utf-8"))
        alerts[0].update(changes)
        (self.case / "alerts.json").write_text(json.dumps(alerts), encoding="utf-8")

    def html(self):
        return write_timeline(load_case(self.case), self.root).read_text(encoding="utf-8")

    def pdf(self):
        """Isi report.pdf tanpa kompresi, supaya teksnya bisa dicari."""
        with mock.patch("reportlab.rl_config.pageCompression", 0):
            return write_pdf(load_case(self.case), self.root).read_bytes().decode("latin-1")

    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            return main(["report", "--case", str(self.case), *args]), err.getvalue()

    def test_html_contains_evidence_and_is_chronological(self):
        html = self.html()
        self.assertIn("Integritas bukti: LULUS", html)
        self.assertIn(self.sha, html)
        self.assertIn("2026-11-04 03:14:07 UTC", html)
        self.assertIn("2026-11-04 10:14:07 WIB", html)
        self.assertIn("frame.number in {118, 121..125}", html)
        ids = [a["alert_id"] for a in load_case(self.case).alerts]
        self.assertEqual(ids, ["A-0001", "A-0002", "A-0003", "A-0004", "A-0005"])

    def test_html_is_offline(self):
        html = self.html()
        self.assertIn("default-src 'none'", html)
        self.assertNotIn(" src=", html)
        self.assertNotIn("<link", html)
        self.assertNotIn("@import", html)

    def test_attacker_text_is_escaped(self):
        evil = "</script><img src=x onerror=alert(1)>\"'"
        self.set_alert(reasons=[evil], type=evil, src=evil, zeek_uid=evil, alert_id=evil)
        html = self.html()
        self.assertNotIn("<img", html)
        self.assertEqual(html.count("</script>"), 1)

    def test_tampered_evidence_shows_gagal(self):
        self.pcap.write_bytes(b"diganti")
        html = self.html()
        self.assertIn("Integritas bukti: GAGAL", html)
        self.assertIn("bukti berubah", html)

    def test_contract_errors_name_the_problem(self):
        for changes, text in (
            ({"severity": "parah"}, "severity 'parah'"),
            ({"start_utc": "2026-11-04T03:20:05"}, "tidak punya zona"),
            ({"start_utc": "kemarin"}, "bukan ISO 8601"),
            ({"end_utc": "2020-01-01T00:00:00Z"}, "lebih awal"),
            ({"frame_number": ["12"]}, "bilangan bulat"),
        ):
            with self.subTest(text):
                shutil.copy(FIXTURE / "alerts.json", self.case)
                self.set_alert(**changes)
                with self.assertRaisesRegex(ReportError, f"alert ke-1: .*{text}"):
                    load_case(self.case)
        (self.case / "alerts.json").write_text('[{"alert_id": "x"}]')
        with self.assertRaisesRegex(ReportError, "field tidak ada: type"):
            load_case(self.case)
        (self.case / "alerts.json").unlink()
        with self.assertRaisesRegex(ReportError, "alerts.json tidak ditemukan"):
            load_case(self.case)

    def test_offsets_are_converted_to_utc(self):
        self.set_alert(start_utc="2026-11-04T10:00:00+07:00")
        self.assertIn("2026-11-04 03:00:00 UTC", self.html())

    def test_no_alerts(self):
        (self.case / "alerts.json").write_text("[]")
        self.assertIn("Tidak ada alert", self.html())

    def test_affected_hosts_first(self):
        hosts = load_case(self.case).hosts
        self.assertEqual((hosts[0]["ip"], hosts[0]["alerts"], hosts[0]["affected"]), ("10.11.4.101", 4, True))

    def test_chart_positions(self):
        alerts = load_case(self.case).alerts
        chart = build_chart(alerts)
        for lane in chart["lanes"]:
            for m in lane["marks"]:
                self.assertTrue(0 <= m["left"] and m["left"] + m["width"] <= 100)
        self.assertTrue(2 <= len(chart["ticks"]) <= 8)
        # Alert bersamaan dengan jenis sama ditaruh di baris berbeda.
        same = build_chart([alerts[2], dict(alerts[2])])["lanes"][0]
        self.assertEqual([m["row"] for m in same["marks"]], [0, 1])
        # Satu alert sesaat tidak membagi dengan nol.
        self.assertTrue(build_chart([alerts[1]])["ticks"])

    def test_wireshark_filter_and_host_ip(self):
        self.assertEqual(wireshark_filter([105, 12, 48]), "frame.number in {12, 48, 105}")
        self.assertEqual(wireshark_filter([1, 2, 2, 5, 6, 7]), "frame.number in {1, 2, 5..7}")
        self.assertEqual(wireshark_filter([]), "")
        for value, ip in (("10.0.0.1", "10.0.0.1"), ("10.0.0.1:53", "10.0.0.1"),
                          ("[2001:db8::1]:443", "2001:db8::1"), ("2001:db8::1", "2001:db8::1")):
            self.assertEqual(host_ip(value), ip)

    def test_pdf_contents(self):
        pdf = self.pdf()
        self.assertTrue(pdf.startswith("%PDF"))
        for text in ("Integritas bukti: LULUS", self.sha, "2026-11-04 03:14:07", "121..125", "DESKTOP-CONTOH"):
            self.assertIn(text, pdf)

    def test_pdf_hides_unverified_agent_claims(self):
        pdf = self.pdf()
        self.assertIn("Command and Control", pdf)
        self.assertNotIn("KLAIM-DITOLAK", pdf)
        (self.case / "agent_findings.json").unlink()
        self.assertNotIn("Lapisan 5b", self.pdf())

    def test_pdf_tampered_and_empty(self):
        self.pcap.write_bytes(b"diganti")
        (self.case / "alerts.json").write_text("[]")
        (self.case / "hosts.json").write_text("[]")
        self.assertIn("Integritas bukti: GAGAL", self.pdf())

    def test_pdf_survives_hostile_and_huge_input(self):
        secret = self.root / "rahasia.png"
        evil = f'<img src="{secret.as_posix()}"/><b>&\x00\n\u0430pple' + "x" * 50_000
        self.set_alert(reasons=[evil] * 500, src=evil, dst=evil, type=evil, alert_id=evil, attack=[evil] * 50,
                       zeek_uid=[evil] * 3000, frame_number=list(range(1, 60_000, 2)), score=evil)
        hosts = [{"ip": "10.11.4.101", "hostname": evil, "mac": evil, "role": evil, "user_agents": [evil] * 500}]
        (self.case / "hosts.json").write_text(json.dumps(hosts))
        self.assertIn("30000 paket, dari nomor 1 sampai 59999", self.pdf())

    def test_safe_text(self):
        self.assertEqual(safe("<b>&"), "&lt;b&gt;&amp;")
        self.assertEqual(safe("\u0430pple.com"), "\\u0430pple.com")  # huruf a Kiril, bukan Latin
        self.assertEqual(safe("a\x00\nb"), "a\\x00\\nb")
        self.assertEqual((safe(None), safe(""), safe(0)), ("-", "-", "0"))
        self.assertIn("total 500 karakter", safe("x" * 500, 10))

    def test_cli_registers_report_then_case_verifies(self):
        self.assertEqual(self.run_cli()[0], 0)
        self.assertTrue((self.case / "report.pdf").is_file())
        CustodyLog(self.case).close()
        r = verify_case(self.case)
        self.assertEqual((r.status, r.warnings), ("LULUS", []))

    def test_cli_never_breaks_a_closed_case(self):
        self.log.close()
        code, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("--out", err)
        self.assertEqual(self.run_cli("--out", str(self.root / "luar"))[0], 0)
        self.assertTrue((self.root / "luar" / "timeline.html").is_file())
        self.assertEqual(verify_case(self.case).status, "LULUS")


if __name__ == "__main__":
    unittest.main()
