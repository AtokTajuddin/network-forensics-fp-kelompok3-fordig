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

    def test_unregistered_forged_agent_claims_are_blocked(self):
        """Uji penerimaan review-m2-m5-arya.md #1: klaim tidak terdaftar/diubah tidak boleh tampil terverifikasi."""
        (self.case / "agent_findings.json").unlink()
        self.log.close()
        # Drop agent_findings.json palsu pada kasus yang sudah ditutup
        forged = {
            "mode": "local",
            "findings": [
                {"tactic": "Exfiltration", "claim": "KLAIM-PALSU-TERSELIP", "verified": True, "citations": []}
            ],
        }
        (self.case / "agent_findings.json").write_text(json.dumps(forged), encoding="utf-8")
        case = load_case(self.case)
        self.assertEqual(case.agent_findings, [])
        self.assertIsNotNone(case.agent_handoff_error)
        self.assertFalse(case.agent_handoff_verified)
        self.assertNotIn("KLAIM-PALSU-TERSELIP", self.pdf())
        self.assertNotIn("KLAIM-PALSU-TERSELIP", self.html())

    def test_pdf_and_html_dynamic_agent_mode_and_fallback_attribution(self):
        """Uji penerimaan review-m2-m5-arya.md #3: atribusi mode aktual & fallback di PDF/HTML."""
        from scripts.demo_agent import make_case
        from nfp.agent import run_triage

        cdir = make_case(self.root / "case_mode")
        log = CustodyLog(cdir)
        log.register_evidence(self.pcap, detail="pcap")
        log.register_artifact(cdir, module="fixture")
        # Fallback: requested_mode=api -> mode=off
        run_triage(cdir, cdir, ai_mode="api", custody=log)

        loaded = load_case(cdir)
        self.assertTrue(loaded.agent_handoff_verified)
        self.assertEqual(loaded.agent_mode, "off")
        self.assertEqual(loaded.agent_requested_mode, "api")

        out_mode = self.root / "out_mode"
        out_mode.mkdir()
        with mock.patch("reportlab.rl_config.pageCompression", 0):
            pdf_raw = write_pdf(loaded, out_mode).read_bytes().decode("latin-1")
        pdf_text = pdf_raw.replace("\\(", "(").replace("\\)", ")")
        self.assertIn("Triase berbasis aturan luring (mode=off)", pdf_text)
        self.assertIn("Fallback otomatis dari mode=api ke mode=off", pdf_text)
        self.assertNotIn("Disusun model bahasa", pdf_text)

        html_text = write_timeline(loaded, out_mode).read_text(encoding="utf-8")
        self.assertIn("Sintesis kill-chain terverifikasi (Lapisan 5b)", html_text)
        self.assertIn("Triase berbasis aturan luring (mode=off)", html_text)
        self.assertIn("default-src 'none'", html_text)
        self.assertNotIn(" src=", html_text)

    def test_broken_custody_chain_rejects_minimal_fixture_agent_findings(self):
        """Regression Major #9: custody.jsonl yang rantainya rusak wajib menolak agent_findings pada fixture minimal."""
        log_path = self.case / "custody.jsonl"
        lines = log_path.read_bytes().splitlines()
        # Rusak baris pertama (evidence_registered) sementara baris agent_findings.json di bawah tetap ada
        entry0 = json.loads(lines[0])
        entry0["detail"] = "dipalsukan"
        lines[0] = json.dumps(entry0, sort_keys=True, separators=(",", ":")).encode("utf-8")
        log_path.write_bytes(b"\n".join(lines) + b"\n")

        loaded = load_case(self.case)
        self.assertEqual(loaded.agent_findings, [])
        self.assertFalse(loaded.agent_handoff_verified)
        self.assertIsNotNone(loaded.agent_handoff_error)
        self.assertIn("custody.jsonl rusak", loaded.agent_handoff_error)
        self.assertNotIn("DESKTOP-CONTOH menghubungi 198.51.100.23", self.pdf())
        self.assertNotIn("DESKTOP-CONTOH menghubungi 198.51.100.23", self.html())

    def test_corporate_pdf_cover_kpi_quarantine_audit_and_zero_alert_rendering(self):
        from scripts.demo_agent import make_case
        from nfp.agent import run_triage

        cdir = make_case(self.root / "case_corp")
        log = CustodyLog(cdir)
        log.register_evidence(self.pcap, detail="pcap")
        log.register_artifact(cdir, module="fixture")
        run_triage(cdir, cdir, ai_mode="off", custody=log)

        out_dir = self.root / "out_corp"
        with mock.patch("reportlab.rl_config.pageCompression", 0):
            pdf_raw = write_pdf(load_case(cdir), out_dir).read_bytes().decode("latin-1")
        pdf_text = pdf_raw.replace("\\(", "(").replace("\\)", ")")
        self.assertTrue(pdf_raw.startswith("%PDF"))
        self.assertIn("TLP:AMBER", pdf_text)
        self.assertIn("Integritas bukti: LULUS", pdf_text)
        self.assertIn("Semua waktu dalam UTC kecuali diberi label WIB", pdf_text)
        self.assertIn("Halaman 1 dari", pdf_text)
        # Tabel audit klaim dikarantina menampilkan fakta penolakan A-04 tanpa membocorkan teks tak terverifikasi
        self.assertIn("Audit Klaim Dikarantina", pdf_text)
        self.assertIn("DITOLAK", pdf_text)
        self.assertIn("packets.sqlite", pdf_text)

        # Uji kasus 0 alert tetap merender PDF korporat valid
        (self.case / "alerts.json").write_text("[]", encoding="utf-8")
        (self.case / "agent_findings.json").unlink()
        with mock.patch("reportlab.rl_config.pageCompression", 0):
            zero_raw = write_pdf(load_case(self.case), self.root / "out_zero").read_bytes().decode("latin-1")
        self.assertTrue(zero_raw.startswith("%PDF"))
        self.assertIn("NIHIL", zero_raw)
        self.assertNotIn("Lapisan 5b", zero_raw)

    def test_v3_google_sans_11_sections_mitre_matrix_and_defanged_iocs(self):
        from scripts.demo_agent import make_case
        from nfp.agent import run_triage
        from nfp.report import pdf as pdf_mod

        self.assertEqual(pdf_mod.FONT_REG, "GoogleSans-Regular")
        self.assertEqual(pdf_mod.FONT_BOLD, "GoogleSans-Bold")
        self.assertEqual(pdf_mod.FONT_MONO, "GoogleSansCode-Regular")

        cdir = make_case(self.root / "case_v3")
        log = CustodyLog(cdir)
        log.register_evidence(self.pcap, detail="pcap")
        log.register_artifact(cdir, module="fixture")
        run_triage(cdir, cdir, ai_mode="off", custody=log)

        loaded = load_case(cdir)
        self.assertTrue(loaded.traffic_stats.get("has_zeek"))
        self.assertTrue(any("[.]" in i["value"] for i in loaded.defanged_iocs))

        out_dir = self.root / "out_v3"
        with mock.patch("reportlab.rl_config.pageCompression", 0):
            pdf_path = write_pdf(loaded, out_dir)
            pdf_raw = pdf_path.read_bytes().decode("latin-1")
        pdf_text = pdf_raw.replace("\\(", "(").replace("\\)", ")")

        # Google Sans ter-embed
        self.assertIn("GoogleSans", pdf_raw)
        self.assertIn("GoogleSansCode", pdf_raw)

        # Seluruh 11 bagian utama + MITRE ATT&CK matrix + defanged IOC + Detection Engineering + tshark
        import re

        # Gabungkan fragmen literal PDF `(ATT) Tj (&) Tj (CK) Tj` dan baris ter-wrap `T*`
        pdf_flat = re.sub(r"\)\s*Tj\s*\(", "", pdf_text)
        pdf_flat = re.sub(r"\)\s*Tj\s+T\*\s*\(", " ", pdf_flat)
        pdf_flat = re.sub(r"\s+", " ", pdf_flat)
        for marker in (
            "Kontrol Dokumen",
            "Ringkasan Eksekutif & Matriks Tingkat Risiko",
            "Matriks Penilaian Tingkat Risiko",
            "Ruang Lingkup, Metodologi & Integritas Bukti",
            "Siklus Serangan, Linimasa Insiden & Matriks MITRE ATT&CK",
            "Matriks Taktik & Teknik MITRE ATT&CK",
            "Profil Lalu Lintas Jaringan & Distribusi Protokol",
            "Inventaris Host Terdampak & Artefak HTTP Terkarantina",
            "Rincian Temuan Teknis, Packet Proof & Filter Reproduksi",
            "Verifikasi tshark",
            "Audit Triase AI & Transparansi Klaim Dikarantina (Lapisan 5b)",
            "Rekomendasi Kontainmen, Remediasi & Detection Engineering",
            "Lampiran A: Indicators of Compromise (IOC) Ter-defang",
            "Lampiran B: Rantai Penguasaan Bukti (Chain of Custody RFC 3227)",
            "Korelasi: sequence dengan A-01",
            "T1105",
            "[.]",
        ):
            self.assertIn(marker, pdf_flat, f"Missing expected V3 PDF marker: {marker}")


if __name__ == "__main__":
    unittest.main()
