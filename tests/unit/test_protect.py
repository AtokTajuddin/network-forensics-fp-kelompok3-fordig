"""Uji Modul 2, termasuk U-01 (integritas) dan U-02 (sabotase) di matriks uji.

PowerShell : $env:PYTHONPATH="src"; python -m unittest discover -s tests/unit -v
Bash       : PYTHONPATH=src python -m unittest discover -s tests/unit -v
"""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from nfp.cli import main
from nfp.protect import CustodyError, CustodyLog, sha256_file, verify_case
from nfp.protect.chain import canon, entry_hash, read_chain


class ProtectTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.pcap = self.root / "bukti" / "contoh.pcap"
        self.pcap.parent.mkdir()
        self.pcap.write_bytes(bytes(range(256)) * 20)
        self.case = self.root / "kasus"
        self.log_path = self.case / "custody.jsonl"

        log = CustodyLog(self.case)
        self.initial = log.register_evidence(self.pcap, detail="pcap")
        (self.case / "zeek").mkdir()
        (self.case / "zeek" / "conn.log").write_text('{"uid":"C1"}\n')
        (self.case / "zeek" / "dns.log").write_text('{"uid":"C2"}\n')
        (self.case / "alerts.json").write_text("[]")
        log.register_artifact(self.case / "zeek", module="extract", tool="zeek 8.0")
        log.register_artifact(self.case / "alerts.json", module="detect")
        self.head = log.close()

    def lines(self):
        return self.log_path.read_bytes().splitlines()

    def write_lines(self, lines):
        self.log_path.write_bytes(b"\n".join(lines) + b"\n")

    def edit_line(self, i, rehash=False, **changes):
        lines = self.lines()
        e = json.loads(lines[i])
        e.update(changes)
        if rehash:
            e["entry_hash"] = entry_hash(e)
        lines[i] = canon(e)
        self.write_lines(lines)

    def assertFails(self, text, **kw):
        r = verify_case(self.case, **kw)
        self.assertEqual(r.status, "GAGAL")
        self.assertIn(text, "\n".join(r.problems))
        return r

    # U-01
    def test_clean_case_passes_and_evidence_unchanged(self):
        r = verify_case(self.case, expected_head=self.head)
        self.assertEqual((r.status, r.problems, r.warnings), ("LULUS", [], []))
        self.assertEqual((r.entries, r.files_checked), (6, 4))
        self.assertEqual(sha256_file(self.pcap), self.initial)

    # U-02: bukti dan artefak
    def test_one_byte_in_evidence(self):
        data = bytearray(self.pcap.read_bytes())
        data[1000] ^= 1
        self.pcap.write_bytes(data)
        self.assertFails("bukti berubah")

    def test_changed_artifact_is_named(self):
        (self.case / "zeek" / "dns.log").write_text("{}")
        r = self.assertFails("artefak berubah: zeek/dns.log")
        self.assertEqual(len(r.problems), 1)

    def test_missing_files(self):
        self.pcap.unlink()
        (self.case / "alerts.json").unlink()
        self.assertFails("bukti tidak ditemukan")
        self.assertFails("artefak tidak ditemukan: alerts.json")

    def test_evidence_changed_during_run(self):
        case = self.root / "kasus2"
        log = CustodyLog(case)
        log.register_evidence(self.pcap)
        self.pcap.write_bytes(b"diganti")
        log.close()
        self.assertIn("selama pipeline", "\n".join(verify_case(case).problems))

    # U-02: rantai log
    def test_every_edited_line_is_pinpointed(self):
        original = self.log_path.read_bytes()
        for i in range(len(self.lines())):
            with self.subTest(baris=i + 1):
                self.edit_line(i, module="palsu")
                r = verify_case(self.case)
                chain = [p for p in r.problems if p.startswith("custody.jsonl baris")]
                self.assertEqual(len(chain), 1)
                self.assertTrue(chain[0].startswith(f"custody.jsonl baris {i + 1}:"))
                self.log_path.write_bytes(original)

    def test_every_single_byte_flip_in_log_fails(self):
        original = self.log_path.read_bytes()
        for pos in range(len(original)):
            data = bytearray(original)
            data[pos] ^= 1
            self.assertTrue(read_chain(bytes(data))[1], f"byte {pos} lolos")

    def test_edit_with_recomputed_hash_breaks_next_link(self):
        self.edit_line(1, rehash=True, module="palsu")
        self.assertFails("baris 3: rantai putus")

    def test_deleted_and_swapped_lines(self):
        lines = self.lines()
        self.write_lines(lines[:2] + lines[3:])
        self.assertFails("baris 3: rantai putus")
        self.write_lines([lines[1], lines[0]] + lines[2:])
        self.assertFails("baris 1: rantai putus")

    def test_truncated_tail(self):
        self.write_lines(self.lines()[:-1])
        self.assertFails("tidak diakhiri case_closed")

    def test_empty_garbage_and_missing_log(self):
        self.log_path.write_bytes(b"")
        self.assertFails("kosong")
        self.log_path.write_bytes(b'\xff\xfe\n[]\n{"a":1}\n')
        self.assertFails("baris 1")
        self.log_path.unlink()
        self.assertFails("tidak ditemukan")

    def test_rewritten_last_line_needs_external_head(self):
        """Batas rantai hash: baris terakhir yang dihitung ulang hanya ketahuan lewat head."""
        self.edit_line(-1, rehash=True, ts_utc="2020-01-01T00:00:00.000Z")
        self.assertEqual(verify_case(self.case).status, "LULUS")
        self.assertFails("hash akhir log berbeda", expected_head=self.head)

    # Perilaku lain
    def test_unrecorded_file_is_only_a_warning(self):
        (self.case / "titipan.txt").write_text("x")
        r = verify_case(self.case)
        self.assertEqual(r.status, "LULUS")
        self.assertIn("titipan.txt", r.warnings[0])

    def test_case_and_evidence_can_move(self):
        new_case = self.root / "pindah"
        shutil.move(self.case, new_case)
        new_ev = self.root / "usb"
        shutil.move(self.pcap.parent, new_ev)
        self.assertEqual(verify_case(new_case).status, "GAGAL")
        self.assertEqual(verify_case(new_case, evidence_dir=new_ev).status, "LULUS")

    def test_resume_open_log_but_refuse_closed_or_broken(self):
        with self.assertRaises(CustodyError):
            CustodyLog(self.case)
        case = self.root / "kasus3"
        CustodyLog(case).register_evidence(self.pcap)
        CustodyLog(case).close()
        self.assertEqual(verify_case(case).status, "LULUS")
        self.edit_line(0, module="palsu")
        with self.assertRaises(CustodyError):
            CustodyLog(self.case)

    def test_rewritten_artifact_uses_latest_hash(self):
        case = self.root / "kasus4"
        log = CustodyLog(case)
        log.register_evidence(self.pcap)
        for text in ("v1", "v2"):
            (case / "alerts.json").write_text(text)
            log.register_artifact(case / "alerts.json", module="detect")
        self.assertEqual(verify_case(case).status, "GAGAL")  # belum ditutup
        self.assertEqual(verify_case(case, require_closed=False).status, "LULUS")

    def test_artifact_outside_case_is_rejected(self):
        with self.assertRaises(ValueError):
            CustodyLog(self.root / "kasus5").register_artifact(self.pcap, module="extract")

    def test_cli_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["verify", "--case", str(self.case)]), 0)
            self.edit_line(0, module="palsu")
            self.assertEqual(main(["verify", "--case", str(self.case)]), 1)
        self.assertIn("LULUS", out.getvalue())
        self.assertIn("GAGAL", out.getvalue())

    def test_closed_custody_handle_refuses_append(self):
        case = self.root / "kasus_closed_handle"
        log = CustodyLog(case)
        log.register_evidence(self.pcap, detail="pcap")
        log.close()
        with self.assertRaises(CustodyError):
            log.append("note", "protect", detail="setelah tutup")

    def test_require_closed_rejects_missing_evidence_rechecked(self):
        # Dua bukti: satu punya evidence_rechecked, satu tidak -> harus GAGAL saat require_closed=True
        pcap2 = self.root / "bukti" / "keylog.log"
        pcap2.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")
        case = self.root / "kasus_no_recheck"
        log = CustodyLog(case)
        log.register_evidence(self.pcap, detail="pcap")
        log.register_evidence(pcap2, detail="keylog")
        # Hanya recheck bukti pertama, lalu tulis case_closed secara manual
        log.append("evidence_rechecked", "protect", str(self.pcap.resolve()), sha256_file(self.pcap))
        log.append("case_closed", "protect")

        r_closed = verify_case(case, require_closed=True)
        self.assertEqual(r_closed.status, "GAGAL")
        self.assertTrue(any("evidence_rechecked" in p for p in r_closed.problems))
        # Laporan sementara (require_closed=False) tetap dapat diperiksa
        r_open = verify_case(case, require_closed=False)
        self.assertEqual(r_open.status, "LULUS")


if __name__ == "__main__":
    unittest.main()
