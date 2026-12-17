"""Uji Modul 1 (Collect): U-01 (integritas), U-02 (sabotase salinan), U-05 (format & berkas rusak).

Tidak butuh Zeek/tshark. capinfos dipakai bila ada; tanpa capinfos uji tetap jalan.
Bash       : PYTHONPATH=src python -m unittest discover -s tests/unit -p "test_collect.py" -v
PowerShell : $env:PYTHONPATH="src"; python -m unittest discover -s tests/unit -p "test_collect.py" -v
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

import pcapgen

from nfp.cli import main
from nfp.collect import CollectError, collect, inspect_keylog, read_capture
from nfp.collect.capture import CaptureError
from nfp.collect.collect import local_clock
from nfp.protect import verify_case
from nfp.protect.chain import read_chain

NO_CAPINFOS = "capinfos-tidak-ada-untuk-uji"
KEYLOG = ("# komentar\nCLIENT_RANDOM " + "ab" * 32 + " " + "cd" * 48 + "\n"
          "CLIENT_TRAFFIC_SECRET_0 " + "12" * 32 + " " + "34" * 32 + "\n")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class CaptureTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_formats_detected_from_magic_not_extension(self):
        cases = [
            (pcapgen.write_pcap(self.root / "a.pcapng"), "pcap", "little", "mikrodetik"),  # ekstensi menyesatkan
            (pcapgen.write_pcap(self.root / "b.bin", nanosecond=True, big_endian=True), "pcap", "big", "nanodetik"),
            (pcapgen.write_pcapng(self.root / "c.pcap"), "pcapng", "little", "nanodetik"),
        ]
        for path, fmt, order, res in cases:
            with self.subTest(path=path.name):
                info = read_capture(path)
                self.assertEqual((info.format, info.byte_order, info.ts_resolution), (fmt, order, res))
                self.assertEqual(info.packet_count, pcapgen.PACKET_COUNT)
                self.assertEqual(info.first_ns, pcapgen.START * 10**9)
                self.assertEqual(info.last_ns, (pcapgen.START + 4) * 10**9)

    def test_dsb_detected(self):
        info = read_capture(pcapgen.write_pcapng(self.root / "dsb.pcapng", keylog=KEYLOG.encode()))
        self.assertEqual(info.dsb, [{"type": "TLS key log", "size_bytes": len(KEYLOG)}])

    def test_corrupt_files_rejected_with_location(self):
        good = pcapgen.write_pcap(self.root / "ok.pcap").read_bytes()
        good_ng = pcapgen.write_pcapng(self.root / "ok.pcapng").read_bytes()
        bad_tail = bytearray(good_ng)
        bad_tail[-1] ^= 0xFF  # panjang akhir blok terakhir tidak cocok
        cases = {
            "acak": (os.urandom(64), "magic number"),
            "zip": (b"PK\x03\x04" + bytes(60), "ZIP"),
            "kosong": (b"", "berkas kosong"),
            "header_pendek": (good[:10], "header pcap terpotong"),
            "paket_terpotong": (good[:-5], "terpotong"),
            "panjang_mustahil": (good[:24] + b"\0" * 8 + b"\xff\xff\xff\x7f" * 2 + good[40:], "melebihi snaplen"),
            "pcapng_rusak": (bytes(bad_tail), "tidak cocok"),
        }
        for name, (data, message) in cases.items():
            with self.subTest(name):
                path = self.root / f"{name}.pcap"
                path.write_bytes(data)
                with self.assertRaises(CaptureError) as ctx:
                    read_capture(path)
                self.assertIn(message, str(ctx.exception))


class CollectTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "bukti").mkdir()
        self.pcap = pcapgen.write_pcapng(self.root / "bukti" / "kasus uji.pcapng")
        self.keylog = self.root / "bukti" / "sslkeys.log"
        self.keylog.write_text(KEYLOG)
        self.case = self.root / "kasus"

    def test_u01_manifest_hash_and_working_copy(self):
        before = sha256(self.pcap)
        manifest, log = collect(self.pcap, self.case, capinfos=NO_CAPINFOS)
        self.assertEqual(sha256(self.pcap), before)
        self.assertEqual(manifest["sha256"], before)
        for key in ("file_name", "size_bytes", "format", "packet_count", "first_packet_utc", "last_packet_utc",
                    "keylog_status"):
            self.assertIn(key, manifest)
        self.assertEqual(manifest["format"], "pcapng")
        self.assertEqual(manifest["packet_count"], pcapgen.PACKET_COUNT)
        self.assertEqual(manifest["first_packet_utc"], "2026-10-30T03:00:00.000000Z")
        self.assertEqual(manifest["keylog_status"], "tidak ada")
        self.assertEqual(manifest["working_copy"], "work/kasus_uji.pcapng")
        work = self.case / manifest["working_copy"]
        self.assertEqual(sha256(work), before)
        self.assertFalse(work.stat().st_mode & (stat.S_IWUSR | stat.S_IXUSR))
        self.assertIn("capinfos tidak tersedia", " ".join(manifest["warnings"]))
        self.assertEqual(json.loads((self.case / "manifest.json").read_text()), manifest)

        entries, problems, _ = read_chain((self.case / "custody.jsonl").read_bytes())
        self.assertEqual(problems, [])
        self.assertEqual(entries[0]["action"], "evidence_registered")  # hash awal sebelum salinan dibuat
        self.assertEqual(entries[0]["sha256"], before)
        self.assertEqual([e["path"] for e in entries[1:]], ["work/kasus_uji.pcapng", "manifest.json"])
        log.close()
        self.assertEqual(verify_case(self.case).status, "LULUS")

    def test_u02_tampered_working_copy_fails_verify(self):
        manifest, log = collect(self.pcap, self.case, capinfos=NO_CAPINFOS)
        log.close()
        work = self.case / manifest["working_copy"]
        os.chmod(work, 0o644)
        data = bytearray(work.read_bytes())
        data[-1] ^= 1
        work.write_bytes(bytes(data))
        result = verify_case(self.case)
        self.assertEqual(result.status, "GAGAL")
        self.assertIn("artefak berubah: work/kasus_uji.pcapng", "\n".join(result.problems))

    def test_keylog_recorded_without_secrets(self):
        manifest, _ = collect(self.pcap, self.case, keylog=self.keylog, capinfos=NO_CAPINFOS)
        self.assertEqual(manifest["keylog_status"], "eksternal")
        self.assertEqual(manifest["keylog"]["labels"], {"CLIENT_RANDOM": 1, "CLIENT_TRAFFIC_SECRET_0": 1})
        self.assertEqual(manifest["keylog"]["sha256"], sha256(self.keylog))
        text = (self.case / "manifest.json").read_text()
        self.assertNotIn("cd" * 48, text)
        entries, _, _ = read_chain((self.case / "custody.jsonl").read_bytes())
        self.assertEqual([e["detail"] for e in entries if e["action"] == "evidence_registered"], ["pcapng", "keylog"])

    def test_embedded_dsb_status(self):
        pcap = pcapgen.write_pcapng(self.root / "bukti" / "dsb.pcapng", keylog=KEYLOG.encode())
        manifest, _ = collect(pcap, self.case, capinfos=NO_CAPINFOS)
        self.assertEqual(manifest["keylog_status"], "tertanam (DSB)")
        manifest2, _ = collect(pcap, self.root / "kasus2", keylog=self.keylog, capinfos=NO_CAPINFOS)
        self.assertEqual(manifest2["keylog_status"], "eksternal + tertanam (DSB)")

    def test_rejections_do_not_create_case(self):
        bad = self.root / "bukti" / "rusak.pcap"
        bad.write_bytes(b"bukan pcap sama sekali")
        bad_key = self.root / "bukti" / "bukan-keylog.txt"
        bad_key.write_text("halo dunia\n")
        link = self.root / "bukti" / "tautan.pcapng"
        link.symlink_to(self.pcap)
        cases = [
            ((bad, self.case), {}, "bukti ditolak"),
            ((self.root / "bukti" / "tidak-ada.pcap", self.case), {}, "tidak ditemukan"),
            ((self.pcap, self.case), {"keylog": bad_key}, "key log ditolak"),
            ((link, self.case), {}, "symlink"),
            ((self.root / "bukti", self.case), {}, "berkas biasa"),
        ]
        for args, kwargs, message in cases:
            with self.subTest(message):
                with self.assertRaises(CollectError) as ctx:
                    collect(*args, capinfos=NO_CAPINFOS, **kwargs)
                self.assertIn(message, str(ctx.exception))
                self.assertFalse(self.case.exists())

    def test_case_dir_rules(self):
        self.case.mkdir()
        (self.case / "lama.txt").write_text("x")
        with self.assertRaisesRegex(CollectError, "sudah berisi"):
            collect(self.pcap, self.case, capinfos=NO_CAPINFOS)
        inside = self.root / "kasus2" / "bukti.pcapng"
        inside.parent.mkdir()
        shutil.copy(self.pcap, inside)
        with self.assertRaisesRegex(CollectError, "di dalam direktori kasus"):
            collect(inside, self.root / "kasus2", capinfos=NO_CAPINFOS)

    @unittest.skipUnless(shutil.which("capinfos"), "capinfos tidak terpasang")
    def test_capinfos_cross_check(self):
        manifest, _ = collect(self.pcap, self.case)
        self.assertTrue(manifest["capinfos"]["match"], manifest["capinfos"])
        self.assertEqual(manifest["capinfos"]["packet_count"], pcapgen.PACKET_COUNT)
        self.assertEqual(manifest["warnings"], [])

    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["collect", "--pcap", str(self.pcap), "--case", str(self.case), "--capinfos", NO_CAPINFOS])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("Paket        : 22", out.getvalue())
        bad = self.root / "bukti" / "rusak.pcap"
        bad.write_bytes(b"\x1f\x8b" + bytes(30))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["collect", "--pcap", str(bad), "--case", str(self.root / "k2")])
        self.assertEqual(code, 2)
        self.assertIn("gzip", out.getvalue())


class KeylogAndClockTest(unittest.TestCase):
    def test_keylog_inspection(self):
        self.assertEqual(inspect_keylog(KEYLOG.encode())["valid_lines"], 2)
        info = inspect_keylog((KEYLOG + "SAMPAH baris\n").encode())
        self.assertEqual(info["invalid_lines"], 1)

    def test_local_clock_offset(self):
        import datetime as dt
        wib = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone(dt.timedelta(hours=7), "WIB"))
        self.assertEqual(local_clock(wib), {"utc_offset": "+07:00", "timezone": "WIB"})
        neg = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone(dt.timedelta(hours=-3, minutes=-30)))
        self.assertEqual(local_clock(neg)["utc_offset"], "-03:30")


if __name__ == "__main__":
    unittest.main()
