"""Uji unit ekstraksi aman malware (magic byte sniffing & karantina XOR-0x5A fallback)."""
import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nfp.detect import run_detectors
from nfp.extract.py_pcap import _sniff_magic_mime, _write_quarantine_file, extract_python


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _eth_ipv4_tcp(src_ip: str, dst_ip: str, sp: int, dp: int, payload: bytes, *, flags: int = 0x18, seq: int = 1, ack: int = 1) -> bytes:
    eth = b"\x11\x22\x33\x44\x55\x66\xaa\xbb\xcc\xdd\xee\x01\x08\x00"
    sb = bytes(int(x) for x in src_ip.split("."))
    db = bytes(int(x) for x in dst_ip.split("."))
    tcp_hdr = struct.pack("!HHIIHHHH", sp, dp, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_hdr) + len(payload), 1, 0, 64, 6, 0, sb, db)
    ip_hdr = ip_wo[:10] + struct.pack("!H", _checksum(ip_wo)) + ip_wo[12:]
    return eth + ip_hdr + tcp_hdr + payload


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    with path.open("wb") as fh:
        fh.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
        for ts, raw in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
            fh.write(raw)
    return path


class MalwareSafeExtractTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_sniff_magic_mime_detects_pe_elf_pdf_zip(self):
        self.assertEqual(_sniff_magic_mime(b"MZ" + b"\x90" * 100), "application/x-dosexec")
        self.assertEqual(_sniff_magic_mime(b"MZ" + b"\x00" * 10), "")  # terlalu pendek (<64 B)
        self.assertEqual(_sniff_magic_mime(b"\x7fELF\x02\x01\x01\x00"), "application/x-executable")
        self.assertEqual(_sniff_magic_mime(b"%PDF-1.7\n"), "application/pdf")
        self.assertEqual(_sniff_magic_mime(b"PK\x03\x04rest"), "application/zip")
        self.assertEqual(_sniff_magic_mime(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64), "")

    def test_masqueraded_pe_as_png_sniffs_dosexec_and_falls_back_to_xor_quarantine_on_av_block(self):
        pe_payload = b"MZ\x90\x00" + (b"\x41\x42\x43\x44" * 30)
        expected_sha = hashlib.sha256(pe_payload).hexdigest()

        req = (
            b"GET /assets/logo.png HTTP/1.1\r\n"
            b"Host: cdn.malicious.example\r\n"
            b"User-Agent: Mozilla/5.0 Chrome/120.0\r\n\r\n"
        )
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: image/png\r\n"
            + f"Content-Length: {len(pe_payload)}\r\n\r\n".encode()
            + pe_payload
        )
        t0 = 1700005000.0
        pcap = _write_pcap(
            self.root / "exe_as_png.pcap",
            [
                (t0, _eth_ipv4_tcp("10.10.0.5", "198.51.100.80", 51000, 80, b"", flags=0x02, seq=10, ack=0)),
                (t0 + 0.01, _eth_ipv4_tcp("198.51.100.80", "10.10.0.5", 80, 51000, b"", flags=0x12, seq=20, ack=11)),
                (t0 + 0.02, _eth_ipv4_tcp("10.10.0.5", "198.51.100.80", 51000, 80, req, flags=0x18, seq=11, ack=21)),
                (t0 + 0.05, _eth_ipv4_tcp("198.51.100.80", "10.10.0.5", 80, 51000, resp, flags=0x18, seq=21, ack=11 + len(req))),
            ],
        )

        # Simulasikan blokir OS/AV (Windows Defender Errno 22) hanya saat menulis byte mentah MZ
        orig_write_bytes = Path.write_bytes

        def fake_write_bytes(path_self: Path, data: bytes):
            if path_self.name.endswith(".bin.quarantine") and data.startswith(b"MZ"):
                raise OSError(22, "Invalid argument (blocked by AV)")
            return orig_write_bytes(path_self, data)

        case_dir = self.root / "case_exe_png"
        with mock.patch.object(Path, "write_bytes", fake_write_bytes):
            extract_python(pcap, case_dir)

        # 1. Verifikasi http_objects/index.json menjaga SHA-256 & ukuran mentah + menandai xor-0x5a + sniff MIME
        objs = json.loads((case_dir / "http_objects" / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(len(objs), 1)
        obj = objs[0]
        self.assertEqual(obj["sha256"], expected_sha)
        self.assertEqual(obj["size_bytes"], len(pe_payload))
        self.assertEqual(obj["mime_type"], "application/x-dosexec")
        self.assertEqual(obj["http_mime_type"], "image/png")
        self.assertEqual(obj["quarantine_encoding"], "xor-0x5a")

        # 2. Verifikasi berkas karantina di disk berformat NFPQ + XOR 0x5A (reversible, aman dari eksekusi/AV)
        qbytes = (case_dir / "http_objects" / obj["quarantine_file"]).read_bytes()
        self.assertTrue(qbytes.startswith(b"NFPQ"))
        recovered = bytes(b ^ 0x5A for b in qbytes[4:])
        self.assertEqual(recovered, pe_payload)

        # 3. Verifikasi files.log merekam application/x-dosexec & Modul 4 langsung mendeteksi executable_download!
        files_rows = [json.loads(ln) for ln in (case_dir / "zeek" / "files.log").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(files_rows[0]["mime_type"], "application/x-dosexec")
        self.assertEqual(files_rows[0]["http_mime_type"], "image/png")

        alerts = run_detectors(case_dir)
        self.assertTrue(any(a["type"] == "executable_download" for a in alerts), alerts)

    def test_write_quarantine_file_raw_when_allowed_and_fallback_on_oserror(self):
        target = self.root / "safe.bin.quarantine"
        enc = _write_quarantine_file(target, b"hello-safe-bytes")
        self.assertEqual(enc, "raw")
        self.assertEqual(target.read_bytes(), b"hello-safe-bytes")

        # Simulasikan OS/AV memblokir penulisan skrip non-MZ -> wajib fallback ke NFPQ XOR-0x5A
        blocked_target = self.root / "script.bin.quarantine"
        script_body = b"powershell -enc AAAABBBB"
        orig_write = Path.write_bytes

        def block_raw(path_self: Path, data: bytes):
            if path_self == blocked_target and not data.startswith(b"NFPQ"):
                raise OSError(22, "Blocked by AV")
            return orig_write(path_self, data)

        with mock.patch.object(Path, "write_bytes", block_raw):
            enc2 = _write_quarantine_file(blocked_target, script_body)
        self.assertEqual(enc2, "xor-0x5a")
        raw_q = blocked_target.read_bytes()
        self.assertTrue(raw_q.startswith(b"NFPQ"))
        self.assertEqual(bytes(b ^ 0x5A for b in raw_q[4:]), script_body)


if __name__ == "__main__":
    unittest.main()
