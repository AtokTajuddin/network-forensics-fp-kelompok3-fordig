"""Uji unit Modul 1 (Collect) dan Modul 3 (Extract pure-Python fallback & multi-engine)."""
from contextlib import closing
import hashlib
import json
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nfp.collect import (
    CollectError,
    collect_capture,
    detect_capture_format,
    inspect_capture,
    iter_capture_packets,
    validate_keylog,
)
from nfp.extract import detect_extractors, extract_case, extract_python
from nfp.protect import CustodyLog, sha256_file, verify_case


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _eth_ipv4_tcp(src_ip, dst_ip, sp, dp, payload, *, flags=0x18, seq=1, ack=1, smac=b"\xaa\xbb\xcc\xdd\xee\x01"):
    eth = b"\x11\x22\x33\x44\x55\x66" + smac + b"\x08\x00"
    sb = bytes(int(x) for x in src_ip.split("."))
    db = bytes(int(x) for x in dst_ip.split("."))
    tcp_hdr = struct.pack("!HHIIHHHH", sp, dp, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_hdr) + len(payload), 1, 0, 64, 6, 0, sb, db)
    ip_hdr = ip_wo[:10] + struct.pack("!H", _checksum(ip_wo)) + ip_wo[12:]
    return eth + ip_hdr + tcp_hdr + payload


def _eth_ipv4_udp(src_ip, dst_ip, sp, dp, payload, *, smac=b"\xaa\xbb\xcc\xdd\xee\x01"):
    eth = b"\x11\x22\x33\x44\x55\x66" + smac + b"\x08\x00"
    sb = bytes(int(x) for x in src_ip.split("."))
    db = bytes(int(x) for x in dst_ip.split("."))
    udp_hdr = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp_hdr) + len(payload), 1, 0, 64, 17, 0, sb, db)
    ip_hdr = ip_wo[:10] + struct.pack("!H", _checksum(ip_wo)) + ip_wo[12:]
    return eth + ip_hdr + udp_hdr + payload


def _build_tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    ext_sv = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    exts = ext_sni + ext_sv
    body = (
        struct.pack("!H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _build_dns_query(qname: str, txid: int = 0x4242, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    return hdr + labels + struct.pack("!HH", qtype, 1)


def _build_dns_response(qname: str, answer_ip: str, txid: int = 0x4242) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)
    rdata = bytes(int(x) for x in answer_ip.split("."))
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rdata
    return hdr + question + answer


def _write_pcap(path: Path, packets: list[tuple[float, bytes]], *, magic: bytes = b"\xd4\xc3\xb2\xa1") -> Path:
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    scale = 1_000_000_000 if nano else 1_000_000
    with path.open("wb") as fh:
        fh.write(magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, 1))
        for ts, raw in packets:
            sec = int(ts)
            sub = int(round((ts - sec) * scale))
            fh.write(struct.pack(endian + "IIII", sec, sub, len(raw), len(raw)))
            fh.write(raw)
    return path


def _pad4(b: bytes) -> bytes:
    rem = len(b) % 4
    return b + (b"\x00" * (4 - rem) if rem else b"")


def _pcapng_block(btype: int, body: bytes) -> bytes:
    padded = _pad4(body)
    blen = 12 + len(padded)
    return struct.pack("<II", btype, blen) + padded + struct.pack("<I", blen)


def _write_pcapng(path: Path, packets: list[tuple[float, bytes]], *, include_dsb: bool = False) -> Path:
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb_body = struct.pack("<HHI", 1, 0, 65535)
    out = bytearray()
    out.extend(_pcapng_block(0x0A0D0D0A, shb_body))
    out.extend(_pcapng_block(0x00000001, idb_body))
    if include_dsb:
        secret = b"CLIENT_RANDOM " + b"aa" * 32 + b" " + b"bb" * 48 + b"\n"
        dsb_body = struct.pack("<II", 0x544C534B, len(secret)) + secret
        out.extend(_pcapng_block(0x0000000A, dsb_body))
    for ts, raw in packets:
        ticks = int(round(ts * 1_000_000))
        hi, lo = (ticks >> 32) & 0xFFFFFFFF, ticks & 0xFFFFFFFF
        epb_body = struct.pack("<IIIII", 0, hi, lo, len(raw), len(raw)) + _pad4(raw)
        out.extend(_pcapng_block(0x00000006, epb_body))
    path.write_bytes(bytes(out))
    return path


class CollectExtractTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_magic_variants_and_pcapng_dsb_detection(self):
        pkt = _eth_ipv4_udp("10.0.0.5", "10.0.0.1", 51234, 53, _build_dns_query("uji.example"))
        for idx, magic in enumerate(
            (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        ):
            p = _write_pcap(self.root / f"v{idx}.pcap", [(1700000000.123456, pkt)], magic=magic)
            self.assertEqual(detect_capture_format(p), "pcap")
            info = inspect_capture(p)
            self.assertEqual(info["packets"], 1)
            self.assertTrue(info["first_utc"].startswith("2023-11-14T22:13:20.12345"))

        ng = _write_pcapng(self.root / "with_dsb.pcapng", [(1700000005.5, pkt)], include_dsb=True)
        self.assertEqual(detect_capture_format(ng), "pcapng")
        ng_info = inspect_capture(ng)
        self.assertTrue(ng_info["has_dsb"])
        self.assertEqual(ng_info["packets"], 1)

        bad = self.root / "bad.bin"
        bad.write_bytes(b"NOT_A_PCAP_FILE")
        with self.assertRaises(CollectError):
            detect_capture_format(bad)

    def test_keylog_validation(self):
        good = self.root / "sslkeys.log"
        good.write_text("# NSS key log\nCLIENT_RANDOM " + "ab" * 32 + " " + "cd" * 48 + "\n", encoding="utf-8")
        res = validate_keylog(good)
        self.assertEqual(res["entries_checked"], 1)

        bad = self.root / "bad.log"
        bad.write_text("bukan keylog\n", encoding="utf-8")
        with self.assertRaises(CollectError):
            validate_keylog(bad)

    def test_collect_registers_evidence_before_working_copy_and_writes_contract_manifest(self):
        pkt = _eth_ipv4_udp("10.0.0.5", "10.0.0.1", 51234, 53, _build_dns_query("contoh.example"))
        ev_pcap = _write_pcapng(self.root / "bukti.pcapng", [(1700000010.25, pkt)], include_dsb=True)
        orig_sha = sha256_file(ev_pcap)

        case_dir = self.root / "case01"
        log = CustodyLog(case_dir)
        res = collect_capture(ev_pcap, case_dir, custody=log)

        self.assertEqual(sha256_file(ev_pcap), orig_sha)
        self.assertTrue(res["working_pcap"].is_file())
        self.assertEqual(sha256_file(res["working_pcap"]), orig_sha)

        manifest = json.loads((case_dir / "manifest.json").read_text(encoding="utf-8"))
        for key in (
            "file", "size_bytes", "format", "packets", "first_utc", "last_utc",
            "clock_offset_sec", "has_keylog", "keylog_source", "extractor_engine", "evidence_sha256",
        ):
            self.assertIn(key, manifest)
        self.assertEqual(manifest["format"], "pcapng")
        self.assertTrue(manifest["has_keylog"])
        self.assertEqual(manifest["keylog_source"], "pcapng_dsb")
        self.assertEqual(manifest["evidence_sha256"], orig_sha)

        # Pastikan evidence_registered tercatat sebelum working/evidence.pcapng
        entries = [json.loads(line) for line in (case_dir / "custody.jsonl").read_bytes().splitlines()]
        self.assertEqual(entries[0]["action"], "evidence_registered")
        self.assertEqual(entries[1]["action"], "artifact_registered")
        self.assertEqual(entries[1]["path"], "working/evidence.pcapng")

        head = log.close()
        vr = verify_case(case_dir, expected_head=head, require_closed=True)
        self.assertEqual((vr.status, vr.problems, vr.warnings), ("LULUS", [], []))

    def test_python_fallback_extracts_http_dns_tls_hosts_and_sqlite(self):
        t0 = 1700000100.0
        exe_body = b"MZ" + b"\x90" * 62
        http_req = (
            b"GET /dropper.exe HTTP/1.1\r\n"
            b"Host: drop.example\r\n"
            b"User-Agent: ForensicTestAgent/1.0\r\n\r\n"
        )
        http_resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/x-dosexec\r\n"
            + f"Content-Length: {len(exe_body)}\r\n\r\n".encode()
            + exe_body
        )
        packets = [
            (t0 + 0.0, _eth_ipv4_udp("10.0.0.7", "10.0.0.1", 50001, 53, _build_dns_query("drop.example"))),
            (t0 + 0.01, _eth_ipv4_udp("10.0.0.1", "10.0.0.7", 53, 50001, _build_dns_response("drop.example", "203.0.113.50"))),
            (t0 + 1.0, _eth_ipv4_tcp("10.0.0.7", "203.0.113.50", 51000, 80, b"", flags=0x02, seq=100, ack=0)),
            (t0 + 1.01, _eth_ipv4_tcp("203.0.113.50", "10.0.0.7", 80, 51000, b"", flags=0x12, seq=200, ack=101)),
            (t0 + 1.02, _eth_ipv4_tcp("10.0.0.7", "203.0.113.50", 51000, 80, http_req, flags=0x18, seq=101, ack=201)),
            (t0 + 1.05, _eth_ipv4_tcp("203.0.113.50", "10.0.0.7", 80, 51000, http_resp, flags=0x18, seq=201, ack=101 + len(http_req))),
            (t0 + 2.0, _eth_ipv4_tcp("10.0.0.7", "198.51.100.23", 52000, 443, b"", flags=0x02, seq=300, ack=0)),
            (t0 + 2.02, _eth_ipv4_tcp("10.0.0.7", "198.51.100.23", 52000, 443, _build_tls_client_hello("c2.example"), flags=0x18, seq=301, ack=401)),
        ]
        pcap = _write_pcap(self.root / "multi.pcap", packets)
        case_dir = self.root / "case_extract"
        log = CustodyLog(case_dir)
        col = collect_capture(pcap, case_dir, custody=log)
        ext = extract_case(col["working_pcap"], case_dir, engine="python", custody=log)

        self.assertEqual(ext["engine"], "python-fallback")
        self.assertEqual(ext["packet_count"], len(packets))
        self.assertEqual(ext["zeek_counts"]["dns"], 1)
        self.assertEqual(ext["zeek_counts"]["http"], 1)
        self.assertEqual(ext["zeek_counts"]["files"], 1)
        self.assertEqual(ext["zeek_counts"]["ssl"], 1)
        self.assertEqual(ext["http_objects_count"], 1)

        manifest = json.loads((case_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["extractor_engine"], "python-fallback")

        # Cek objek karantina & SHA-256
        objs = json.loads((case_dir / "http_objects/index.json").read_text(encoding="utf-8"))
        self.assertEqual(objs[0]["sha256"], hashlib.sha256(exe_body).hexdigest())
        self.assertTrue(objs[0]["quarantine_file"].endswith(".bin.quarantine"))
        self.assertTrue((case_dir / "http_objects" / objs[0]["quarantine_file"]).is_file())

        # Cek hosts.json User-Agent & MAC
        hosts = {h["ip"]: h for h in json.loads((case_dir / "hosts.json").read_text(encoding="utf-8"))}
        self.assertEqual(hosts["10.0.0.7"]["user_agents"], ["ForensicTestAgent/1.0"])
        self.assertEqual(hosts["10.0.0.7"]["mac"], "aa:bb:cc:dd:ee:01")

        # Cek skema packets.sqlite dan tidak ada -wal/-journal
        db_path = case_dir / "packets.sqlite"
        self.assertFalse(Path(str(db_path) + "-wal").exists())
        self.assertFalse(Path(str(db_path) + "-journal").exists())
        with closing(sqlite3.connect(db_path)) as db:
            cols = [r[1] for r in db.execute("PRAGMA table_info(packets)").fetchall()]
            self.assertEqual(
                cols,
                [
                    "frame_number", "ts_utc", "src_ip", "dst_ip", "src_port", "dst_port",
                    "proto", "tcp_stream", "zeek_uid", "src_mac", "nbns_name", "kerberos_client",
                ],
            )
            rows = db.execute("SELECT frame_number, zeek_uid, proto FROM packets ORDER BY frame_number").fetchall()
            self.assertEqual(len(rows), len(packets))
            self.assertTrue(all(r[1] for r in rows))

        # Cek deteksi runtime
        caps = detect_extractors()
        self.assertTrue(caps["python_fallback"])
        self.assertIn("native_zeek", caps)
        self.assertIn("native_tshark", caps)

    def test_docker_and_wsl_tshark_field_args_and_shell_quoting(self):
        import shlex
        from nfp.extract.extractor import TSHARK_FIELDS, _extract_docker, _extract_wsl, _tshark_field_args

        native_args = _tshark_field_args()
        self.assertNotIn("-e", native_args[:5])
        for field in TSHARK_FIELDS:
            idx = native_args.index(field)
            self.assertEqual(native_args[idx - 1], "-e")

        quoted_dir = self.root / "O'Brien"
        quoted_dir.mkdir()
        pcap = _write_pcap(
            quoted_dir / "cap'test.pcap",
            [(1700000000.0, _eth_ipv4_udp("10.0.0.5", "10.0.0.1", 50000, 53, _build_dns_query("q.example")))],
        )
        keylog = quoted_dir / "ssl'keys.log"
        keylog.write_text("CLIENT_RANDOM " + "aa" * 32 + " " + "bb" * 48 + "\n", encoding="utf-8")

        # 1. Docker command generation
        captured_docker = {}

        def fake_docker_run(cmd, **kwargs):
            captured_docker["cmd"] = cmd
            vol = cmd[cmd.index("-v") + 1]
            host_tmp = Path(vol.rsplit(":/work", 1)[0])
            (host_tmp / "packets.tsv").write_text("", encoding="utf-8")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("nfp.extract.extractor.subprocess.run", side_effect=fake_docker_run):
            _extract_docker(pcap, self.root / "case_docker", keylog_path=keylog)

        docker_script = captured_docker["cmd"][-1]
        self.assertNotIn("-e occurrence=a", docker_script)
        for field in TSHARK_FIELDS:
            self.assertIn(f"-e {field}", docker_script)

        # 2. WSL command generation + shlex.quote safety on single quotes
        captured_wsl = {}

        def fake_to_wsl(p: Path) -> str:
            return "/mnt/c/" + str(p).replace("\\", "/").lstrip("/")

        def fake_wsl_run(cmd, **kwargs):
            captured_wsl["cmd"] = cmd
            # Buat packets.tsv kosong agar pembacaan selesai
            script_txt = cmd[-1]
            # Ekstrak temp dir dari path packets.tsv yang ada di temp root
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("nfp.extract.extractor._to_wsl_path", side_effect=fake_to_wsl), mock.patch(
            "nfp.extract.extractor.subprocess.run", side_effect=fake_wsl_run
        ), mock.patch("pathlib.Path.read_text", return_value=""):
            _extract_wsl(pcap, self.root / "case_wsl", keylog_path=keylog)

        wsl_script = captured_wsl["cmd"][-1]
        self.assertNotIn("-e occurrence=a", wsl_script)
        for field in TSHARK_FIELDS:
            self.assertIn(f"-e {field}", wsl_script)
        # Path mengandung petik tunggal wajib di-escape dengan shlex.quote (tidak boleh muncul mentah di dalam '...')
        expected_quoted_pcap = shlex.quote(fake_to_wsl(pcap))
        expected_quoted_keylog = shlex.quote("tls.keylog_file:" + fake_to_wsl(keylog))
        self.assertIn(expected_quoted_pcap, wsl_script)
        self.assertIn(f"-o {expected_quoted_keylog}", wsl_script)

    def test_decode_chunked_rejects_negative_or_malformed_hex_without_hanging(self):
        from nfp.extract.py_pcap import _decode_chunked

        # Regression: ukuran hex negatif "-6" sebelumnya memicu infinite loop 100% CPU
        self.assertEqual(_decode_chunked(b"-6\r\nhello\r\n0\r\n\r\n"), b"")
        self.assertEqual(_decode_chunked(b"+5\r\nhello\r\n0\r\n\r\n"), b"")
        self.assertEqual(_decode_chunked(b"0x5\r\nhello\r\n0\r\n\r\n"), b"")
        # Bounded overflow: chunk_size melebihi sisa buffer tetap berhenti aman
        self.assertEqual(_decode_chunked(b"ffff\r\nabc"), b"abc")
        # Valid chunked encoding tetap terdekode sempurna
        self.assertEqual(_decode_chunked(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n"), b"hello world")


if __name__ == "__main__":
    unittest.main()
