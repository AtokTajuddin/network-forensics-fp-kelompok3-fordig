"""Uji integrasi End-to-End (E2E): real .pcap -> nfp run -> nfp verify --head -> verify_handoff -> nfp ask."""
import contextlib
import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from nfp.agent import verify_handoff
from nfp.cli import main
from nfp.protect import sha256_file, verify_case


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_ipv4_tcp(src_ip, dst_ip, sp, dp, payload, *, flags=0x18, seq=1, ack=1, smac=b"\x00\x11\x22\x33\x44\x55"):
    eth = b"\x66\x77\x88\x99\xaa\xbb" + smac + b"\x08\x00"
    sb = bytes(int(x) for x in src_ip.split("."))
    db = bytes(int(x) for x in dst_ip.split("."))
    off_flags = (5 << 12) | (flags & 0x3F)
    tcp_wo = struct.pack("!HHIIHHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off_flags, 65535, 0, 0)
    pseudo = struct.pack("!4s4sBBH", sb, db, 0, 6, len(tcp_wo) + len(payload))
    tcp_cksum = _checksum(pseudo + tcp_wo + payload)
    tcp_hdr = struct.pack("!HHIIHHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off_flags, 65535, tcp_cksum, 0)
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp_hdr) + len(payload), 1, 0, 64, 6, 0, sb, db)
    ip_hdr = ip_wo[:10] + struct.pack("!H", _checksum(ip_wo)) + ip_wo[12:]
    return eth + ip_hdr + tcp_hdr + payload


def _eth_ipv4_udp(src_ip, dst_ip, sp, dp, payload, *, smac=b"\x00\x11\x22\x33\x44\x55"):
    eth = b"\x66\x77\x88\x99\xaa\xbb" + smac + b"\x08\x00"
    sb = bytes(int(x) for x in src_ip.split("."))
    db = bytes(int(x) for x in dst_ip.split("."))
    udp_hdr = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp_hdr) + len(payload), 1, 0, 64, 17, 0, sb, db)
    ip_hdr = ip_wo[:10] + struct.pack("!H", _checksum(ip_wo)) + ip_wo[12:]
    return eth + ip_hdr + udp_hdr + payload


def _dns_txt_query(qname: str, txid: int) -> bytes:
    hdr = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
    return hdr + labels + struct.pack("!HH", 16, 1)


def _write_multi_attack_pcap(path: Path) -> Path:
    """Buat PCAP nyata berisi: HTTP .exe download, 10x C2 beacon periodik, dan 15x DNS TXT tunneling."""
    t0 = 1764558840.0  # 2025-12-01T03:14:00Z
    packets: list[tuple[float, bytes]] = []

    # 1. Unduhan berkas eksekusi HTTP (.exe)
    exe_body = b"MZ" + b"\x90" * 126
    req = b"GET /update.exe HTTP/1.1\r\nHost: drop.example\r\nUser-Agent: Mozilla/5.0 E2ETest\r\n\r\n"
    resp = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-dosexec\r\n"
        + f"Content-Length: {len(exe_body)}\r\n\r\n".encode()
        + exe_body
    )
    packets.extend(
        [
            (t0 + 1.0, _eth_ipv4_tcp("10.11.4.101", "203.0.113.50", 51000, 80, b"", flags=0x02, seq=100, ack=0)),
            (t0 + 1.01, _eth_ipv4_tcp("203.0.113.50", "10.11.4.101", 80, 51000, b"", flags=0x12, seq=200, ack=101, smac=b"\x66\x77\x88\x99\xaa\xbb")),
            (t0 + 1.02, _eth_ipv4_tcp("10.11.4.101", "203.0.113.50", 51000, 80, req, flags=0x18, seq=101, ack=201)),
            (t0 + 1.05, _eth_ipv4_tcp("203.0.113.50", "10.11.4.101", 80, 51000, resp, flags=0x18, seq=201, ack=101 + len(req), smac=b"\x66\x77\x88\x99\xaa\xbb")),
            (t0 + 1.08, _eth_ipv4_tcp("10.11.4.101", "203.0.113.50", 51000, 80, b"", flags=0x11, seq=101 + len(req), ack=201 + len(resp))),
        ]
    )

    # 2. C2 Beacon periodik setiap 60 detik (9 koneksi)
    for i in range(9):
        bt = t0 + 10.0 + i * 60.0
        sp = 52000 + i
        packets.extend(
            [
                (bt, _eth_ipv4_tcp("10.11.4.101", "198.51.100.23", sp, 443, b"", flags=0x02, seq=1000, ack=0)),
                (bt + 0.02, _eth_ipv4_tcp("198.51.100.23", "10.11.4.101", 443, sp, b"", flags=0x12, seq=2000, ack=1001, smac=b"\x66\x77\x88\x99\xaa\xbb")),
                (bt + 0.04, _eth_ipv4_tcp("10.11.4.101", "198.51.100.23", sp, 443, b"PING" * 32, flags=0x18, seq=1001, ack=2001)),
                (bt + 0.06, _eth_ipv4_tcp("198.51.100.23", "10.11.4.101", 443, sp, b"PONG" * 64, flags=0x18, seq=2001, ack=1129, smac=b"\x66\x77\x88\x99\xaa\xbb")),
                (bt + 0.08, _eth_ipv4_tcp("10.11.4.101", "198.51.100.23", sp, 443, b"", flags=0x11, seq=1129, ack=2257)),
            ]
        )

    # 3. DNS Tunneling (15 kueri TXT berentropi tinggi dan panjang)
    for i in range(15):
        dt_ts = t0 + 5.0 + i * 1.0
        token = hashlib.sha256(f"e2e-chunk-{i}".encode()).hexdigest()[:42]
        qname = f"{token}.tunnel.example"
        packets.append((dt_ts, _eth_ipv4_udp("10.11.4.101", "10.11.4.1", 40000 + i, 53, _dns_txt_query(qname, 0x3000 + i))))

    packets.sort(key=lambda item: item[0])
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as fh:
        fh.write(ghdr)
        for ts, raw in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
            fh.write(raw)
    return path


class EndToEndPipelineTest(unittest.TestCase):
    def test_full_cli_pipeline_verify_handoff_schema_and_ask(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            evidence_pcap = _write_multi_attack_pcap(root / "serangan_nyata.pcap")
            orig_sha = sha256_file(evidence_pcap)
            case_dir = root / "case_e2e"

            # 1. Jalankan `nfp run` penuh
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(
                    [
                        "run",
                        "--pcap", str(evidence_pcap),
                        "--out", str(case_dir),
                        "--ai-mode", "off",
                        "--engine", "python",
                    ]
                )
            self.assertEqual(code, 0, f"stderr={stderr.getvalue()}\nstdout={stdout.getvalue()}")

            # Ambil hash akhir (head) dari output CLI
            head = ""
            for line in stdout.getvalue().splitlines():
                if line.startswith("Hash akhir"):
                    head = line.split(":", 1)[1].strip()
            self.assertEqual(len(head), 64)

            # 2. Pastikan bukti asli tidak pernah tersentuh/diubah
            self.assertEqual(sha256_file(evidence_pcap), orig_sha)

            # 3. Pastikan seluruh artefak kontrak Section 1.1 ada
            for rel in (
                "manifest.json",
                "custody.jsonl",
                "working/evidence.pcap",
                "zeek/conn.log",
                "zeek/dns.log",
                "zeek/http.log",
                "zeek/ssl.log",
                "zeek/files.log",
                "hosts.json",
                "http_objects/index.json",
                "packets.sqlite",
                "alerts.json",
                "agent_trace.jsonl",
                "agent_findings.json",
                "timeline.html",
                "report.pdf",
            ):
                self.assertTrue((case_dir / rel).is_file(), f"Artefak wajib hilang: {rel}")

            # 4. Pastikan ketiga jenis serangan terdeteksi
            alerts = json.loads((case_dir / "alerts.json").read_text(encoding="utf-8"))
            detected_types = {a["type"] for a in alerts}
            self.assertEqual(detected_types, {"executable_download", "c2_beacon", "dns_tunneling"})
            for a in alerts:
                self.assertTrue(a["frame_number"], f"Alert {a['alert_id']} tidak punya frame_number")

            # 5. `nfp verify --head` harus LULUS dengan 0 problem & 0 warning
            v_out = io.StringIO()
            with contextlib.redirect_stdout(v_out):
                v_code = main(["verify", "--case", str(case_dir), "--head", head])
            self.assertEqual(v_code, 0, v_out.getvalue())
            vr = verify_case(case_dir, expected_head=head, require_closed=True)
            self.assertEqual((vr.status, vr.problems, vr.warnings), ("LULUS", [], []))

            # 6. `verify_handoff` + validasi JSON Schema Lapisan 5b
            handoff_report = verify_handoff(case_dir, expected_head=head)
            verified_findings = [f for f in handoff_report["findings"] if f["verified"]]
            self.assertEqual(len(verified_findings), 3)

            import jsonschema

            schema = json.loads(
                (Path(__file__).resolve().parents[2] / "schemas" / "agent_findings.schema.json").read_text(
                    encoding="utf-8"
                )
            )
            jsonschema.validate(handoff_report, schema)

            # 7. Periksa report.pdf & timeline.html memuat temuan terverifikasi & mode=off akurat
            self.assertTrue((case_dir / "report.pdf").read_bytes().startswith(b"%PDF"))
            html = (case_dir / "timeline.html").read_text(encoding="utf-8")
            self.assertIn("Integritas bukti: LULUS", html)
            self.assertIn("Sintesis kill-chain terverifikasi (Lapisan 5b)", html)
            self.assertIn("Triase berbasis aturan luring (mode=off)", html)
            self.assertIn("default-src 'none'", html)

            # 8. `nfp ask --head` pada kasus tertutup harus sukses tanpa mengubah hash akhir
            ask_dir = root / "ask_session"
            a_out = io.StringIO()
            with contextlib.redirect_stdout(a_out):
                a_code = main(
                    [
                        "ask",
                        "--case", str(case_dir),
                        "--query", "Host mana yang pertama mengunduh payload?",
                        "--ai-mode", "off",
                        "--head", head,
                        "--out", str(ask_dir),
                    ]
                )
            self.assertEqual(a_code, 0, a_out.getvalue())
            self.assertIn("10.11.4.101", a_out.getvalue())
            self.assertEqual(verify_case(case_dir, expected_head=head, require_closed=True).status, "LULUS")


if __name__ == "__main__":
    unittest.main()
