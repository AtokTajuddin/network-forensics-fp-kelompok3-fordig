"""Generator PCAP sintetis (C2 beacon & DNS tunneling) tanpa dependensi eksternal.

Menghasilkan berkas `.pcap` (libpcap v2.4) yang valid untuk uji Zeek/tshark, serta
opsi `--emit-case` untuk membuat artefak Zeek JSON + packets.sqlite agar harness
evaluasi dapat berjalan mandiri sebelum Modul 3 diintegrasikan.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import struct

PCAP_GLOBAL_HDR = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(part) for part in ip.split("."))


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _build_eth_ipv4_udp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    total_len = 20 + udp_len
    ip_wo_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        17,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    cksum = _ipv4_checksum(ip_wo_cksum)
    ip_hdr = ip_wo_cksum[:10] + struct.pack("!H", cksum) + ip_wo_cksum[12:]
    return eth + ip_hdr + udp_hdr + payload


def _build_eth_ipv4_tcp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp_hdr = struct.pack("!HHIIHHHH", src_port, dst_port, 1000, 0, 0x5018, 64240, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_wo_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    cksum = _ipv4_checksum(ip_wo_cksum)
    ip_hdr = ip_wo_cksum[:10] + struct.pack("!H", cksum) + ip_wo_cksum[12:]
    return eth + ip_hdr + tcp_hdr + payload


def _dns_query_payload(qname: str, qtype: int = 16) -> bytes:
    header = struct.pack("!HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in qname.split(".") if lbl) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, 1)


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(PCAP_GLOBAL_HDR)
        for ts, frame in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)
    return path


def _write_sqlite(path: Path, rows: list[tuple[int, str, str, str, int, str]]) -> None:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE packets (frame_number INTEGER, ts_utc TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER, zeek_uid TEXT)"
        )
        conn.executemany("INSERT INTO packets VALUES (?, ?, ?, ?, ?, ?)", rows)
        conn.commit()
    finally:
        conn.close()


def generate_c2_beacon_case(out_dir: Path, count: int = 10, interval: int = 60) -> dict:
    """Bangkitkan skenario sintetis C2 Beacon periodik (.pcap + artefak kasus)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    src_ip, dst_ip, dst_port = "10.11.4.101", "198.51.100.23", 443
    base_ts = 1700000000.0
    packets = []
    conns = []
    sqlite_rows = []

    for i in range(count):
        ts = base_ts + i * interval
        uid = f"CsynBeacon{i:03d}"
        frame = _build_eth_ipv4_tcp(src_ip, dst_ip, 50000 + i, dst_port, b"PING" * 16)
        packets.append((ts, frame))
        conns.append(
            {
                "ts": ts,
                "uid": uid,
                "id.orig_h": src_ip,
                "id.resp_h": dst_ip,
                "id.resp_p": dst_port,
                "orig_bytes": 128,
                "resp_bytes": 256,
            }
        )
        sqlite_rows.append((i + 1, "2023-11-14T22:13:20Z", src_ip, dst_ip, dst_port, uid))

    pcap_path = _write_pcap(out_dir / "c2_beacon.pcap", packets)
    zeek_dir = out_dir / "zeek"
    zeek_dir.mkdir(exist_ok=True)
    (zeek_dir / "conn.log").write_text("\n".join(json.dumps(c) for c in conns) + "\n", encoding="utf-8")
    _write_sqlite(out_dir / "packets.sqlite", sqlite_rows)
    return {"pcap": pcap_path, "case_dir": out_dir, "packets": len(packets)}


def generate_dns_tunneling_case(out_dir: Path, count: int = 110) -> dict:
    """Bangkitkan skenario sintetis DNS Tunneling (.pcap + artefak kasus)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    src_ip, dst_ip, dst_port = "10.11.4.115", "10.11.4.1", 53
    base_ts = 1700001000.0
    packets = []
    dns_rows = []
    sqlite_rows = []

    for i in range(count):
        ts = base_ts + i
        uid = f"CsynDns{i:03d}"
        token = hashlib.sha256(f"exfil-chunk-{i}".encode()).hexdigest()[:42]
        qname = f"{token}.tunnel.example"
        frame = _build_eth_ipv4_udp(src_ip, dst_ip, 40000 + (i % 1000), dst_port, _dns_query_payload(qname, qtype=16))
        packets.append((ts, frame))
        dns_rows.append(
            {
                "ts": ts,
                "uid": uid,
                "id.orig_h": src_ip,
                "id.resp_h": dst_ip,
                "id.resp_p": dst_port,
                "query": qname,
                "qtype_name": "TXT",
            }
        )
        sqlite_rows.append((i + 1, "2023-11-14T22:30:00Z", src_ip, dst_ip, dst_port, uid))

    pcap_path = _write_pcap(out_dir / "dns_tunneling.pcap", packets)
    zeek_dir = out_dir / "zeek"
    zeek_dir.mkdir(exist_ok=True)
    (zeek_dir / "dns.log").write_text("\n".join(json.dumps(d) for d in dns_rows) + "\n", encoding="utf-8")
    _write_sqlite(out_dir / "packets.sqlite", sqlite_rows)
    return {"pcap": pcap_path, "case_dir": out_dir, "packets": len(packets)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Generator PCAP sintetis Modul 4")
    parser.add_argument("--out", type=Path, default=Path("tests/eval/_generated"))
    args = parser.parse_args()
    b = generate_c2_beacon_case(args.out / "c2_beacon")
    d = generate_dns_tunneling_case(args.out / "dns_tunneling")
    print(f"Generated {b['pcap']} ({b['packets']} packets)")
    print(f"Generated {d['pcap']} ({d['packets']} packets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

