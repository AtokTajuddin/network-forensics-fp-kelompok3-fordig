"""Generator PCAP sintetis (C2 beacon & DNS tunneling) tanpa dependensi eksternal.

Menghasilkan berkas `.pcap` (libpcap v2.4) dengan 3-way handshake TCP dan checksum
IPv4/TCP/UDP valid, beserta artefak kasus penuh (zeek/*.log, packets.sqlite sesuai
skema kontrak Section 1.1, hosts.json, manifest.json, http_objects/index.json) agar
lulus run_detectors(), run_triage() (L5b), dan report.load_case() (Modul 5).
"""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import sqlite3
import struct

PCAP_GLOBAL_HDR = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
CLIENT_MAC = bytes.fromhex("001122334455")
SERVER_MAC = bytes.fromhex("66778899aabb")


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(part) for part in ip.split("."))


def _ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _utc_iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _build_eth_ipv4_udp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    src_mac: bytes = CLIENT_MAC,
    dst_mac: bytes = SERVER_MAC,
    ip_id: int = 1,
) -> bytes:
    eth = dst_mac + src_mac + b"\x08\x00"
    udp_len = 8 + len(payload)
    src_b, dst_b = _ip_bytes(src_ip), _ip_bytes(dst_ip)
    udp_wo = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, 17, udp_len)
    udp_cksum = _ones_complement_checksum(pseudo + udp_wo + payload) or 0xFFFF
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, udp_cksum)

    total_len = 20 + udp_len
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id & 0xFFFF, 0, 64, 17, 0, src_b, dst_b)
    ip_cksum = _ones_complement_checksum(ip_wo)
    ip_hdr = ip_wo[:10] + struct.pack("!H", ip_cksum) + ip_wo[12:]
    return eth + ip_hdr + udp_hdr + payload


def _build_eth_ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    seq: int = 1000,
    ack: int = 0,
    flags: int = 0x18,
    src_mac: bytes = CLIENT_MAC,
    dst_mac: bytes = SERVER_MAC,
    ip_id: int = 1,
) -> bytes:
    eth = dst_mac + src_mac + b"\x08\x00"
    src_b, dst_b = _ip_bytes(src_ip), _ip_bytes(dst_ip)
    off_flags = (5 << 12) | (flags & 0x3F)
    tcp_wo = struct.pack("!HHIIHHHH", src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off_flags, 64240, 0, 0)
    tcp_len = len(tcp_wo) + len(payload)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, 6, tcp_len)
    tcp_cksum = _ones_complement_checksum(pseudo + tcp_wo + payload)
    tcp_hdr = struct.pack(
        "!HHIIHHHH", src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off_flags, 64240, tcp_cksum, 0
    )

    total_len = 20 + tcp_len
    ip_wo = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id & 0xFFFF, 0, 64, 6, 0, src_b, dst_b)
    ip_cksum = _ones_complement_checksum(ip_wo)
    ip_hdr = ip_wo[:10] + struct.pack("!H", ip_cksum) + ip_wo[12:]
    return eth + ip_hdr + tcp_hdr + payload


def _dns_query_payload(qname: str, qtype: int = 16, txid: int = 0x1337) -> bytes:
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in qname.split(".") if lbl) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, 1)


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(PCAP_GLOBAL_HDR)
        for ts, frame in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)
    return path


def _write_sqlite(path: Path, rows: list[tuple]) -> None:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute(
            """CREATE TABLE packets (
                frame_number INTEGER PRIMARY KEY,
                ts_utc TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                proto TEXT,
                tcp_stream INTEGER,
                zeek_uid TEXT,
                src_mac TEXT,
                nbns_name TEXT,
                kerberos_client TEXT
            )"""
        )
        conn.executemany("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        conn.commit()
    finally:
        conn.close()


def _write_case_support(
    out_dir: Path,
    pcap_path: Path,
    packets: list[tuple[float, bytes]],
    hosts: list[dict],
) -> None:
    sha = hashlib.sha256(pcap_path.read_bytes()).hexdigest()
    first_utc = _utc_iso(packets[0][0]) if packets else ""
    last_utc = _utc_iso(packets[-1][0]) if packets else ""
    manifest = {
        "file": pcap_path.name,
        "size_bytes": pcap_path.stat().st_size,
        "format": "pcap",
        "packets": len(packets),
        "first_utc": first_utc,
        "last_utc": last_utc,
        "clock_offset_sec": 0,
        "has_keylog": False,
        "keylog_source": "none",
        "extractor_engine": "synthetic-eval",
        "evidence_sha256": sha,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "hosts.json").write_text(json.dumps(hosts, indent=2) + "\n", encoding="utf-8")
    obj_dir = out_dir / "http_objects"
    obj_dir.mkdir(exist_ok=True)
    (obj_dir / "index.json").write_text("[]\n", encoding="utf-8")


def generate_c2_beacon_case(out_dir: Path, count: int = 10, interval: int = 60) -> dict:
    """Bangkitkan skenario sintetis C2 Beacon periodik (.pcap + artefak kasus lengkap)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    src_ip, dst_ip, dst_port = "10.11.4.101", "198.51.100.23", 443
    base_ts = 1700000000.0
    packets: list[tuple[float, bytes]] = []
    conns = []
    sqlite_rows = []
    frame_no = 0
    client_mac_str = _mac_str(CLIENT_MAC)
    server_mac_str = _mac_str(SERVER_MAC)

    req_payload = b"BEACON-CHECKIN--" * 8  # 128 byte
    resp_payload = b"C2-NOP-RESPONSE-" * 16  # 256 byte

    for i in range(count):
        ts = base_ts + i * interval
        sport = 50000 + i
        uid = f"CsynBeacon{i:03d}"
        c_seq = 1000 + i * 1000
        s_seq = 5000 + i * 1000

        seq_pkts = [
            (ts, src_ip, dst_ip, sport, dst_port, CLIENT_MAC, SERVER_MAC, c_seq, 0, 0x02, b""),  # SYN
            (ts + 0.01, dst_ip, src_ip, dst_port, sport, SERVER_MAC, CLIENT_MAC, s_seq, c_seq + 1, 0x12, b""),  # SYN-ACK
            (ts + 0.02, src_ip, dst_ip, sport, dst_port, CLIENT_MAC, SERVER_MAC, c_seq + 1, s_seq + 1, 0x10, b""),  # ACK
            (ts + 0.03, src_ip, dst_ip, sport, dst_port, CLIENT_MAC, SERVER_MAC, c_seq + 1, s_seq + 1, 0x18, req_payload),  # PSH-ACK
            (ts + 0.05, dst_ip, src_ip, dst_port, sport, SERVER_MAC, CLIENT_MAC, s_seq + 1, c_seq + 1 + len(req_payload), 0x18, resp_payload),  # PSH-ACK
            (ts + 0.07, src_ip, dst_ip, sport, dst_port, CLIENT_MAC, SERVER_MAC, c_seq + 1 + len(req_payload), s_seq + 1 + len(resp_payload), 0x11, b""),  # FIN-ACK
        ]
        for pts, sip, dip, sp, dp, smac, dmac, sq, ak, fl, pl in seq_pkts:
            frame_no += 1
            raw = _build_eth_ipv4_tcp(
                sip, dip, sp, dp, pl, seq=sq, ack=ak, flags=fl, src_mac=smac, dst_mac=dmac, ip_id=frame_no
            )
            packets.append((pts, raw))
            sqlite_rows.append(
                (
                    frame_no,
                    _utc_iso(pts),
                    sip,
                    dip,
                    sp,
                    dp,
                    "tcp",
                    i,
                    uid,
                    client_mac_str if sip == src_ip else server_mac_str,
                    None,
                    None,
                )
            )

        conns.append(
            {
                "ts": ts,
                "duration": 0.07,
                "uid": uid,
                "id.orig_h": src_ip,
                "id.orig_p": sport,
                "id.resp_h": dst_ip,
                "id.resp_p": dst_port,
                "proto": "tcp",
                "orig_bytes": len(req_payload),
                "resp_bytes": len(resp_payload),
                "conn_state": "SF",
            }
        )

    pcap_path = _write_pcap(out_dir / "c2_beacon.pcap", packets)
    zeek_dir = out_dir / "zeek"
    zeek_dir.mkdir(exist_ok=True)
    (zeek_dir / "conn.log").write_text("\n".join(json.dumps(c) for c in conns) + "\n", encoding="utf-8")
    for empty_log in ("dns.log", "http.log", "ssl.log", "files.log"):
        (zeek_dir / empty_log).write_text("", encoding="utf-8")
    _write_sqlite(out_dir / "packets.sqlite", sqlite_rows)
    _write_case_support(
        out_dir,
        pcap_path,
        packets,
        [
            {"ip": src_ip, "hostname": "WKSTN-BEACON", "mac": client_mac_str, "role": "local_host", "user_agents": []},
            {"ip": dst_ip, "hostname": "", "mac": server_mac_str, "role": "external", "user_agents": []},
        ],
    )
    return {"pcap": pcap_path, "case_dir": out_dir, "packets": len(packets)}


def generate_dns_tunneling_case(out_dir: Path, count: int = 110) -> dict:
    """Bangkitkan skenario sintetis DNS Tunneling (.pcap + artefak kasus lengkap)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    src_ip, dst_ip, dst_port = "10.11.4.115", "10.11.4.1", 53
    base_ts = 1700001000.0
    packets: list[tuple[float, bytes]] = []
    conns = []
    dns_rows = []
    sqlite_rows = []
    client_mac_str = _mac_str(CLIENT_MAC)

    for i in range(count):
        ts = base_ts + i + 0.000125 * i
        sport = 40000 + (i % 1000)
        uid = f"CsynDns{i:03d}"
        token = hashlib.sha256(f"exfil-chunk-{i}".encode()).hexdigest()[:42]
        qname = f"{token}.tunnel.example"
        dns_payload = _dns_query_payload(qname, qtype=16, txid=0x2000 + i)
        frame = _build_eth_ipv4_udp(src_ip, dst_ip, sport, dst_port, dns_payload, ip_id=i + 1)
        packets.append((ts, frame))
        conns.append(
            {
                "ts": ts,
                "duration": 0.0,
                "uid": uid,
                "id.orig_h": src_ip,
                "id.orig_p": sport,
                "id.resp_h": dst_ip,
                "id.resp_p": dst_port,
                "proto": "udp",
                "service": "dns",
                "orig_bytes": len(dns_payload),
                "resp_bytes": 0,
                "conn_state": "S0",
            }
        )
        dns_rows.append(
            {
                "ts": ts,
                "uid": uid,
                "id.orig_h": src_ip,
                "id.orig_p": sport,
                "id.resp_h": dst_ip,
                "id.resp_p": dst_port,
                "proto": "udp",
                "query": qname,
                "qtype": 16,
                "qtype_name": "TXT",
            }
        )
        sqlite_rows.append(
            (i + 1, _utc_iso(ts), src_ip, dst_ip, sport, dst_port, "udp", None, uid, client_mac_str, None, None)
        )

    pcap_path = _write_pcap(out_dir / "dns_tunneling.pcap", packets)
    zeek_dir = out_dir / "zeek"
    zeek_dir.mkdir(exist_ok=True)
    (zeek_dir / "conn.log").write_text("\n".join(json.dumps(c) for c in conns) + "\n", encoding="utf-8")
    (zeek_dir / "dns.log").write_text("\n".join(json.dumps(d) for d in dns_rows) + "\n", encoding="utf-8")
    for empty_log in ("http.log", "ssl.log", "files.log"):
        (zeek_dir / empty_log).write_text("", encoding="utf-8")
    _write_sqlite(out_dir / "packets.sqlite", sqlite_rows)
    _write_case_support(
        out_dir,
        pcap_path,
        packets,
        [
            {"ip": src_ip, "hostname": "WKSTN-DNS", "mac": client_mac_str, "role": "local_host", "user_agents": []},
            {"ip": dst_ip, "hostname": "DNS-LOCAL", "mac": _mac_str(SERVER_MAC), "role": "dns_server", "user_agents": []},
        ],
    )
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
