"""Buat artefak sintetis Lapisan 5b. Tidak mengunduh atau mengeksekusi sampel."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def stamp(second):
    return f"2026-12-01T03:14:{second:02d}Z"


def make_case(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=False)
    (path / "zeek").mkdir()
    (path / "http_objects").mkdir()

    def write(name, value):
        (path / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def log(kind, rows):
        content = "".join(json.dumps(row) + "\n" for row in rows)
        (path / f"zeek/{kind}.log").write_text(content, encoding="utf-8")

    def conn(uid, src, dst, sport, dport, first, last, proto):
        return {
            "ts": datetime.fromisoformat(stamp(first)).timestamp(),
            "duration": last - first,
            "uid": uid,
            "id.orig_h": src,
            "id.resp_h": dst,
            "id.orig_p": sport,
            "id.resp_p": dport,
            "proto": proto,
        }

    client, other = "10.0.0.7", "10.0.0.9"
    web = conn("CdemoHttp", client, "192.0.2.80", 51000, 80, 1, 6, "tcp")
    dns = conn("CdemoDns", other, "192.0.2.53", 52000, 53, 7, 7, "udp")
    tls = conn("CdemoTls", client, "198.51.100.20", 53000, 443, 8, 9, "tcp")
    log("conn", [web, dns, tls])
    log("http", [{**web, "ts": web["ts"] + 3, "host": "unduh.example", "method": "GET", "uri": "/demo"}])
    log("dns", [{**dns, "query": "uji.example"}])
    log("ssl", [{**tls, "server_name": "sesi.example"}])
    digest = hashlib.sha256(b"demo").hexdigest()
    log("files", [{"ts": web["ts"] + 4, "conn_uids": [web["uid"]], "sha256": digest}])
    write(
        "http_objects/index.json",
        [
            {
                "filename": "demo.bin.quarantine",
                "size_bytes": 4,
                "mime_type": "application/octet-stream",
                "uri": "/demo",
                "sha256": digest,
                "zeek_uid": web["uid"],
            }
        ],
    )
    write(
        "hosts.json",
        [
            {"ip": client, "hostname": "LAB-07", "user_agents": ["demo/1"]},
            {"ip": other, "hostname": "LAB-09"},
        ],
    )
    write(
        "manifest.json",
        {
            "file_name": "simulasi.pcap",
            "format": "pcap",
            "packet_count": 9,
            "first_packet_utc": stamp(1),
            "last_packet_utc": stamp(9),
            "keylog_status": "absent",
        },
    )

    def alert(number, kind, flow, frame, attack):
        return {
            "alert_id": f"A-{number:02d}",
            "type": kind,
            "src": flow["id.orig_h"],
            "dst": f"{flow['id.resp_h']}:{flow['id.resp_p']}",
            "score": 85,
            "severity": "high",
            "attack": [attack],
            "start_utc": stamp(frame),
            "end_utc": stamp(frame),
            "zeek_uid": [flow["uid"]],
            "frame_number": [frame],
            "reasons": ["Simulasi keluaran detektor untuk uji sitasi."],
        }

    # Sengaja tidak urut. A-04 menunjuk paket DNS milik LAB-09 dengan UID HTTP milik LAB-07.
    write(
        "alerts.json",
        [
            alert(3, "c2_beacon", tls, 8, "T1071.001"),
            alert(4, "data_exfiltration", web, 7, "T1041"),
            alert(1, "executable_download", web, 5, "T1105"),
            alert(2, "dns_tunneling", dns, 7, "T1071.004"),
        ],
    )

    with closing(sqlite3.connect(path / "packets.sqlite")) as db, db:
        db.execute("""CREATE TABLE packets(frame_number INTEGER PRIMARY KEY, ts_utc TEXT, src_ip TEXT,
                       dst_ip TEXT, src_port INTEGER, dst_port INTEGER, proto TEXT)""")
        for n, row in enumerate([web] * 6 + [dns, tls, tls], 1):
            src, dst = ("resp", "orig") if n in (2, 5, 9) else ("orig", "resp")
            db.execute(
                "INSERT INTO packets VALUES(?,?,?,?,?,?,?)",
                (
                    n,
                    stamp(n),
                    row[f"id.{src}_h"],
                    row[f"id.{dst}_h"],
                    row[f"id.{src}_p"],
                    row[f"id.{dst}_p"],
                    row["proto"],
                ),
            )
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, help="direktori baru, default cases/demo-<waktu>")
    args = parser.parse_args()
    target = args.case or Path("cases") / datetime.now(timezone.utc).strftime("demo-%Y%m%d-%H%M%S-%f")
    print(make_case(target))
