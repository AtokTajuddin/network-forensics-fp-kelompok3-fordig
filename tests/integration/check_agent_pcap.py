"""Uji kontrak 5b dengan quickstart.pcap dari Book of Zeek. Jalankan dari akar repositori."""

import argparse
import hashlib
import json
import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from nfp.agent import CaseTools, run_triage, verify_candidate
from nfp.agent.evidence import utc

EXPECTED = "090244c27e3c2ab6f4d9f63a11076ae9bd887ee67b28bfd9d1e62293065318a8"


def check(pcap, logs, out, tshark):
    if hashlib.sha256(pcap.read_bytes()).hexdigest() != EXPECTED:
        raise ValueError("Gunakan versi quickstart.pcap yang dirujuk dalam catatan 5b.")
    case = out / "case"
    (case / "zeek").mkdir(parents=True)
    for kind in ("conn", "http", "files"):
        shutil.copyfile(logs / f"{kind}.log", case / "zeek" / f"{kind}.log")

    def fields(names, display_filter=None):
        cmd = [tshark, "-n", "-r", str(pcap), "-T", "fields"]
        if display_filter:
            cmd += ["-Y", display_filter]
        for name in names:
            cmd += ["-e", name]
        rows = subprocess.check_output(cmd, text=True).splitlines()
        return [row.split("\t") for row in rows]

    rows = fields(
        ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream"]
    )
    assert len(rows) == 20
    with closing(sqlite3.connect(case / "packets.sqlite")) as db, db:
        db.execute("""CREATE TABLE packets("frame.number" INTEGER PRIMARY KEY, ts_utc TEXT, src_ip TEXT,
                   dst_ip TEXT, src_port INTEGER, dst_port INTEGER, proto TEXT, tcp_stream INTEGER)""")
        db.executemany(
            "INSERT INTO packets VALUES(?,?,?,?,?,?,?,?)",
            [
                (int(n), utc(float(t)), src, dst, int(s), int(d), "tcp", int(i))
                for n, t, src, dst, s, d, i in rows
            ],
        )

    def write(name, obj):
        (case / name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")

    write(
        "manifest.json",
        {
            "file_name": pcap.name,
            "size_bytes": pcap.stat().st_size,
            "packet_count": len(rows),
            "format": "pcap",
            "first_packet_utc": utc(float(rows[0][1])),
            "last_packet_utc": utc(float(rows[-1][1])),
            "keylog_status": "absent",
        },
    )
    write("hosts.json", [{"ip": rows[0][2]}])
    # Data latihan tidak berlabel serangan. Dua observasi HTTP menggantikan keluaran M4.
    http = [json.loads(line) for line in (case / "zeek/http.log").read_text().splitlines()]
    http.sort(key=lambda row: row["ts"])
    assert [r["method"] for r in http] == ["GET", "WEIRD"]
    alerts = []
    for row in http:
        frames = [int(p[0]) for p in rows if utc(float(p[1])) == utc(row["ts"])]
        alerts.append(
            {
                "alert_id": "HTTP-" + str(frames[0]),
                "type": "http_request",
                "severity": "low",
                "src": row["id.orig_h"],
                "dst": row["id.resp_h"],
                "zeek_uid": [row["uid"]],
                "frame_number": frames,
                "start_utc": utc(row["ts"]),
                "end_utc": utc(row["ts"]),
                "reasons": ["Observation for citation test: HTTP " + row["method"]],
            }
        )
    write("alerts.json", alerts)
    result = run_triage(case, out / "session", ai_mode="off")
    assert [r["frame_number"] for r in result["findings"] if r["verified"]] == [4, 14]
    tools = CaseTools(case)
    for n, finding in enumerate(result["findings"]):
        assert finding["domain"] == "zeek.org"
        assert fields(["frame.number"], finding["filter"]) == [[str(finding["frame_number"])]]
        packets = tools.lookup_packets(zeek_uid=finding["zeek_uid"])
        expected = list(range(n * 10 + 1, n * 10 + 11))
        assert packets["frame_number"] == expected
        assert [int(r[0]) for r in fields(["frame.number"], packets["filter"])] == expected
        print(http[n]["method"], finding["zeek_uid"], finding["filter"], "OK")
    # UID dan frame ada secara terpisah, tetapi UID pertama tidak memiliki paket 14.
    mixed = {"alert_id": alerts[0]["alert_id"], "zeek_uid": http[0]["uid"], "frame_number": 14}
    assert not verify_candidate(tools, mixed)["verified"]
    assert hashlib.sha256(pcap.read_bytes()).hexdigest() == EXPECTED
    print("20 paket, 2 koneksi, 2 filter permintaan, SHA-256 awal dan akhir cocok.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, type=Path)
    parser.add_argument("--zeek-logs", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--tshark", default="tshark")
    args = parser.parse_args()
    check(args.pcap, args.zeek_logs, args.out, args.tshark)
