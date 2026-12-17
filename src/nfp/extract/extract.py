"""Modul 3 (Extract): dari salinan kerja Modul 1 ke zeek/, packets.sqlite, http_objects/, hosts.json.

    from nfp.extract import extract
    summary = extract("cases/case_01", log=log)   # log = CustodyLog yang sama dengan Collect

Urutan: cek hash salinan kerja terhadap manifest -> Zeek -> indeks paket tshark (zeek_uid dari
conn.log) -> objek HTTP -> profil host -> ringkasan. Setiap keluaran dicatat Modul 2.
Tanpa key log ekstraksi tetap jalan; sesi TLS ditandai tidak terdekripsi di extract_summary.json.
"""
import datetime as dt
import hashlib
import json
import time
from pathlib import Path

from nfp.collect.collect import MANIFEST
from nfp.extract.common import ExtractError, find_tool, first_line
from nfp.extract.hosts import build_hosts
from nfp.extract.http_objects import export_objects
from nfp.extract.packets import build_index
from nfp.extract.zeek import read_log, run_zeek
from nfp.protect import CustodyLog

MODULE = "extract"
OUTPUTS = ("zeek", "packets.sqlite", "http_objects", "hosts.json", "extract_summary.json")
SCHEMA = "nfp.extract_summary/1"


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_manifest(case):
    path = case / MANIFEST
    if not path.is_file():
        raise ExtractError(f"{MANIFEST} tidak ada di {case}; jalankan 'nfp collect' dulu")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for key in ("working_copy", "sha256"):
        if not manifest.get(key):
            raise ExtractError(f"{MANIFEST} tidak memuat '{key}'; buat ulang kasus dengan 'nfp collect'")
    return manifest


def _inside(case, rel):
    p = (case / rel).resolve()
    if case not in p.parents:
        raise ExtractError(f"jalur di manifest keluar dari direktori kasus: {rel}")
    return p


def extract(case_dir, log=None, zeek="zeek", tshark="tshark"):
    case = Path(case_dir).resolve()
    manifest = load_manifest(case)
    pcap = _inside(case, manifest["working_copy"])
    if not pcap.is_file() or _sha256(pcap) != manifest["sha256"]:
        raise ExtractError("salinan kerja hilang atau berubah (hash tidak cocok dengan manifest.json)")
    keylog = None
    if manifest.get("keylog"):
        keylog = _inside(case, manifest["keylog"]["working_copy"])
        if not keylog.is_file() or _sha256(keylog) != manifest["keylog"]["sha256"]:
            raise ExtractError("salinan key log hilang atau berubah (hash tidak cocok dengan manifest.json)")
    existing = [name for name in OUTPUTS if (case / name).exists()]
    if existing:
        raise ExtractError(f"artefak Extract sudah ada ({', '.join(existing)}); pakai kasus baru")
    tshark_exe = find_tool(tshark, "tshark")
    find_tool(zeek, "Zeek")  # gagal di awal, sebelum ada artefak yang ditulis
    log = log or CustodyLog(case)
    started = time.monotonic()
    warnings = []

    # 1. Zeek
    z = run_zeek(pcap, case / "zeek", zeek)
    log.register_artifact(case / "zeek", module=MODULE, tool=z["version"])
    conns = read_log(case / "zeek", "conn")

    # 2. Indeks paket
    tshark_version = first_line([tshark_exe, "-v"]) or "tshark"
    rows = build_index(pcap, case / "packets.sqlite", conns, tshark_exe, keylog=keylog,
                       meta={"pcap_sha256": manifest["sha256"], "tshark": tshark_version, "zeek": z["version"],
                             "keylog": manifest.get("keylog_status")})
    log.register_artifact(case / "packets.sqlite", module=MODULE, tool=tshark_version)
    uid_by_frame = {r["frame_number"]: r["zeek_uid"] for r in rows if r["zeek_uid"]}

    # 3. Objek HTTP
    objects, exported = export_objects(pcap, case / "http_objects", tshark_exe, keylog=keylog,
                                       uid_by_frame=uid_by_frame, zeek_files=read_log(case / "zeek", "files"))
    _write_json(case / "http_objects" / "index.json", objects)
    log.register_artifact(case / "http_objects", module=MODULE, tool=tshark_version)

    # 4. Profil host
    logs = {name: read_log(case / "zeek", name) for name in ("http", "dhcp", "kerberos")}
    hosts = build_hosts(rows, logs)
    _write_json(case / "hosts.json", hosts)
    log.register_artifact(case / "hosts.json", module=MODULE, tool="nfp extract")

    # 5. Ringkasan dan pemeriksaan konsistensi
    tcp_conns = sum(1 for c in conns if c.get("proto") == "tcp")
    tcp_streams = len({r["tcp_stream"] for r in rows if r["tcp_stream"] is not None})
    unmatched = sum(1 for r in rows if r["src_ip"] and r["proto"] in ("tcp", "udp", "icmp") and not r["zeek_uid"])
    if len(rows) != manifest.get("packet_count"):
        warnings.append(f"indeks berisi {len(rows)} frame, manifest mencatat {manifest.get('packet_count')} paket")
    if tcp_conns != tcp_streams:
        warnings.append(f"jumlah koneksi TCP Zeek ({tcp_conns}) berbeda dengan tcp.stream tshark ({tcp_streams})")
    if unmatched:
        warnings.append(f"{unmatched} paket IP tidak terpetakan ke koneksi Zeek (zeek_uid kosong)")
    decrypted_uids = {r["zeek_uid"] for r in rows if r["decrypted"] and r["zeek_uid"]}
    tls = [
        {"zeek_uid": s.get("uid"), "server_name": s.get("server_name"), "version": s.get("version"),
         "established": s.get("established"), "decrypted": s.get("uid") in decrypted_uids}
        for s in read_log(case / "zeek", "ssl")
    ]
    if keylog is None and manifest.get("keylog_status", "tidak ada") == "tidak ada" and tls:
        warnings.append(f"{len(tls)} sesi TLS tanpa key log: hanya metadata ssl.log (SNI, sertifikat) yang tersedia")
    summary = {
        "schema": SCHEMA,
        "pcap_sha256": manifest["sha256"],
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "duration_seconds": round(time.monotonic() - started, 3),
        "tools": {"zeek": z["version"], "zeek_scripts": z["scripts"], "tshark": tshark_version},
        "keylog_status": manifest.get("keylog_status"),
        "keylog_used": keylog is not None,
        "zeek_logs": z["logs"],
        "packets": {
            "frames": len(rows),
            "ip_frames": sum(1 for r in rows if r["src_ip"]),
            "with_zeek_uid": len(uid_by_frame),
            "decrypted_frames": sum(r["decrypted"] for r in rows),
        },
        "consistency": {
            "zeek_tcp_connections": tcp_conns,
            "tshark_tcp_streams": tcp_streams,
            "match": tcp_conns == tcp_streams,
        },
        "tls_sessions": tls,
        "http_objects": {
            "entries": len(objects),
            "unique_files": len({o["sha256"] for o in objects}),
            "exported_by_tshark": exported,
            "decrypted": sum(1 for o in objects if o["decrypted"]),
        },
        "hosts": len(hosts),
        "warnings": warnings,
    }
    _write_json(case / "extract_summary.json", summary)
    log.register_artifact(case / "extract_summary.json", module=MODULE, tool="nfp extract")
    return summary
