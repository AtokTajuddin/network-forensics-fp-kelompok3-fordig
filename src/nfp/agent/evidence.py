"""Pembaca artefak Modul 3 dan 4. Semua nama berkas berasal dari kode."""

import json
import math
import re
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from functools import cached_property
from ipaddress import ip_address
from pathlib import Path

LOGS = {"conn", "dns", "http", "ssl", "files"}
LOG_FIELDS = {
    "uid",
    "conn_uids",
    "ts",
    "duration",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "query",
    "answers",
    "host",
    "method",
    "uri",
    "status_code",
    "server_name",
    "filename",
    "mime_type",
    "sha256",
    "fuid",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
}
META_FIELDS = {"filename", "sha256", "mime_type", "size_bytes", "uri", "uid", "zeek_uid", "conn_uids"}


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def epoch(value):
    if type(value) in (int, float) and math.isfinite(value):
        return float(value)
    if not isinstance(value, str):
        raise TypeError("Waktu harus berzona atau berupa detik Unix.")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("Zona waktu tidak tersedia.")
    return dt.timestamp()


def utc(value):
    return datetime.fromtimestamp(epoch(value), timezone.utc).isoformat().replace("+00:00", "Z")


def endpoint(value):
    """Terima IP, IPv4:port atau [IPv6]:port."""
    host, port = value, None
    if value.startswith("["):
        host, bracket, tail = value[1:].partition("]")
        if not bracket:
            raise ValueError("Format IPv6 tidak valid.")
        if tail:
            if not tail.startswith(":"):
                raise ValueError("Port tidak valid.")
            port = int(tail[1:])
    elif value.count(":") == 1:
        host, suffix = value.split(":")
        port = int(suffix)
    if "%" in host or (port is not None and not 0 <= port <= 65535):
        raise ValueError("Alamat jaringan tidak valid.")
    return str(ip_address(host)), port


def domain_key(value):
    return value.lower().removesuffix(".")


def domains(row):
    return {domain_key(row[k]) for k in ("query", "host", "server_name") if row.get(k)}


def uids(row):
    return as_list(row.get("uid") or row.get("zeek_uid") or row.get("conn_uids"))


def flow(conn):
    return (
        (str(ip_address(conn["id.orig_h"])), conn["id.orig_p"]),
        (str(ip_address(conn["id.resp_h"])), conn["id.resp_p"]),
    )


def span(conn):
    start = epoch(conn["ts"])
    duration = float(conn.get("duration") or 0)
    if not math.isfinite(duration) or duration < 0:
        raise ValueError("Durasi Zeek tidak valid.")
    # Zeek dan tshark dapat membulatkan waktu ke mikrodetik yang berbeda.
    return start - 1e-6, start + duration + 1e-6


def same_flow(packet, conn):
    src = (str(ip_address(packet["src_ip"])), packet["src_port"])
    dst = (str(ip_address(packet["dst_ip"])), packet["dst_port"])
    pair = flow(conn)
    return (
        (src, dst) in (pair, pair[::-1])
        and packet["proto"].lower() == conn["proto"].lower()
        and packet.get("zeek_uid", conn["uid"]) == conn["uid"]
    )


class Evidence:
    def __init__(self, case):
        self.root = Path(case).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Lokasi kasus harus berupa direktori.")

    def path(self, name):
        p = self.root / name
        if p.resolve() != p or p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1)):
            raise ValueError(f"Artefak harus berkas biasa di dalam kasus: {name}")
        return p

    def records(self, name):
        data = json.loads(self.path(name).read_text(encoding="utf-8-sig"))
        if not isinstance(data, list) or any(not isinstance(r, dict) for r in data):
            raise ValueError(f"{name} harus berisi daftar objek.")
        return data

    @cached_property
    def alerts(self):
        alerts = {}
        for raw in self.records("alerts.json"):
            row = {k: raw[k] for k in ("alert_id", "type", "src", "dst", "start_utc", "end_utc")}
            key = row["alert_id"]
            if not isinstance(key, str) or not re.fullmatch(r"[\w.:-]{1,100}", key) or key in alerts:
                raise ValueError("ID alert tidak valid atau ganda.")
            row["start_utc"], row["end_utc"] = utc(row["start_utc"]), utc(row["end_utc"])
            if epoch(row["end_utc"]) < epoch(row["start_utc"]):
                raise ValueError("Rentang waktu alert terbalik.")
            for k in ("src", "dst"):
                endpoint(row[k])
            for k in ("zeek_uid", "frame_number", "attack", "reasons"):
                row[k] = as_list(raw.get(k))
            if any(type(n) is not int or n < 1 for n in row["frame_number"]):
                raise ValueError("Nomor frame tidak valid.")
            if any(not isinstance(u, str) or not re.fullmatch(r"[\w.-]{1,100}", u) for u in row["zeek_uid"]):
                raise ValueError("UID tidak valid.")
            row["score"] = raw["score"] if raw.get("score") is not None else 0
            if type(row["score"]) not in (float, int) or not 0 <= row["score"] <= 100:
                raise ValueError("Skor alert tidak valid.")
            row["severity"] = raw.get("severity")
            alerts[key] = row
        return dict(sorted(alerts.items(), key=lambda item: (epoch(item[1]["start_utc"]), item[0])))

    @cached_property
    def hosts(self):
        return self.records("hosts.json") if self.path("hosts.json").exists() else []

    @cached_property
    def objects(self):
        for name in ("http_objects/index.json", "http_objects/metadata.json"):
            if self.path(name).exists():
                return [{k: v for k, v in r.items() if k in META_FIELDS} for r in self.records(name)]
        return []

    def log(self, kind):
        if kind not in LOGS:
            raise ValueError("Jenis log Zeek tidak diizinkan.")
        path = self.path(f"zeek/{kind}.log")
        if not path.exists():
            return
        with path.open(encoding="utf-8-sig") as stream:
            for line in stream:
                if line.strip():
                    data = json.loads(line)
                    if not isinstance(data, dict):
                        raise ValueError(f"Format {kind}.log harus JSON Lines.")
                    yield {k: v for k, v in data.items() if k in LOG_FIELDS}

    @cached_property
    def by_uid(self):
        # Hanya simpan baris terkait alert. Log lain tetap bisa dicari secara streaming.
        index = defaultdict(lambda: defaultdict(list))
        wanted = {uid for row in self.alerts.values() for uid in row["zeek_uid"]}
        for kind in sorted(LOGS):
            for row in self.log(kind):
                for uid in uids(row):
                    if uid in wanted:
                        index[uid][kind].append(row)
        return index

    def connection(self, uid):
        if uid in self.by_uid:
            matches = self.by_uid[uid]["conn"]
        elif any(uid in a["zeek_uid"] for a in self.alerts.values()):
            matches = []
        else:
            matches = [r for r in self.log("conn") if r.get("uid") == uid]
        if len(matches) != 1:
            raise ValueError("UID tidak ditemukan atau ambigu di conn.log.")
        return matches[0]

    def belongs(self, packet, conn):
        if not same_flow(packet, conn):
            return False
        start, end = span(conn)
        ts = epoch(packet["ts_utc"])
        if start <= ts <= end:
            return True
        # Zeek mengecualikan ACK penutup dari duration. Terima hanya jika awal
        # tcp.stream yang sama juga cocok dengan waktu mulai dan 5-tuple Zeek.
        stream = packet.get("tcp_stream")
        if ts < start or stream is None or conn["proto"].lower() != "tcp":
            return False
        with closing(self.packets(stream=stream)) as packets:
            first = next(packets, None)
        return (
            first is not None
            and same_flow(first, conn)
            and abs(epoch(first["ts_utc"]) - epoch(conn["ts"])) <= 1e-6
        )

    def packets(self, *, numbers=None, ip=None, port=None, stream=None):
        path = self.path("packets.sqlite")
        if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal")):
            raise ValueError("Gunakan indeks SQLite yang sudah selesai ditulis.")
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='packets'").fetchone():
                raise ValueError("Tabel packets tidak tersedia.")
            fields = {r["name"] for r in db.execute("PRAGMA table_info(packets)")}
            frame = "frame_number" if "frame_number" in fields else "frame.number"
            if not {frame, "ts_utc", "src_ip", "dst_ip", "src_port", "dst_port", "proto"} <= fields:
                raise ValueError("Skema packets.sqlite tidak sesuai kontrak.")
            uid = ", zeek_uid" if "zeek_uid" in fields else ""
            profile = "".join(
                f", {k}" for k in ("src_mac", "nbns_name", "kerberos_client", "target_classes") if k in fields
            )
            stream_field = "tcp_stream" if "tcp_stream" in fields else "tcp.stream"
            stream_col = f', "{stream_field}" AS tcp_stream' if stream_field in fields else ""
            sql = (
                f'SELECT "{frame}" AS frame_number, ts_utc, src_ip, dst_ip, src_port, dst_port, proto'
                f"{uid}{stream_col}{profile} FROM packets WHERE "
            )
            if stream is not None:
                if not stream_col:
                    return
                sql += f'"{stream_field}"=?'
                params = (stream,)
            elif numbers is not None:
                sql += f'"{frame}" IN (' + ",".join("?" for _ in numbers) + ")"
                params = numbers
            else:
                sql += "(src_ip=? AND src_port=?) OR (dst_ip=? AND dst_port=?)"
                params = (ip, port, ip, port)
            for packet in db.execute(sql + " ORDER BY frame_number", params):
                if type(packet["frame_number"]) is not int or packet["frame_number"] < 1:
                    raise ValueError("Nomor frame SQLite tidak valid.")
                yield dict(packet)
