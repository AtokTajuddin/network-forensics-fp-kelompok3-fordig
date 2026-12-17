"""Pembaca artefak ekstraksi (Zeek JSON, packets.sqlite, http_objects) dan penulis alerts.json."""
from contextlib import closing
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3

SQLITE_CHUNK_SIZE = 500


def read_zeek_jsonl(path: Path) -> list[dict]:
    """Baca berkas log Zeek berformat JSON Lines (UTF-8 / UTF-8 BOM); kembalikan [] bila belum ada."""
    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        records.append(json.loads(line))
    return records


def read_http_objects(case_dir: Path) -> list[dict]:
    """Baca http_objects/index.json dan/atau http_objects/metadata.json (deduplikasi)."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for rel in ("http_objects/index.json", "http_objects/metadata.json"):
        path = Path(case_dir) / rel
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, list):
            continue
        for item in data:
            if not isinstance(item, dict):
                continue
            uid = str(item.get("zeek_uid") or item.get("uid") or "")
            sha = str(item.get("sha256") or "").lower()
            key = (uid, sha)
            if sha and key in seen:
                continue
            if sha:
                seen.add(key)
            out.append(item)
    return out


def parse_ts(ts: float | int | str | None) -> float | None:
    """Konversi epoch float/int atau string ISO-8601 ke epoch float UTC (atau None)."""
    if ts is None or isinstance(ts, bool):
        return None
    if isinstance(ts, (int, float)):
        return float(ts) if math.isfinite(ts) else None
    if isinstance(ts, str):
        raw = ts.strip()
        if not raw:
            return None
        try:
            val = float(raw)
            return val if math.isfinite(val) else None
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return None


def format_utc(ts: float | int | str | None) -> str:
    """Konversi timestamp epoch/ISO ke string ISO-8601 UTC presisi mikrodetik."""
    val = parse_ts(ts)
    if val is None:
        return ""
    return datetime.fromtimestamp(val, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def open_packets_db(sqlite_path: Path | None) -> sqlite3.Connection | None:
    """Buka packets.sqlite dalam mode read-only immutable dengan URI aman lintas OS."""
    if not sqlite_path or not Path(sqlite_path).is_file():
        return None
    try:
        uri = Path(sqlite_path).resolve().as_uri() + "?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        return conn
    except sqlite3.Error:
        return None


def _lookup_with_conn(
    conn: sqlite3.Connection,
    uids: list[str],
    conn_records: list[dict] | None = None,
) -> list[int]:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(packets)").fetchall()}
    frame_col = "frame_number" if "frame_number" in cols else "frame.number"
    if frame_col not in cols:
        return []

    found: set[int] = set()
    if "zeek_uid" in cols:
        for i in range(0, len(uids), SQLITE_CHUNK_SIZE):
            chunk = uids[i : i + SQLITE_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f'SELECT DISTINCT "{frame_col}" FROM packets WHERE zeek_uid IN ({placeholders})',
                chunk,
            ).fetchall()
            for r in rows:
                if r[0] is not None:
                    found.add(int(r[0]))
        if found:
            return sorted(found)

    # Fallback korelasi 5-tuple dua arah + jendela waktu [ts - 1e-6, ts + duration + 1e-6]
    required = {"ts_utc", "src_ip", "dst_ip", "src_port", "dst_port", "proto"}
    if not conn_records or not required <= cols:
        return sorted(found)

    uid_set = set(uids)
    for rec in conn_records:
        if rec.get("uid") not in uid_set:
            continue
        oh, op = rec.get("id.orig_h"), rec.get("id.orig_p")
        rh, rp = rec.get("id.resp_h"), rec.get("id.resp_p")
        proto = str(rec.get("proto", "")).lower()
        ts = parse_ts(rec.get("ts"))
        if not (oh and rh and op is not None and rp is not None and proto and ts is not None):
            continue
        dur = float(rec.get("duration") or 0.0)
        start = ts - 1e-6
        end = ts + max(0.0, dur) + 1e-6
        rows = conn.execute(
            f'SELECT "{frame_col}", ts_utc FROM packets WHERE lower(proto)=? AND ('
            "(src_ip=? AND src_port=? AND dst_ip=? AND dst_port=?) OR "
            "(src_ip=? AND src_port=? AND dst_ip=? AND dst_port=?))",
            (proto, str(oh), int(op), str(rh), int(rp), str(rh), int(rp), str(oh), int(op)),
        ).fetchall()
        for fno, ts_raw in rows:
            pkt_ts = parse_ts(ts_raw)
            if fno is not None and pkt_ts is not None and start <= pkt_ts <= end:
                found.add(int(fno))
    return sorted(found)


def lookup_frame_numbers(
    sqlite_path: Path | None,
    uids: list[str],
    conn_records: list[dict] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> list[int]:
    """Ambil daftar frame.number dari packets.sqlite berdasarkan zeek_uid atau fallback 5-tuple."""
    clean_uids = sorted({u for u in uids if u})
    if not clean_uids:
        return []
    try:
        if db_conn is not None:
            return _lookup_with_conn(db_conn, clean_uids, conn_records=conn_records)
        opened = open_packets_db(sqlite_path)
        if opened is None:
            return []
        with closing(opened) as conn:
            return _lookup_with_conn(conn, clean_uids, conn_records=conn_records)
    except sqlite3.Error:
        return []


def write_alerts(alerts: list[dict], out_path: Path) -> Path:
    """Tulis daftar alert ke berkas JSON dengan format rapi dan deterministik."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(alerts, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path
