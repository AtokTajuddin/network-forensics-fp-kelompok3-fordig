"""Pembaca artefak ekstraksi (Zeek JSON, packets.sqlite) dan penulis alerts.json."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3


def read_zeek_jsonl(path: Path) -> list[dict]:
    """Baca berkas log Zeek berformat JSON Lines; kembalikan [] bila berkas belum ada."""
    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        records.append(json.loads(line))
    return records


def format_utc(ts: float | int | str | None) -> str:
    """Konversi timestamp epoch/ISO ke string UTC 'YYYY-MM-DDTHH:MM:SSZ'."""
    if ts is None:
        return ""
    if isinstance(ts, str):
        return ts if ts.endswith("Z") else f"{ts}Z"
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lookup_frame_numbers(sqlite_path: Path | None, uids: list[str]) -> list[int]:
    """Ambil daftar frame.number dari packets.sqlite berdasarkan zeek_uid (opsional).

    Mengembalikan [] bila packets.sqlite belum tersedia atau skema belum dibuat.
    """
    if not sqlite_path or not sqlite_path.is_file() or not uids:
        return []
    try:
        with closing(sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)) as conn:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(packets)").fetchall()}
            frame_col = "frame_number" if "frame_number" in cols else "frame.number"
            if frame_col not in cols or "zeek_uid" not in cols:
                return []
            placeholders = ",".join("?" for _ in uids)
            rows = conn.execute(
                f'SELECT DISTINCT "{frame_col}" FROM packets WHERE zeek_uid IN ({placeholders}) ORDER BY "{frame_col}"',
                uids,
            ).fetchall()
            return [int(r[0]) for r in rows if r[0] is not None]
    except sqlite3.Error:
        return []


def write_alerts(alerts: list[dict], out_path: Path) -> Path:
    """Tulis daftar alert ke berkas JSON dengan format rapi dan deterministik."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(alerts, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path
