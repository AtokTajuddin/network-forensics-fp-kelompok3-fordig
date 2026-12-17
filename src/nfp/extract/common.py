"""Bagian bersama Modul 3: pencarian alat, versi, pemanggilan tshark, dan konversi waktu."""
import calendar
import datetime as dt
import shutil
import subprocess
from decimal import Decimal, InvalidOperation
from functools import lru_cache

SEP = "\x1f"  # pemisah kolom tshark: tidak mungkin muncul di header HTTP yang sah
AGG = "\x1e"  # pemisah nilai berulang dalam satu kolom
TIMEOUT = 3600


class ExtractError(Exception):
    """Ekstraksi tidak bisa dilanjutkan. Pesannya ditampilkan apa adanya ke pengguna."""


def find_tool(name, label):
    exe = shutil.which(name)
    if not exe:
        raise ExtractError(
            f"{label} tidak ditemukan ({name}). Jalankan di image worker yang sudah berisi Zeek dan tshark, "
            "lihat docs/m1-m3-collect-extract.md bagian 'Menjalankan dengan Docker'"
        )
    return exe


def run(cmd, label, cwd=None, timeout=TIMEOUT):
    try:
        res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        raise ExtractError(f"{label} melewati batas waktu {timeout} detik") from None
    if res.returncode != 0:
        tail = [line for line in (res.stderr or res.stdout).splitlines() if line.strip()][-3:]
        raise ExtractError(f"{label} gagal (kode {res.returncode}): {' | '.join(tail) or '-'}")
    return res


def first_line(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return lines[0] if lines else None


@lru_cache(maxsize=4)
def tshark_fields(tshark):
    """Nama field yang dikenal tshark terpasang, supaya beda versi tidak membuat perintah gagal."""
    out = subprocess.run([tshark, "-G", "fields"], capture_output=True, text=True, timeout=300).stdout
    return frozenset(line.split("\t")[2] for line in out.splitlines() if line.count("\t") >= 2)


def tshark_cmd(tshark, pcap, fields, keylog=None, display_filter=None):
    known = tshark_fields(tshark)
    used = [f for f in fields if f.startswith("_ws.col.") or f in known]
    cmd = [tshark, "-n", "-r", str(pcap)]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    if display_filter:
        cmd += ["-Y", display_filter]
    cmd += ["-T", "fields", "-E", f"separator={SEP}", "-E", "occurrence=a", "-E", f"aggregator={AGG}",
            "-E", "quote=n"]
    for f in used:
        cmd += ["-e", f]
    return cmd, used


def iter_rows(output, used, wanted):
    """Ubah keluaran tshark menjadi dict {field: [nilai]} untuk setiap field di wanted."""
    # Bukan splitlines(): fungsi itu juga memotong di \x1e (AGG) dan \x1c-\x1d.
    for line in output.split("\n"):
        cols = line.rstrip("\r").split(SEP)
        if len(cols) != len(used):
            continue
        got = dict(zip(used, cols, strict=True))
        yield {f: [v for v in got.get(f, "").split(AGG) if v != ""] for f in wanted}


def epoch_ns(text):
    """"1793329200.123456789" -> nanodetik (integer, tanpa pembulatan float)."""
    sec, _, frac = text.strip().partition(".")
    return int(sec) * 1_000_000_000 + int((frac + "000000000")[:9])


def iso_ns(text):
    """ISO 8601 UTC dari Zeek ("...T03:00:02.170000Z") -> nanodetik."""
    t = dt.datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    return calendar.timegm(t.utctimetuple()) * 1_000_000_000 + t.microsecond * 1000


def zeek_ns(value):
    """`ts` Zeek -> nanodetik. Terima detik epoch (bawaan Zeek) maupun ISO 8601."""
    if isinstance(value, bool):
        raise ValueError("ts tidak valid")
    if isinstance(value, (int, float)):
        return int((Decimal(repr(value)) * 1_000_000_000).to_integral_value())
    text = str(value).strip()
    try:
        return int((Decimal(text) * 1_000_000_000).to_integral_value())
    except InvalidOperation:
        return iso_ns(text)


def ns_utc(ns):
    sec, rem = divmod(ns, 1_000_000_000)
    t = dt.datetime.fromtimestamp(sec, dt.timezone.utc).replace(microsecond=rem // 1000)
    return t.isoformat(timespec="microseconds").replace("+00:00", "Z")


def truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes")
