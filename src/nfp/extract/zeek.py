"""Jalankan Zeek secara luring dan simpan log JSON ke <kasus>/zeek/.

`ts` memakai bawaan Zeek: detik epoch UTC (angka). Modul 4 (Detect) menghitung interval dari angka ini,
jadi jangan diganti ke ISO 8601 tanpa menyesuaikan Detect.
"""
import json
import shutil
from pathlib import Path

from nfp.extract.common import ExtractError, find_tool, first_line, run

CONTRACT_LOGS = ("conn", "dns", "http", "ssl", "files")  # wajib ada (boleh kosong) sesuai kontrak data
# Tidak memakai "local": site/local.zeek memuat detect-MHR yang melakukan lookup DNS ke internet.
SCRIPTS = (
    "frameworks/files/hash-all-files",  # md5/sha1/sha256 di files.log
    "policy/protocols/conn/mac-logging",  # orig_l2_addr/resp_l2_addr di conn.log untuk profil host
)
OPTIONS = ("LogAscii::use_json=T",)


def zeek_version(exe):
    line = first_line([exe, "--version"]) or ""  # "zeek version 9.0.2" (dengan jalur lengkap bila absolut)
    return f"zeek {line.split()[-1]}" if line else "zeek"


def has_ja4(exe):
    """Plugin JA4 terpasang di image worker; di instalasi Zeek biasa umumnya tidak ada."""
    try:
        return "ja4" in run([exe, "-N"], "zeek -N", timeout=60).stdout.lower()
    except ExtractError:
        return False


def run_zeek(pcap, out_dir, zeek="zeek"):
    """Return {"version", "scripts", "logs": {nama: jumlah_baris}}. out_dir belum boleh ada."""
    exe = find_tool(zeek, "Zeek")
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise ExtractError(f"{out_dir} sudah ada; ekstraksi tidak menimpa artefak lama")
    scripts = list(SCRIPTS) + (["ja4"] if has_ja4(exe) else [])
    tmp = out_dir.with_name(".zeek-tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir()
    try:
        # -D: seed acak nol, jadi uid koneksi sama setiap kali rekaman yang sama diproses.
        # -C: abaikan checksum (offload NIC membuat checksum di rekaman sering salah).
        run([exe, "-D", "-C", "-r", str(Path(pcap).resolve()), *scripts, *OPTIONS], "Zeek", cwd=tmp)
        out_dir.mkdir()
        for f in sorted(tmp.glob("*.log")):
            shutil.move(str(f), out_dir / f.name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for name in CONTRACT_LOGS:
        (out_dir / f"{name}.log").touch()
    return {"version": zeek_version(exe), "scripts": scripts, "logs": count_logs(out_dir)}


def count_logs(out_dir):
    counts = {}
    for f in sorted(Path(out_dir).glob("*.log")):
        with f.open(encoding="utf-8") as stream:
            counts[f.stem] = sum(1 for line in stream if line.strip())
    return counts


def read_log(out_dir, name):
    path = Path(out_dir) / f"{name}.log"
    if not path.is_file():
        return []
    rows = []
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if line.startswith("{"):
                rows.append(json.loads(line))
    return rows
