"""Modul 1 (Collect): terima bukti, catat hash awal, buat salinan kerja, tulis manifest.json.

Urutan sesuai RFC 3227 dan rencana proyek:
1. Bukti dibaca sekali (mode baca saja), formatnya divalidasi dari magic number.
2. Hash SHA-256 bukti dan key log dicatat Modul 2 (custody.jsonl) sebelum ada salinan.
3. Salinan kerja ditulis ke <kasus>/work/ lalu hash-nya dicocokkan dengan hash awal.
4. Ringkasan dicek silang dengan capinfos (bila tersedia), lalu manifest.json ditulis.

    from nfp.collect import collect
    manifest, log = collect("evidence/case.pcapng", "cases/case_01", keylog="evidence/sslkeys.log")
"""
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
from decimal import Decimal, InvalidOperation
from pathlib import Path

from nfp.collect.capture import CaptureError, ns_to_utc, parse_capture
from nfp.collect.keylog import KeylogError, inspect_keylog
from nfp.protect import CustodyLog

MODULE = "collect"
WORK_DIR = "work"
MANIFEST = "manifest.json"
SCHEMA = "nfp.manifest/1"


class CollectError(Exception):
    """Bukti ditolak atau kasus tidak bisa dibuat. Pesannya ditampilkan apa adanya ke pengguna."""


def safe_name(name, fallback):
    """Nama berkas aman untuk salinan kerja: tanpa folder, spasi, atau karakter aneh."""
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name).lstrip(".")[:100]
    return clean or fallback


def _read_input(path, label):
    path = Path(path)
    if path.is_symlink():
        raise CollectError(f"{label} berupa symlink, berikan berkas aslinya: {path}")
    try:
        st = path.stat()
    except FileNotFoundError:
        raise CollectError(f"{label} tidak ditemukan: {path}") from None
    if not stat.S_ISREG(st.st_mode):
        raise CollectError(f"{label} harus berkas biasa: {path}")
    with open(path, "rb") as f:  # mode baca saja
        return f.read()


def local_clock(now=None):
    """Selisih jam sistem lokal terhadap UTC saat akuisisi (RFC 3227)."""
    if now is None or now.tzinfo is None:
        now = (now or dt.datetime.now()).astimezone()
    off = now.utcoffset() or dt.timedelta(0)
    minutes = int(off.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    hh, mm = divmod(abs(minutes), 60)
    return {"utc_offset": f"{sign}{hh:02d}:{mm:02d}", "timezone": now.tzname()}


def capinfos_check(path, info, capinfos="capinfos"):
    """Bandingkan jumlah paket dan rentang waktu dengan capinfos. Return (laporan, peringatan)."""
    exe = shutil.which(capinfos)
    if not exe:
        return None, ["capinfos tidak tersedia; ringkasan hanya dari parser internal"]
    try:
        version = subprocess.run([exe, "-v"], capture_output=True, text=True, timeout=30).stdout.splitlines()[0]
        res = subprocess.run([exe, "-T", "-M", "-r", "-c", "-a", "-e", "-S", str(path)],
                             capture_output=True, text=True, timeout=600)
    except (OSError, IndexError, subprocess.TimeoutExpired) as exc:
        return None, [f"capinfos gagal dijalankan: {exc}"]
    if res.returncode != 0:
        msg = (res.stderr or res.stdout).strip().splitlines()
        raise CollectError(f"capinfos menolak berkas: {msg[-1] if msg else 'kode ' + str(res.returncode)}")
    cols = res.stdout.strip().split("\t")
    report = {"version": version.strip()}
    warnings = []
    try:
        report["packet_count"] = int(cols[1])
        times = [_epoch_ns(c) for c in cols[2:4]]
    except (IndexError, ValueError, InvalidOperation):
        return report, [f"keluaran capinfos tidak dikenali: {res.stdout.strip()[:200]}"]
    report["first_packet_utc"], report["last_packet_utc"] = (ns_to_utc(t) for t in times)
    ours = (info.first_ns, info.last_ns)
    report["match"] = report["packet_count"] == info.packet_count and all(
        a is None or b is None or abs(a - b) <= 1000 for a, b in zip(times, ours, strict=True)  # toleransi 1 µs
    )
    if report["packet_count"] != info.packet_count:
        warnings.append(f"jumlah paket berbeda: parser {info.packet_count}, capinfos {report['packet_count']}")
    elif not report["match"]:
        warnings.append("rentang waktu berbeda antara parser internal dan capinfos")
    return report, warnings


def _epoch_ns(text):
    text = text.strip()
    if not text or text.lower() in ("n/a", "-"):
        return None
    return int(Decimal(text) * 1_000_000_000)


def collect(pcap, case_dir, keylog=None, log=None, capinfos="capinfos"):
    """Jalankan Modul 1. Return (manifest, CustodyLog). Gagal -> CollectError, kasus tidak dibuat."""
    pcap = Path(pcap)
    case_dir = Path(case_dir).resolve()
    data = _read_input(pcap, "bukti")
    if case_dir == pcap.resolve().parent or case_dir in pcap.resolve().parents:
        raise CollectError("bukti asli tidak boleh berada di dalam direktori kasus")
    if log is None and case_dir.exists() and any(case_dir.iterdir()):
        raise CollectError(f"direktori kasus sudah berisi berkas, pakai direktori baru: {case_dir}")
    try:
        info = parse_capture(data)
    except CaptureError as exc:
        raise CollectError(f"bukti ditolak: {exc}") from None
    if info.packet_count == 0:
        raise CollectError("bukti ditolak: rekaman tidak berisi paket")
    digest = hashlib.sha256(data).hexdigest()

    key_data = key_info = None
    if keylog is not None:
        key_data = _read_input(keylog, "key log")
        try:
            key_info = inspect_keylog(key_data)
        except KeylogError as exc:
            raise CollectError(f"key log ditolak: {exc}") from None

    # Semua validasi lulus. Baru sekarang kasus dibuat dan hash awal dicatat Modul 2.
    log = log or CustodyLog(case_dir)
    recorded = log.register_evidence(pcap, detail=info.format)
    if recorded != digest:
        raise CollectError("bukti berubah selama dibaca (hash berbeda), hentikan dan amankan berkas")
    if key_data is not None:
        key_digest = log.register_evidence(keylog, detail="keylog")
        if key_digest != hashlib.sha256(key_data).hexdigest():
            raise CollectError("key log berubah selama dibaca (hash berbeda)")

    work = case_dir / WORK_DIR
    work.mkdir(exist_ok=True)
    work_pcap = _write_copy(work / safe_name(pcap.name, f"bukti.{info.format}"), data, digest, 0o444)
    log.register_artifact(work_pcap, module=MODULE, tool="nfp collect (salinan kerja)")
    work_key = None
    if key_data is not None:
        work_key = _write_copy(work / safe_name(Path(keylog).name, "sslkeys.log"), key_data, key_digest, 0o400)
        log.register_artifact(work_key, module=MODULE, tool="nfp collect (salinan kerja)")

    cap_report, warnings = capinfos_check(work_pcap, info, capinfos)
    if info.out_of_order:
        warnings.append(f"{info.out_of_order} paket tidak urut waktu; rentang memakai waktu terkecil dan terbesar")
    if info.dsb and not any(d["type"] == "TLS key log" for d in info.dsb):
        warnings.append("DSB tertanam bukan TLS key log, tidak dipakai untuk dekripsi TLS")

    manifest = {
        "schema": SCHEMA,
        "file_name": pcap.name,
        "size_bytes": len(data),
        "sha256": digest,
        "format": info.format,
        "packet_count": info.packet_count,
        "first_packet_utc": ns_to_utc(info.first_ns),
        "last_packet_utc": ns_to_utc(info.last_ns),
        "duration_seconds": (
            round((info.last_ns - info.first_ns) / 1e9, 6) if info.first_ns is not None else None
        ),
        "keylog_status": keylog_status(key_info, info.dsb),
        "keylog": None if key_info is None else {
            "file_name": Path(keylog).name,
            "sha256": key_digest,
            "size_bytes": len(key_data),
            "working_copy": work_key.relative_to(case_dir).as_posix(),
            **key_info,
        },
        "dsb": info.dsb,
        "capture": info.as_dict(),
        "source_path": str(pcap.resolve()),
        "working_copy": work_pcap.relative_to(case_dir).as_posix(),
        "collected_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "local_clock": local_clock(),
        "tools": {"python": platform.python_version(), "capinfos": cap_report and cap_report.get("version")},
        "capinfos": cap_report,
        "warnings": warnings,
    }
    path = case_dir / MANIFEST
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log.register_artifact(path, module=MODULE, tool=(cap_report or {}).get("version") or "nfp collect")
    return manifest, log


def keylog_status(key_info, dsb):
    embedded = any(d["type"] == "TLS key log" for d in dsb)
    if key_info and embedded:
        return "eksternal + tertanam (DSB)"
    if key_info:
        return "eksternal"
    if embedded:
        return "tertanam (DSB)"
    return "tidak ada"


def _write_copy(dst, data, digest, mode):
    if dst.exists():
        raise CollectError(f"salinan kerja sudah ada: {dst}")
    with open(dst, "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(dst, mode)
    with open(dst, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != digest:
            raise CollectError(f"salinan kerja tidak identik dengan bukti: {dst}")
    return dst
