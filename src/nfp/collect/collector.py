"""Modul 1 (Collect): validasi read-only .pcap/.pcapng, streaming metadata, dan salinan kerja.

Seluruh pembacaan bukti asli berjalan dalam mode read-only secara streaming
tanpa memuat seluruh berkas capture ke RAM. Salinan kerja hanya dibuat setelah
hash awal bukti asli tercatat oleh Modul 2 (Protect).
"""
from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Iterator

from nfp.protect.chain import sha256_file

PCAP_MAGICS: dict[bytes, tuple[str, float]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),  # microsecond little-endian
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),  # microsecond big-endian
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),  # nanosecond little-endian
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),  # nanosecond big-endian
}
PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAPNG_DSB_TYPE = 0x0000000A

MAX_PACKET_BYTES = 64 * 1024 * 1024
MAX_BLOCK_BYTES = 128 * 1024 * 1024

KEYLOG_PREFIXES = (
    "CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET",
    "EXPORTER_SECRET",
    "RSA",
)


class CollectError(Exception):
    """Berkas bukti atau keylog tidak valid, tidak dapat dibaca, atau rusak."""


def _iso_utc_micro(ts: float) -> str:
    return (
        dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _local_clock_offset_sec() -> int:
    offset = dt.datetime.now().astimezone().utcoffset()
    return int(offset.total_seconds()) if offset is not None else 0


def detect_capture_format(path: Path) -> str:
    """Periksa magic bytes berkas capture dan kembalikan 'pcap' atau 'pcapng'."""
    p = Path(path)
    if not p.is_file():
        raise CollectError(f"Berkas bukti tidak ditemukan: {p}")
    try:
        with p.open("rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        raise CollectError(f"Berkas bukti tidak bisa dibaca: {p} ({exc})") from exc

    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_SHB_MAGIC:
        return "pcapng"
    raise CollectError(
        f"Format capture tidak dikenali (bukan .pcap atau .pcapng valid): {p.name}"
    )


def _parse_idb_options(opt_bytes: bytes, endian: str) -> tuple[float, int]:
    """Ekstrak resolusi timestamp (if_tsresol) dan offset (if_tsoffset) dari opsi IDB."""
    ts_resol = 1e-6
    ts_offset = 0
    pos = 0
    length = len(opt_bytes)
    while pos + 4 <= length:
        opt_code, opt_len = struct.unpack(endian + "HH", opt_bytes[pos : pos + 4])
        pos += 4
        if opt_code == 0:  # opt_endofopt
            break
        if pos + opt_len > length:
            break
        val = opt_bytes[pos : pos + opt_len]
        if opt_code == 9 and opt_len >= 1:
            raw_res = val[0]
            if raw_res & 0x80:
                ts_resol = float(2 ** -(raw_res & 0x7F))
            else:
                ts_resol = float(10 ** -(raw_res & 0x7F))
        elif opt_code == 14 and opt_len == 8:
            ts_offset = struct.unpack(endian + "q", val)[0]
        padded = (opt_len + 3) & ~3
        pos += padded
    return ts_resol, ts_offset


def iter_capture_packets(
    path: Path,
    *,
    meta_out: dict | None = None,
) -> Iterator[tuple[int, float, int, bytes]]:
    """Iterasi paket .pcap/.pcapng secara streaming: (frame_number, ts_epoch, linktype, raw_bytes).

    Bila meta_out (dict) diberikan, isi 'format', 'has_dsb', dan 'linktypes'.
    """
    p = Path(path)
    fmt = detect_capture_format(p)
    if meta_out is not None:
        meta_out["format"] = fmt
        meta_out["has_dsb"] = False
        meta_out["linktypes"] = set()

    if fmt == "pcap":
        yield from _iter_pcap(p, meta_out)
    else:
        yield from _iter_pcapng(p, meta_out)


def _iter_pcap(path: Path, meta_out: dict | None) -> Iterator[tuple[int, float, int, bytes]]:
    with path.open("rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            raise CollectError("Header global PCAP terpotong (< 24 byte).")
        magic = ghdr[:4]
        endian, scale = PCAP_MAGICS[magic]
        _, _, _, _, _, linktype = struct.unpack(endian + "HHIIII", ghdr[4:24])
        if meta_out is not None:
            meta_out["linktypes"].add(linktype)

        frame_no = 0
        while True:
            phdr = fh.read(16)
            if not phdr:
                break
            if len(phdr) < 16:
                raise CollectError(f"Header paket PCAP terpotong pada frame {frame_no + 1}.")
            ts_sec, ts_sub, incl_len, _ = struct.unpack(endian + "IIII", phdr)
            if incl_len > MAX_PACKET_BYTES:
                raise CollectError(f"Ukuran paket PCAP tidak wajar ({incl_len} byte) pada frame {frame_no + 1}.")
            raw = fh.read(incl_len)
            if len(raw) < incl_len:
                raise CollectError(f"Data paket PCAP terpotong pada frame {frame_no + 1}.")
            frame_no += 1
            yield frame_no, float(ts_sec) + float(ts_sub) * scale, linktype, raw


def _iter_pcapng(path: Path, meta_out: dict | None) -> Iterator[tuple[int, float, int, bytes]]:
    with path.open("rb") as fh:
        endian = "<"
        interfaces: list[tuple[int, float, int]] = []
        frame_no = 0

        while True:
            btype_bytes = fh.read(4)
            if not btype_bytes:
                break
            if len(btype_bytes) < 4:
                raise CollectError("Blok pcapng terpotong pada header tipe.")

            if btype_bytes == PCAPNG_SHB_MAGIC:
                rest8 = fh.read(8)
                if len(rest8) < 8:
                    raise CollectError("Section Header Block pcapng terpotong.")
                bom = rest8[4:8]
                if bom == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                else:
                    raise CollectError("Byte-Order Magic pcapng tidak valid.")
                blen = struct.unpack(endian + "I", rest8[0:4])[0]
                if blen < 28 or blen > MAX_BLOCK_BYTES or blen % 4 != 0:
                    raise CollectError(f"Panjang Section Header Block pcapng tidak valid: {blen}")
                rem = fh.read(blen - 12)
                if len(rem) < blen - 12:
                    raise CollectError("Section Header Block pcapng terpotong.")
                trail_len = struct.unpack(endian + "I", rem[-4:])[0]
                if trail_len != blen:
                    raise CollectError("Panjang penutup Section Header Block pcapng tidak cocok.")
                interfaces = []
                continue

            blen_bytes = fh.read(4)
            if len(blen_bytes) < 4:
                raise CollectError("Header panjang blok pcapng terpotong.")
            btype = struct.unpack(endian + "I", btype_bytes)[0]
            blen = struct.unpack(endian + "I", blen_bytes)[0]
            if blen < 12 or blen > MAX_BLOCK_BYTES or blen % 4 != 0:
                raise CollectError(f"Panjang blok pcapng tidak valid: {blen} (tipe {btype:#x})")
            rem = fh.read(blen - 8)
            if len(rem) < blen - 8:
                raise CollectError(f"Isi blok pcapng terpotong (tipe {btype:#x}).")
            trail_len = struct.unpack(endian + "I", rem[-4:])[0]
            if trail_len != blen:
                raise CollectError(f"Panjang penutup blok pcapng tidak cocok (tipe {btype:#x}).")
            body = rem[:-4]

            if btype == 0x00000001:  # Interface Description Block
                if len(body) < 8:
                    raise CollectError("Interface Description Block pcapng terlalu pendek.")
                linktype = struct.unpack(endian + "H", body[0:2])[0]
                ts_resol, ts_offset = _parse_idb_options(body[8:], endian)
                interfaces.append((linktype, ts_resol, ts_offset))
                if meta_out is not None:
                    meta_out["linktypes"].add(linktype)
            elif btype == PCAPNG_DSB_TYPE:
                if meta_out is not None:
                    meta_out["has_dsb"] = True
            elif btype == 0x00000006:  # Enhanced Packet Block
                if len(body) < 20:
                    raise CollectError("Enhanced Packet Block pcapng terlalu pendek.")
                iface_id, ts_hi, ts_lo, caplen, _ = struct.unpack(endian + "IIIII", body[0:20])
                if 20 + caplen > len(body):
                    raise CollectError("Payload Enhanced Packet Block melebihi ukuran blok.")
                linktype, ts_resol, ts_offset = (
                    interfaces[iface_id] if iface_id < len(interfaces) else (1, 1e-6, 0)
                )
                ts_raw = (ts_hi << 32) | ts_lo
                ts = float(ts_offset) + float(ts_raw) * ts_resol
                frame_no += 1
                yield frame_no, ts, linktype, body[20 : 20 + caplen]
            elif btype == 0x00000003:  # Simple Packet Block
                if len(body) < 4:
                    raise CollectError("Simple Packet Block pcapng terlalu pendek.")
                orig_len = struct.unpack(endian + "I", body[0:4])[0]
                linktype = interfaces[0][0] if interfaces else 1
                frame_no += 1
                yield frame_no, 0.0, linktype, body[4 : 4 + min(orig_len, len(body) - 4)]
            elif btype == 0x00000002:  # Obsolete Packet Block
                if len(body) < 20:
                    raise CollectError("Packet Block pcapng terlalu pendek.")
                iface_id = struct.unpack(endian + "H", body[0:2])[0]
                ts_hi, ts_lo, caplen, _ = struct.unpack(endian + "IIII", body[4:20])
                linktype, ts_resol, ts_offset = (
                    interfaces[iface_id] if iface_id < len(interfaces) else (1, 1e-6, 0)
                )
                ts_raw = (ts_hi << 32) | ts_lo
                ts = float(ts_offset) + float(ts_raw) * ts_resol
                frame_no += 1
                yield frame_no, ts, linktype, body[20 : 20 + min(caplen, len(body) - 20)]


def validate_keylog(keylog_path: Path) -> dict:
    """Validasi berkas TLS SSLKEYLOGFILE eksternal (mode baca saja)."""
    p = Path(keylog_path)
    if not p.is_file():
        raise CollectError(f"Berkas TLS key log tidak ditemukan: {p}")
    size = p.stat().st_size
    if size == 0:
        raise CollectError(f"Berkas TLS key log kosong: {p}")

    valid_lines = 0
    total_non_empty = 0
    try:
        with p.open("r", encoding="utf-8", errors="strict") as fh:
            for idx, raw_line in enumerate(fh, 1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                total_non_empty += 1
                parts = line.split()
                if len(parts) >= 3 and parts[0] in KEYLOG_PREFIXES and re.fullmatch(r"[0-9a-fA-F]+", parts[1]):
                    valid_lines += 1
                if idx >= 10000 and valid_lines > 0:
                    break
    except (OSError, UnicodeDecodeError) as exc:
        raise CollectError(f"Berkas TLS key log bukan teks UTF-8 valid: {p} ({exc})") from exc

    if total_non_empty == 0 or valid_lines == 0:
        raise CollectError(
            f"Berkas TLS key log tidak memuat entri NSS SSLKEYLOGFILE yang valid (mis. CLIENT_RANDOM): {p.name}"
        )
    return {"path": str(p.resolve()), "size_bytes": size, "entries_checked": valid_lines}


def _probe_capinfos(path: Path) -> dict:
    """Perkaya metadata capture lewat capinfos bila terpasang di PATH (opsional)."""
    exe = shutil.which("capinfos")
    if not exe:
        return {}
    try:
        proc = subprocess.run(
            [exe, "-M", "-c", "-a", "-e", "-S", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if proc.returncode != 0:
        return {}

    extra: dict = {}
    for line in proc.stdout.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        k = key.strip().lower()
        v = val.strip()
        if k == "number of packets":
            try:
                extra["capinfos_packets"] = int(v.replace(",", "").split()[0])
            except ValueError:
                pass
        elif k == "earliest packet time":
            extra["capinfos_first"] = v
        elif k == "latest packet time":
            extra["capinfos_last"] = v
    return extra


def inspect_capture(path: Path) -> dict:
    """Inspeksi streaming PCAP/pcapng untuk menghitung paket, rentang waktu UTC, dan DSB."""
    p = Path(path).resolve()
    meta: dict = {}
    packets = 0
    first_ts: float | None = None
    last_ts: float | None = None

    for _, ts, _, _ in iter_capture_packets(p, meta_out=meta):
        packets += 1
        if ts > 0:
            if first_ts is None or ts < first_ts:
                first_ts = ts
            if last_ts is None or ts > last_ts:
                last_ts = ts

    info = {
        "file": p.name,
        "size_bytes": p.stat().st_size,
        "format": meta.get("format", "pcap"),
        "packets": packets,
        "first_utc": _iso_utc_micro(first_ts) if first_ts is not None else "",
        "last_utc": _iso_utc_micro(last_ts) if last_ts is not None else "",
        "clock_offset_sec": _local_clock_offset_sec(),
        "has_dsb": bool(meta.get("has_dsb", False)),
        "linktypes": sorted(meta.get("linktypes", set())),
    }
    capinfos_extra = _probe_capinfos(p)
    if capinfos_extra:
        info["capinfos"] = capinfos_extra
    return info


def _stream_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as f_in, dst.open("wb") as f_out:
        shutil.copyfileobj(f_in, f_out, length=1 << 20)


def collect_capture(
    pcap_path: Path,
    case_dir: Path,
    *,
    keylog_path: Path | None = None,
    custody=None,
    extractor_engine: str = "pending",
) -> dict:
    """Jalankan Modul 1 (Collect) sesuai RFC 3227 dan kontrak manifest.json Section 1.1.

    Urutan wajib:
    1. Validasi read-only bukti asli (+ keylog opsional) dan inspeksi streaming.
    2. Catat hash bukti asli lewat `custody.register_evidence(...)` SEBELUM menyalin.
    3. Salin bukti ke `<case_dir>/working/evidence.<ext>` (jangan ubah berkas asli).
    4. Tulis `manifest.json` sesuai kontrak dan daftarkan artefak Collect ke custody.
    """
    src_pcap = Path(pcap_path).resolve()
    case_root = Path(case_dir).resolve()
    case_root.mkdir(parents=True, exist_ok=True)

    info = inspect_capture(src_pcap)

    src_keylog: Path | None = None
    if keylog_path is not None:
        src_keylog = Path(keylog_path).resolve()
        validate_keylog(src_keylog)

    # Langkah 2: Catat hash bukti asli terlebih dahulu sebelum menyalin ke direktori kerja.
    if custody is not None:
        evidence_sha256 = custody.register_evidence(src_pcap, detail=info["format"])
    else:
        evidence_sha256 = sha256_file(src_pcap)

    keylog_sha256: str | None = None
    if src_keylog is not None:
        if custody is not None:
            keylog_sha256 = custody.register_evidence(src_keylog, detail="keylog")
        else:
            keylog_sha256 = sha256_file(src_keylog)

    # Langkah 3: Salin bukti ke working/evidence.<ext> secara streaming.
    ext = ".pcapng" if info["format"] == "pcapng" else ".pcap"
    working_dir = case_root / "working"
    working_pcap = working_dir / f"evidence{ext}"
    _stream_copy(src_pcap, working_pcap)

    working_keylog: Path | None = None
    if src_keylog is not None:
        working_keylog = working_dir / "sslkeys.log"
        _stream_copy(src_keylog, working_keylog)

    if src_keylog is not None:
        has_keylog = True
        keylog_source = "external"
    elif info["has_dsb"]:
        has_keylog = True
        keylog_source = "pcapng_dsb"
    else:
        has_keylog = False
        keylog_source = "none"

    manifest = {
        "file": info["file"],
        "size_bytes": info["size_bytes"],
        "format": info["format"],
        "packets": info["packets"],
        "first_utc": info["first_utc"],
        "last_utc": info["last_utc"],
        "clock_offset_sec": info["clock_offset_sec"],
        "has_keylog": has_keylog,
        "keylog_source": keylog_source,
        "extractor_engine": extractor_engine,
        "evidence_sha256": evidence_sha256,
    }
    manifest_path = case_root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if custody is not None:
        custody.register_artifact(working_pcap, module="collect")
        if working_keylog is not None:
            custody.register_artifact(working_keylog, module="collect")
        custody.register_artifact(manifest_path, module="collect")

    return {
        "manifest": manifest,
        "manifest_path": manifest_path,
        "working_pcap": working_pcap,
        "working_keylog": working_keylog,
        "evidence_sha256": evidence_sha256,
        "keylog_sha256": keylog_sha256,
    }
