"""Ekspor objek HTTP (termasuk HTTPS yang terdekripsi key log) ke http_objects/ secara aman.

- Objek disimpan sebagai <sha256>.bin.quarantine, mode 0444 (tanpa izin eksekusi), tidak pernah dibuka
  selain untuk di-hash. Nama asli hanya dicatat di metadata.
- tshark --export-objects http mengekspor badan pesan; lintasan field http.file_data memberi metadata
  per frame (URI, Content-Type, arah, stream) dan dicocokkan lewat SHA-256.
- index.json: satu entri per pesan HTTP berbadan, ditambah objek ekspor yang tidak punya frame.
"""
import hashlib
import os
import posixpath
import shutil
from pathlib import Path
from urllib.parse import urlsplit

from nfp.extract.common import ExtractError, epoch_ns, iter_rows, ns_utc, run, tshark_cmd

SUFFIX = ".bin.quarantine"
FIELDS = [
    "frame.number", "frame.time_epoch", "frame.protocols", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream", "http.request.method", "http.request.full_uri",
    "http.request_in", "http.response.code", "http.content_type", "http.file_data",
]


def _store(out_dir, data):
    digest = hashlib.sha256(data).hexdigest()
    dst = out_dir / f"{digest}{SUFFIX}"
    if not dst.exists():
        with open(dst, "xb") as f:
            f.write(data)
        os.chmod(dst, 0o444)
    return digest, dst.name


def _name_from_uri(uri):
    path = urlsplit(uri or "").path
    return posixpath.basename(path) or None


def export_objects(pcap, out_dir, tshark, keylog=None, uid_by_frame=None, zeek_files=None):
    """Return daftar entri index.json. out_dir belum boleh ada."""
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise ExtractError(f"{out_dir} sudah ada; ekstraksi tidak menimpa artefak lama")
    uid_by_frame = uid_by_frame or {}
    by_sha = {}
    for z in zeek_files or []:
        if z.get("sha256"):
            by_sha.setdefault(z["sha256"], z)

    # 1. Metadata + isi per pesan HTTP berbadan.
    cmd, used = tshark_cmd(tshark, pcap, FIELDS, keylog=keylog, display_filter="http.file_data")
    meta = list(iter_rows(run(cmd, "tshark (metadata objek HTTP)").stdout, used, FIELDS))
    requests = {}
    for f in meta:
        if f["http.request.method"]:
            requests[f["frame.number"][0]] = f

    out_dir.mkdir()
    entries, seen = [], set()
    for f in meta:
        try:
            body = bytes.fromhex(f["http.file_data"][0]) if f["http.file_data"] else b""
        except ValueError:  # versi tshark yang mencetak badan sebagai teks: ambil dari --export-objects saja
            body = b""
        if not body:
            continue
        digest, stored = _store(out_dir, body)
        is_req = bool(f["http.request.method"])
        req = f if is_req else requests.get((f["http.request_in"] or [None])[0])
        uri = (f["http.request.full_uri"] or (req or {}).get("http.request.full_uri") or [None])[0]
        frame = int(f["frame.number"][0])
        layers = (f["frame.protocols"] or [""])[0].split(":")
        z = by_sha.get(digest, {})
        entries.append({
            "frame_number": frame,
            "ts_utc": ns_utc(epoch_ns(f["frame.time_epoch"][0])),
            "direction": "request" if is_req else "response",
            "method": (f["http.request.method"] or (req or {}).get("http.request.method") or [None])[0],
            "status_code": int(f["http.response.code"][0]) if f["http.response.code"] else None,
            "uri": uri,
            "filename": _name_from_uri(uri) or stored,
            "src": (f["ip.src"] or f["ipv6.src"] or [None])[-1],
            "dst": (f["ip.dst"] or f["ipv6.dst"] or [None])[-1],
            "src_port": int(f["tcp.srcport"][-1]) if f["tcp.srcport"] else None,
            "dst_port": int(f["tcp.dstport"][-1]) if f["tcp.dstport"] else None,
            "tcp_stream": int(f["tcp.stream"][-1]) if f["tcp.stream"] else None,
            "zeek_uid": uid_by_frame.get(frame),
            "content_type": f["http.content_type"][0] if f["http.content_type"] else None,
            "mime_type": z.get("mime_type") or (f["http.content_type"][0].split(";")[0].strip()
                                                if f["http.content_type"] else None),
            "zeek_fuid": z.get("fuid"),
            "size_bytes": len(body),
            "sha256": digest,
            "stored_as": f"http_objects/{stored}",
            "decrypted": "tls" in layers,
        })
        seen.add(digest)

    # 2. Ekspor bawaan tshark sebagai pembanding: objek yang tidak tertangkap lintasan field tetap disimpan.
    tmp = out_dir.with_name(".export-tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir()
    exported = 0
    try:
        cmd = [tshark, "-n", "-r", str(pcap)]
        if keylog:
            cmd += ["-o", f"tls.keylog_file:{keylog}"]
        run(cmd + ["-q", "--export-objects", f"http,{tmp}"], "tshark --export-objects")
        for entry in sorted(os.scandir(tmp), key=lambda e: e.name):
            if not entry.is_file(follow_symlinks=False):
                continue
            with open(entry.path, "rb") as fh:
                data = fh.read()
            exported += 1
            if not data:
                continue
            digest, stored = _store(out_dir, data)
            if digest in seen:
                continue
            seen.add(digest)
            z = by_sha.get(digest, {})
            entries.append({
                "frame_number": None, "ts_utc": None, "direction": None, "method": None, "status_code": None,
                "uri": None, "filename": entry.name[:200], "src": None, "dst": None, "src_port": None,
                "dst_port": None, "tcp_stream": None, "zeek_uid": (z.get("uid") or None), "content_type": None,
                "mime_type": z.get("mime_type"), "zeek_fuid": z.get("fuid"), "size_bytes": len(data),
                "sha256": digest, "stored_as": f"http_objects/{stored}", "decrypted": None,
                "note": "hanya dari --export-objects, frame tidak diketahui",
            })
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    entries.sort(key=lambda e: (e["frame_number"] is None, e["frame_number"] or 0, e["sha256"]))
    return entries, exported
