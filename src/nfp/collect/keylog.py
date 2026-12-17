"""Validasi berkas TLS key log (format NSS SSLKEYLOGFILE) tanpa pernah menampilkan isinya.

Baris yang dikenali: LABEL <hex> <hex>. Komentar (#) dan baris kosong dilewati.
Yang dicatat ke manifest hanya jumlah baris per label, bukan rahasianya.
"""
import re

LABELS = {
    "CLIENT_RANDOM",  # TLS 1.2 ke bawah: client random -> master secret
    "RSA",  # 8 byte awal pre-master terenkripsi -> pre-master secret
    "PMS_CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",  # TLS 1.3
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET",
    "EXPORTER_SECRET",
}
MAX_SIZE = 64 * 1024 * 1024
LINE = re.compile(r"([A-Z_0-9]+) ([0-9A-Fa-f]{16,}) ([0-9A-Fa-f]{32,})")


class KeylogError(Exception):
    """Berkas yang diberikan bukan TLS key log yang bisa dipakai."""


def inspect_keylog(data):
    """Return {"valid_lines", "invalid_lines", "labels": {label: jumlah}}. Tolak bila tidak ada baris valid."""
    if len(data) > MAX_SIZE:
        raise KeylogError(f"key log terlalu besar ({len(data)} byte), batas {MAX_SIZE} byte")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise KeylogError("key log harus teks ASCII (format NSS SSLKEYLOGFILE)") from None
    labels, invalid = {}, 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = LINE.fullmatch(line)
        if m and m.group(1) in LABELS:
            labels[m.group(1)] = labels.get(m.group(1), 0) + 1
        else:
            invalid += 1
    valid = sum(labels.values())
    if not valid:
        raise KeylogError(
            "key log tidak memuat satu pun baris valid (contoh: CLIENT_RANDOM <hex> <hex>); "
            f"{invalid} baris tidak dikenali"
        )
    return {"valid_lines": valid, "invalid_lines": invalid, "labels": dict(sorted(labels.items()))}
