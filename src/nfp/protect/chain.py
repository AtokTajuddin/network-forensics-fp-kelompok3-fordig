"""Format custody.jsonl: cara satu baris dibuat dan cara rantainya diperiksa.

Setiap baris menyimpan dua hash:
  entry_hash  SHA-256 isi baris itu sendiri. Menunjuk tepat baris yang diedit,
              termasuk baris terakhir yang belum punya penerus.
  prev_hash   SHA-256 baris sebelumnya. Menangkap baris yang dihapus, disisipkan,
              ditukar, atau diedit lalu dihitung ulang entry_hash-nya.
"""
import hashlib
import json

GENESIS = "0" * 64  # prev_hash untuk baris pertama
FIELDS = {"ts_utc", "action", "module", "path", "sha256", "tool", "detail", "prev_hash", "entry_hash"}


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    """Hash berkas per 1 MiB, mode baca saja, supaya pcap besar tidak memenuhi RAM."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def canon(entry):
    """Ubah dict jadi byte yang selalu sama: key terurut, tanpa spasi, UTF-8."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(entry):
    """Hash semua field kecuali entry_hash sendiri."""
    return sha256_bytes(canon({k: v for k, v in entry.items() if k != "entry_hash"}))


def line_problem(line):
    """Periksa satu baris tanpa melihat baris lain. Return (entry, masalah)."""
    try:
        entry = json.loads(line)
        if not isinstance(entry, dict) or set(entry) != FIELDS:
            return None, "field tidak sesuai format custody"
        if not all(v is None or isinstance(v, str) for v in entry.values()):
            return None, "tipe field tidak sesuai format custody"
        # Byte baris harus persis bentuk kanonik, jadi spasi tambahan pun ketahuan.
        if line != canon(entry) or entry["entry_hash"] != entry_hash(entry):
            return None, "isi baris sudah diubah (entry_hash tidak cocok)"
    except (ValueError, RecursionError):
        return None, "bukan JSON yang valid"
    return entry, None


def read_chain(raw):
    """Periksa isi custody.jsonl (bytes) dari awal. Return (entri utuh, masalah, hash baris terakhir)."""
    if not raw:
        return [], ["custody.jsonl kosong"], GENESIS
    lines = raw.split(b"\n")
    entries, problems = [], []
    if lines[-1] == b"":
        lines.pop()
    else:
        problems.append(f"custody.jsonl baris {len(lines)}: baris terpotong (tidak diakhiri newline)")

    prev, prev_ok = GENESIS, True
    for n, line in enumerate(lines, 1):
        entry, problem = line_problem(line)
        # Kalau baris sebelumnya sudah dilaporkan rusak, sambungan yang putus di sini
        # hanya akibatnya, jadi tidak dilaporkan dua kali.
        if entry and prev_ok and entry["prev_hash"] != prev:
            problem = ("rantai putus (prev_hash tidak cocok): baris sebelumnya diubah, "
                       "atau ada baris yang dihapus, disisipkan, atau ditukar")
        if problem:
            problems.append(f"custody.jsonl baris {n}: {problem}")
        if entry:
            entries.append(entry)
        prev, prev_ok = sha256_bytes(line), entry is not None
    return entries, problems, prev
