"""Penulis custody.jsonl. Dipanggil orkestrator di setiap tahap pipeline.

    log = CustodyLog("cases/case_01")
    log.register_evidence("evidence/case.pcapng", detail="pcap")   # sebelum dibaca modul lain
    log.register_artifact("cases/case_01/zeek", module="extract", tool="zeek 8.0")
    head = log.close()                                             # paling akhir
"""
import datetime as dt
import os
from pathlib import Path

from nfp.protect.chain import GENESIS, canon, entry_hash, read_chain, sha256_bytes, sha256_file

LOG_NAME = "custody.jsonl"


class CustodyError(Exception):
    """Log tidak boleh ditambah: rantainya rusak atau kasusnya sudah ditutup."""


class CustodyLog:
    def __init__(self, case_dir):
        self.case_dir = Path(case_dir).resolve()
        self.path = self.case_dir / LOG_NAME
        self.evidence = []  # jalur absolut bukti asli
        self.head = GENESIS
        self._closed = False
        if self.path.exists():
            self._resume()
        else:
            self.case_dir.mkdir(parents=True, exist_ok=True)

    def _resume(self):
        """Lanjutkan log yang sudah ada, tapi jangan pernah menyambung rantai yang rusak."""
        entries, problems, head = read_chain(self.path.read_bytes())
        if problems:
            raise CustodyError(f"{self.path} rusak: {problems[0]}")
        if entries[-1]["action"] == "case_closed":
            raise CustodyError(f"{self.case_dir} sudah ditutup, pakai direktori kasus baru")
        self.head = head
        self.evidence = [e["path"] for e in entries if e["action"] == "evidence_registered"]

    def append(self, action, module, path=None, sha256=None, tool=None, detail=None):
        """Tambah satu baris di akhir log. Semua pencatatan lewat fungsi ini."""
        if self._closed:
            raise CustodyError(f"{self.case_dir} sudah ditutup, tidak dapat menambah entri")
        entry = {
            "ts_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "action": action,
            "module": module,
            "path": path,
            "sha256": sha256,
            "tool": tool,
            "detail": detail,
            "prev_hash": self.head,
        }
        entry["entry_hash"] = entry_hash(entry)
        line = canon(entry)
        with open(self.path, "ab") as f:  # "ab": hanya bisa menambah di akhir
            f.write(line + b"\n")
            f.flush()
            os.fsync(f.fileno())  # pastikan sudah di disk sebelum tahap berikutnya jalan
        self.head = sha256_bytes(line)
        return entry

    def register_evidence(self, path, detail=None):
        """Catat hash awal bukti asli. Wajib dipanggil sebelum modul lain membacanya."""
        path = str(Path(path).resolve())
        digest = sha256_file(path)
        self.append("evidence_registered", "protect", path, digest, detail=detail)
        self.evidence.append(path)
        return digest

    def register_artifact(self, path, module, tool=None):
        """Catat hash keluaran modul. Kalau path berupa direktori, semua isinya dicatat."""
        path = Path(path).resolve()
        files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
        for f in files:
            # Jalur relatif, supaya direktori kasus tetap bisa diverifikasi setelah dipindah.
            # relative_to() menolak berkas di luar direktori kasus.
            rel = f.relative_to(self.case_dir).as_posix()
            if rel == LOG_NAME:
                continue  # log tidak bisa memuat hash dirinya sendiri
            self.append("artifact_registered", module, rel, sha256_file(f), tool)

    def close(self):
        """Hash ulang bukti asli, tulis entri penutup, lalu return hash baris terakhir."""
        for path in self.evidence:
            self.append("evidence_rechecked", "protect", path, sha256_file(path))
        self.append("case_closed", "protect")
        self._closed = True
        return self.head
