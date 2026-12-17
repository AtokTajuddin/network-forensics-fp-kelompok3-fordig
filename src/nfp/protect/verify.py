"""Verifikasi mandiri satu direktori kasus: rantai log, bukti asli, dan artefak.

Hanya membaca, tidak menulis apa pun ke direktori kasus.
"""
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from nfp.protect.chain import read_chain, sha256_file
from nfp.protect.custody import LOG_NAME


@dataclass
class VerifyResult:
    problems: list = field(default_factory=list)  # satu saja sudah berarti GAGAL
    warnings: list = field(default_factory=list)  # perlu dilihat, tidak menggagalkan
    entries: int = 0
    files_checked: int = 0
    head: str = ""

    @property
    def status(self):
        return "GAGAL" if self.problems else "LULUS"


def verify_case(case_dir, evidence_dir=None, expected_head=None, require_closed=True):
    """Periksa kasus.

    evidence_dir    cari bukti asli di sini (berdasarkan nama berkas) kalau sudah dipindah.
    expected_head   hash baris terakhir yang dicatat di luar direktori kasus.
    require_closed  isi False saat dipanggil Modul 5, karena report dibuat sebelum penutupan.
    """
    case_dir = Path(case_dir).resolve()
    log_path = case_dir / LOG_NAME
    result = VerifyResult()
    if not log_path.is_file():
        result.problems.append(f"{LOG_NAME} tidak ditemukan")
        return result

    # 1. Rantai log
    entries, result.problems, result.head = read_chain(log_path.read_bytes())
    result.entries = len(entries)
    if expected_head and expected_head.lower() != result.head:
        result.problems.append(f"hash akhir log berbeda: seharusnya {expected_head}, sekarang {result.head}")
    if require_closed and (not entries or entries[-1]["action"] != "case_closed"):
        result.problems.append(f"{LOG_NAME} tidak diakhiri case_closed: akhir log dipotong "
                               "atau pipeline belum selesai")

    # 2. Kumpulkan hash acuan dari baris yang utuh
    evidence, artifacts = {}, {}
    last_registered, last_rechecked = {}, {}
    close_idx = len(entries) - 1 if entries and entries[-1]["action"] == "case_closed" else None
    for idx, e in enumerate(entries):
        if not e["path"] or not e["sha256"]:
            continue
        if e["action"].startswith("evidence_"):
            first = evidence.setdefault(e["path"], e["sha256"])  # acuan bukti = hash PERTAMA
            if e["sha256"] != first:
                result.problems.append(f"bukti berubah selama pipeline berjalan: {e['path']}")
            if e["action"] == "evidence_registered":
                last_registered[e["path"]] = idx
            elif e["action"] == "evidence_rechecked":
                if close_idx is None or idx < close_idx:
                    last_rechecked[e["path"]] = idx
        elif e["action"] == "artifact_registered":
            artifacts[e["path"]] = e["sha256"]  # artefak boleh ditulis ulang, jadi hash TERAKHIR
    if not evidence:
        result.problems.append("tidak ada bukti asli yang tercatat")
    elif require_closed and close_idx is not None:
        for path, reg_idx in last_registered.items():
            rec_idx = last_rechecked.get(path)
            if rec_idx is None or not (reg_idx < rec_idx < close_idx):
                result.problems.append(
                    f"bukti tidak diperiksa ulang sebelum case_closed (evidence_rechecked tidak ada): {path}"
                )

    # 3. Hash ulang berkas di disk
    for path, expected in evidence.items():
        actual_path = Path(path)
        if evidence_dir:
            # PureWindowsPath mengenali "/" dan "\", jadi log dari Docker bisa dicek di Windows.
            actual_path = Path(evidence_dir) / PureWindowsPath(path).name
        _check_file(result, "bukti", actual_path, str(actual_path), expected)
    for rel, expected in artifacts.items():
        _check_file(result, "artefak", case_dir / rel, rel, expected)

    # 4. Berkas yang ada di kasus tapi tidak pernah dicatat
    known = {case_dir / rel for rel in artifacts} | {Path(p) for p in evidence} | {log_path}
    for f in sorted(case_dir.rglob("*")):
        if f.is_file() and f not in known:
            result.warnings.append(f"berkas tidak tercatat di log: {f.relative_to(case_dir).as_posix()}")
    return result


def _check_file(result, kind, path, label, expected):
    result.files_checked += 1
    try:
        actual = sha256_file(path)
    except FileNotFoundError:
        result.problems.append(f"{kind} tidak ditemukan: {label}")
    except OSError as exc:
        result.problems.append(f"{kind} tidak bisa dibaca: {label} ({exc.strerror})")
    else:
        if actual != expected:
            result.problems.append(f"{kind} berubah: {label}\n      tercatat {expected}\n      sekarang {actual}")
