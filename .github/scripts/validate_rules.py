#!/usr/bin/env python3
"""Validasi file di rules/ sebelum di-upload ke cases/_config/.

Dipakai oleh .github/workflows/rules.yml. Bisa juga dijalankan lokal:
    python3 .github/scripts/validate_rules.py rules
"""
import json
import re
import sys
from pathlib import Path

# JA4 = a_b_c: a = proto(t/q/d) + versi(2) + sni(d/i) + jml cipher(2) + jml ext(2) + alpn(2)
JA4_RE = re.compile(r"^[tqd][0-9a-z]{2}[di][0-9]{2}[0-9]{2}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


def check_ja4_watchlist(data) -> list[str]:
    errors = []
    if not isinstance(data, list):
        return ["harus berupa list JSON: [ {\"ja4\": ..., \"label\": ...}, ... ]"]
    seen = set()
    for i, item in enumerate(data):
        where = f"entri #{i}"
        if not isinstance(item, dict):
            errors.append(f"{where}: harus object")
            continue
        unknown = set(item) - {"ja4", "label"}
        if unknown:
            errors.append(f"{where}: field tidak dikenal {sorted(unknown)}")
        ja4 = item.get("ja4")
        if not isinstance(ja4, str) or not JA4_RE.match(ja4):
            errors.append(f"{where}: ja4 {ja4!r} bukan format JA4 yang valid")
        elif ja4 in seen:
            errors.append(f"{where}: ja4 {ja4} duplikat")
        else:
            seen.add(ja4)
        label = item.get("label")
        if not isinstance(label, str) or not label.strip():
            errors.append(f"{where}: label wajib diisi (alasan/sumber)")
    return errors


CHECKERS = {"ja4_watchlist.json": check_ja4_watchlist}


def main(rules_dir: str) -> int:
    root = Path(rules_dir)
    failed = False
    files = sorted(root.glob("*.json"))
    if not files:
        print(f"tidak ada file *.json di {root}")
        return 1
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            print(f"GAGAL {path}: JSON tidak valid: {e}")
            failed = True
            continue
        checker = CHECKERS.get(path.name)
        errors = checker(data) if checker else []
        if checker is None:
            print(f"PERINGATAN {path}: belum ada aturan validasi, hanya dicek sintaks JSON")
        for err in errors:
            print(f"GAGAL {path}: {err}")
        failed |= bool(errors)
        if not errors:
            print(f"OK    {path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "rules"))
