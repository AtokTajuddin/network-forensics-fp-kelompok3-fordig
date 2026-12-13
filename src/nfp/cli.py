"""Antarmuka baris perintah. Baru `nfp verify`; `run` dan `ask` menyusul saat integrasi."""
import argparse
import sys
from pathlib import Path

from nfp.protect import verify_case


def cmd_verify(args):
    r = verify_case(args.case, args.evidence_dir, args.head)
    print(f"Kasus        : {args.case}")
    print(f"Entri log    : {r.entries}")
    print(f"Berkas dicek : {r.files_checked}")
    print(f"Hash akhir   : {r.head or '-'}")
    for p in r.problems:
        print(f"  [X] {p}")
    for w in r.warnings:
        print(f"  [!] {w}")
    print(f"STATUS       : {r.status}")
    return 1 if r.problems else 0


def main(argv=None):
    # Nama berkas bukti bisa memuat karakter yang tidak dikenal konsol Windows.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="nfp")
    sub = parser.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="cek integritas bukti, artefak, dan custody.jsonl")
    v.add_argument("--case", required=True, type=Path, help="direktori kasus")
    v.add_argument("--evidence-dir", type=Path, help="lokasi bukti asli kalau sudah dipindah")
    v.add_argument("--head", help="hash akhir log yang dicatat terpisah saat kasus ditutup")
    v.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)
