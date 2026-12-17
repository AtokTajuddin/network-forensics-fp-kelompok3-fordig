"""Antarmuka baris perintah: `nfp collect`, `nfp extract`, `nfp verify`, `nfp report`, `nfp triage`, dan `nfp ask`;
`run` menyusul saat integrasi."""
import argparse
import sys
from pathlib import Path

from nfp.agent.cli import register_commands
from nfp.collect.cli import register_commands as register_collect
from nfp.extract.cli import register_commands as register_extract
from nfp.protect import CustodyError, CustodyLog, verify_case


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


def cmd_report(args):
    from nfp.report import ReportError, load_case, write_pdf, write_timeline  # verify tetap jalan tanpa Jinja2

    if not args.case.is_dir():
        print(f"direktori kasus tidak ditemukan: {args.case}", file=sys.stderr)
        return 2
    try:
        # Tanpa --out, report jadi bagian kasus dan hash-nya ikut dicatat.
        log = None if args.out else CustodyLog(args.case)
        case = load_case(args.case, args.evidence_dir)
        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
        out = args.out or args.case
        paths = [write_timeline(case, out), write_pdf(case, out)]
        if log:
            for path in paths:
                log.register_artifact(path, module="report")
    except CustodyError as exc:
        print(f"{exc}\nPakai --out untuk menulis report di luar direktori kasus.", file=sys.stderr)
        return 2
    except ReportError as exc:
        print(f"Report gagal dibuat: {exc}", file=sys.stderr)
        return 2
    print(f"Integritas   : {case.integrity.status}")
    print(f"Alert        : {len(case.alerts)}")
    print(f"Dasbor       : {paths[0]}")
    print(f"Laporan      : {paths[1]}")
    return 0


def main(argv=None):
    # Nama berkas bukti bisa memuat karakter yang tidak dikenal konsol Windows.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="nfp")
    sub = parser.add_subparsers(dest="cmd", required=True)

    register_collect(sub)
    register_extract(sub)

    v = sub.add_parser("verify", help="cek integritas bukti, artefak, dan custody.jsonl")
    v.add_argument("--case", required=True, type=Path, help="direktori kasus")
    v.add_argument("--evidence-dir", type=Path, help="lokasi bukti asli kalau sudah dipindah")
    v.add_argument("--head", help="hash akhir log yang dicatat terpisah saat kasus ditutup")
    v.set_defaults(func=cmd_verify)

    r = sub.add_parser("report", help="buat timeline.html dan report.pdf dari keluaran modul lain")
    r.add_argument("--case", required=True, type=Path, help="direktori kasus")
    r.add_argument("--evidence-dir", type=Path, help="lokasi bukti asli kalau sudah dipindah")
    r.add_argument("--out", type=Path, help="tulis di luar direktori kasus, tanpa dicatat di log")
    r.set_defaults(func=cmd_report)

    register_commands(sub)

    args = parser.parse_args(argv)
    return args.func(args)
