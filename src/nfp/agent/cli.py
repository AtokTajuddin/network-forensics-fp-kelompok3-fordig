"""Perintah nfp ask dan nfp triage."""

import argparse
import sys
from pathlib import Path
from uuid import uuid4

from .model import MAX_CALLS, Ollama
from .runner import run_triage
from .verifier import DATA_ERRORS


def register_commands(sub):
    for name, description in (
        ("ask", "tanyakan bukti terkait alert"),
        ("triage", "susun linimasa terverifikasi"),
    ):
        parser = sub.add_parser(name, help=description)
        parser.add_argument("--case", required=True, type=Path, help="direktori artefak hasil deteksi")
        parser.add_argument(
            "--ai-mode",
            choices=("local", "off", "api"),
            default="local",
            help="local memakai Ollama, off memakai aturan. API eksternal dinonaktifkan.",
        )
        output = parser.add_mutually_exclusive_group()
        output.add_argument("--out", type=Path, help="direktori sesi baru di luar kasus")
        if name == "ask":
            parser.add_argument("--query", required=True, help="pertanyaan forensik")
            parser.add_argument("--head", help="periksa hash akhir kasus tertutup dan artefak masukan 5b")
        else:
            output.add_argument(
                "--register", action="store_true", help="catat hasil di kasus terbuka lewat Modul 2"
            )
        parser.set_defaults(func=cmd_agent)


def cmd_agent(args):
    try:
        root = args.case.resolve(strict=True)
        custody = None
        if getattr(args, "register", False):
            from nfp.protect import CustodyError, CustodyLog

            if not (root / "custody.jsonl").is_file():
                raise ValueError("Perlu kasus terbuka dengan custody.jsonl.")
            try:
                custody = CustodyLog(root)
            except CustodyError as exc:
                raise ValueError(str(exc)) from exc
            out = root
        else:
            out = args.out or root.with_name(f"{root.name}-5b-{uuid4().hex[:12]}")
        model = Ollama()
        report = run_triage(
            root,
            out,
            ai_mode=args.ai_mode,
            query=getattr(args, "query", None),
            custody=custody,
            model=model,
            expected_head=getattr(args, "head", None),
        )
    except ModuleNotFoundError:
        if getattr(args, "head", None) is not None:
            print("Pemeriksaan --head memerlukan Modul 2 (Protect).", file=sys.stderr)
            return 2
        print("Modul 2 belum tersedia. Gunakan --out di luar kasus.", file=sys.stderr)
        return 2
    except DATA_ERRORS as exc:
        print(f"Triase gagal ({exc}).", file=sys.stderr)
        return 2

    source = (
        f"Ollama lokal {model.tag} ({len(model.inference)} respons)"
        if report["mode"] == "local"
        else "Aturan luring"
    )
    print(f"{source} | mode {report['mode']} | {report['tool_calls']} dari {MAX_CALLS} panggilan tool")
    if report["status"] != "ok":
        print(report["status"])
    verified = [f for f in report["findings"] if f["verified"]]
    for f in verified:
        print(f"[{f['alert_id']}] {f['claim']}")
        tactic = " ".join([f["tactic"], *f["attack"]])
        print(f"  {f['zeek_uid']} | {f['filter']} | {tactic}")
    for f in report["findings"]:
        if not f["verified"]:
            print(f"[{f.get('alert_id', 'Klaim')}] TIDAK TERVERIFIKASI | {f['reason']}")
    if not verified:
        print("Bukti terverifikasi tidak cukup untuk menjawab.")
    if report["truncated"]:
        print("Cakupan terbatas. Sebagian alert belum ditinjau.")
    print(f"Terverifikasi {len(verified)} | Ditolak {len(report['findings']) - len(verified)} | Hasil {out}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nfp")
    register_commands(parser.add_subparsers(dest="cmd", required=True))
    args = parser.parse_args(argv)
    return args.func(args)
