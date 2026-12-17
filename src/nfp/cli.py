"""Antarmuka baris perintah: nfp run, collect, extract, detect, verify, report, triage, ask, web, dan azure."""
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


def cmd_detect(args):
    from nfp.detect import load_config, load_ja4_watchlist, run_detectors, write_alerts

    if not args.case.is_dir():
        print(f"direktori kasus tidak ditemukan: {args.case}", file=sys.stderr)
        return 2
    try:
        log = CustodyLog(args.case) if args.register else None
        repo_rules = Path(__file__).resolve().parents[2] / "rules"
        cfg_path = args.config or (repo_rules / "detectors.json" if (repo_rules / "detectors.json").is_file() else None)
        wl_path = args.watchlist or (
            repo_rules / "ja4_watchlist.json" if (repo_rules / "ja4_watchlist.json").is_file() else None
        )
        cfg = load_config(cfg_path)
        wl = load_ja4_watchlist(wl_path)
        alerts = run_detectors(args.case, config=cfg, ja4_watchlist=wl)
        out_path = write_alerts(alerts, args.case / "alerts.json")
        if log is not None:
            log.register_artifact(out_path, module="detect")
    except (CustodyError, OSError, ValueError) as exc:
        print(f"Deteksi gagal: {exc}", file=sys.stderr)
        return 2
    print(f"Kasus        : {args.case}")
    print(f"Alert        : {len(alerts)}")
    print(f"Keluaran     : {out_path}")
    return 0


def cmd_run(args):
    from nfp.collect import CollectError
    from nfp.extract import ExtractError
    from nfp.pipeline import run_pipeline
    from nfp.report import ReportError

    def on_progress(step, status, detail):
        if status == "done":
            print(f"  [{step:<7}] {detail}")

    try:
        res = run_pipeline(
            args.pcap,
            args.out,
            keylog=args.keylog,
            rules_dir=args.rules,
            ai_mode=args.ai_mode,
            engine=args.engine,
            close_case=not args.no_close,
            progress_cb=on_progress,
        )
    except (CollectError, ExtractError, CustodyError, ReportError, OSError, ValueError) as exc:
        print(f"Pipeline gagal: {exc}", file=sys.stderr)
        return 2

    print(f"Kasus        : {res['case_dir']}")
    print(f"Engine       : {res['extract']['engine']}")
    print(f"Alert        : {res['alerts_count']}")
    print(
        f"Lapisan 5b   : mode={res['agent_summary']['mode']} "
        f"(terverifikasi {res['agent_summary']['verified']}, ditolak {res['agent_summary']['rejected']})"
    )
    print(f"Dasbor       : {res['report_paths']['html']}")
    print(f"Laporan      : {res['report_paths']['pdf']}")
    print(f"Integritas   : {res['integrity']['status']}")
    print(f"Hash akhir   : {res['head']}")
    return 0 if res["integrity"]["status"] == "LULUS" else 1


def cmd_web(args):
    try:
        from nfp.web.server import serve_web
    except ImportError as exc:
        print(f"Modul Web Studio belum tersedia: {exc}", file=sys.stderr)
        return 2
    serve_web(
        host=args.host,
        port=args.port,
        cases_dir=args.cases_dir,
        storage_account=args.storage_account,
        open_browser=args.open,
    )
    return 0


def cmd_azure(args):
    import json
    from nfp.azure_client import (
        azure_status,
        list_azure_cases,
        login_azure_interactive,
        logout_azure,
    )

    try:
        if args.azure_cmd == "status":
            res = azure_status(args.account)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.azure_cmd == "login":
            res = login_azure_interactive(args.account, tenant_id=args.tenant_id)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("connected") else 1
        if args.azure_cmd == "logout":
            res = logout_azure(args.account)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.azure_cmd == "list":
            res = list_azure_cases(args.account)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0 if res.get("connected") else 1
    except Exception as exc:
        print(f"Operasi Azure gagal: {exc}", file=sys.stderr)
        return 2
    return 2


def main(argv=None):
    # Nama berkas bukti bisa memuat karakter yang tidak dikenal konsol Windows.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="nfp")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run", help="jalankan seluruh pipeline (Collect -> Protect -> Extract -> Detect -> 5b -> Report)")
    run_p.add_argument("--pcap", required=True, type=Path, help="berkas bukti .pcap atau .pcapng (read-only)")
    run_p.add_argument("--keylog", type=Path, help="berkas TLS SSLKEYLOGFILE opsional")
    run_p.add_argument("--out", required=True, type=Path, help="direktori kasus keluaran")
    run_p.add_argument("--rules", type=Path, help="direktori konfigurasi rules/ (detectors.json, ja4_watchlist.json)")
    run_p.add_argument("--ai-mode", choices=("local", "off", "api"), default="local", help="mode Lapisan 5b")
    run_p.add_argument("--engine", choices=("auto", "native", "docker", "wsl", "python"), default="auto", help="engine ekstraksi Modul 3")
    run_p.add_argument("--no-close", action="store_true", help="biarkan custody.jsonl tetap terbuka setelah selesai")
    run_p.set_defaults(func=cmd_run)

    register_collect(sub)
    register_extract(sub)

    det_p = sub.add_parser("detect", help="jalankan detektor Modul 4 pada direktori kasus")
    det_p.add_argument("--case", required=True, type=Path, help="direktori kasus")
    det_p.add_argument("--config", type=Path, help="berkas konfigurasi detectors.json")
    det_p.add_argument("--watchlist", type=Path, help="berkas ja4_watchlist.json")
    det_p.add_argument("--register", action="store_true", help="daftarkan alerts.json ke custody.jsonl")
    det_p.set_defaults(func=cmd_detect)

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

    web_p = sub.add_parser("web", help="buka antarmuka lokal NFP Web Studio")
    web_p.add_argument("--host", default="127.0.0.1", help="alamat bind (default 127.0.0.1)")
    web_p.add_argument("--port", type=int, default=8765, help="port HTTP lokal (default 8765)")
    web_p.add_argument("--cases-dir", type=Path, default=Path("cases"), help="direktori kumpulan kasus lokal")
    web_p.add_argument("--storage-account", default="stnfpkel3ev1212", help="nama Azure Storage account")
    web_p.add_argument("--open", action="store_true", help="buka browser otomatis setelah server siap")
    web_p.set_defaults(func=cmd_web)

    az_p = sub.add_parser("azure", help="kelola koneksi Azure Blob Storage (status, login, logout, list)")
    az_sub = az_p.add_subparsers(dest="azure_cmd", required=True)
    for act, hlp in (
        ("status", "cek status koneksi dan autentikasi Azure"),
        ("login", "login interaktif Entra ID via browser dan simpan cache lokal"),
        ("logout", "hapus catatan login Azure tersimpan"),
        ("list", "daftar kasus dan bukti di Azure Blob Storage"),
    ):
        sp_az = az_sub.add_parser(act, help=hlp)
        sp_az.add_argument("--account", default="stnfpkel3ev1212", help="nama Azure Storage account")
        if act == "login":
            sp_az.add_argument("--tenant-id", help="ID tenant Entra ID opsional")
        sp_az.set_defaults(func=cmd_azure)

    args = parser.parse_args(argv)
    return args.func(args)
