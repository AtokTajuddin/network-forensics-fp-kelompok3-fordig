"""Orkestrator pipeline terpadu: Collect -> Protect -> Extract -> Detect -> L5b -> Report -> Close."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Callable

from nfp.agent import run_triage, verify_handoff
from nfp.collect import collect_capture
from nfp.detect import load_config, load_ja4_watchlist, run_detectors, write_alerts
from nfp.extract import extract_case
from nfp.protect import CustodyLog, verify_case
from nfp.report import load_case, write_pdf, write_timeline


def _default_rules_dir() -> Path | None:
    repo_rules = Path(__file__).resolve().parents[2] / "rules"
    if repo_rules.is_dir():
        return repo_rules
    cwd_rules = Path.cwd() / "rules"
    return cwd_rules if cwd_rules.is_dir() else None


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def run_pipeline(
    pcap: Path | str,
    out_dir: Path | str,
    *,
    keylog: Path | str | None = None,
    rules_dir: Path | str | None = None,
    ai_mode: str = "local",
    engine: str = "auto",
    close_case: bool = True,
    progress_cb: Callable[[str, str, str], None] | None = None,
) -> dict:
    """Jalankan seluruh pipeline forensik end-to-end pada satu berkas capture nyata.

    Menghasilkan seluruh artefak kontrak Section 1.1:
    manifest.json, custody.jsonl, working/evidence.*, zeek/*.log, hosts.json,
    http_objects/, packets.sqlite, alerts.json, agent_trace.jsonl,
    agent_findings.json, timeline.html, dan report.pdf.
    """
    pcap_path = Path(pcap).resolve()
    keylog_path = Path(keylog).resolve() if keylog is not None else None
    case_root = Path(out_dir).resolve()
    rules_root = Path(rules_dir).resolve() if rules_dir is not None else _default_rules_dir()

    steps: list[dict] = []

    def report_step(step: str, status: str, detail: str = "") -> None:
        entry = {"step": step, "status": status, "detail": detail, "ts_utc": _utc_now()}
        steps.append(entry)
        if progress_cb is not None:
            try:
                progress_cb(step, status, detail)
            except Exception:
                pass

    # 1. Collect + Protect init (registrasi hash bukti asli SEBELUM salinan kerja)
    report_step("collect", "running", f"validasi read-only {pcap_path.name}")
    log = CustodyLog(case_root)
    collect_info = collect_capture(
        pcap_path,
        case_root,
        keylog_path=keylog_path,
        custody=log,
    )
    report_step(
        "collect",
        "done",
        f"{collect_info['manifest']['format']}, {collect_info['manifest']['packets']} paket",
    )

    # 2. Extract (multi-engine: native / docker / wsl / python-fallback)
    report_step("extract", "running", f"engine={engine}")
    extract_info = extract_case(
        collect_info["working_pcap"],
        case_root,
        keylog_path=collect_info["working_keylog"],
        engine=engine,
        custody=log,
    )
    manifest = json.loads((case_root / "manifest.json").read_text(encoding="utf-8"))
    report_step(
        "extract",
        "done",
        f"engine={extract_info['engine']}, {extract_info['packet_count']} paket, {extract_info['hosts_count']} host",
    )

    # 3. Detect (4 detektor deterministik + watchlist JA4)
    report_step("detect", "running", "menjalankan 4 detektor aturan")
    cfg_path = (rules_root / "detectors.json") if rules_root and (rules_root / "detectors.json").is_file() else None
    wl_path = (rules_root / "ja4_watchlist.json") if rules_root and (rules_root / "ja4_watchlist.json").is_file() else None
    cfg = load_config(cfg_path)
    watchlist = load_ja4_watchlist(wl_path)
    alerts = run_detectors(case_root, config=cfg, ja4_watchlist=watchlist)
    alerts_path = write_alerts(alerts, case_root / "alerts.json")
    log.register_artifact(alerts_path, module="detect")
    report_step("detect", "done", f"{len(alerts)} alert terdeteksi")

    # 4. Lapisan 5b (Forensic Triage Agent + Deterministic Citation Verifier + Handoff)
    report_step("agent", "running", f"ai_mode={ai_mode}")
    agent_report = run_triage(case_root, case_root, ai_mode=ai_mode, custody=log)
    verified_5b = sum(1 for f in agent_report["findings"] if f["verified"])
    rejected_5b = len(agent_report["findings"]) - verified_5b
    report_step(
        "agent",
        "done",
        f"mode={agent_report['mode']}, terverifikasi={verified_5b}, ditolak={rejected_5b}",
    )

    # 5. Report (timeline.html luring + report.pdf)
    report_step("report", "running", "membuat timeline.html dan report.pdf")
    case_data = load_case(case_root)
    html_path = write_timeline(case_data, case_root)
    pdf_path = write_pdf(case_data, case_root)
    log.register_artifact(html_path, module="report")
    log.register_artifact(pdf_path, module="report")
    report_step("report", "done", "timeline.html & report.pdf selesai")

    # 6. Protect close & verifikasi akhir
    report_step("protect", "running", "menutup custody.jsonl dan verifikasi ulang bukti" if close_case else "verifikasi sementara")
    if close_case:
        head = log.close()
        final_verify = verify_case(case_root, expected_head=head, require_closed=True)
        verify_handoff(case_root, expected_head=head)
    else:
        head = log.head
        final_verify = verify_case(case_root, require_closed=False)
    report_step("protect", "done", f"status={final_verify.status}, head={head[:12]}")

    return {
        "case_dir": str(case_root),
        "head": head,
        "closed": bool(close_case),
        "manifest": manifest,
        "extract": extract_info,
        "alerts_count": len(alerts),
        "agent_summary": {
            "mode": agent_report["mode"],
            "requested_mode": agent_report["requested_mode"],
            "status": agent_report["status"],
            "verified": verified_5b,
            "rejected": rejected_5b,
            "tool_calls": agent_report["tool_calls"],
            "truncated": agent_report["truncated"],
            "trace_sha256": agent_report["trace_sha256"],
        },
        "report_paths": {
            "html": str(html_path),
            "pdf": str(pdf_path),
        },
        "integrity": {
            "status": final_verify.status,
            "entries": final_verify.entries,
            "files_checked": final_verify.files_checked,
            "head": final_verify.head,
            "problems": list(final_verify.problems),
            "warnings": list(final_verify.warnings),
            "closed": bool(close_case),
        },
        "steps": steps,
    }
