"""Ekspor pratinjau statis Web Studio (GitHub Pages) dari artefak kasus lokal terverifikasi.

Menghasilkan bundel siap-host tanpa server backend:
- index.html dengan injeksi `window.NFP_STATIC_MODE = true` sebelum static/app.js
- static/{styles.css,app.js}, static/logos/*, static/fonts/* (100% lokal, nol CDN)
- data/{status,cases,azure-cases,azure-workbench}.json & data/cases/<case_id>.json (tersanitasi)
- artifacts/<case_id>/{report.pdf,timeline.html} asli per kasus
- .nojekyll untuk GitHub Pages
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import sys
import urllib.parse
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from nfp.azure_client import (  # noqa: E402
    DEFAULT_RESOURCE_GROUP_APP,
    DEFAULT_RESOURCE_GROUP_EVIDENCE,
    DEFAULT_STORAGE_ACCOUNT,
    DEFAULT_SUBSCRIPTION_ID,
    azure_status,
    get_azure_workbench_telemetry,
    list_azure_cases,
)
from nfp.web.server import (  # noqa: E402
    discover_cases,
    load_case_detail,
    probe_extractors,
    probe_ollama,
    summarize_case,
)

DEFAULT_SHOWCASE_CASES = (
    "preview-5b",
    "azure-arya-5b-quickstart",
    "bench-unit42-quiz",
    "bench-ctu13-malware",
    "bench-m57-patents",
    "bench-wireshark-tls",
    "bench-heartbleed-cve2014",
)

_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"']+([\\/]+)?", re.IGNORECASE)
_POSIX_USER_PATH_RE = re.compile(r"/(?:Users|home)/[^/\s\"']+(/+)?")
_SECRET_RE = re.compile(
    r"(?:Bearer\s+[A-Za-z0-9._~+/-]+=*|"
    r"(?:AccountKey|SharedAccessKey|sig|password|token|secret)\s*=\s*[^\s&;\"']+|"
    r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,})",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sanitize_string(value: str, *, mask_email: bool = True) -> str:
    out = _SECRET_RE.sub("[REDACTED]", value)
    out = _WIN_USER_PATH_RE.sub(lambda m: "<workspace>/" if m.group(1) else "<workspace>", out)
    out = _POSIX_USER_PATH_RE.sub(lambda m: "<workspace>/" if m.group(1) else "<workspace>", out)
    if mask_email:
        out = _EMAIL_RE.sub(r"kelompok3@\1", out)
    return out


def sanitize_public_payload(obj: Any, *, mask_email: bool = True) -> Any:
    """Bersihkan path lokal mesin pengembang, token, dan rahasia sebelum dipublikasikan ke GitHub Pages."""
    if isinstance(obj, str):
        return _sanitize_string(obj, mask_email=mask_email)
    if isinstance(obj, list):
        return [sanitize_public_payload(item, mask_email=mask_email) for item in obj]
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "username" and isinstance(v, str) and "@" in v:
                domain = v.split("@", 1)[1]
                cleaned[k] = f"Kelompok 3 ITS (@{domain})"
            else:
                cleaned[k] = sanitize_public_payload(v, mask_email=mask_email)
        return cleaned
    return obj


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _inject_static_flag(html: str) -> str:
    """Suntikkan <script>window.NFP_STATIC_MODE = true;</script> tepat sebelum static/app.js."""
    marker = '<script src="static/app.js"></script>'
    snippet = '<script>window.NFP_STATIC_MODE = true;</script>\n  '
    if "window.NFP_STATIC_MODE" in html:
        return html
    if marker in html:
        return html.replace(marker, snippet + marker, 1)
    # Fallback bila atribut tag berbeda
    return re.sub(
        r"(<script\b[^>]*app\.js[^>]*></script>)",
        snippet + r"\1",
        html,
        count=1,
    )


def _select_cases(discovered: dict[str, Path], requested: list[str] | None) -> list[tuple[str, Path]]:
    if requested:
        selected = [(cid, discovered[cid]) for cid in requested if cid in discovered]
        return selected
    curated = [(cid, discovered[cid]) for cid in DEFAULT_SHOWCASE_CASES if cid in discovered]
    if curated:
        return curated
    return sorted(discovered.items())


def export_static_site(
    cases_dir: Path | str,
    out_dir: Path | str,
    *,
    case_ids: list[str] | None = None,
    storage_account: str = DEFAULT_STORAGE_ACCOUNT,
    include_azure: bool = True,
) -> dict[str, Any]:
    """Bangun situs statis Web Studio lengkap di out_dir dan kembalikan ringkasan ekspor."""
    cases_root = Path(cases_dir).resolve()
    dest = Path(out_dir).resolve()
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    static_src = REPO_ROOT / "src" / "nfp" / "web" / "static"
    fonts_src = REPO_ROOT / "src" / "nfp" / "report" / "fonts"
    logos_src = static_src / "logos"
    docs_logos_src = REPO_ROOT / "docs" / "assets" / "logos"

    # 1. .nojekyll & index.html dengan window.NFP_STATIC_MODE = true
    (dest / ".nojekyll").write_text("", encoding="utf-8")
    index_html = (static_src / "index.html").read_text(encoding="utf-8")
    (dest / "index.html").write_text(_inject_static_flag(index_html), encoding="utf-8")

    # 2. Aset statis Web Studio + logo resmi + font Google Sans (nol CDN)
    static_dest = dest / "static"
    static_dest.mkdir(parents=True, exist_ok=True)
    for fname in ("styles.css", "app.js"):
        src_file = static_src / fname
        if src_file.is_file():
            shutil.copy2(src_file, static_dest / fname)

    logos_dest = static_dest / "logos"
    logos_dest.mkdir(parents=True, exist_ok=True)
    copied_logos: list[str] = []
    for base in (logos_src, docs_logos_src):
        if base.is_dir():
            for item in sorted(base.iterdir()):
                if item.is_file() and item.suffix.lower() in (".svg", ".png") and not (logos_dest / item.name).exists():
                    shutil.copy2(item, logos_dest / item.name)
                    copied_logos.append(item.name)

    fonts_dest = static_dest / "fonts"
    fonts_dest.mkdir(parents=True, exist_ok=True)
    copied_fonts: list[str] = []
    if fonts_src.is_dir():
        for item in sorted(fonts_src.iterdir()):
            if item.is_file() and (item.suffix.lower() == ".ttf" or item.name == "OFL.txt"):
                shutil.copy2(item, fonts_dest / item.name)
                copied_fonts.append(item.name)

    # 3. Ekspor kasus terverifikasi + artefak report.pdf & timeline.html
    discovered = discover_cases(cases_root)
    selected = _select_cases(discovered, case_ids)

    data_dir = dest / "data"
    cases_data_dir = data_dir / "cases"
    artifacts_dir = dest / "artifacts"
    cases_data_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    summaries: list[dict[str, Any]] = []
    exported_cases: list[str] = []
    exported_artifacts: list[str] = []

    for cid, cdir in selected:
        summary = sanitize_public_payload(summarize_case(cid, cdir, cases_root))
        detail = sanitize_public_payload(load_case_detail(cid, cdir, cases_root))

        # Salin artefak nyata (report.pdf & timeline.html) ke artifacts/<case_id>/
        art_out = artifacts_dir / cid
        art_out.mkdir(parents=True, exist_ok=True)
        enc_cid = urllib.parse.quote(cid, safe="")
        has_pdf = False
        has_html = False
        for art_name in ("report.pdf", "timeline.html"):
            art_src = cdir / art_name
            if art_src.is_file() and not art_src.is_symlink():
                shutil.copy2(art_src, art_out / art_name)
                exported_artifacts.append(f"{cid}/{art_name}")
                if art_name == "report.pdf":
                    has_pdf = True
                elif art_name == "timeline.html":
                    has_html = True

        if isinstance(detail.get("report"), dict):
            detail["report"]["has_pdf"] = has_pdf
            detail["report"]["has_html"] = has_html
            detail["report"]["pdf_url"] = f"./artifacts/{enc_cid}/report.pdf" if has_pdf else None
            detail["report"]["html_url"] = f"./artifacts/{enc_cid}/timeline.html" if has_html else None

        summary["has_pdf"] = has_pdf
        summary["has_html"] = has_html
        summary["has_report"] = has_pdf or has_html

        summaries.append(summary)
        _write_json(cases_data_dir / f"{cid}.json", detail)
        exported_cases.append(cid)

    summaries.sort(key=lambda x: (DEFAULT_SHOWCASE_CASES.index(x["case_id"]) if x["case_id"] in DEFAULT_SHOWCASE_CASES else 999, x["case_id"]))
    _write_json(data_dir / "cases.json", {"cases": summaries, "count": len(summaries), "static_mode": True})

    # 4. Snapshot Azure live (tersanitasi) + status runtime
    if include_azure:
        az_status = sanitize_public_payload(azure_status(storage_account, timeout=6), mask_email=True)
        az_cases = sanitize_public_payload(list_azure_cases(storage_account, timeout=8), mask_email=True)
        az_workbench = sanitize_public_payload(get_azure_workbench_telemetry(storage_account, timeout=12), mask_email=True)
    else:
        az_status = {
            "sdk_installed": True,
            "storage_account": storage_account,
            "subscription_id": DEFAULT_SUBSCRIPTION_ID,
            "resource_groups": {"app": DEFAULT_RESOURCE_GROUP_APP, "evidence": DEFAULT_RESOURCE_GROUP_EVIDENCE},
            "connected": False,
            "auth_source": "static_snapshot",
            "username": None,
            "has_cached_login": False,
            "error": "Diekspor dalam mode luring (--skip-azure).",
        }
        az_cases = {"connected": False, "storage_account": storage_account, "cases": [], "evidence": [], "error": None}
        az_workbench = {
            "connected": False,
            "storage_account": storage_account,
            "subscription_id": DEFAULT_SUBSCRIPTION_ID,
            "resource_groups": {"app": DEFAULT_RESOURCE_GROUP_APP, "evidence": DEFAULT_RESOURCE_GROUP_EVIDENCE},
            "username": None,
            "auth_source": "static_snapshot",
            "resources": [],
            "job_executions": [],
            "workbenches": [],
            "workbench_logs": {"container_group": "wb-arya", "container": "workbench", "lines": [], "line_count": 0, "error": None},
            "active_rules": {"detectors_loaded": False, "detectors": None, "ja4_loaded": False, "ja4_count": 0, "ja4_entries": [], "error": None},
            "checked_utc": _utc_now(),
            "error": "Diekspor dalam mode luring (--skip-azure).",
        }

    status_payload = sanitize_public_payload(
        {
            "static_mode": True,
            "ollama": probe_ollama(timeout=1.0),
            "extractors": probe_extractors(),
            "azure": az_status,
            "cases_dir": "cases (snapshot statis)",
            "checked_utc": _utc_now(),
        },
        mask_email=True,
    )
    _write_json(data_dir / "status.json", status_payload)
    _write_json(data_dir / "azure-cases.json", az_cases)
    _write_json(data_dir / "azure-workbench.json", az_workbench)

    return {
        "out_dir": str(dest),
        "cases_exported": exported_cases,
        "artifacts_exported": exported_artifacts,
        "logos_copied": sorted(copied_logos),
        "fonts_copied": sorted(copied_fonts),
        "azure_connected": bool(az_workbench.get("connected")),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ekspor pratinjau statis Web Studio (GitHub Pages) dari direktori kasus lokal."
    )
    parser.add_argument("--cases-dir", default="cases", help="Direktori kasus sumber (default: cases)")
    parser.add_argument("--out", default="dist-pages", help="Direktori keluaran situs statis (default: dist-pages)")
    parser.add_argument("--cases", default="", help="Daftar case_id dipisahkan koma (opsional)")
    parser.add_argument("--account", default=DEFAULT_STORAGE_ACCOUNT, help="Nama Azure Storage account")
    parser.add_argument("--skip-azure", action="store_true", help="Lewati probe live Azure saat ekspor")
    args = parser.parse_args(argv)

    requested = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    summary = export_static_site(
        Path(args.cases_dir),
        Path(args.out),
        case_ids=requested,
        storage_account=args.account,
        include_azure=not args.skip_azure,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
