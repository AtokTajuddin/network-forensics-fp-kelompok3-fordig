"""Local offline-first HTTP server and JSON API for Network Forensics Web Studio."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import urllib.parse
import webbrowser
from contextlib import closing
from email.message import Message
from email.parser import BytesHeaderParser
from http import HTTPStatus
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from nfp.agent.handoff import verify_handoff
from nfp.agent.model import LOCAL_MODELS
from nfp.agent.runner import run_triage
from nfp.protect.chain import read_chain, sha256_file
from nfp.protect.custody import CustodyError, CustodyLog, LOG_NAME
from nfp.protect.verify import verify_case
from nfp.report.data import TYPE_LABELS, host_ip, load_case, wireshark_filter
from nfp.report.pdf import write_pdf
from nfp.report.timeline import write_timeline

STATIC_DIR = Path(__file__).resolve().parent / "static"
FONTS_DIR = Path(__file__).resolve().parents[1] / "report" / "fonts"
LOGOS_DIR = STATIC_DIR / "logos"
WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
DOCS_ASSETS_DIR = WORKSPACE_ROOT / "docs" / "assets"
DOCS_LOGOS_DIR = DOCS_ASSETS_DIR / "logos"
MAX_UPLOAD_BYTES = 250 * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024

STUDIO_CSP = (
    "default-src 'self'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "frame-src 'self'"
)
TIMELINE_ARTIFACT_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src data:; "
    "base-uri 'none'"
)

STATIC_MIME: dict[str, str] = {
    "index.html": "text/html; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}

ALLOWED_FONTS: dict[str, str] = {
    "GoogleSans-Regular.ttf": "font/ttf",
    "GoogleSans-Medium.ttf": "font/ttf",
    "GoogleSans-SemiBold.ttf": "font/ttf",
    "GoogleSans-Bold.ttf": "font/ttf",
    "GoogleSans-Italic.ttf": "font/ttf",
    "GoogleSans-BoldItalic.ttf": "font/ttf",
    "GoogleSansCode-Regular.ttf": "font/ttf",
    "GoogleSansCode-Medium.ttf": "font/ttf",
    "GoogleSansCode-Bold.ttf": "font/ttf",
}

ALLOWED_LOGOS: dict[str, str] = {
    "its.png": "image/png",
    "azure.svg": "image/svg+xml",
    "wireshark.svg": "image/svg+xml",
    "zeek.png": "image/png",
    "ollama.svg": "image/svg+xml",
    "qwen.svg": "image/svg+xml",
    "python.svg": "image/svg+xml",
    "sqlite.svg": "image/svg+xml",
    "docker.svg": "image/svg+xml",
    "githubactions.svg": "image/svg+xml",
    "mitre-attack.svg": "image/svg+xml",
    "stix.svg": "image/svg+xml",
}

ALLOWED_ARTIFACTS: dict[str, str] = {
    "report.pdf": "application/pdf",
    "timeline.html": "text/html; charset=utf-8",
    "manifest.json": "application/json; charset=utf-8",
    "alerts.json": "application/json; charset=utf-8",
    "agent_findings.json": "application/json; charset=utf-8",
    "agent_trace.jsonl": "application/x-ndjson; charset=utf-8",
    "custody.jsonl": "application/x-ndjson; charset=utf-8",
    "hosts.json": "application/json; charset=utf-8",
}

PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
WORM_CASE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
SKIP_DIR_NAMES = {
    "runtime",
    "zeek",
    "http_objects",
    "__pycache__",
    "ask",
    "session",
}
SKIP_DIR_PREFIXES = ("_", ".", "qa-", "triage-")


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _safe_slug(raw: str, fallback: str = "case") -> str:
    text = (raw or "").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", text)
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    cleaned = re.sub(r"^[^A-Za-z0-9]+", "", cleaned).rstrip("-.")
    if not cleaned:
        cleaned = fallback
    lower = cleaned.lower()
    if lower in SKIP_DIR_NAMES or any(lower.startswith(prefix) for prefix in SKIP_DIR_PREFIXES):
        cleaned = f"case-{cleaned}"
    cleaned = cleaned[:80].rstrip("-.")
    if not cleaned or not CASE_ID_RE.match(cleaned) or ".." in cleaned:
        return fallback
    return cleaned


def _is_contained(path: Path, root: Path) -> bool:
    try:
        resolved_root = root.resolve()
        resolved_path = path.resolve()
        return resolved_path.is_relative_to(resolved_root)
    except OSError:
        return False


def _has_symlink_component(path: Path, stop_at: Path) -> bool:
    stop_resolved = stop_at.resolve()
    current = path
    while True:
        if current.is_symlink():
            return True
        if current.resolve() == stop_resolved or current.parent == current:
            return False
        current = current.parent


def _read_json_safe(path: Path) -> Any:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_jsonl_safe(path: Path, limit: int | None = None) -> tuple[int, list[dict[str, Any]]]:
    if not path.is_file() or path.is_symlink():
        return 0, []
    total = 0
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                total += 1
                if limit is None or len(rows) < limit:
                    try:
                        parsed = json.loads(stripped)
                        if isinstance(parsed, dict):
                            rows.append(parsed)
                    except ValueError:
                        continue
    except OSError:
        return 0, []
    return total, rows


def _is_case_dir(path: Path) -> bool:
    if not path.is_dir() or path.is_symlink():
        return False
    if (path / "manifest.json").is_file():
        return True
    if (path / "alerts.json").is_file() and (path / LOG_NAME).is_file():
        return True
    if (path / "run.json").is_file() and any(path.glob("*.stix.json")):
        return True
    azure_sub = path / "azure"
    if azure_sub.is_dir() and ((azure_sub / "run.json").is_file() or any(azure_sub.glob("*.stix.json"))):
        return True
    return False


def discover_cases(cases_dir: Path) -> dict[str, Path]:
    """Discover real forensic case directories under cases_dir (depth 1 and 2)."""
    root = Path(cases_dir).resolve()
    if not root.is_dir():
        return {}
    found: dict[str, Path] = {}
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        name = child.name
        if name in SKIP_DIR_NAMES or name.startswith(SKIP_DIR_PREFIXES):
            continue
        if _is_case_dir(child):
            if CASE_ID_RE.match(name):
                found[name] = child.resolve()
            continue

        subcases: list[Path] = []
        for sub in sorted(child.iterdir()):
            if not sub.is_dir() or sub.is_symlink():
                continue
            sub_name = sub.name
            if sub_name in SKIP_DIR_NAMES or sub_name.startswith(SKIP_DIR_PREFIXES):
                continue
            if _is_case_dir(sub):
                subcases.append(sub)

        if len(subcases) == 1 and subcases[0].name == "case" and CASE_ID_RE.match(name):
            found[name] = subcases[0].resolve()
        else:
            for sub in subcases:
                cid = f"{name}--{sub.name}"
                if CASE_ID_RE.match(cid):
                    found[cid] = sub.resolve()
    return found


def resolve_case_dir(cases_dir: Path, case_id: str) -> Path | None:
    if not case_id or not CASE_ID_RE.match(case_id) or ".." in case_id:
        return None
    mapping = discover_cases(cases_dir)
    target = mapping.get(case_id)
    if target is None and case_id.endswith("--case"):
        target = mapping.get(case_id[:-6])
    if target is None:
        return None
    if not _is_contained(target, cases_dir) or _has_symlink_component(target, cases_dir):
        return None
    return target


def probe_ollama(timeout: float = 1.5) -> dict[str, Any]:
    conn = HTTPConnection("127.0.0.1", 11434, timeout=timeout)
    try:
        conn.request("GET", "/api/tags")
        resp = conn.getresponse()
        raw = resp.read(262144)
        if resp.status != 200:
            return {
                "online": False,
                "models": [],
                "active_default": "",
                "error": f"Ollama HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
        models = [
            str(item.get("name") or item.get("model"))
            for item in data.get("models", [])
            if isinstance(item, dict) and (item.get("name") or item.get("model"))
        ]
        active = ""
        for preferred in LOCAL_MODELS:
            if preferred in models:
                active = preferred
                break
        if not active and models:
            active = models[0]
        return {"online": True, "models": models, "active_default": active, "error": None}
    except Exception as exc:
        return {"online": False, "models": [], "active_default": "", "error": str(exc)}
    finally:
        conn.close()


def probe_extractors() -> dict[str, Any]:
    try:
        from nfp.extract import detect_extractors  # type: ignore[import-not-found]

        detected = detect_extractors()
        if isinstance(detected, dict):
            return {
                "native_zeek": bool(detected.get("native_zeek", detected.get("zeek", False))),
                "native_tshark": bool(detected.get("native_tshark", detected.get("tshark", False))),
                "docker": bool(detected.get("docker", False)),
                "wsl": bool(detected.get("wsl", False)),
                "python_fallback": True,
            }
    except Exception:
        pass
    return {
        "native_zeek": shutil.which("zeek") is not None,
        "native_tshark": shutil.which("tshark") is not None,
        "docker": shutil.which("docker") is not None,
        "wsl": shutil.which("wsl") is not None,
        "python_fallback": True,
    }


DEFAULT_SUBSCRIPTION_ID = "efcd4c84-c375-46a9-8f97-83aaa0376f84"
DEFAULT_RESOURCE_GROUPS = {"app": "rg-nfp-app", "evidence": "rg-nfp-evidence"}


def probe_azure(storage_account: str) -> dict[str, Any]:
    defaults = {
        "subscription_id": DEFAULT_SUBSCRIPTION_ID,
        "resource_groups": dict(DEFAULT_RESOURCE_GROUPS),
        "auth_source": None,
        "username": None,
        "has_cached_login": False,
    }
    try:
        from nfp.azure_client import azure_status  # type: ignore[import-not-found]

        status = azure_status(storage_account)
        if isinstance(status, dict):
            rgs = status.get("resource_groups")
            return {
                "sdk_installed": bool(status.get("sdk_installed", False)),
                "storage_account": str(status.get("storage_account") or storage_account),
                "subscription_id": str(status.get("subscription_id") or DEFAULT_SUBSCRIPTION_ID),
                "resource_groups": dict(rgs) if isinstance(rgs, dict) else dict(DEFAULT_RESOURCE_GROUPS),
                "connected": bool(status.get("connected", False)),
                "auth_source": status.get("auth_source") or status.get("auth_method"),
                "username": status.get("username"),
                "has_cached_login": bool(status.get("has_cached_login", False)),
                "error": status.get("error"),
            }
    except ImportError:
        pass
    except Exception as exc:
        return {
            **defaults,
            "sdk_installed": importlib.util.find_spec("azure.storage.blob") is not None,
            "storage_account": storage_account,
            "connected": False,
            "error": str(exc),
        }

    sdk_installed = (
        importlib.util.find_spec("azure.storage.blob") is not None
        and importlib.util.find_spec("azure.identity") is not None
    )
    if not sdk_installed:
        return {
            **defaults,
            "sdk_installed": False,
            "storage_account": storage_account,
            "connected": False,
            "error": "Paket azure-storage-blob / azure-identity belum terpasang.",
        }
    return {
        **defaults,
        "sdk_installed": True,
        "storage_account": storage_account,
        "connected": False,
        "error": "Sesi Azure belum terhubung. Masuk menggunakan Entra ID (Hubungkan Azure / az login) atau Managed Identity.",
    }


def _normalize_manifest(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {
            "file": "",
            "size_bytes": 0,
            "format": "",
            "packets": 0,
            "first_utc": "",
            "last_utc": "",
            "clock_offset_sec": 0,
            "has_keylog": False,
            "keylog_source": "none",
            "extractor_engine": "",
            "evidence_sha256": "",
        }
    keylog_status = str(raw.get("keylog_status") or "").lower()
    has_keylog = raw.get("has_keylog")
    if has_keylog is None:
        has_keylog = keylog_status in ("present", "external", "embedded", "pcapng_dsb", "true")
    keylog_source = raw.get("keylog_source")
    if not keylog_source:
        keylog_source = "external" if has_keylog else "none"
    return {
        "file": str(raw.get("file") or raw.get("file_name") or ""),
        "size_bytes": int(raw.get("size_bytes") or 0),
        "format": str(raw.get("format") or ""),
        "packets": int(raw.get("packets") if raw.get("packets") is not None else (raw.get("packet_count") or 0)),
        "first_utc": str(raw.get("first_utc") or raw.get("first_packet_utc") or ""),
        "last_utc": str(raw.get("last_utc") or raw.get("last_packet_utc") or ""),
        "clock_offset_sec": int(raw.get("clock_offset_sec") or 0),
        "has_keylog": bool(has_keylog),
        "keylog_source": str(keylog_source),
        "extractor_engine": str(raw.get("extractor_engine") or ""),
        "evidence_sha256": str(raw.get("evidence_sha256") or ""),
    }


def _read_packets_sqlite(db_path: Path, limit: int = 25) -> tuple[int, list[dict[str, Any]]]:
    if not db_path.is_file() or db_path.is_symlink():
        return 0, []
    try:
        uri = f"{db_path.resolve().as_uri()}?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.row_factory = sqlite3.Row
            count_row = conn.execute("SELECT COUNT(*) FROM packets").fetchone()
            total = int(count_row[0]) if count_row else 0
            cols = [row[1] for row in conn.execute("PRAGMA table_info(packets)").fetchall()]
            frame_col = "frame_number" if "frame_number" in cols else ("frame.number" if "frame.number" in cols else None)
            if frame_col is None:
                return total, []
            select_parts = [f'"{frame_col}" AS frame_number']
            for c in (
                "ts_utc",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "proto",
                "tcp_stream",
                "zeek_uid",
                "src_mac",
                "nbns_name",
                "kerberos_client",
            ):
                if c in cols:
                    select_parts.append(f'"{c}"')
            sql = f'SELECT {", ".join(select_parts)} FROM packets ORDER BY "{frame_col}" ASC LIMIT ?'
            rows = [dict(r) for r in conn.execute(sql, (limit,)).fetchall()]
            return total, rows
    except sqlite3.Error:
        return 0, []


def _load_integrity(case_dir: Path, expected_head: str | None = None, evidence_dir: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    log_path = case_dir / LOG_NAME
    if not log_path.is_file() or log_path.is_symlink():
        return (
            {
                "status": "BELUM TERCATAT",
                "entries": 0,
                "files_checked": 0,
                "head": "",
                "problems": ["custody.jsonl belum tersedia pada direktori kasus ini."],
                "warnings": [],
                "closed": False,
                "has_custody": False,
            },
            [],
        )

    entries, _chain_problems, _head = read_chain(log_path.read_bytes())
    closed = bool(entries and entries[-1].get("action") == "case_closed")
    res = verify_case(
        case_dir,
        evidence_dir=evidence_dir,
        expected_head=expected_head,
        require_closed=closed,
    )
    return (
        {
            "status": res.status,
            "entries": res.entries,
            "files_checked": res.files_checked,
            "head": res.head,
            "problems": list(res.problems),
            "warnings": list(res.warnings),
            "closed": closed,
            "has_custody": True,
        },
        entries,
    )


def _read_text_tail(path: Path, max_lines: int = 120) -> list[str]:
    if not path.is_file() or path.is_symlink():
        return []
    try:
        raw = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return raw[-max_lines:] if len(raw) > max_lines else raw


def _load_azure_meta(case_dir: Path) -> dict[str, Any] | None:
    search_dirs = [case_dir]
    if (case_dir / "azure").is_dir() and not (case_dir / "azure").is_symlink():
        search_dirs.append(case_dir / "azure")
    stix_files = sorted(p for d in search_dirs for p in d.glob("*.stix.json") if p.is_file() and not p.is_symlink())
    tsr_files = sorted(p for d in search_dirs for p in d.glob("*.tsr") if p.is_file() and not p.is_symlink())
    run_json = next((_read_json_safe(d / "run.json") for d in search_dirs if (d / "run.json").is_file()), None)
    retrohunt = next((_read_json_safe(d / "retrohunt.json") for d in search_dirs if (d / "retrohunt.json").is_file()), None)
    run_log_path = next((d / "run.log" for d in search_dirs if (d / "run.log").is_file() and not (d / "run.log").is_symlink()), None)
    run_log_lines = _read_text_tail(run_log_path, max_lines=120) if run_log_path is not None else []
    if not (stix_files or tsr_files or run_json or retrohunt or run_log_lines):
        return None

    stix_summary: dict[str, Any] | None = None
    if stix_files:
        stix_data = _read_json_safe(stix_files[0])
        if isinstance(stix_data, dict):
            objects = stix_data.get("objects")
            by_type: dict[str, int] = {}
            if isinstance(objects, list):
                for obj in objects:
                    if isinstance(obj, dict):
                        t = str(obj.get("type") or "unknown")
                        by_type[t] = by_type.get(t, 0) + 1
            stix_summary = {
                "file": stix_files[0].name,
                "spec_version": stix_data.get("spec_version"),
                "object_count": len(objects) if isinstance(objects, list) else 0,
                "by_type": by_type,
            }

    return {
        "has_stix": bool(stix_files),
        "has_tsr": bool(tsr_files),
        "has_run_log": bool(run_log_lines),
        "stix_files": [p.name for p in stix_files],
        "tsr_files": [p.name for p in tsr_files],
        "run_json": run_json,
        "run_log": run_log_lines,
        "retrohunt": retrohunt,
        "stix_summary": stix_summary,
    }


def _latest_mtime_utc(case_dir: Path) -> str:
    latest = 0.0
    try:
        latest = case_dir.stat().st_mtime
        for item in case_dir.iterdir():
            try:
                mtime = item.stat().st_mtime
                if mtime > latest:
                    latest = mtime
            except OSError:
                continue
    except OSError:
        return _utc_now()
    return dt.datetime.fromtimestamp(latest, tz=dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class _UnsupportedMediaTypeError(Exception):
    """Raised when a JSON endpoint receives a non-JSON Content-Type."""


def _sanitize_mismatch(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    checks = raw.get("checks_failed")
    if isinstance(checks, list):
        out["checks_failed"] = [str(c) for c in checks if isinstance(c, str) and c.strip()]
    for key in ("candidate", "expected", "observed"):
        section = raw.get(key)
        if isinstance(section, dict):
            clean_sec: dict[str, Any] = {}
            for k, v in section.items():
                if isinstance(k, str) and isinstance(v, (str, int, float, bool)):
                    clean_sec[k] = v
                elif isinstance(k, str) and isinstance(v, list):
                    clean_sec[k] = [x for x in v[:12] if isinstance(x, (str, int, float, bool))]
            if clean_sec:
                out[key] = clean_sec
    return out or None


def _sanitize_rejected_item(item: dict[str, Any], *, default_reason: str | None = None) -> dict[str, Any]:
    """Lock untrusted claim text on rejected items while preserving structured verifier diagnostics."""
    out: dict[str, Any] = {
        "verified": False,
        "claim": "TIDAK TERVERIFIKASI",
        "reason": str(item.get("reason") or default_reason or "Sitasi tidak konsisten dengan bukti sumber."),
        "tactic": "",
        "attack": [],
        "citations": [],
    }
    if isinstance(item.get("alert_id"), str) and item["alert_id"].strip():
        out["alert_id"] = item["alert_id"].strip()
    if isinstance(item.get("zeek_uid"), str) and item["zeek_uid"].strip():
        out["zeek_uid"] = item["zeek_uid"].strip()
    if type(item.get("frame_number")) is int and item["frame_number"] >= 1:
        out["frame_number"] = item["frame_number"]
    mismatch = _sanitize_mismatch(item.get("mismatch"))
    if mismatch is not None:
        out["mismatch"] = mismatch
    return out


def _sanitize_finding_list(raw_findings: Any, *, downgrade_no_custody: bool = False) -> list[dict[str, Any]]:
    if not isinstance(raw_findings, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        if item.get("verified") is True:
            cites = item.get("citations")
            has_citations = isinstance(cites, list) and any(isinstance(c, str) and c.strip() for c in cites)
            if downgrade_no_custody and not has_citations:
                out.append(
                    _sanitize_rejected_item(
                        item,
                        default_reason="Klaim tanpa sitasi diturunkan karena custody.jsonl belum tersedia.",
                    )
                )
            else:
                out.append(dict(item))
        else:
            out.append(_sanitize_rejected_item(item))
    return out


def _sanitize_untrusted_findings(raw_findings: Any) -> list[dict[str, Any]]:
    """Downgrade every finding when custody.jsonl is absent so no forged claim leaks as verified."""
    if not isinstance(raw_findings, list):
        return []
    reason = "custody.jsonl belum ada sehingga klaim tidak dapat diverifikasi oleh verify_handoff()."
    return [
        _sanitize_rejected_item(item, default_reason=reason)
        for item in raw_findings
        if isinstance(item, dict)
    ]


def _load_verified_agent(
    case_dir: Path,
    integrity: dict[str, Any],
    custody: list[dict[str, Any]],
) -> dict[str, Any]:
    """Load Layer 5b output with strict custody & handoff verification (blocks forged claims)."""
    agent_path = case_dir / "agent_findings.json"
    agent_raw = _read_json_safe(agent_path)
    trace_total, trace_rows = _read_jsonl_safe(case_dir / "agent_trace.jsonl")

    if not isinstance(agent_raw, dict):
        return {
            "available": False,
            "mode": None,
            "requested_mode": None,
            "status": None,
            "truncated": False,
            "tool_calls": 0,
            "handoff_verified": False,
            "handoff_error": None,
            "verified_count": 0,
            "rejected_count": 0,
            "findings": [],
            "trace": trace_rows,
            "trace_count": trace_total,
            "trace_sha256": None,
            "inference": _extract_inference(trace_rows),
        }

    handoff_verified = False
    handoff_error: str | None = None
    findings: list[dict[str, Any]] = []

    if integrity["has_custody"]:
        log_path = case_dir / LOG_NAME
        _, chain_problems, _ = read_chain(log_path.read_bytes())
        registered = {
            e.get("path"): e
            for e in custody
            if isinstance(e, dict) and e.get("action") == "artifact_registered"
        }
        reg_entry = registered.get("agent_findings.json")
        try:
            actual_sha = sha256_file(agent_path)
        except OSError:
            actual_sha = ""

        if chain_problems:
            handoff_error = f"Rantai custody.jsonl rusak: {chain_problems[0]}"
        elif reg_entry is None or reg_entry.get("sha256") != actual_sha:
            handoff_error = "agent_findings.json belum terdaftar di custody.jsonl atau hash tidak cocok."
        else:
            try:
                verified_report = verify_handoff(case_dir)
                handoff_verified = True
                findings = _sanitize_finding_list(verified_report.get("findings"), downgrade_no_custody=False)
            except Exception as exc:
                handoff_verified = False
                handoff_error = str(exc) or type(exc).__name__
                findings = []
    else:
        handoff_error = (
            "custody.jsonl belum ada sehingga verify_handoff() tidak dapat memvalidasi tanda tangan artefak."
        )
        findings = _sanitize_untrusted_findings(agent_raw.get("findings"))

    verified_count = sum(1 for f in findings if f.get("verified") is True)
    rejected_count = sum(1 for f in findings if f.get("verified") is not True)

    return {
        "available": True,
        "mode": agent_raw.get("mode"),
        "requested_mode": agent_raw.get("requested_mode"),
        "status": agent_raw.get("status"),
        "truncated": bool(agent_raw.get("truncated")),
        "tool_calls": agent_raw.get("tool_calls", 0),
        "handoff_verified": handoff_verified,
        "handoff_error": handoff_error,
        "verified_count": verified_count,
        "rejected_count": rejected_count,
        "findings": findings,
        "trace": trace_rows,
        "trace_count": trace_total,
        "trace_sha256": agent_raw.get("trace_sha256"),
        "inference": _extract_inference(trace_rows),
    }


def summarize_case(case_id: str, case_dir: Path, cases_dir: Path) -> dict[str, Any]:
    manifest = _normalize_manifest(_read_json_safe(case_dir / "manifest.json"))
    raw_alerts = _read_json_safe(case_dir / "alerts.json")
    alerts_list = raw_alerts if isinstance(raw_alerts, list) else []
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for alert in alerts_list:
        if isinstance(alert, dict):
            sev = str(alert.get("severity") or "").lower()
            if sev in sev_counts:
                sev_counts[sev] += 1

    integrity, custody = _load_integrity(case_dir)
    agent_info = _load_verified_agent(case_dir, integrity, custody)
    verified_count = agent_info["verified_count"]
    rejected_count = agent_info["rejected_count"]
    agent_mode = agent_info["mode"]
    packets = manifest["packets"]
    if not packets and (case_dir / "packets.sqlite").is_file():
        packets, _ = _read_packets_sqlite(case_dir / "packets.sqlite", limit=1)

    has_pdf = (case_dir / "report.pdf").is_file()
    has_html = (case_dir / "timeline.html").is_file()
    has_stix = (
        any(case_dir.glob("*.stix.json"))
        or (case_dir / "run.json").is_file()
        or ((case_dir / "azure").is_dir() and (any((case_dir / "azure").glob("*.stix.json")) or (case_dir / "azure" / "run.json").is_file()))
    )

    try:
        rel_path = case_dir.resolve().relative_to(cases_dir.resolve()).as_posix()
    except ValueError:
        rel_path = case_id

    return {
        "case_id": case_id,
        "label": case_id.replace("--", " / "),
        "rel_path": rel_path,
        "file_name": manifest["file"] or case_id,
        "format": manifest["format"],
        "packets": packets,
        "alerts_count": len(alerts_list),
        "severity_counts": sev_counts,
        "verified_count": verified_count,
        "rejected_count": rejected_count,
        "agent_mode": agent_mode,
        "integrity_status": integrity["status"],
        "closed": integrity["closed"],
        "has_report": has_pdf or has_html,
        "has_pdf": has_pdf,
        "has_html": has_html,
        "has_stix": has_stix,
        "updated_utc": _latest_mtime_utc(case_dir),
    }


def _extract_inference(trace_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for row in reversed(trace_rows):
        if row.get("event") == "finish" and isinstance(row.get("inference"), list):
            return [item for item in row["inference"] if isinstance(item, dict)]
    return []


def load_case_detail(case_id: str, case_dir: Path, cases_dir: Path) -> dict[str, Any]:
    manifest = _normalize_manifest(_read_json_safe(case_dir / "manifest.json"))
    integrity, custody = _load_integrity(case_dir)

    # Enrich evidence sha256 from custody if manifest omitted it
    if not manifest["evidence_sha256"]:
        for entry in custody:
            if entry.get("action") == "evidence_registered" and entry.get("sha256"):
                manifest["evidence_sha256"] = str(entry["sha256"])
                break

    # Extract artifacts (Modul 3)
    zeek_dir = case_dir / "zeek"
    zeek_counts: dict[str, int] = {}
    zeek_samples: dict[str, list[dict[str, Any]]] = {}
    if zeek_dir.is_dir():
        for log_file in sorted(zeek_dir.glob("*.log")):
            if log_file.is_file() and not log_file.is_symlink():
                count, sample = _read_jsonl_safe(log_file, limit=5)
                zeek_counts[log_file.stem] = count
                zeek_samples[log_file.stem] = sample

    raw_alerts = _read_json_safe(case_dir / "alerts.json")
    alerts: list[dict[str, Any]] = []
    if isinstance(raw_alerts, list):
        for item in raw_alerts:
            if not isinstance(item, dict):
                continue
            frames = item.get("frame_number")
            if isinstance(frames, int):
                frames_list = [frames]
            elif isinstance(frames, list):
                frames_list = [f for f in frames if isinstance(f, int) and f > 0]
            else:
                frames_list = []
            uids = item.get("zeek_uid")
            if isinstance(uids, str):
                uid_list = [uids]
            elif isinstance(uids, list):
                uid_list = [str(u) for u in uids]
            else:
                uid_list = []
            kind = str(item.get("type") or "unknown")
            alerts.append(
                {
                    "alert_id": str(item.get("alert_id") or ""),
                    "type": kind,
                    "label": TYPE_LABELS.get(kind, kind),
                    "severity": str(item.get("severity") or "low").lower(),
                    "score": item.get("score"),
                    "src": str(item.get("src") or ""),
                    "dst": str(item.get("dst") or ""),
                    "start_utc": str(item.get("start_utc") or ""),
                    "end_utc": str(item.get("end_utc") or ""),
                    "attack": item.get("attack") if isinstance(item.get("attack"), list) else [],
                    "reasons": item.get("reasons") if isinstance(item.get("reasons"), list) else [],
                    "zeek_uid": uid_list,
                    "frame_number": sorted(set(frames_list)),
                    "wireshark_filter": wireshark_filter(frames_list),
                }
            )
    alerts.sort(key=lambda a: (a["start_utc"], a["end_utc"], a["alert_id"]))

    raw_hosts = _read_json_safe(case_dir / "hosts.json")
    hosts: list[dict[str, Any]] = []
    if isinstance(raw_hosts, list):
        for h in raw_hosts:
            if not isinstance(h, dict):
                continue
            ip = str(h.get("ip") or "")
            count = sum(
                1
                for a in alerts
                if ip and (host_ip(a["src"]) == ip or host_ip(a["dst"]) == ip)
            )
            hosts.append(
                {
                    "ip": ip,
                    "hostname": h.get("hostname") or "",
                    "mac": h.get("mac") or "",
                    "role": h.get("role") or "",
                    "user_agents": h.get("user_agents") if isinstance(h.get("user_agents"), list) else [],
                    "alerts": count,
                }
            )
    hosts.sort(key=lambda h: (-h["alerts"], h["ip"]))

    http_objects_raw = _read_json_safe(case_dir / "http_objects" / "index.json")
    if http_objects_raw is None:
        http_objects_raw = _read_json_safe(case_dir / "http_objects" / "metadata.json")
    http_objects = http_objects_raw if isinstance(http_objects_raw, list) else []

    packet_count, sample_packets = _read_packets_sqlite(case_dir / "packets.sqlite", limit=25)
    if not manifest["packets"] and packet_count:
        manifest["packets"] = packet_count

    # Layer 5b artifacts (strictly validated against custody + verify_handoff)
    agent_payload = _load_verified_agent(case_dir, integrity, custody)
    verified_count = agent_payload["verified_count"]
    rejected_count = agent_payload["rejected_count"]

    has_html = (case_dir / "timeline.html").is_file()
    has_pdf = (case_dir / "report.pdf").is_file()
    encoded_id = urllib.parse.quote(case_id, safe="")
    report_payload = {
        "has_html": has_html,
        "has_pdf": has_pdf,
        "html_url": f"/api/cases/{encoded_id}/artifact/timeline.html" if has_html else None,
        "pdf_url": f"/api/cases/{encoded_id}/artifact/report.pdf" if has_pdf else None,
    }

    azure_meta = _load_azure_meta(case_dir)

    # Compute live 7 pipeline node statuses for the interactive canvas
    zeek_total = sum(zeek_counts.values())
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top_sev = max((a["severity"] for a in alerts), key=lambda s: sev_order.get(s, 0), default="none")
    techniques = sorted({t for a in alerts for t in a["attack"]})

    nodes = [
        {
            "id": "collect",
            "step": "1",
            "title": "Collect",
            "owner": "Atha",
            "status": "done" if manifest["file"] else "missing",
            "badge": "SELESAI" if manifest["file"] else "BELUM ADA",
            "metric": f"{manifest['packets']} paket",
            "subtitle": manifest["file"] or "manifest.json",
        },
        {
            "id": "protect",
            "step": "2",
            "title": "Protect",
            "owner": "Nisrina",
            "status": (
                "pass"
                if integrity["status"] == "LULUS"
                else "fail"
                if integrity["status"] == "GAGAL"
                else "warn"
            ),
            "badge": integrity["status"],
            "metric": f"{integrity['entries']} entri",
            "subtitle": f"{integrity['files_checked']} berkas dicek",
        },
        {
            "id": "extract",
            "step": "3",
            "title": "Extract",
            "owner": "Atha",
            "status": "done" if (zeek_total > 0 or packet_count > 0 or hosts) else "missing",
            "badge": "SELESAI" if (zeek_total > 0 or packet_count > 0) else "KOSONG",
            "metric": f"{zeek_total} log Zeek",
            "subtitle": f"{len(hosts)} host, {len(http_objects)} objek HTTP",
        },
        {
            "id": "detect",
            "step": "4",
            "title": "Detect",
            "owner": "Oscar",
            "status": "alert" if alerts else "done",
            "badge": f"{len(alerts)} ALERT" if alerts else "0 ALERT",
            "metric": f"{len(techniques)} teknik ATT&CK",
            "subtitle": f"Tertinggi: {top_sev.upper()}" if alerts else "Tidak ada temuan",
        },
        {
            "id": "agent",
            "step": "5b",
            "title": "Triage & Verifier",
            "owner": "Arya",
            "status": (
                "pass"
                if agent_payload["available"] and agent_payload["handoff_verified"]
                else "fail"
                if agent_payload["available"] and integrity["has_custody"] and agent_payload["handoff_error"]
                else "warn"
                if agent_payload["available"]
                else "missing"
            ),
            "badge": (
                "TERVERIFIKASI"
                if agent_payload["handoff_verified"]
                else "GAGAL"
                if agent_payload["available"] and integrity["has_custody"] and agent_payload["handoff_error"]
                else "PERLU CEK"
                if agent_payload["available"]
                else "BELUM JALAN"
            ),
            "metric": (
                "Klaim diblokir"
                if agent_payload["available"] and integrity["has_custody"] and agent_payload["handoff_error"]
                else f"{verified_count} lulus / {rejected_count} ditolak"
            ),
            "subtitle": f"Mode: {agent_payload['mode'] or 'belum jalan'}",
        },
        {
            "id": "report",
            "step": "5",
            "title": "Report",
            "owner": "Nisrina",
            "status": "done" if (has_pdf and has_html) else "warn" if (has_pdf or has_html) else "missing",
            "badge": "PDF & HTML" if (has_pdf and has_html) else "SEBAGIAN" if (has_pdf or has_html) else "BELUM ADA",
            "metric": "timeline.html + report.pdf" if (has_pdf and has_html) else "Artefak laporan",
            "subtitle": "Siap dibuka luring" if (has_pdf or has_html) else "Belum dibuat",
        },
        {
            "id": "azure",
            "step": "Cloud",
            "title": "Azure Vault",
            "owner": "Atha / Tim",
            "status": "pass" if azure_meta else "idle",
            "badge": "STIX / TSR" if azure_meta else "LOKAL SAJA",
            "metric": f"{azure_meta['stix_summary']['object_count']} objek STIX"
            if (azure_meta and azure_meta.get("stix_summary"))
            else "stnfpkel3ev1212",
            "subtitle": "Impor cloud terdeteksi" if azure_meta else "Kasus lokal",
        },
    ]

    try:
        rel_path = case_dir.resolve().relative_to(cases_dir.resolve()).as_posix()
    except ValueError:
        rel_path = case_id

    extract_payload = {
        "engine": manifest["extractor_engine"] or ("zeek+sqlite" if zeek_counts else "tidak diketahui"),
        "zeek_counts": zeek_counts,
        "zeek_samples": zeek_samples,
        "hosts": hosts,
        "http_objects": http_objects,
        "packet_count": packet_count,
        "sample_packets": sample_packets,
    }

    terminal_views = _build_terminal_views(
        case_id=case_id,
        rel_path=rel_path,
        manifest=manifest,
        integrity=integrity,
        custody=custody,
        extract_info=extract_payload,
        alerts=alerts,
        agent_payload=agent_payload,
        report_payload=report_payload,
        azure_meta=azure_meta,
    )

    return {
        "case_id": case_id,
        "path": rel_path,
        "manifest": manifest,
        "integrity": integrity,
        "custody": custody,
        "extract": extract_payload,
        "alerts": alerts,
        "agent": agent_payload,
        "report": report_payload,
        "azure_meta": azure_meta,
        "nodes": nodes,
        "terminal_views": terminal_views,
    }


def _build_terminal_views(
    *,
    case_id: str,
    rel_path: str,
    manifest: dict[str, Any],
    integrity: dict[str, Any],
    custody: list[dict[str, Any]],
    extract_info: dict[str, Any],
    alerts: list[dict[str, Any]],
    agent_payload: dict[str, Any],
    report_payload: dict[str, Any],
    azure_meta: dict[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    """Build authentic per-step Azure Workbench & Local CLI views from real case artifacts."""
    pcap_name = manifest.get("file") or "evidence.pcap"
    case_arg = f"cases/{rel_path}"
    azure_slug = case_id[6:] if case_id.startswith("azure-") else case_id
    run_log_tail = (azure_meta.get("run_log") or []) if isinstance(azure_meta, dict) else []

    collect_lines = [
        f"file             : {pcap_name}",
        f"format           : {manifest.get('format') or '-'} ({manifest.get('size_bytes') or 0} bytes)",
        f"packets          : {manifest.get('packets') or 0}",
        f"window_utc       : {manifest.get('first_utc') or '-'} .. {manifest.get('last_utc') or '-'}",
        f"keylog_source    : {manifest.get('keylog_source') or 'none'}",
        f"extractor_engine : {manifest.get('extractor_engine') or extract_info.get('engine') or '-'}",
        f"evidence_sha256  : {manifest.get('evidence_sha256') or 'belum tercatat'}",
    ]
    if run_log_tail:
        collect_lines.append("")
        collect_lines.append("# --- Azure job-nfp run.log (awal) ---")
        collect_lines.extend(run_log_tail[:12])

    protect_lines = [
        f"Kasus        : {case_arg}",
        f"Entri log    : {integrity.get('entries', 0)}",
        f"Berkas dicek : {integrity.get('files_checked', 0)}",
        f"Hash akhir   : {integrity.get('head') or '-'}",
        f"STATUS       : {integrity.get('status') or '-'} ({'case_closed' if integrity.get('closed') else 'open'})",
    ]
    for prob in (integrity.get("problems") or [])[:5]:
        protect_lines.append(f"  [X] {prob}")
    for warn in (integrity.get("warnings") or [])[:5]:
        protect_lines.append(f"  [!] {warn}")
    if custody:
        protect_lines.append("")
        protect_lines.append("# --- Tail custody.jsonl ---")
        for e in custody[-6:]:
            protect_lines.append(
                f"{e.get('ts_utc', '-')} | {e.get('action', '-'):20s} | {e.get('module', '-'):8s} | {e.get('path') or '-'}"
            )

    extract_lines = [f"engine           : {extract_info.get('engine') or '-'}"]
    for log_name, cnt in (extract_info.get("zeek_counts") or {}).items():
        extract_lines.append(f"zeek/{log_name}.log : {cnt} rows")
    extract_lines.append(f"hosts.json       : {len(extract_info.get('hosts') or [])} hosts")
    extract_lines.append(f"http_objects     : {len(extract_info.get('http_objects') or [])} quarantined files")
    extract_lines.append(f"packets.sqlite   : {extract_info.get('packet_count', 0)} frames indexed")
    samples = extract_info.get("sample_packets") or []
    if samples:
        extract_lines.append("")
        extract_lines.append("# --- Sample packets.sqlite (first 5 frames) ---")
        for pkt in samples[:5]:
            extract_lines.append(
                f"frame={pkt.get('frame_number')} ts={pkt.get('ts_utc')} "
                f"{pkt.get('src_ip')}:{pkt.get('src_port')} -> {pkt.get('dst_ip')}:{pkt.get('dst_port')} ({pkt.get('proto')})"
            )

    detect_lines = [f"total_alerts : {len(alerts)}"]
    for a in alerts[:10]:
        att = ",".join(a.get("attack") or []) or "-"
        detect_lines.append(
            f"[{str(a.get('severity', 'low')).upper():8s}] {a.get('alert_id')} {a.get('type')} "
            f"{a.get('src')} -> {a.get('dst')} | ATT&CK={att} | {a.get('wireshark_filter') or '-'}"
        )
    if not alerts:
        detect_lines.append("0 alert terdeteksi pada ambang aturan saat ini.")

    agent_lines = [
        f"mode             : {agent_payload.get('mode') or 'belum jalan'} (requested={agent_payload.get('requested_mode') or '-'})",
        f"handoff_verified : {agent_payload.get('handoff_verified')}",
        f"verified_claims  : {agent_payload.get('verified_count', 0)}",
        f"rejected_claims  : {agent_payload.get('rejected_count', 0)}",
        f"tool_calls       : {agent_payload.get('tool_calls', 0)}",
    ]
    if agent_payload.get("handoff_error"):
        agent_lines.append(f"[X] handoff_error: {agent_payload['handoff_error']}")
    for row in (agent_payload.get("trace") or [])[-8:]:
        agent_lines.append(json.dumps(row, ensure_ascii=False))

    rejected_findings = [f for f in (agent_payload.get("findings") or []) if f.get("verified") is not True]
    quarantine_lines = [f"quarantined_claims : {len(rejected_findings)}"]
    for rf in rejected_findings[:8]:
        quarantine_lines.append(
            f"[DITOLAK] {rf.get('alert_id') or '-'} | uid={rf.get('zeek_uid') or '-'} | frame={rf.get('frame_number') or '-'}"
        )
        quarantine_lines.append(f"  reason: {rf.get('reason') or '-'}")
        mm = rf.get("mismatch")
        if isinstance(mm, dict) and mm.get("checks_failed"):
            quarantine_lines.append(f"  checks_failed: {', '.join(mm['checks_failed'])}")
    if not rejected_findings:
        quarantine_lines.append("Tidak ada klaim dikarantina pada kasus ini.")

    report_lines = [
        f"timeline.html : {'TERSEDIA' if report_payload.get('has_html') else 'BELUM ADA'}",
        f"report.pdf    : {'TERSEDIA' if report_payload.get('has_pdf') else 'BELUM ADA'}",
        f"integrity     : {integrity.get('status') or '-'}",
        f"alerts        : {len(alerts)}",
        f"verified_5b   : {agent_payload.get('verified_count', 0)}",
    ]

    azure_lines: list[str] = []
    if isinstance(azure_meta, dict):
        azure_lines.append(f"stix_files : {', '.join(azure_meta.get('stix_files') or []) or '-'}")
        azure_lines.append(f"tsr_files  : {', '.join(azure_meta.get('tsr_files') or []) or '-'}")
        if isinstance(azure_meta.get("run_json"), dict):
            rj = azure_meta["run_json"]
            azure_lines.append(f"blob       : {rj.get('blob') or '-'}")
            azure_lines.append(f"finished   : {rj.get('finished') or '-'}")
            if isinstance(rj.get("summary"), dict):
                azure_lines.append(f"summary    : {json.dumps(rj['summary'], ensure_ascii=False)}")
        if run_log_tail:
            azure_lines.append("")
            azure_lines.append("# --- Live Azure job-nfp run.log (tail) ---")
            azure_lines.extend(run_log_tail[-40:])
    else:
        azure_lines.extend([
            f"storage_account : {DEFAULT_RESOURCE_GROUPS['evidence']} / stnfpkel3ev1212",
            "status          : Kasus lokal (belum diimpor dari container cases Azure)",
            f"petunjuk        : wb submit {pcap_name} --case {azure_slug}",
        ])

    return {
        "collect": {
            "title": "1. Collect (Akuisisi PCAP & Manifest)",
            "shell_label": "wb-arya@rg-nfp-app | job-nfp",
            "azure_cmd": f"wb submit {pcap_name} --case {azure_slug}",
            "local_cmd": f"python -m nfp run --pcap {pcap_name} --out {case_arg}",
            "output_lines": collect_lines,
        },
        "protect": {
            "title": "2. Protect (Verifikasi Rantai SHA-256 RFC 3227)",
            "shell_label": "wb-arya@rg-nfp-app | custody",
            "azure_cmd": f"wb verify {azure_slug}",
            "local_cmd": f"python -m nfp verify --case {case_arg}" + (f" --head {integrity['head']}" if integrity.get("head") else ""),
            "output_lines": protect_lines,
        },
        "extract": {
            "title": "3. Extract (Zeek + tshark + SQLite)",
            "shell_label": "wb-arya@rg-nfp-app | job-nfp",
            "azure_cmd": f"wb replay {azure_slug}",
            "local_cmd": f"python -m nfp run --pcap {pcap_name} --out {case_arg} --engine auto",
            "output_lines": extract_lines,
        },
        "detect": {
            "title": "4. Detect (Rule Deterministik & JA4 Watchlist)",
            "shell_label": "wb-arya@rg-nfp-app | rules",
            "azure_cmd": "wb rules list && wb status",
            "local_cmd": f"python -m nfp detect --case {case_arg}",
            "output_lines": detect_lines,
        },
        "agent": {
            "title": "5b. Forensic Triage Agent & Citation Verifier",
            "shell_label": "nfp-agent@local | ollama",
            "azure_cmd": f"python -m nfp triage --case {case_arg} --ai-mode local",
            "local_cmd": f"python -m nfp ask --case {case_arg} --query \"Ringkas kill-chain host terdampak\" --ai-mode local",
            "output_lines": agent_lines,
        },
        "quarantine": {
            "title": "Audit 5b (Karantina Klaim Ditolak Verifier)",
            "shell_label": "nfp-verifier@local | quarantine",
            "azure_cmd": f"python -m nfp verify --case {case_arg}",
            "local_cmd": f"python -m nfp triage --case {case_arg} --ai-mode off --out {case_arg}-audit",
            "output_lines": quarantine_lines,
        },
        "report": {
            "title": "5. Report (Corporate DFIR PDF & Timeline HTML)",
            "shell_label": "nfp-report@local | pdf+html",
            "azure_cmd": f"wb cases {azure_slug}",
            "local_cmd": f"python -m nfp report --case {case_arg}",
            "output_lines": report_lines,
        },
        "azure": {
            "title": "Cloud Vault (Azure Blob WORM, job-nfp & wb-arya)",
            "shell_label": "wb-arya@rg-nfp-app | job-nfp",
            "azure_cmd": f"az containerapp job execution list -n job-nfp -g rg-nfp-app -o table && wb cases {azure_slug}",
            "local_cmd": "python -m nfp azure status && python -m nfp azure list",
            "output_lines": azure_lines,
        },
    }


def _parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    msg = Message()
    msg["content-type"] = content_type
    boundary = msg.get_param("boundary")
    if not boundary or not isinstance(boundary, str):
        raise ValueError("Header Content-Type multipart tidak memiliki boundary.")
    delim = b"--" + boundary.encode("latin-1")
    chunks = body.split(delim)
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    header_parser = BytesHeaderParser()

    for chunk in chunks[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]

        sep_idx = chunk.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = chunk.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue
        headers = header_parser.parsebytes(chunk[:sep_idx])
        payload = chunk[sep_idx + sep_len :]
        name = headers.get_param("name", header="content-disposition")
        filename = headers.get_param("filename", header="content-disposition")
        if not name or not isinstance(name, str):
            continue
        if isinstance(filename, str) and filename:
            files[name] = (Path(filename).name, payload)
        else:
            fields[name] = payload.decode("utf-8", errors="replace").strip()
    return fields, files


def _load_demo_make_case():
    demo_script = WORKSPACE_ROOT / "scripts" / "demo_agent.py"
    if not demo_script.is_file():
        raise FileNotFoundError("scripts/demo_agent.py tidak ditemukan.")
    spec = importlib.util.spec_from_file_location("_nfp_demo_agent", demo_script)
    if spec is None or spec.loader is None:
        raise ImportError("Gagal memuat scripts/demo_agent.py.")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.make_case


class JobManager:
    """Tracks background pipeline execution jobs with per-module live step progress."""

    STEP_ORDER = ("collect", "protect", "extract", "detect", "agent", "report")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def create(self, kind: str, case_id: str) -> dict[str, Any]:
        job_id = secrets.token_hex(8)
        job = {
            "job_id": job_id,
            "kind": kind,
            "case_id": case_id,
            "status": "queued",
            "created_utc": _utc_now(),
            "finished_utc": None,
            "error": None,
            "summary": None,
            "steps": {
                step: {"status": "pending", "message": "Menunggu"}
                for step in self.STEP_ORDER
            },
        }
        with self._lock:
            self._jobs[job_id] = job
        return dict(job)

    def set_step(self, job_id: str, step: str, status: str, message: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            if step in job["steps"]:
                job["steps"][step] = {"status": status, "message": message}
            if status == "running" and job["status"] == "queued":
                job["status"] = "running"

    def finish(self, job_id: str, *, case_id: str | None = None, summary: dict[str, Any] | None = None) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            if case_id:
                job["case_id"] = case_id
            job["status"] = "completed"
            job["summary"] = summary
            job["finished_utc"] = _utc_now()

    def fail(self, job_id: str, error: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job["status"] = "failed"
            job["error"] = error
            job["finished_utc"] = _utc_now()

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            return json.loads(json.dumps(job))


def _run_synthetic_demo_job(
    jobs: JobManager,
    job_id: str,
    cases_dir: Path,
    case_id: str,
    ai_mode: str,
) -> None:
    case_dir = (cases_dir / case_id).resolve()
    uploads_dir = (cases_dir / "_uploads").resolve()
    try:
        jobs.set_step(job_id, "collect", "running", "Menyiapkan artefak kasus sintetis")
        uploads_dir.mkdir(parents=True, exist_ok=True)
        evidence_file = uploads_dir / f"{case_id}-simulasi.pcap"
        # Minimal valid little-endian PCAP global header (24 bytes) for authentic SHA-256 custody sealing.
        evidence_file.write_bytes(
            b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00"
        )
        make_case = _load_demo_make_case()
        make_case(case_dir)
        # Update manifest with real evidence digest & size while keeping contract compatibility.
        manifest_path = case_dir / "manifest.json"
        manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_raw["size_bytes"] = evidence_file.stat().st_size
        manifest_raw["evidence_sha256"] = sha256_file(evidence_file)
        manifest_raw["extractor_engine"] = "synthetic_fixture"
        manifest_path.write_text(json.dumps(manifest_raw, indent=2) + "\n", encoding="utf-8")
        jobs.set_step(job_id, "collect", "done", "manifest.json dan bukti sintetis siap")

        jobs.set_step(job_id, "protect", "running", "Mendaftarkan SHA-256 awal ke custody.jsonl")
        custody = CustodyLog(case_dir)
        custody.register_evidence(evidence_file, detail="synthetic_pcap")
        jobs.set_step(job_id, "extract", "running", "Mendaftarkan log Zeek, hosts.json, dan packets.sqlite")
        for rel in ("manifest.json", "zeek", "hosts.json", "http_objects", "packets.sqlite"):
            target = case_dir / rel
            if target.exists():
                custody.register_artifact(target, module="extract", tool="demo_agent")
        jobs.set_step(job_id, "extract", "done", "Log Zeek, 2 host, 9 paket SQLite terdaftar")

        jobs.set_step(job_id, "detect", "running", "Mendaftarkan alerts.json ke rantai integritas")
        custody.register_artifact(case_dir / "alerts.json", module="detect", tool="demo_agent")
        jobs.set_step(job_id, "detect", "done", "4 alert detektor terdaftar")

        jobs.set_step(job_id, "agent", "running", f"Menjalankan Lapisan 5b (mode {ai_mode})")
        agent_report = run_triage(case_dir, case_dir, ai_mode=ai_mode, custody=custody)
        verified = sum(1 for f in agent_report["findings"] if f.get("verified") is True)
        rejected = len(agent_report["findings"]) - verified
        jobs.set_step(
            job_id,
            "agent",
            "done",
            f"Mode {agent_report['mode']}: {verified} terverifikasi, {rejected} ditolak",
        )

        jobs.set_step(job_id, "report", "running", "Membangun timeline.html dan report.pdf")
        case_data = load_case(case_dir)
        html_path = write_timeline(case_data, case_dir)
        pdf_path = write_pdf(case_data, case_dir)
        custody.register_artifact(html_path, module="report")
        custody.register_artifact(pdf_path, module="report")
        head = custody.close()
        jobs.set_step(job_id, "report", "done", "timeline.html dan report.pdf selesai")

        verify_res = verify_case(case_dir, expected_head=head, require_closed=True)
        verify_handoff(case_dir, expected_head=head)
        jobs.set_step(
            job_id,
            "protect",
            "done",
            f"Custody ditutup ({verify_res.status}, {verify_res.entries} entri)",
        )
        jobs.finish(
            job_id,
            case_id=case_id,
            summary={
                "case_id": case_id,
                "integrity": verify_res.status,
                "head": head,
                "agent_mode": agent_report["mode"],
                "verified": verified,
                "rejected": rejected,
            },
        )
    except Exception as exc:
        jobs.fail(job_id, str(exc))


def _run_real_pcap_job(
    jobs: JobManager,
    job_id: str,
    cases_dir: Path,
    case_id: str,
    pcap_path: Path,
    keylog_path: Path | None,
    ai_mode: str,
    engine: str,
) -> None:
    case_dir = (cases_dir / case_id).resolve()
    try:
        try:
            from nfp.pipeline import run_pipeline  # type: ignore[import-not-found]
        except ImportError:
            jobs.set_step(job_id, "collect", "error", "Modul orkestrator nfp.pipeline belum tersedia.")
            jobs.fail(
                job_id,
                "Orkestrator end-to-end `nfp.pipeline.run_pipeline` belum tersedia di paket Python aktif. "
                "Gunakan opsi Kasus Sintetis atau pastikan integrasi Modul 1 & 3 telah selesai.",
            )
            return

        jobs.set_step(job_id, "collect", "running", f"Memproses {pcap_path.name}")
        jobs.set_step(job_id, "protect", "running", "Menyiapkan rantai SHA-256 custody.jsonl")

        kwargs: dict[str, Any] = {
            "pcap": pcap_path,
            "out_dir": case_dir,
            "keylog": keylog_path,
            "ai_mode": ai_mode,
            "engine": engine,
            "progress_cb": lambda step, status, msg: jobs.set_step(job_id, step, status, msg),
        }
        import inspect

        sig = inspect.signature(run_pipeline)
        call_kwargs = {k: v for k, v in kwargs.items() if k in sig.parameters}
        if "pcap_path" in sig.parameters and "pcap" not in call_kwargs:
            call_kwargs["pcap_path"] = pcap_path
        if "out" in sig.parameters and "out_dir" not in call_kwargs:
            call_kwargs["out"] = case_dir
        if "case_dir" in sig.parameters and "out_dir" not in call_kwargs:
            call_kwargs["case_dir"] = case_dir
        if "keylog_path" in sig.parameters and "keylog" not in call_kwargs:
            call_kwargs["keylog_path"] = keylog_path
        if "progress" in sig.parameters and "progress_cb" not in call_kwargs:
            call_kwargs["progress"] = lambda step, status, msg: jobs.set_step(job_id, step, status, msg)

        result = run_pipeline(**call_kwargs)
        for step in JobManager.STEP_ORDER:
            current = jobs.get(job_id)
            if current and current["steps"][step]["status"] in ("pending", "running"):
                jobs.set_step(job_id, step, "done", "Tahap selesai")

        summary = result if isinstance(result, dict) else {"case_id": case_id}
        summary.setdefault("case_id", case_id)
        jobs.finish(job_id, case_id=case_id, summary=summary)
    except Exception as exc:
        jobs.fail(job_id, str(exc))


class NFPWebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        cases_dir: Path,
        storage_account: str,
    ) -> None:
        self.cases_dir = Path(cases_dir).resolve()
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.storage_account = storage_account
        self.job_manager = JobManager()
        super().__init__(server_address, NFPRequestHandler)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


class NFPRequestHandler(BaseHTTPRequestHandler):
    server: NFPWebServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        *,
        csp: str = STUDIO_CSP,
        close_connection: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-cache")
        if close_connection:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: Any, *, close_connection: bool = False) -> None:
        body = (json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            close_connection=close_connection,
        )

    def _drain_unread_body(self, max_drain: int = MAX_JSON_BYTES) -> None:
        if getattr(self, "command", None) != "POST" or getattr(self, "_body_consumed", False):
            return
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            self._body_consumed = True
            return
        try:
            length = int(raw_len)
        except ValueError:
            return
        if 0 < length <= max_drain:
            remaining = length
            try:
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except OSError:
                pass
            self._body_consumed = True

    def _send_error_json(self, status: int, message: str, **extra: Any) -> None:
        is_too_large = int(status) == int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        if not is_too_large:
            self._drain_unread_body()
        payload = {"error": message, **extra}
        self._send_json(status, payload, close_connection=is_too_large)

    def _read_body(self, max_bytes: int) -> bytes:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._body_consumed = True
            return b""
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Content-Length tidak valid.") from exc
        if length < 0:
            raise ValueError("Content-Length negatif.")
        if length > max_bytes:
            raise OverflowError(f"Ukuran payload melebihi batas {max_bytes} byte.")
        data = self.rfile.read(length) if length else b""
        self._body_consumed = True
        return data

    def _check_post_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        parsed = urllib.parse.urlsplit(origin)
        if parsed.scheme != "http":
            return False
        if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            return False
        origin_port = parsed.port if parsed.port is not None else 80
        return origin_port == self.server.server_port

    def _read_json_body(self) -> dict[str, Any]:
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise _UnsupportedMediaTypeError("Header Content-Type harus application/json.")
        raw = self._read_body(MAX_JSON_BYTES)
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"Body JSON tidak valid: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Body JSON harus berupa objek.")
        return parsed

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        raw_path = parsed.path

        # Reject raw traversal patterns before decoding/normalization
        if ".." in raw_path or "%2e" in raw_path.lower() or "%2f" in raw_path.lower() or "\\" in raw_path:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Path tidak valid.")
            return

        if raw_path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Security-Policy", STUDIO_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            return

        if raw_path == "/" or raw_path == "/index.html":
            self._serve_static("index.html")
            return

        if raw_path.startswith("/static/fonts/"):
            font_name = raw_path[len("/static/fonts/") :]
            self._serve_font(font_name)
            return

        if raw_path.startswith("/static/logos/"):
            logo_name = raw_path[len("/static/logos/") :]
            self._serve_logo(logo_name)
            return

        if raw_path.startswith("/static/"):
            filename = raw_path[len("/static/") :]
            self._serve_static(filename)
            return

        if raw_path == "/api/status":
            self._handle_status()
            return

        if raw_path == "/api/cases":
            self._handle_list_cases()
            return

        if raw_path == "/api/azure/cases":
            self._handle_azure_cases()
            return

        if raw_path == "/api/azure/workbench":
            self._handle_azure_workbench()
            return

        if raw_path.startswith("/api/jobs/"):
            job_id = raw_path[len("/api/jobs/") :]
            if not re.fullmatch(r"[a-f0-9]{8,64}", job_id):
                self._send_error_json(HTTPStatus.BAD_REQUEST, "ID pekerjaan tidak valid.")
                return
            job = self.server.job_manager.get(job_id)
            if job is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Pekerjaan tidak ditemukan.")
                return
            self._send_json(HTTPStatus.OK, job)
            return

        parts = [p for p in raw_path.split("/") if p]
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "cases":
            case_id = urllib.parse.unquote(parts[2])
            self._handle_case_detail(case_id)
            return

        if len(parts) == 5 and parts[0] == "api" and parts[1] == "cases" and parts[3] == "artifact":
            case_id = urllib.parse.unquote(parts[2])
            filename = urllib.parse.unquote(parts[4])
            self._handle_case_artifact(case_id, filename)
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Endpoint tidak ditemukan.")

    def do_POST(self) -> None:
        self._body_consumed = False
        if not self._check_post_origin():
            self._send_error_json(
                HTTPStatus.FORBIDDEN,
                "Origin lintas-situs ditolak oleh kebijakan keamanan localhost.",
            )
            return

        parsed = urllib.parse.urlsplit(self.path)
        raw_path = parsed.path

        if ".." in raw_path or "%2e" in raw_path.lower() or "%2f" in raw_path.lower() or "\\" in raw_path:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Path tidak valid.")
            return

        if raw_path == "/api/cases/run":
            self._handle_run_case()
            return

        if raw_path == "/api/azure/import":
            self._handle_azure_import()
            return

        if raw_path == "/api/azure/connect":
            self._handle_azure_connect()
            return

        if raw_path == "/api/azure/logout":
            self._handle_azure_logout()
            return

        if raw_path == "/api/azure/upload":
            self._handle_azure_upload()
            return

        parts = [p for p in raw_path.split("/") if p]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "cases":
            case_id = urllib.parse.unquote(parts[2])
            action = parts[3]
            if action == "verify":
                self._handle_verify_case(case_id)
                return
            if action == "triage":
                self._handle_triage_case(case_id)
                return
            if action == "ask":
                self._handle_ask_case(case_id)
                return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Endpoint POST tidak ditemukan.")

    def _serve_static(self, filename: str) -> None:
        if filename not in STATIC_MIME:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Berkas statis tidak ditemukan.")
            return
        target = STATIC_DIR / filename
        if not target.is_file() or target.is_symlink() or not _is_contained(target, STATIC_DIR):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Berkas statis tidak tersedia.")
            return
        self._send_bytes(HTTPStatus.OK, target.read_bytes(), STATIC_MIME[filename])

    def _serve_font(self, filename: str) -> None:
        if filename not in ALLOWED_FONTS:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Berkas font tidak ditemukan.")
            return
        target = FONTS_DIR / filename
        if not target.is_file() or target.is_symlink() or not _is_contained(target, FONTS_DIR):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Berkas font lokal belum tersedia.")
            return
        self._send_bytes(HTTPStatus.OK, target.read_bytes(), ALLOWED_FONTS[filename])

    def _serve_logo(self, filename: str) -> None:
        if filename not in ALLOWED_LOGOS:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Berkas logo tidak ditemukan.")
            return
        candidates: list[tuple[Path, Path]] = [
            (LOGOS_DIR / filename, LOGOS_DIR),
            (DOCS_LOGOS_DIR / filename, DOCS_LOGOS_DIR),
        ]
        if filename == "its.png":
            candidates.append((DOCS_ASSETS_DIR / "logo-its.png", DOCS_ASSETS_DIR))
        for target, root in candidates:
            if target.is_file() and not target.is_symlink() and _is_contained(target, root):
                self._send_bytes(HTTPStatus.OK, target.read_bytes(), ALLOWED_LOGOS[filename])
                return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Berkas logo lokal belum tersedia.")

    def _handle_status(self) -> None:
        self._send_json(
            HTTPStatus.OK,
            {
                "ollama": probe_ollama(),
                "extractors": probe_extractors(),
                "azure": probe_azure(self.server.storage_account),
                "cases_dir": str(self.server.cases_dir),
                "checked_utc": _utc_now(),
            },
        )

    def _handle_list_cases(self) -> None:
        discovered = discover_cases(self.server.cases_dir)
        items = [
            summarize_case(cid, cdir, self.server.cases_dir)
            for cid, cdir in discovered.items()
        ]
        items.sort(key=lambda x: x["updated_utc"], reverse=True)
        self._send_json(HTTPStatus.OK, {"cases": items, "count": len(items)})

    def _handle_case_detail(self, case_id: str) -> None:
        if not CASE_ID_RE.match(case_id) or ".." in case_id:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "ID kasus tidak valid.")
            return
        case_dir = resolve_case_dir(self.server.cases_dir, case_id)
        if case_dir is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Kasus '{case_id}' tidak ditemukan.")
            return
        detail = load_case_detail(case_id, case_dir, self.server.cases_dir)
        self._send_json(HTTPStatus.OK, detail)

    def _handle_case_artifact(self, case_id: str, filename: str) -> None:
        if not CASE_ID_RE.match(case_id) or ".." in case_id:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "ID kasus tidak valid.")
            return
        if filename not in ALLOWED_ARTIFACTS:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Nama artefak tidak diizinkan.")
            return
        case_dir = resolve_case_dir(self.server.cases_dir, case_id)
        if case_dir is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Kasus '{case_id}' tidak ditemukan.")
            return
        target = case_dir / filename
        if not target.is_file() or target.is_symlink() or not _is_contained(target, case_dir):
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Artefak '{filename}' belum tersedia pada kasus ini.")
            return
        csp = TIMELINE_ARTIFACT_CSP if filename == "timeline.html" else STUDIO_CSP
        self._send_bytes(HTTPStatus.OK, target.read_bytes(), ALLOWED_ARTIFACTS[filename], csp=csp)

    def _handle_verify_case(self, case_id: str) -> None:
        case_dir = resolve_case_dir(self.server.cases_dir, case_id)
        if case_dir is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Kasus '{case_id}' tidak ditemukan.")
            return
        try:
            body = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except (ValueError, OverflowError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        expected_head = body.get("head")
        if expected_head is not None and not isinstance(expected_head, str):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Field 'head' harus string SHA-256.")
            return
        expected_head = (expected_head or "").strip() or None

        integrity, _ = _load_integrity(case_dir, expected_head=expected_head)
        handoff_verified = False
        handoff_error: str | None = None
        if (case_dir / "agent_findings.json").is_file():
            try:
                verify_handoff(case_dir, expected_head=expected_head)
                handoff_verified = True
            except Exception as exc:
                handoff_verified = False
                handoff_error = str(exc)

        self._send_json(
            HTTPStatus.OK,
            {
                "case_id": case_id,
                "integrity": integrity,
                "handoff_verified": handoff_verified,
                "handoff_error": handoff_error,
                "checked_utc": _utc_now(),
            },
        )

    def _handle_triage_case(self, case_id: str) -> None:
        case_dir = resolve_case_dir(self.server.cases_dir, case_id)
        if case_dir is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Kasus '{case_id}' tidak ditemukan.")
            return
        try:
            body = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except (ValueError, OverflowError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        ai_mode = str(body.get("ai_mode") or "local").strip().lower()
        if ai_mode not in ("local", "off", "api"):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "ai_mode harus salah satu dari: local, off, api.")
            return
        want_register = bool(body.get("register", False))

        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        session_dir = (self.server.cases_dir / "_sessions" / f"{case_id}-triage-{ts}-{secrets.token_hex(3)}").resolve()
        registered = False
        try:
            if want_register and (case_dir / LOG_NAME).is_file() and not (case_dir / "agent_findings.json").exists():
                custody = CustodyLog(case_dir)
                report = run_triage(case_dir, case_dir, ai_mode=ai_mode, custody=custody)
                out_dir = case_dir
                registered = True
            else:
                report = run_triage(case_dir, session_dir, ai_mode=ai_mode)
                out_dir = session_dir
        except (ValueError, CustodyError, OSError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        _, trace_rows = _read_jsonl_safe(out_dir / "agent_trace.jsonl")
        self._send_json(
            HTTPStatus.OK,
            {
                "case_id": case_id,
                "registered": registered,
                "session_dir": str(out_dir),
                "report": report,
                "trace": trace_rows,
                "inference": _extract_inference(trace_rows),
            },
        )

    def _handle_ask_case(self, case_id: str) -> None:
        case_dir = resolve_case_dir(self.server.cases_dir, case_id)
        if case_dir is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Kasus '{case_id}' tidak ditemukan.")
            return
        try:
            body = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except (ValueError, OverflowError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        query = str(body.get("query") or "").strip()
        if not query or len(query) > 2000:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Pertanyaan harus berisi 1 sampai 2000 karakter.")
            return
        ai_mode = str(body.get("ai_mode") or "local").strip().lower()
        if ai_mode not in ("local", "off", "api"):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "ai_mode harus salah satu dari: local, off, api.")
            return
        expected_head = body.get("head")
        if expected_head is not None:
            expected_head = str(expected_head).strip() or None

        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        session_dir = (self.server.cases_dir / "_sessions" / f"{case_id}-ask-{ts}-{secrets.token_hex(3)}").resolve()
        try:
            report = run_triage(
                case_dir,
                session_dir,
                query=query,
                ai_mode=ai_mode,
                expected_head=expected_head,
            )
        except (ValueError, CustodyError, OSError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        _, trace_rows = _read_jsonl_safe(session_dir / "agent_trace.jsonl")
        self._send_json(
            HTTPStatus.OK,
            {
                "case_id": case_id,
                "query": query,
                "mode": report.get("mode"),
                "requested_mode": report.get("requested_mode"),
                "status": report.get("status"),
                "tool_calls": report.get("tool_calls", 0),
                "truncated": bool(report.get("truncated")),
                "findings": report.get("findings", []),
                "trace_sha256": report.get("trace_sha256"),
                "trace": trace_rows,
                "inference": _extract_inference(trace_rows),
                "session_dir": str(session_dir),
            },
        )

    def _handle_run_case(self) -> None:
        ctype = self.headers.get("Content-Type", "")
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")

        if ctype.lower().startswith("multipart/form-data"):
            try:
                raw_body = self._read_body(MAX_UPLOAD_BYTES)
            except OverflowError as exc:
                self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(exc))
                return
            except ValueError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return

            try:
                fields, files = _parse_multipart(ctype, raw_body)
            except ValueError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return

            if "pcap" not in files:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Berkas PCAP/PCAPNG wajib diunggah pada field 'pcap'.")
                return
            orig_name, pcap_bytes = files["pcap"]
            ext = Path(orig_name).suffix.lower()
            if ext not in (".pcap", ".pcapng", ".cap"):
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Format berkas harus .pcap, .pcapng, atau .cap.")
                return
            if len(pcap_bytes) < 24 or pcap_bytes[:4] not in PCAP_MAGICS:
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST,
                    "Header berkas bukan format PCAP/PCAPNG yang valid.",
                )
                return

            ai_mode = fields.get("ai_mode", "local").lower()
            if ai_mode not in ("local", "off"):
                ai_mode = "local"
            engine = fields.get("engine", "auto").lower()
            if engine not in ("auto", "native", "docker", "wsl", "python"):
                engine = "auto"

            base_name = _safe_slug(fields.get("case_name") or Path(orig_name).stem, fallback="pcap")
            case_id = f"{base_name}-{ts}"
            while (self.server.cases_dir / case_id).exists():
                case_id = f"{base_name}-{ts}-{secrets.token_hex(2)}"

            uploads_dir = (self.server.cases_dir / "_uploads").resolve()
            uploads_dir.mkdir(parents=True, exist_ok=True)
            safe_file = _safe_slug(Path(orig_name).stem, fallback="evidence") + ext
            pcap_dest = uploads_dir / f"{ts}-{secrets.token_hex(3)}-{safe_file}"
            pcap_dest.write_bytes(pcap_bytes)
            try:
                os.chmod(pcap_dest, 0o444)
            except OSError:
                pass

            keylog_dest: Path | None = None
            if "keylog" in files and files["keylog"][1]:
                kl_name, kl_bytes = files["keylog"]
                safe_kl = _safe_slug(Path(kl_name).stem, fallback="sslkeys") + ".log"
                keylog_dest = uploads_dir / f"{ts}-{secrets.token_hex(3)}-{safe_kl}"
                keylog_dest.write_bytes(kl_bytes)
                try:
                    os.chmod(keylog_dest, 0o444)
                except OSError:
                    pass

            job = self.server.job_manager.create("pcap", case_id)
            thread = threading.Thread(
                target=_run_real_pcap_job,
                args=(
                    self.server.job_manager,
                    job["job_id"],
                    self.server.cases_dir,
                    case_id,
                    pcap_dest,
                    keylog_dest,
                    ai_mode,
                    engine,
                ),
                daemon=True,
            )
            thread.start()
            self._send_json(HTTPStatus.ACCEPTED, job)
            return

        # JSON payload mode: demo_synthetic OR local pcap_path inside workspace
        try:
            body = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except OverflowError as exc:
            self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(exc))
            return
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        ai_mode = str(body.get("ai_mode") or "local").strip().lower()
        if ai_mode not in ("local", "off"):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "ai_mode harus 'local' atau 'off'.")
            return

        if body.get("demo_synthetic") is True:
            base = _safe_slug(str(body.get("case_name") or "demo-studio"), fallback="demo-studio")
            case_id = f"{base}-{ts}"
            while (self.server.cases_dir / case_id).exists():
                case_id = f"{base}-{ts}-{secrets.token_hex(2)}"
            job = self.server.job_manager.create("demo_synthetic", case_id)
            thread = threading.Thread(
                target=_run_synthetic_demo_job,
                args=(self.server.job_manager, job["job_id"], self.server.cases_dir, case_id, ai_mode),
                daemon=True,
            )
            thread.start()
            self._send_json(HTTPStatus.ACCEPTED, job)
            return

        raw_pcap_path = body.get("pcap_path")
        if isinstance(raw_pcap_path, str) and raw_pcap_path.strip():
            candidate = Path(raw_pcap_path).resolve()
            allowed_roots = (WORKSPACE_ROOT.resolve(), self.server.cases_dir.resolve())
            if not any(candidate.is_relative_to(r) for r in allowed_roots) or not candidate.is_file():
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST,
                    "pcap_path harus menunjuk berkas valid di dalam direktori workspace atau cases.",
                )
                return
            engine = str(body.get("engine") or "auto").lower()
            base = _safe_slug(str(body.get("case_name") or candidate.stem), fallback="case")
            case_id = f"{base}-{ts}"
            while (self.server.cases_dir / case_id).exists():
                case_id = f"{base}-{ts}-{secrets.token_hex(2)}"
            job = self.server.job_manager.create("pcap", case_id)
            thread = threading.Thread(
                target=_run_real_pcap_job,
                args=(
                    self.server.job_manager,
                    job["job_id"],
                    self.server.cases_dir,
                    case_id,
                    candidate,
                    None,
                    ai_mode,
                    engine,
                ),
                daemon=True,
            )
            thread.start()
            self._send_json(HTTPStatus.ACCEPTED, job)
            return

        self._send_error_json(
            HTTPStatus.BAD_REQUEST,
            "Kirim berkas multipart 'pcap', atau JSON {'demo_synthetic': true}, atau {'pcap_path': '...'}",
        )

    def _handle_azure_cases(self) -> None:
        account = self.server.storage_account
        hint = (
            "Masuk menggunakan Entra ID via Azure CLI (az login) atau Managed Identity (AZURE_CLIENT_ID) "
            f"untuk mengakses storage account {account}."
        )
        try:
            from nfp.azure_client import list_azure_cases  # type: ignore[import-not-found]

            result = list_azure_cases(account)
            if isinstance(result, dict):
                result.setdefault("storage_account", account)
                result.setdefault("hint", hint if not result.get("connected") else None)
                self._send_json(HTTPStatus.OK, result)
                return
            if isinstance(result, list):
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "connected": True,
                        "storage_account": account,
                        "cases": result,
                        "error": None,
                        "hint": None,
                    },
                )
                return
        except ImportError:
            status = probe_azure(account)
            self._send_json(
                HTTPStatus.OK,
                {
                    "connected": False,
                    "storage_account": account,
                    "sdk_installed": status["sdk_installed"],
                    "cases": [],
                    "error": status["error"],
                    "hint": hint,
                },
            )
            return
        except Exception as exc:
            self._send_json(
                HTTPStatus.OK,
                {
                    "connected": False,
                    "storage_account": account,
                    "sdk_installed": True,
                    "cases": [],
                    "error": str(exc),
                    "hint": hint,
                },
            )
            return

    def _handle_azure_workbench(self) -> None:
        account = self.server.storage_account
        fallback = {
            "connected": False,
            "storage_account": account,
            "subscription_id": DEFAULT_SUBSCRIPTION_ID,
            "resource_groups": dict(DEFAULT_RESOURCE_GROUPS),
            "username": None,
            "auth_source": "none",
            "resources": [],
            "job_executions": [],
            "workbenches": [],
            "workbench_logs": {
                "container_group": "wb-arya",
                "container": "workbench",
                "lines": [],
                "line_count": 0,
                "error": None,
            },
            "active_rules": {
                "detectors_loaded": False,
                "detectors": None,
                "ja4_loaded": False,
                "ja4_count": 0,
                "ja4_entries": [],
                "error": None,
            },
            "error": "Telemetri live Azure Workbench belum tersedia atau sesi Azure belum login.",
        }
        try:
            import nfp.azure_client as azure_mod  # type: ignore[import-not-found]
        except ImportError:
            self._send_json(HTTPStatus.OK, fallback)
            return

        fn = getattr(azure_mod, "get_azure_workbench_telemetry", None)
        if fn is None:
            status = probe_azure(account)
            fallback["connected"] = bool(status.get("connected"))
            fallback["username"] = status.get("username")
            fallback["error"] = status.get("error") or fallback["error"]
            self._send_json(HTTPStatus.OK, fallback)
            return

        try:
            data = fn(account)
            if isinstance(data, dict):
                merged = {**fallback, **data}
                self._send_json(HTTPStatus.OK, merged)
                return
        except Exception as exc:
            fallback["error"] = str(exc)
        self._send_json(HTTPStatus.OK, fallback)

    def _handle_azure_import(self) -> None:
        try:
            body = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except (ValueError, OverflowError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        case_id = str(body.get("case_id") or "").strip()
        if not case_id or not CASE_ID_RE.match(case_id) or ".." in case_id:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "case_id Azure tidak valid.")
            return
        sha256_arg = body.get("sha256")
        if sha256_arg is not None:
            sha256_arg = str(sha256_arg).strip() or None
            if sha256_arg and not re.fullmatch(r"[a-fA-F0-9]{12,64}", sha256_arg):
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Format sha256 tidak valid.")
                return

        try:
            from nfp.azure_client import import_azure_case  # type: ignore[import-not-found]
        except ImportError:
            self._send_error_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "Konektor nfp.azure_client belum terpasang atau autentikasi Azure belum tersedia.",
            )
            return

        dest_id = _safe_slug(f"azure-{case_id}", fallback="azure-case")
        try:
            res = import_azure_case(
                self.server.storage_account,
                case_id,
                sha256_arg,
                self.server.cases_dir,
            )
        except Exception as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, f"Gagal mengimpor dari Azure: {exc}")
            return

        imported_dir = Path(res["dest_dir"]) if isinstance(res, dict) and res.get("dest_dir") else (self.server.cases_dir / dest_id)
        final_id = imported_dir.name
        payload: dict[str, Any] = {
            "case_id": final_id,
            "source_case_id": case_id,
            "result": res if isinstance(res, dict) else {"imported": True},
        }
        want_local_run = bool(body.get("run_local", False))
        pcap_str = res.get("pcap_path") if isinstance(res, dict) else None
        if want_local_run and isinstance(pcap_str, str) and Path(pcap_str).is_file():
            ai_mode = str(body.get("ai_mode") or "local").strip().lower()
            if ai_mode not in ("local", "off"):
                ai_mode = "local"
            engine = str(body.get("engine") or "auto").strip().lower()
            if engine not in ("auto", "native", "docker", "wsl", "python"):
                engine = "auto"
            job = self.server.job_manager.create("pcap", final_id)
            thread = threading.Thread(
                target=_run_real_pcap_job,
                args=(
                    self.server.job_manager,
                    job["job_id"],
                    self.server.cases_dir,
                    final_id,
                    Path(pcap_str).resolve(),
                    None,
                    ai_mode,
                    engine,
                ),
                daemon=True,
            )
            thread.start()
            payload["job_id"] = job["job_id"]
            payload["job"] = job
        self._send_json(HTTPStatus.OK, payload)

    def _handle_azure_connect(self) -> None:
        try:
            _ = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except (ValueError, OverflowError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        try:
            import inspect
            import nfp.azure_client as azure_mod  # type: ignore[import-not-found]
        except ImportError:
            self._send_error_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "Modul nfp.azure_client belum terpasang.",
            )
            return

        login_fn = getattr(azure_mod, "login_azure_interactive", None)
        if login_fn is None:
            self._send_error_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "Fungsi login interaktif Azure (login_azure_interactive) belum tersedia.",
            )
            return

        try:
            sig = inspect.signature(login_fn)
            kwargs: dict[str, Any] = {}
            if "account" in sig.parameters:
                kwargs["account"] = self.server.storage_account
            elif "storage_account" in sig.parameters:
                kwargs["storage_account"] = self.server.storage_account
            result = login_fn(**kwargs)
        except Exception as exc:
            self._send_error_json(
                HTTPStatus.BAD_GATEWAY,
                f"Login interaktif Azure gagal atau dibatalkan: {exc}",
                azure=probe_azure(self.server.storage_account),
            )
            return

        status = result if isinstance(result, dict) else probe_azure(self.server.storage_account)
        status.setdefault("storage_account", self.server.storage_account)
        status.setdefault("subscription_id", DEFAULT_SUBSCRIPTION_ID)
        status.setdefault("resource_groups", dict(DEFAULT_RESOURCE_GROUPS))
        if status.get("connected"):
            self._send_json(HTTPStatus.OK, status)
        else:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    **status,
                    "error": status.get("error") or "Login selesai tetapi koneksi ke storage account belum berhasil.",
                },
            )

    def _handle_azure_logout(self) -> None:
        try:
            _ = self._read_json_body()
        except _UnsupportedMediaTypeError as exc:
            self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return
        except (ValueError, OverflowError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        try:
            import inspect
            import nfp.azure_client as azure_mod  # type: ignore[import-not-found]
        except ImportError:
            self._send_json(HTTPStatus.OK, probe_azure(self.server.storage_account))
            return

        logout_fn = getattr(azure_mod, "logout_azure", None)
        if logout_fn is not None:
            try:
                sig = inspect.signature(logout_fn)
                if "account" in sig.parameters:
                    logout_fn(account=self.server.storage_account)
                else:
                    logout_fn()
            except Exception as exc:
                self._send_error_json(HTTPStatus.BAD_GATEWAY, f"Gagal menghapus sesi Azure: {exc}")
                return

        self._send_json(HTTPStatus.OK, probe_azure(self.server.storage_account))

    def _find_case_evidence_pcap(self, case_dir: Path) -> Path | None:
        allowed_roots = (WORKSPACE_ROOT.resolve(), self.server.cases_dir.resolve())
        log_path = case_dir / LOG_NAME
        if log_path.is_file() and not log_path.is_symlink():
            entries, _, _ = read_chain(log_path.read_bytes())
            for entry in entries:
                if entry.get("action") == "evidence_registered" and entry.get("path"):
                    raw_candidate = Path(str(entry["path"]))
                    if raw_candidate.is_symlink():
                        continue
                    candidate = raw_candidate.resolve()
                    if (
                        candidate.is_file()
                        and candidate.suffix.lower() in (".pcap", ".pcapng")
                        and any(candidate.is_relative_to(root) for root in allowed_roots)
                    ):
                        return candidate
        working = case_dir / "working"
        if working.is_dir() and not working.is_symlink():
            for ext in ("*.pcapng", "*.pcap"):
                for item in sorted(working.glob(ext)):
                    if item.is_symlink():
                        continue
                    if item.is_file():
                        return item.resolve()
        return None

    def _handle_azure_upload(self) -> None:
        try:
            import inspect
            import nfp.azure_client as azure_mod  # type: ignore[import-not-found]
        except ImportError:
            self._send_error_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "Modul nfp.azure_client belum terpasang.",
            )
            return

        upload_fn = getattr(azure_mod, "upload_evidence_to_azure", None)
        if upload_fn is None:
            self._send_error_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "Fungsi upload WORM (upload_evidence_to_azure) belum tersedia.",
            )
            return

        ctype = self.headers.get("Content-Type", "")
        pcap_path: Path | None = None
        case_slug = ""
        staging_tmp: tempfile.TemporaryDirectory[str] | None = None

        try:
            if ctype.lower().startswith("multipart/form-data"):
                try:
                    raw_body = self._read_body(MAX_UPLOAD_BYTES)
                    fields, files = _parse_multipart(ctype, raw_body)
                except OverflowError as exc:
                    self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(exc))
                    return
                except ValueError as exc:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                    return

                if str(fields.get("confirm_worm") or "").strip().lower() != "true":
                    self._send_error_json(
                        HTTPStatus.BAD_REQUEST,
                        "Konfirmasi eksplisit WORM 20 hari (confirm_worm=true) wajib dicentang sebelum mengunggah bukti.",
                    )
                    return

                if "pcap" not in files:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, "Berkas PCAP wajib diunggah pada field 'pcap'.")
                    return
                orig_name, pcap_bytes = files["pcap"]
                ext = Path(orig_name).suffix.lower()
                if ext not in (".pcap", ".pcapng"):
                    self._send_error_json(HTTPStatus.BAD_REQUEST, "Format berkas harus .pcap atau .pcapng.")
                    return
                if len(pcap_bytes) < 24 or pcap_bytes[:4] not in PCAP_MAGICS:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, "Header berkas bukan format PCAP/PCAPNG yang valid.")
                    return

                raw_slug = (fields.get("case_slug") or "").strip()
                if not raw_slug or not WORM_CASE_SLUG_RE.fullmatch(raw_slug):
                    self._send_error_json(
                        HTTPStatus.BAD_REQUEST,
                        "case_slug tidak valid: hanya huruf, angka, '-', '_' (1-64 karakter, tanpa '/' atau '..').",
                    )
                    return
                case_slug = raw_slug

                staging_tmp = tempfile.TemporaryDirectory(prefix="nfp-worm-")
                safe_file = _safe_slug(Path(orig_name).stem, fallback="evidence") + ext
                pcap_path = Path(staging_tmp.name) / safe_file
                pcap_path.write_bytes(pcap_bytes)
            else:
                try:
                    body = self._read_json_body()
                except _UnsupportedMediaTypeError as exc:
                    self._send_error_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
                    return
                except (ValueError, OverflowError) as exc:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                    return

                if body.get("confirm_worm") is not True:
                    self._send_error_json(
                        HTTPStatus.BAD_REQUEST,
                        "Konfirmasi eksplisit WORM 20 hari (confirm_worm: true) wajib diisi sebelum mengunggah bukti.",
                    )
                    return

                case_id = str(body.get("case_id") or "").strip()
                case_dir = resolve_case_dir(self.server.cases_dir, case_id) if case_id else None
                if case_dir is None:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, "Pilih case_id lokal yang valid untuk diunggah ke WORM.")
                    return

                raw_slug = str(body.get("case_slug") if "case_slug" in body else case_id).strip()
                if not raw_slug or not WORM_CASE_SLUG_RE.fullmatch(raw_slug):
                    self._send_error_json(
                        HTTPStatus.BAD_REQUEST,
                        "case_slug tidak valid: hanya huruf, angka, '-', '_' (1-64 karakter, tanpa '/' atau '..').",
                    )
                    return
                case_slug = raw_slug

                pcap_path = self._find_case_evidence_pcap(case_dir)
                if pcap_path is None:
                    self._send_error_json(
                        HTTPStatus.NOT_FOUND,
                        f"Berkas PCAP (.pcap/.pcapng) bukti asli untuk kasus '{case_id}' tidak ditemukan pada disk lokal.",
                    )
                    return

            try:
                sig = inspect.signature(upload_fn)
                call_kwargs: dict[str, Any] = {"confirm_worm": True}
                if "account" in sig.parameters:
                    call_kwargs["account"] = self.server.storage_account
                elif "storage_account" in sig.parameters:
                    call_kwargs["storage_account"] = self.server.storage_account
                res = upload_fn(pcap_path, case_slug, **call_kwargs)
            except ValueError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except Exception as exc:
                if type(exc).__name__ in ("FileExistsError", "ResourceExistsError"):
                    self._send_error_json(
                        HTTPStatus.CONFLICT,
                        f"Bukti sudah ada di container WORM immutable dan tidak dapat ditimpa: {exc}",
                    )
                    return
                self._send_error_json(HTTPStatus.BAD_GATEWAY, f"Gagal mengunggah bukti ke Azure WORM: {exc}")
                return

            self._send_json(
                HTTPStatus.OK,
                res if isinstance(res, dict) else {"uploaded": True, "case_slug": case_slug},
            )
        finally:
            if staging_tmp is not None:
                staging_tmp.cleanup()


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    cases_dir: Path | str = Path("cases"),
    storage_account: str = "stnfpkel3ev1212",
) -> NFPWebServer:
    """Create a configured local Web Studio server (supports port=0 for tests)."""
    return NFPWebServer(
        (host, int(port)),
        cases_dir=Path(cases_dir),
        storage_account=storage_account,
    )


def serve_web(
    host: str = "127.0.0.1",
    port: int = 8765,
    cases_dir: Path | str = Path("cases"),
    storage_account: str = "stnfpkel3ev1212",
    open_browser: bool = False,
) -> int:
    """Run the local Network Forensics Web Studio until interrupted."""
    server = create_server(
        host=host,
        port=port,
        cases_dir=cases_dir,
        storage_account=storage_account,
    )
    print(f"Network Forensics Studio aktif di {server.url}")
    print(f"Direktori kasus : {server.cases_dir}")
    print(f"Azure Storage   : {server.storage_account}")
    print("Tekan Ctrl+C untuk menghentikan server.")
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
    finally:
        server.server_close()
    return 0
