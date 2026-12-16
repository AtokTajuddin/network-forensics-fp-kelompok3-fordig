"""Orkestrator tepercaya. Hanya lapisan ini yang menulis hasil dan mendaftarkan hash."""

import hashlib
import json
from http.client import HTTPException
from pathlib import Path
from time import time

from .correlation import attach_profile, attach_targets, chronological
from .evidence import utc
from .handoff import check_artifacts, check_closed_inputs, verify_handoff
from .model import DETAILED_LIMIT, MAX_CALLS, PAGE_SIZE, Ollama, select
from .query import PROFILE, TARGETS, answer, requested_frame, scope_for_request
from .tools import TOOLS, CaseTools
from .verifier import DATA_ERRORS


class _Session:
    def __init__(self, tools):
        self.tools = tools
        self.events = []
        self.visible = {}

    def call(self, name, args):
        if len(self.events) >= MAX_CALLS:
            raise ValueError("Batas delapan pemanggilan tool.")
        event = {
            "event": "tool",
            "step": len(self.events) + 1,
            "ts_utc": utc(time()),
            "tool": name if isinstance(name, str) and name in TOOLS else "unknown",
            "args": {},
            "status": "ditolak",
        }
        self.events.append(event)
        if not isinstance(args, dict) or len(json.dumps(args, allow_nan=False)) > 4096:
            raise ValueError("Argumen tool tidak valid.")
        result = self.tools.call(name, args)
        if name == "query_alerts":
            self.visible.update((a["alert_id"], a) for a in result[:PAGE_SIZE])
        event.update(
            status="ok",
            args=args,
            count=len(result) if isinstance(result, list) else len(result["frame_number"]),
        )
        return result

    def _batch(self, model, alerts, total):
        page = alerts
        chosen = []
        while True:
            chosen.extend(model.select_rows(page))
            if len(alerts) >= total or len(self.events) >= MAX_CALLS:
                return chosen
            page = self.call("query_alerts", {"limit": PAGE_SIZE, "offset": len(alerts)})
            alerts.extend(page)

    def analyze(self, query, ai_mode, model):
        mode, status = ai_mode, "ok"
        selected = None
        chosen = None
        frame = requested_frame(query or "")
        filters = {"frame_number": frame} if frame is not None else {}
        self.tools.alert_scope = scope_for_request(self.tools, query, mode == "local")
        source = self.tools.alert_scope
        if source is None:
            source = self.tools.data.alerts.values()
        total = len(source) if not filters else sum(frame in a["frame_number"] for a in source)
        alerts = self.call("query_alerts", {"limit": PAGE_SIZE if mode == "local" else 100, **filters})
        if not alerts:
            mode, status = (
                "off",
                "Tidak ada alert yang cocok atau pertanyaan belum didukung." if query else "Tidak ada alert.",
            )
        elif mode == "api":
            mode, status = "off", "API eksternal dinonaktifkan. Triase berbasis aturan."
        elif mode == "local":
            try:
                if query is None and total > DETAILED_LIMIT and isinstance(model, Ollama):
                    chosen = self._batch(model, alerts, total)
                else:
                    selected = select(query, alerts, self.call, model)
                    alerts = [a for a in self.visible.values() if frame is None or frame in a["frame_number"]]
            except (*DATA_ERRORS, HTTPException, RecursionError):
                mode, status = "off", "Ollama tidak tersedia atau respons ditolak. Triase berbasis aturan."
        if mode == "off":
            while len(alerts) < total and len(self.events) < MAX_CALLS:
                alerts.extend(self.call("query_alerts", {"limit": 100, "offset": len(alerts), **filters}))
        ordered = chronological(
            answer(self.tools, alerts if chosen is None else chosen, query, selected), self.tools.data
        )
        for finding in ordered:
            if query and finding["verified"]:
                if PROFILE.search(query):
                    attach_profile(self.tools.data, finding)
                if TARGETS.search(query):
                    attach_targets(self.tools.data, finding)
                    if "target_evidence" not in finding:
                        finding["claim"] += " Tidak ada indikator kategori data yang dapat dikonfirmasi."
        verified = sum(f["verified"] for f in ordered)
        report = {
            "requested_mode": ai_mode,
            "mode": mode,
            "status": status,
            "query": query,
            "tool_calls": len(self.events),
            "truncated": len(alerts) < total,
            "findings": ordered,
        }
        self.events.append(
            {
                "event": "finish",
                "ts_utc": utc(time()),
                "mode": mode,
                "status": status,
                "verified": verified,
                "rejected": len(ordered) - verified,
            }
        )
        return report


def _check_open(tools, custody):
    # Jangan menulis menggunakan handle log kedaluwarsa, walau diberikan lewat API Python.
    from nfp.protect.chain import read_chain

    entries, problems, head = read_chain(tools.data.path("custody.jsonl").read_bytes())
    if problems or not entries or head != custody.head or entries[-1]["action"] == "case_closed":
        raise ValueError("Custody rusak, berubah, atau sudah ditutup.")
    check_artifacts(tools.data, entries)


def run_triage(case, out, *, query=None, ai_mode="local", custody=None, model=None, expected_head=None):
    """Tulis sesi baru di luar kasus, atau daftarkan hasil pada CustodyLog yang masih terbuka."""
    tools = CaseTools(case)
    root = tools.data.root
    out = Path(out).resolve()
    if ai_mode not in ("local", "api", "off"):
        raise ValueError("Mode AI tidak dikenal.")
    if query is not None and (not query.strip() or len(query) > 2000):
        raise ValueError("Pertanyaan harus 1..2000 karakter.")
    if expected_head is not None:
        if query is None or custody is not None:
            raise ValueError("Hash akhir hanya berlaku untuk pertanyaan pada kasus tertutup.")
        check_closed_inputs(tools.data, expected_head)
    if custody is not None:
        if query is not None or out != root or custody.case_dir != root:
            raise ValueError("Custody hanya untuk triase di direktori kasus yang sama.")
        _check_open(tools, custody)
    elif out.is_relative_to(root):
        raise ValueError("Pilih direktori hasil di luar kasus.")

    trace_path, findings_path = out / "agent_trace.jsonl", out / "agent_findings.json"
    if any(p.exists() or p.is_symlink() for p in (trace_path, findings_path)):
        raise ValueError("Hasil sudah ada. Pilih direktori sesi baru.")
    session = _Session(tools)
    if model is None:
        model = Ollama()
    start = len(model.inference) if isinstance(model, Ollama) else 0
    report = session.analyze(query, ai_mode, model)
    if expected_head is not None:
        check_closed_inputs(tools.data, expected_head)
        session.events[-1]["custody_head"] = expected_head
    if isinstance(model, Ollama) and len(model.inference) > start:
        session.events[-1]["inference"] = model.inference[start:]
    trace = "".join(json.dumps(e, allow_nan=False) + "\n" for e in session.events).encode()
    report["trace_sha256"] = hashlib.sha256(trace).hexdigest()
    findings = (json.dumps(report, indent=2, allow_nan=False) + "\n").encode()

    if custody is not None:
        _check_open(tools, custody)
    out.mkdir(parents=True, exist_ok=True)
    for path, data in ((trace_path, trace), (findings_path, findings)):
        with path.open("xb") as stream:
            stream.write(data)
        if custody is not None:
            custody.register_artifact(path, module="agent")
    if custody is not None:
        verify_handoff(root, expected_head=custody.head)
    return report
