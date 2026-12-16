"""Periksa keluaran Extract, Detect dan 5b terhadap log Protect sebelum membuat laporan."""

import json
from hashlib import file_digest

from .correlation import chronological
from .evidence import LOGS
from .tools import CaseTools
from .verifier import OPTIONAL, REQUIRED, verify_candidate

INPUTS = {"alerts.json", "zeek/conn.log", "packets.sqlite"}
OPTIONAL_INPUTS = {"hosts.json", "http_objects/index.json", "http_objects/metadata.json"} | {
    f"zeek/{kind}.log" for kind in LOGS if kind != "conn"
}
OUTPUTS = {"agent_trace.jsonl", "agent_findings.json"}


def check_artifacts(data, entries, *, outputs=False):
    """Batasi pembacaan pada path kontrak. Abaikan path lain dari log, termasuk PCAP mentah."""
    registered = {e["path"]: e for e in entries if e["action"] == "artifact_registered"}
    required = INPUTS | OUTPUTS if outputs else INPUTS
    for name in sorted(required | OPTIONAL_INPUTS):
        path = data.path(name)
        entry = registered.get(name)
        if name in OPTIONAL_INPUTS and not entry and not path.exists():
            continue
        if not entry or not path.is_file() or (name in OUTPUTS and entry["module"] != "agent"):
            raise ValueError(f"Artefak tidak lengkap atau belum terdaftar: {name}")
        with path.open("rb") as stream:
            actual = file_digest(stream, "sha256").hexdigest()
        if entry["sha256"] != actual:
            raise ValueError(f"Artefak berubah: {name}")
    return registered


def _checked_chain(data, expected_head):
    from nfp.protect.chain import read_chain

    entries, problems, head = read_chain(data.path("custody.jsonl").read_bytes())
    if problems or not entries or (expected_head is not None and head != expected_head):
        raise ValueError("Rantai custody atau hash akhir tidak sesuai.")
    return entries


def check_closed_inputs(data, expected_head):
    """Periksa hanya masukan 5b terhadap hash akhir yang disimpan di luar kasus."""
    entries = _checked_chain(data, expected_head)
    if entries[-1]["action"] != "case_closed":
        raise ValueError("Kasus harus sudah ditutup untuk memakai hash akhir.")
    check_artifacts(data, entries)


def verify_handoff(case, *, expected_head=None):
    """Ulangi verifikasi sitasi dan relasi pada hasil triase terdaftar, tanpa mempercayai flag verified."""
    tools = CaseTools(case)
    data = tools.data
    entries = _checked_chain(data, expected_head)
    registered = check_artifacts(data, entries, outputs=True)
    report = json.loads(data.path("agent_findings.json").read_bytes())
    if report["query"] is not None or report["trace_sha256"] != registered["agent_trace.jsonl"]["sha256"]:
        raise ValueError("Hasil bukan triase atau hash trace tidak cocok.")
    verified = []
    for item in report["findings"]:
        if item["verified"] is False:
            if item.get("citations") != [] or item.get("claim") != "TIDAK TERVERIFIKASI":
                raise ValueError("Klaim tertolak masih memuat teks bebas atau sitasi.")
            continue
        if item["verified"] is not True:
            raise ValueError("Status sitasi tidak valid.")
        verified.append(item)
    events = [json.loads(line) for line in data.path("agent_trace.jsonl").read_bytes().splitlines()]
    if not events or events[-1].get("event") != "finish":
        raise ValueError("Trace tidak lengkap.")
    finish = events[-1]
    if (
        finish["verified"] != len(verified)
        or finish["rejected"] != len(report["findings"]) - len(verified)
        or finish["mode"] != report["mode"]
        or finish["status"] != report["status"]
        or len(events) - 1 != report["tool_calls"]
        or any(e["event"] != "tool" or e["step"] != i for i, e in enumerate(events[:-1], 1))
    ):
        raise ValueError("Jumlah temuan, mode, atau panggilan tidak sesuai trace.")
    replay = chronological(
        [verify_candidate(tools, {k: f[k] for k in REQUIRED | OPTIONAL if k in f}) for f in verified], data
    )
    if replay != verified:
        raise ValueError("Sitasi, narasi, atau relasi tidak sesuai bukti sumber.")
    return report
