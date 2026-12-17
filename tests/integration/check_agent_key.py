"""Nilai sesi 5b yang sudah selesai. Tidak memanggil model dan tidak mengirim kunci ke agen."""

import argparse
import hashlib
import json
from pathlib import Path

from nfp.agent import CaseTools
from nfp.agent.correlation import attach_profile, attach_targets
from nfp.agent.query import PROFILE, TARGETS, answer
from nfp.agent.verifier import OPTIONAL, REQUIRED


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_session(tools, path, mode):
    result = json.loads((path / "agent_findings.json").read_bytes())
    trace = path / "agent_trace.jsonl"
    if digest(trace) != result["trace_sha256"]:
        raise ValueError("Hash trace tidak cocok.")
    finish = json.loads(trace.read_bytes().splitlines()[-1])
    if (
        result["mode"] != mode
        or result["requested_mode"] != mode
        or finish["mode"] != mode
        or result["truncated"]
    ):
        raise ValueError("Mode berbeda, fallback atau sesi terpotong.")
    stats = finish.get("inference", [])
    if mode == "local" and (
        not stats or any(s.get("eval_count", 0) < 1 or s.get("total_duration", 0) < 1 for s in stats)
    ):
        raise ValueError("Tidak ada bukti inferensi lokal.")
    verified = [f for f in result["findings"] if f["verified"] is True]
    if len(verified) != finish["verified"] or len(verified) != 1:
        raise ValueError("Gunakan satu pertanyaan dengan satu jawaban terverifikasi per sesi.")
    item = verified[0]
    candidate = {k: item[k] for k in REQUIRED | OPTIONAL if k in item}
    query = result["query"]
    matches = answer(tools, tools.data.alerts.values(), query, [candidate])
    if not query or not matches or not matches[0]["verified"]:
        raise ValueError("Verifikasi ulang lingkup pertanyaan, UID dan paket gagal.")
    replay = matches[0]
    if PROFILE.search(query):
        attach_profile(tools.data, replay)
    if TARGETS.search(query):
        attach_targets(tools.data, replay)
        if "target_evidence" not in replay:
            replay["claim"] += " Tidak ada indikator kategori data yang dapat dikonfirmasi."
    if replay != item:
        raise ValueError("Teks, sitasi, atau bukti tambahan berbeda dari sumber.")
    return result["query"], item


def observed(item, field):
    if field == "minute_utc":
        return item["start_utc"][:16] + "Z"
    if field in ("hostname", "mac", "username"):
        return item.get("host_evidence", {}).get(field, {}).get("value")
    if field == "target_classes":
        return sorted(item.get("target_evidence", {}))
    if field in {"alert_id", "frame_number", "src", "dst", "domain", "sha256", "zeek_uid"}:
        return item.get(field)
    raise ValueError(f"Kolom kunci tidak dikenal: {field}")


def grade(case, capture, key_file, sessions, mode):
    if key_file.resolve().is_relative_to(case.resolve()):
        raise ValueError("Simpan kunci di luar direktori kasus.")
    tools = CaseTools(case)
    answers = {}
    for session in sessions:
        query, item = verified_session(tools, session, mode)
        if not query or query in answers:
            raise ValueError("Kueri sesi kosong atau ganda.")
        answers[query] = item
    key = json.loads(key_file.read_text(encoding="utf8"))
    fingerprint = digest(capture)
    if fingerprint != key["capture_sha256"]:
        raise ValueError("Rekaman berbeda dari versi kunci.")
    custody = case / "custody.jsonl"
    if custody.exists():
        registered = [json.loads(s) for s in custody.read_bytes().splitlines()]
        if not any(e["action"] == "evidence_registered" and e["sha256"] == fingerprint for e in registered):
            raise ValueError("Rekaman tidak terdaftar pada kasus.")
    scores = []
    seen = set()
    for question in key["checks"]:
        query, field = question["query"], question["field"]
        if (query, field) in seen:
            raise ValueError("Kriteria ganda.")
        seen.add((query, field))
        item = answers.get(query)
        expected = question["expected"]
        if field == "target_classes":
            expected = sorted(set(expected))
        actual = observed(item, field) if item else None
        scores.append(
            {
                "field": field,
                "matched": actual is not None and actual == expected,
                "frame_number": item["frame_number"] if item else None,
            }
        )
    if not scores:
        raise ValueError("Kunci kosong.")
    return {
        "mode": mode,
        "capture_sha256": fingerprint,
        "matched": sum(s["matched"] for s in scores),
        "total": len(scores),
        "checks": scores,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("case", "capture", "key"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--mode", choices=["off", "local"], required=True)
    parser.add_argument("--sessions", type=Path, nargs="+", required=True)
    args = parser.parse_args()
    report = grade(args.case, args.capture, args.key, args.sessions, args.mode)
    print(json.dumps(report, indent=2))
    if report["matched"] != report["total"]:
        raise SystemExit(1)
