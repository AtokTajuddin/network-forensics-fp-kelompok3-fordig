"""Uji langsung Ollama pada kasus regresi dengan sitasi yang diharapkan sama dengan mode off."""

import argparse
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from nfp.agent import run_triage


def check(case, frame=None):
    case = Path(case).resolve(strict=True)
    query = None if frame is None else f"frame {frame}"
    out = case.with_name(f"{case.name}-ollama-{uuid4().hex[:12]}")
    expected = run_triage(case, out / "off", query=query, ai_mode="off")
    if not any(f["verified"] for f in expected["findings"]) or expected["truncated"]:
        raise ValueError("Kasus acuan harus memiliki sitasi valid dan cakupan lengkap.")
    report = run_triage(case, out / "local", query=query, ai_mode="local")
    print(f"Hasil uji {out}")
    if report["mode"] != "local" or report["status"] != "ok":
        raise ValueError(f"Ollama tidak menyelesaikan sesi. {report['status']}")
    raw = (out / "local" / "agent_trace.jsonl").read_bytes()
    if hashlib.sha256(raw).hexdigest() != report["trace_sha256"]:
        raise ValueError("SHA-256 trace tidak cocok.")
    finish = json.loads(raw.splitlines()[-1])
    responses = finish.get("inference", [])
    if not responses or any(i.get("eval_count", 0) < 1 or i.get("total_duration", 0) < 1 for i in responses):
        raise ValueError("Tidak ada bukti token dan durasi untuk setiap respons Ollama.")
    if report["truncated"] or report["findings"] != expected["findings"]:
        raise ValueError("Cakupan terbatas atau temuan berbeda dari acuan luring. Periksa kedua hasil.")
    tokens = sum(i["eval_count"] for i in responses)
    print(f"{responses[0]['model']} | {len(responses)} respons | {tokens} token keluaran")
    print(f"{finish['verified']} sitasi valid, {finish['rejected']} ditolak. Hasil sama dengan acuan luring.")
    if frame is not None:
        for finding in report["findings"]:
            if finding["verified"]:
                print(f"{finding['alert_id']} | {finding['zeek_uid']} | {finding['filter']}")
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument(
        "--frame", type=int, help="Uji satu frame. Tanpa opsi ini, jalankan triase seluruh kasus."
    )
    args = parser.parse_args()
    try:
        check(args.case, args.frame)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Uji gagal. {exc}") from exc
