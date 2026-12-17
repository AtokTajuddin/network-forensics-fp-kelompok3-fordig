"""Harness evaluasi otomatis Modul 4 terhadap answer_key.yaml.

Menghitung pencocokan 1-ke-1 (TP, FP, FN, Precision, Recall, F1), merekonsiliasi
documented_false_positives, dan menggagalkan evaluasi bila ada FN atau FP tak terduga.

Contoh penggunaan:
    $env:PYTHONPATH="src"; python tests/eval/evaluate.py --synthetic
    $env:PYTHONPATH="src"; python tests/eval/evaluate.py --cases-dir path/ke/kasus --key tests/eval/answer_key.yaml
"""
import argparse
from pathlib import Path
import sys
import tempfile

from nfp.detect import load_config, load_ja4_watchlist, run_detectors

REPO_ROOT = Path(__file__).resolve().parents[2]


def _parse_scalar(val: str):
    val = val.strip()
    if val == "[]":
        return []
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    return val


def load_answer_key(path: Path) -> list[dict]:
    """Parser YAML ringan (stdlib) untuk format answer_key.yaml."""
    lines = path.read_text(encoding="utf-8").splitlines()
    cases: list[dict] = []
    cur_case: dict | None = None
    cur_list_key: str | None = None
    cur_item: dict | None = None

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if stripped == "cases:":
            continue
        if indent == 2 and stripped.startswith("- "):
            cur_case = {"expected_alerts": [], "documented_false_positives": []}
            cases.append(cur_case)
            cur_list_key = None
            cur_item = None
            k, _, v = stripped[2:].partition(":")
            cur_case[k.strip()] = _parse_scalar(v)
        elif indent == 4 and cur_case is not None and ":" in stripped:
            k, _, v = stripped.partition(":")
            k = k.strip()
            v = v.strip()
            if v == "":
                cur_list_key = k
                cur_case.setdefault(k, [])
            else:
                cur_case[k] = _parse_scalar(v)
                cur_list_key = None
            cur_item = None
        elif indent == 6 and cur_case is not None and cur_list_key and stripped.startswith("- "):
            cur_item = {}
            cur_case[cur_list_key].append(cur_item)
            k, _, v = stripped[2:].partition(":")
            cur_item[k.strip()] = _parse_scalar(v)
        elif indent == 8 and cur_item is not None and ":" in stripped:
            k, _, v = stripped.partition(":")
            cur_item[k.strip()] = _parse_scalar(v)
    return cases


def _strip_port(endpoint: str) -> str:
    if endpoint.startswith("[") and "]" in endpoint:
        return endpoint[1:].split("]", 1)[0]
    return endpoint.split(":", 1)[0] if endpoint.count(":") == 1 else endpoint


def _alert_matches_spec(alert: dict, spec: dict) -> bool:
    if spec.get("type") and alert.get("type") != spec["type"]:
        return False
    if spec.get("src") and alert.get("src") != spec["src"]:
        return False
    if spec.get("dst") and alert.get("dst") != spec["dst"]:
        return False
    if spec.get("host"):
        target_host = spec["host"]
        if target_host not in (_strip_port(str(alert.get("src", ""))), _strip_port(str(alert.get("dst", "")))):
            return False
    if spec.get("attack") and spec["attack"] not in alert.get("attack", []):
        return False
    reasons_text = " ".join(str(r) for r in alert.get("reasons", [])).lower()
    if spec.get("domain") and str(spec["domain"]).lower() not in reasons_text:
        return False
    if spec.get("sha256") and str(spec["sha256"]).lower() not in reasons_text:
        return False
    return True


def _metrics(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else (1.0 if fn == 0 else 0.0)
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return precision, recall, f1


def evaluate_case(
    case_dir: Path,
    expected: list[dict],
    cfg,
    watchlist,
    *,
    documented_fps: list[dict] | None = None,
) -> dict:
    """Bandingkan keluaran run_detectors() dengan expected_alerts (pencocokan 1-ke-1) dan documented_false_positives."""
    alerts = run_detectors(case_dir, config=cfg, ja4_watchlist=watchlist)
    matched: list[dict] = []
    missed: list[dict] = []
    used_alert_indices: set[int] = set()

    for exp in expected:
        hit_idx = next(
            (i for i, a in enumerate(alerts) if i not in used_alert_indices and _alert_matches_spec(a, exp)),
            None,
        )
        if hit_idx is not None:
            used_alert_indices.add(hit_idx)
            matched.append(exp)
        else:
            missed.append(exp)

    doc_fp_specs = list(documented_fps or [])
    reconciled_fps: list[dict] = []
    unexpected_fps: list[dict] = []
    for i, a in enumerate(alerts):
        if i in used_alert_indices:
            continue
        if any(_alert_matches_spec(a, fp_spec) for fp_spec in doc_fp_specs):
            reconciled_fps.append(a)
        else:
            unexpected_fps.append(a)

    tp = len(matched)
    fp = len(unexpected_fps)
    fn = len(missed)
    precision, recall, f1 = _metrics(tp, fp, fn)

    return {
        "total_detected": len(alerts),
        "matched": tp,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "missed": missed,
        "documented_fps": reconciled_fps,
        "unexpected_fps": unexpected_fps,
        "alerts": alerts,
    }


def evaluate_all(cases_dir: Path, key_path: Path, config_path: Path | None = None) -> tuple[bool, list[dict]]:
    cfg = load_config(config_path)
    watchlist = load_ja4_watchlist(REPO_ROOT / "rules" / "ja4_watchlist.json")
    specs = load_answer_key(key_path)
    results = []
    all_ok = True

    for spec in specs:
        cdir = cases_dir / spec["name"]
        res = evaluate_case(
            cdir,
            spec.get("expected_alerts", []),
            cfg,
            watchlist,
            documented_fps=spec.get("documented_false_positives", []),
        )
        res["name"] = spec["name"]
        results.append(res)
        if res["missed"] or res["unexpected_fps"]:
            all_ok = False
    return all_ok, results


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluasi Ground Truth Modul 4")
    parser.add_argument("--key", type=Path, default=Path(__file__).with_name("answer_key.yaml"))
    parser.add_argument("--config", type=Path, default=REPO_ROOT / "rules" / "detectors.json")
    parser.add_argument("--cases-dir", type=Path)
    parser.add_argument("--synthetic", action="store_true", help="Bangkitkan kasus sintetis ke direktori sementara")
    args = parser.parse_args()

    if args.synthetic:
        sys.path.insert(0, str(Path(__file__).parent))
        from generate_pcap import generate_c2_beacon_case, generate_dns_tunneling_case

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generate_c2_beacon_case(root / "c2_beacon")
            generate_dns_tunneling_case(root / "dns_tunneling")
            ok, results = evaluate_all(root, args.key, args.config)
    else:
        if not args.cases_dir:
            parser.error("Gunakan --synthetic atau tentukan --cases-dir")
        ok, results = evaluate_all(args.cases_dir, args.key, args.config)

    tot_tp = tot_fp = tot_fn = 0
    for r in results:
        tot_tp += r["tp"]
        tot_fp += r["fp"]
        tot_fn += r["fn"]
        status = "OK" if (not r["missed"] and not r["unexpected_fps"]) else "GAGAL"
        print(
            f"[{status}] {r['name']}: TP={r['tp']} FP={r['fp']} FN={r['fn']} "
            f"(docFP={len(r['documented_fps'])}) P={r['precision']:.2f} R={r['recall']:.2f} F1={r['f1']:.2f}"
        )
    p, rec, f1 = _metrics(tot_tp, tot_fp, tot_fn)
    print(f"TOTAL: TP={tot_tp} FP={tot_fp} FN={tot_fn} | Precision={p:.2f} Recall={rec:.2f} F1={f1:.2f}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
