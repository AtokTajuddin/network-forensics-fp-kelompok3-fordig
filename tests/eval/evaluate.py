"""Harness evaluasi otomatis Modul 4 terhadap answer_key.yaml.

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


def evaluate_case(case_dir: Path, expected: list[dict], cfg, watchlist) -> dict:
    """Bandingkan keluaran run_detectors() dengan daftar expected_alerts."""
    alerts = run_detectors(case_dir, config=cfg, ja4_watchlist=watchlist)
    matched = []
    missed = []

    for exp in expected:
        found = any(
            a["type"] == exp.get("type")
            and (not exp.get("src") or a["src"] == exp["src"])
            and (not exp.get("dst") or a["dst"] == exp["dst"])
            and (not exp.get("attack") or exp["attack"] in a.get("attack", []))
            for a in alerts
        )
        if found:
            matched.append(exp)
        else:
            missed.append(exp)

    return {
        "total_detected": len(alerts),
        "matched": len(matched),
        "missed": missed,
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
        res = evaluate_case(cdir, spec.get("expected_alerts", []), cfg, watchlist)
        res["name"] = spec["name"]
        results.append(res)
        if res["missed"]:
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

    for r in results:
        status = "OK" if not r["missed"] else "GAGAL"
        print(f"[{status}] {r['name']}: cocok {r['matched']} | terdeteksi {r['total_detected']} | terlewat {len(r['missed'])}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

