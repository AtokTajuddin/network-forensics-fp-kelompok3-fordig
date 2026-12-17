#!/usr/bin/env python3
"""Validasi file di rules/ sebelum di-upload ke cases/_config/.

Dipakai oleh .github/workflows/rules.yml. Bisa juga dijalankan lokal:
    python3 .github/scripts/validate_rules.py rules
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

# JA4 = a_b_c: a = proto(t/q/d) + versi(2) + sni(d/i) + jml cipher(2) + jml ext(2) + alpn(2)
JA4_RE = re.compile(r"^[tqd][0-9a-z]{2}[di][0-9]{2}[0-9]{2}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


def _is_int(v) -> bool:
    return type(v) is int


def _is_num(v) -> bool:
    return type(v) in (int, float)


def _is_bool(v) -> bool:
    return type(v) is bool


def check_ja4_watchlist(data) -> list[str]:
    errors = []
    if not isinstance(data, list):
        return ["harus berupa list JSON: [ {\"ja4\": ..., \"label\": ...}, ... ]"]
    seen = set()
    for i, item in enumerate(data):
        where = f"entri #{i}"
        if not isinstance(item, dict):
            errors.append(f"{where}: harus object")
            continue
        unknown = set(item) - {"ja4", "label"}
        if unknown:
            errors.append(f"{where}: field tidak dikenal {sorted(unknown)}")
        ja4 = item.get("ja4")
        if not isinstance(ja4, str) or not JA4_RE.match(ja4):
            errors.append(f"{where}: ja4 {ja4!r} bukan format JA4 yang valid")
        elif ja4 in seen:
            errors.append(f"{where}: ja4 {ja4} duplikat")
        else:
            seen.add(ja4)
        label = item.get("label")
        if not isinstance(label, str) or not label.strip():
            errors.append(f"{where}: label wajib diisi (alasan/sumber)")
    return errors


def check_detectors(data) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["harus berupa objek JSON"]

    sections = {
        "allowlist",
        "c2_beacon",
        "dns_tunneling",
        "data_exfiltration",
        "executable_download",
        "tls_anomaly",
    }
    meta_keys = {"_comment", "$schema"}
    unknown_top = set(data) - sections - meta_keys
    if unknown_top:
        errors.append(f"bagian tidak dikenal: {sorted(unknown_top)}")
    missing_top = sections - set(data)
    if missing_top:
        errors.append(f"bagian wajib tidak ada: {sorted(missing_top)}")

    def get_sec(name: str, allowed: set[str]) -> dict | None:
        sec = data.get(name)
        if sec is None:
            return None
        if not isinstance(sec, dict):
            errors.append(f"{name}: harus berupa objek")
            return None
        unk = set(sec) - allowed - meta_keys
        if unk:
            errors.append(f"{name}: field tidak dikenal {sorted(unk)}")
        return sec

    al = get_sec("allowlist", {"domains", "ips"})
    if al is not None:
        domains = al.get("domains", [])
        if not isinstance(domains, list) or not all(isinstance(d, str) and d.strip() for d in domains):
            errors.append("allowlist.domains: harus daftar string non-kosong")
        ips = al.get("ips", [])
        if not isinstance(ips, list):
            errors.append("allowlist.ips: harus daftar IP valid")
        else:
            for ip in ips:
                if not isinstance(ip, str):
                    errors.append(f"allowlist.ips: nilai bukan string {ip!r}")
                else:
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        errors.append(f"allowlist.ips: IP tidak valid {ip!r}")

    c2 = get_sec(
        "c2_beacon",
        {
            "min_connections",
            "max_cv",
            "max_payload_cv",
            "min_interval_sec",
            "min_span_sec",
            "exclude_private_dst",
            "excluded_ports",
        },
    )
    if c2 is not None:
        if "min_connections" in c2 and (not _is_int(c2["min_connections"]) or c2["min_connections"] < 2):
            errors.append("c2_beacon.min_connections: harus integer >= 2")
        if "max_cv" in c2 and (not _is_num(c2["max_cv"]) or not (0 < c2["max_cv"] <= 1)):
            errors.append("c2_beacon.max_cv: harus angka dalam rentang (0, 1]")
        if "max_payload_cv" in c2 and (not _is_num(c2["max_payload_cv"]) or c2["max_payload_cv"] < 0):
            errors.append("c2_beacon.max_payload_cv: harus angka >= 0")
        if "min_interval_sec" in c2 and (not _is_num(c2["min_interval_sec"]) or c2["min_interval_sec"] < 0):
            errors.append("c2_beacon.min_interval_sec: harus angka >= 0")
        if "min_span_sec" in c2 and (not _is_num(c2["min_span_sec"]) or c2["min_span_sec"] < 0):
            errors.append("c2_beacon.min_span_sec: harus angka >= 0")
        if "exclude_private_dst" in c2 and not _is_bool(c2["exclude_private_dst"]):
            errors.append("c2_beacon.exclude_private_dst: harus boolean")
        if "excluded_ports" in c2:
            ports = c2["excluded_ports"]
            if not isinstance(ports, list) or not all(_is_int(p) and 0 <= p <= 65535 for p in ports):
                errors.append("c2_beacon.excluded_ports: harus daftar port integer 0..65535")

    dns = get_sec(
        "dns_tunneling",
        {"min_queries", "min_avg_query_len", "min_entropy", "min_unique_subdomains", "min_txt_null_ratio"},
    )
    if dns is not None:
        if "min_queries" in dns and (not _is_int(dns["min_queries"]) or dns["min_queries"] < 1):
            errors.append("dns_tunneling.min_queries: harus integer >= 1")
        if "min_avg_query_len" in dns and (not _is_int(dns["min_avg_query_len"]) or dns["min_avg_query_len"] < 1):
            errors.append("dns_tunneling.min_avg_query_len: harus integer >= 1")
        if "min_entropy" in dns and (not _is_num(dns["min_entropy"]) or dns["min_entropy"] < 0):
            errors.append("dns_tunneling.min_entropy: harus angka >= 0")
        if "min_unique_subdomains" in dns and (
            not _is_int(dns["min_unique_subdomains"]) or dns["min_unique_subdomains"] < 1
        ):
            errors.append("dns_tunneling.min_unique_subdomains: harus integer >= 1")
        if "min_txt_null_ratio" in dns and (
            not _is_num(dns["min_txt_null_ratio"]) or not (0 <= dns["min_txt_null_ratio"] <= 1)
        ):
            errors.append("dns_tunneling.min_txt_null_ratio: harus angka dalam rentang [0, 1]")

    ex = get_sec(
        "data_exfiltration",
        {"min_out_in_ratio", "min_out_bytes", "min_post_bytes", "only_external"},
    )
    if ex is not None:
        if "min_out_in_ratio" in ex and (not _is_num(ex["min_out_in_ratio"]) or ex["min_out_in_ratio"] <= 0):
            errors.append("data_exfiltration.min_out_in_ratio: harus angka > 0")
        if "min_out_bytes" in ex and (not _is_int(ex["min_out_bytes"]) or ex["min_out_bytes"] < 0):
            errors.append("data_exfiltration.min_out_bytes: harus integer >= 0")
        if "min_post_bytes" in ex and (not _is_int(ex["min_post_bytes"]) or ex["min_post_bytes"] < 0):
            errors.append("data_exfiltration.min_post_bytes: harus integer >= 0")
        if "only_external" in ex and not _is_bool(ex["only_external"]):
            errors.append("data_exfiltration.only_external: harus boolean")

    ed = get_sec("executable_download", {"suspicious_extensions", "suspicious_mimes"})
    if ed is not None:
        if "suspicious_extensions" in ed:
            exts = ed["suspicious_extensions"]
            if not isinstance(exts, list) or not all(isinstance(e, str) and e.startswith(".") and len(e) > 1 for e in exts):
                errors.append("executable_download.suspicious_extensions: harus daftar ekstensi diawali '.'")
        if "suspicious_mimes" in ed:
            mimes = ed["suspicious_mimes"]
            if not isinstance(mimes, list) or not all(isinstance(m, str) and "/" in m for m in mimes):
                errors.append("executable_download.suspicious_mimes: harus daftar MIME valid (type/subtype)")

    tls = get_sec("tls_anomaly", {"flag_self_signed", "flag_missing_sni", "flag_sni_mismatch"})
    if tls is not None:
        for flag in ("flag_self_signed", "flag_missing_sni", "flag_sni_mismatch"):
            if flag in tls and not _is_bool(tls[flag]):
                errors.append(f"tls_anomaly.{flag}: harus boolean")

    return errors


CHECKERS = {
    "ja4_watchlist.json": check_ja4_watchlist,
    "detectors.json": check_detectors,
}


def main(rules_dir: str) -> int:
    root = Path(rules_dir)
    failed = False
    files = sorted(root.glob("*.json"))
    if not files:
        print(f"tidak ada file *.json di {root}")
        return 1
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            print(f"GAGAL {path}: JSON tidak valid: {e}")
            failed = True
            continue
        checker = CHECKERS.get(path.name)
        errors = checker(data) if checker else []
        if checker is None:
            print(f"PERINGATAN {path}: belum ada aturan validasi, hanya dicek sintaks JSON")
        for err in errors:
            print(f"GAGAL {path}: {err}")
        failed |= bool(errors)
        if not errors:
            print(f"OK    {path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "rules"))
