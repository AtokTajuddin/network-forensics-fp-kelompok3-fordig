"""Baca keluaran modul lain dan rapikan jadi satu bentuk untuk HTML dan PDF.

Field yang dibaca (contoh lengkap: tests/fixtures/kasus_contoh/):

alerts.json    daftar objek. Wajib: alert_id, type, severity (critical|high|medium|low),
               src, dst ("ip" atau "ip:port"), start_utc, end_utc, reasons, zeek_uid, frame_number.
               Opsional: score, attack (daftar ID teknik MITRE ATT&CK).
hosts.json     daftar objek. Wajib: ip. Opsional: mac, hostname, role, user_agents.
manifest.json  satu objek sesuai contract.md Section 1.1 (mendukung alias lama fixture):
               file/file_name, size_bytes, format, packets/packet_count,
               first_utc/first_packet_utc, last_utc/last_packet_utc,
               has_keylog/keylog_source/keylog_status, extractor_engine, evidence_sha256.
agent_findings.json  opsional (Lapisan 5b): diverifikasi terhadap custody.jsonl dan
               nfp.agent.handoff.verify_handoff() sebelum klaim ditampilkan sebagai terverifikasi.
"""
import datetime as dt
import ipaddress
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import re

from nfp.protect.chain import read_chain, sha256_file
from nfp.protect.custody import LOG_NAME
from nfp.protect.verify import VerifyResult, verify_case

SEVERITIES = ("critical", "high", "medium", "low")
REQUIRED = ("alert_id", "type", "severity", "src", "dst", "start_utc", "end_utc",
            "reasons", "zeek_uid", "frame_number")
TYPE_LABELS = {
    "c2_beacon": "Beacon C2",
    "dns_tunneling": "DNS tunneling",
    "http_c2": "Komunikasi C2 / Staging HTTP",
    "data_exfiltration": "Eksfiltrasi data",
    "executable_download": "Unduhan berkas eksekusi",
    "tls_anomaly": "Anomali TLS",
}
WIB = dt.timezone(dt.timedelta(hours=7))
# Bukan ipaddress.is_private, karena itu juga memuat rentang non-LAN seperti 203.0.113.0/24.
LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


class ReportError(Exception):
    """Berkas masukan tidak ada atau tidak sesuai kontrak data."""


@dataclass
class CaseData:
    name: str
    manifest: dict
    hosts: list
    alerts: list      # urut waktu mulai
    evidence: list    # {"name", "detail", "sha256"} dari custody.jsonl
    custody: list     # entri custody.jsonl yang utuh
    agent_findings: list | None  # None kalau Lapisan 5b tidak dijalankan
    integrity: VerifyResult
    http_objects: list = None  # objek HTTP terkarantina dari http_objects/index.json (opsional)
    agent_mode: str | None = None
    agent_requested_mode: str | None = None
    agent_status: str | None = None
    agent_truncated: bool = False
    agent_trace_sha256: str | None = None
    agent_handoff_verified: bool = False
    agent_handoff_error: str | None = None
    traffic_stats: dict | None = None
    defanged_iocs: list | None = None
    azure_meta: dict | None = None

    def __post_init__(self):
        if self.http_objects is None:
            self.http_objects = []
        if self.traffic_stats is None:
            self.traffic_stats = {}
        if self.defanged_iocs is None:
            self.defanged_iocs = []


def _normalize_manifest(raw: dict) -> dict:
    """Selaraskan kunci manifest.json kontrak Section 1.1 dan alias fixture lama."""
    m = dict(raw)
    if "file" not in m and "file_name" in m:
        m["file"] = m["file_name"]
    if "file_name" not in m and "file" in m:
        m["file_name"] = m["file"]
    if "packets" not in m and "packet_count" in m:
        m["packets"] = m["packet_count"]
    if "packet_count" not in m and "packets" in m:
        m["packet_count"] = m["packets"]
    if "first_utc" not in m and "first_packet_utc" in m:
        m["first_utc"] = m["first_packet_utc"]
    if "first_packet_utc" not in m and "first_utc" in m:
        m["first_packet_utc"] = m["first_utc"]
    if "last_utc" not in m and "last_packet_utc" in m:
        m["last_utc"] = m["last_packet_utc"]
    if "last_packet_utc" not in m and "last_utc" in m:
        m["last_packet_utc"] = m["last_utc"]
    if "keylog_status" not in m:
        src = m.get("keylog_source")
        if src == "external":
            m["keylog_status"] = "tersedia (eksternal)"
        elif src == "pcapng_dsb":
            m["keylog_status"] = "tersedia (pcapng DSB)"
        elif m.get("has_keylog") is True:
            m["keylog_status"] = "tersedia"
        elif m.get("has_keylog") is False or src == "none":
            m["keylog_status"] = "tidak ada"
    return m


def load_case(case_dir, evidence_dir=None):
    case_dir = Path(case_dir).resolve()
    manifest = _normalize_manifest(_read_json(case_dir / "manifest.json", dict))
    alerts = [_alert(a, i) for i, a in enumerate(_read_json(case_dir / "alerts.json", list), 1)]
    alerts.sort(key=lambda a: (a["start"], a["end"], a["alert_id"]))
    log_path = case_dir / LOG_NAME
    if log_path.is_file():
        custody, chain_problems, _ = read_chain(log_path.read_bytes())
    else:
        custody, chain_problems = [], []
    # Report dibuat sebelum kasus ditutup, jadi case_closed belum ada.
    integrity = verify_case(case_dir, evidence_dir, require_closed=False)
    agent_findings, agent_meta = _load_agent_findings(
        case_dir, custody, integrity, chain_problems=chain_problems
    )
    http_objects = _http_objects(case_dir)
    azure_meta = _load_azure_meta(case_dir)
    traffic_stats, zeek_cache = _load_traffic_stats(case_dir)
    defanged_iocs = _collect_defanged_iocs(alerts, http_objects, zeek_cache, azure_meta)
    return CaseData(
        name=case_dir.name,
        manifest=manifest,
        hosts=_hosts(_read_json(case_dir / "hosts.json", list), alerts),
        alerts=alerts,
        evidence=_evidence(custody),
        custody=custody,
        agent_findings=agent_findings,
        integrity=integrity,
        http_objects=http_objects,
        agent_mode=agent_meta["mode"],
        agent_requested_mode=agent_meta["requested_mode"],
        agent_status=agent_meta["status"],
        agent_truncated=agent_meta["truncated"],
        agent_trace_sha256=agent_meta["trace_sha256"],
        agent_handoff_verified=agent_meta["handoff_verified"],
        agent_handoff_error=agent_meta["handoff_error"],
        traffic_stats=traffic_stats,
        defanged_iocs=defanged_iocs,
        azure_meta=azure_meta,
    )


def _read_json(path, expected_type):
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise ReportError(f"{path.name} tidak ditemukan di {path.parent}") from None
    except ValueError as exc:
        raise ReportError(f"{path.name} bukan JSON yang valid: {exc}") from None
    if not isinstance(data, expected_type):
        raise ReportError(f"{path.name} harus berupa {'daftar' if expected_type is list else 'objek'} JSON")
    return data


def _alert(a, n):
    where = f"alerts.json alert ke-{n}"
    if not isinstance(a, dict):
        raise ReportError(f"{where}: harus berupa objek JSON")
    missing = [k for k in REQUIRED if k not in a]
    if missing:
        raise ReportError(f"{where}: field tidak ada: {', '.join(missing)}")
    severity = str(a["severity"]).lower()
    if severity not in SEVERITIES:
        raise ReportError(f"{where}: severity {a['severity']!r} harus salah satu dari {', '.join(SEVERITIES)}")
    start, end = parse_utc(a["start_utc"], where), parse_utc(a["end_utc"], where)
    if end < start:
        raise ReportError(f"{where}: end_utc lebih awal dari start_utc")
    frames = _as_list(a["frame_number"])
    if not all(type(f) is int and f > 0 for f in frames):
        raise ReportError(f"{where}: frame_number harus bilangan bulat positif")
    kind = str(a["type"])
    return {
        "alert_id": str(a["alert_id"]),
        "type": kind,
        "label": TYPE_LABELS.get(kind, kind),
        "severity": severity,
        "score": a.get("score"),
        "attack": _as_list(a.get("attack")),
        "src": str(a["src"]),
        "dst": str(a["dst"]),
        "hosts": [host_ip(a["src"]), host_ip(a["dst"])],
        "start": start,
        "end": end,
        "reasons": _as_list(a["reasons"]),
        "zeek_uid": _as_list(a["zeek_uid"]),
        "frames": sorted(set(frames)),
        "filter": wireshark_filter(frames),
    }


def _as_list(value):
    """Terima satu nilai maupun daftar, karena satu alert bisa punya satu atau banyak uid."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _hosts(hosts, alerts):
    """Tambahkan jumlah alert per host dan tandai host LAN yang muncul di alert."""
    out = []
    for n, h in enumerate(hosts, 1):
        if not isinstance(h, dict) or "ip" not in h:
            raise ReportError(f"hosts.json host ke-{n}: field tidak ada: ip")
        ip = str(h["ip"])
        count = sum(ip in a["hosts"] for a in alerts)
        out.append({"ip": ip, "mac": h.get("mac"), "hostname": h.get("hostname"), "role": h.get("role"),
                    "user_agents": _as_list(h.get("user_agents")), "alerts": count,
                    "affected": count > 0 and _in_lan(ip)})
    return sorted(out, key=lambda h: (not h["affected"], -h["alerts"], h["ip"]))


def _in_lan(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in LAN)


def _http_objects(case_dir: Path) -> list:
    """Baca daftar objek HTTP terkarantina dari http_objects/index.json (atau metadata.json)."""
    for rel in ("http_objects/index.json", "http_objects/metadata.json"):
        path = case_dir / rel
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return []
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
    return []


def _normalize_finding(f: dict, *, require_citations: bool = True) -> dict:
    citations = _as_list(f.get("citations"))
    verified = f.get("verified") is True
    if require_citations and verified and not citations:
        verified = False
    return {
        "tactic": f.get("tactic") or "Temuan",
        "claim": f["claim"],
        "attack": _as_list(f.get("attack")),
        "citations": citations,
        "verified": verified,
        "alert_id": f.get("alert_id"),
        "zeek_uid": f.get("zeek_uid"),
        "frame_number": f.get("frame_number"),
        "filter": f.get("filter") or (wireshark_filter([f["frame_number"]]) if type(f.get("frame_number")) is int and f["frame_number"] > 0 else ""),
        "start_utc": f.get("start_utc"),
        "reason": f.get("reason") if isinstance(f.get("reason"), str) else None,
        "mismatch": f.get("mismatch") if isinstance(f.get("mismatch"), dict) else None,
        "relation": f.get("relation") if isinstance(f.get("relation"), dict) else None,
        "previous_alert_id": f.get("previous_alert_id"),
        "host_evidence": f.get("host_evidence") if isinstance(f.get("host_evidence"), dict) else None,
        "target_evidence": f.get("target_evidence") if isinstance(f.get("target_evidence"), dict) else None,
    }


def _load_agent_findings(
    case_dir: Path,
    custody: list,
    integrity: VerifyResult,
    *,
    chain_problems: list | None = None,
) -> tuple[list | None, dict]:
    path = case_dir / "agent_findings.json"
    meta = {
        "mode": None,
        "requested_mode": None,
        "status": None,
        "truncated": False,
        "trace_sha256": None,
        "handoff_verified": False,
        "handoff_error": None,
    }
    if not path.is_file():
        return None, meta

    raw = _read_json(path, dict)
    findings = raw.get("findings")
    if not isinstance(findings, list) or not all(isinstance(f, dict) and "claim" in f for f in findings):
        raise ReportError("agent_findings.json: 'findings' harus berupa daftar objek yang punya field claim")

    meta["mode"] = raw.get("mode") if isinstance(raw.get("mode"), str) else None
    meta["requested_mode"] = raw.get("requested_mode") if isinstance(raw.get("requested_mode"), str) else None
    meta["status"] = raw.get("status") if isinstance(raw.get("status"), str) else None
    meta["truncated"] = bool(raw.get("truncated", False))
    meta["trace_sha256"] = raw.get("trace_sha256") if isinstance(raw.get("trace_sha256"), str) else None

    log_path = case_dir / LOG_NAME
    if log_path.is_file():
        if chain_problems:
            err = f"rantai custody.jsonl rusak: {chain_problems[0]}"
            meta["handoff_error"] = err
            integrity.warnings.append(f"Lapisan 5b ditolak: {err}")
            return [], meta

        registered = {e["path"]: e for e in custody if e["action"] == "artifact_registered"}
        reg_entry = registered.get("agent_findings.json")
        actual_sha = sha256_file(path)

        # Klaim yang tidak terdaftar di custody.jsonl atau berubah tidak pernah boleh tampil terverifikasi.
        if reg_entry is None or reg_entry.get("sha256") != actual_sha:
            err = "agent_findings.json belum terdaftar di custody.jsonl atau hash tidak cocok"
            meta["handoff_error"] = err
            integrity.warnings.append(f"Lapisan 5b ditolak: {err}")
            return [], meta

        has_full_artifacts = (
            ((case_dir / "zeek" / "conn.log").is_file() and (case_dir / "packets.sqlite").is_file())
            or (case_dir / "agent_trace.jsonl").is_file()
            or "trace_sha256" in raw
            or reg_entry.get("module") == "agent"
        )
        if has_full_artifacts:
            try:
                from nfp.agent.handoff import verify_handoff

                verified_report = verify_handoff(case_dir)
            except Exception as exc:
                err = str(exc) or type(exc).__name__
                meta["handoff_error"] = err
                integrity.warnings.append(f"verifikasi handoff Lapisan 5b gagal: {err}")
                return [], meta

            meta["mode"] = verified_report.get("mode")
            meta["requested_mode"] = verified_report.get("requested_mode")
            meta["status"] = verified_report.get("status")
            meta["truncated"] = bool(verified_report.get("truncated", False))
            meta["trace_sha256"] = verified_report.get("trace_sha256")
            meta["handoff_verified"] = True
            return [_normalize_finding(f) for f in verified_report["findings"]], meta

        # Fixture sintetis minimal (tanpa zeek/packets.sqlite/trace) yang terdaftar dengan hash cocok:
        # tetap tolak klaim verified tanpa sitasi.
        return [_normalize_finding(f, require_citations=True) for f in findings], meta

    # Kasus tanpa custody.jsonl: bila artefak ekstraksi ada, validasi ulang sitasi; tetap wajib bersitasi.
    if (case_dir / "zeek" / "conn.log").is_file() and (case_dir / "packets.sqlite").is_file():
        try:
            from nfp.agent.tools import CaseTools
            from nfp.agent.verifier import OPTIONAL, REQUIRED, verify_candidate

            tools = CaseTools(case_dir)
            checked = []
            for f in findings:
                if f.get("verified") is True:
                    cand = {k: f[k] for k in REQUIRED | OPTIONAL if k in f}
                    rechecked = verify_candidate(tools, cand)
                    if rechecked["verified"]:
                        checked.append(_normalize_finding(rechecked))
                else:
                    checked.append(_normalize_finding(f))
            return checked, meta
        except Exception as exc:
            meta["handoff_error"] = str(exc)
            return [], meta

    return [_normalize_finding(f, require_citations=True) for f in findings], meta


def _evidence(entries):
    return [{"name": (e["path"] or "").replace("\\", "/").rsplit("/", 1)[-1],
             "detail": e["detail"], "sha256": e["sha256"]}
            for e in entries if e["action"] == "evidence_registered"]


def host_ip(value):
    """Ambil IP dari "ip", "ip:port", atau "[ipv6]:port"."""
    value = str(value)
    if value.startswith("["):
        return value[1:].split("]")[0]
    return value.split(":")[0] if value.count(":") == 1 else value


def parse_utc(value, where):
    """Ubah teks ISO 8601 jadi datetime UTC. Waktu tanpa zona ditolak, bukan ditebak."""
    try:
        t = dt.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise ReportError(f"{where}: waktu {value!r} bukan ISO 8601") from None
    if t.tzinfo is None:
        raise ReportError(f"{where}: waktu {value!r} tidak punya zona, tambahkan Z")
    return t.astimezone(dt.timezone.utc)


def fmt_utc(t):
    return t.strftime("%Y-%m-%d %H:%M:%S")


def fmt_wib(t):
    return fmt_utc(t.astimezone(WIB))


def wireshark_filter(frames):
    """[12, 48, 49, 50] -> "frame.number in {12, 48..50}". Deret berurutan diringkas."""
    runs = []
    for f in sorted(set(frames)):
        if runs and f == runs[-1][1] + 1:
            runs[-1][1] = f
        else:
            runs.append([f, f])
    parts = [str(a) if a == b else f"{a}, {b}" if b == a + 1 else f"{a}..{b}" for a, b in runs]
    return f"frame.number in {{{', '.join(parts)}}}" if parts else ""


def defang_ip(value: str) -> str:
    raw = host_ip(value).strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw.replace(".", "[.]")
    if addr.version == 6:
        return str(addr).replace(":", "[:]")
    return str(addr).replace(".", "[.]")


def defang_domain(domain: str) -> str:
    d = str(domain or "").strip().rstrip(".")
    return d.replace(".", "[.]") if d else ""


def defang_url(scheme: str, host: str, uri: str = "") -> str:
    sc = "hxxps" if str(scheme or "").lower().startswith("https") else "hxxp"
    h = str(host or "").strip()
    h_def = h.replace(".", "[.]")
    u = str(uri or "")
    if u and not u.startswith("/"):
        u = "/" + u
    return f"{sc}://{h_def}{u}"


def _read_jsonl_silent(path: Path, limit: int = 50000) -> list[dict]:
    if not path.is_file() or path.is_symlink():
        return []
    rows: list[dict] = []
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                try:
                    obj = json.loads(s)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    rows.append(obj)
                    if len(rows) >= limit:
                        break
    except OSError:
        return []
    return rows


def _safe_int(val) -> int:
    try:
        if val is None or isinstance(val, bool):
            return 0
        return max(0, int(float(val)))
    except (TypeError, ValueError):
        return 0


def _load_traffic_stats(case_dir: Path) -> tuple[dict, dict[str, list[dict]]]:
    """Kumpulkan profil lalu lintas & distribusi protokol (SANS FOR572) dari zeek/*.log."""
    zeek_dir = case_dir / "zeek"
    cache: dict[str, list[dict]] = {}
    if not zeek_dir.is_dir():
        return {"has_zeek": False}, cache

    for stem in ("conn", "dns", "http", "ssl", "files"):
        cache[stem] = _read_jsonl_silent(zeek_dir / f"{stem}.log")

    conn = cache["conn"]
    dns = cache["dns"]
    http = cache["http"]
    ssl = cache["ssl"]
    files = cache["files"]
    if not any((conn, dns, http, ssl, files)):
        return {"has_zeek": False}, cache

    proto_counts: Counter[str] = Counter()
    service_counts: Counter[str] = Counter()
    total_orig = 0
    total_resp = 0
    internal_stats: dict[str, dict] = {}
    external_stats: dict[str, dict] = {}
    ip_domains: dict[str, set[str]] = defaultdict(set)

    for rec in ssl:
        ip = host_ip(rec.get("id.resp_h") or "")
        sni = str(rec.get("server_name") or "").strip().rstrip(".")
        if ip and sni:
            ip_domains[ip].add(sni)
    for rec in http:
        ip = host_ip(rec.get("id.resp_h") or "")
        h = str(rec.get("host") or "").strip().split(":", 1)[0].rstrip(".")
        if ip and h:
            ip_domains[ip].add(h)
    for rec in dns:
        q = str(rec.get("query") or "").strip().rstrip(".")
        ans = rec.get("answers")
        if q and isinstance(ans, list):
            for a in ans:
                if isinstance(a, str):
                    try:
                        ip_domains[str(ipaddress.ip_address(a.strip()))].add(q)
                    except ValueError:
                        pass

    for rec in conn:
        proto = str(rec.get("proto") or "other").upper()
        proto_counts[proto] += 1
        svc = str(rec.get("service") or "").lower().strip()
        if not svc:
            dport = _safe_int(rec.get("id.resp_p"))
            svc = {53: "dns", 80: "http", 443: "ssl/tls", 445: "smb", 123: "ntp", 22: "ssh", 8080: "http"}.get(
                dport, proto.lower()
            )
        service_counts[svc.upper()] += 1

        ob = _safe_int(rec.get("orig_bytes"))
        rb = _safe_int(rec.get("resp_bytes"))
        total_orig += ob
        total_resp += rb

        src = host_ip(rec.get("id.orig_h") or "")
        dst = host_ip(rec.get("id.resp_h") or "")
        if src:
            bucket = internal_stats if _in_lan(src) else external_stats
            st = bucket.setdefault(src, {"ip": src, "flows": 0, "bytes_out": 0, "bytes_in": 0})
            st["flows"] += 1
            st["bytes_out"] += ob
            st["bytes_in"] += rb
        if dst:
            bucket = internal_stats if _in_lan(dst) else external_stats
            st = bucket.setdefault(dst, {"ip": dst, "flows": 0, "bytes_out": 0, "bytes_in": 0})
            st["flows"] += 1
            st["bytes_out"] += rb
            st["bytes_in"] += ob

    top_internal = sorted(
        internal_stats.values(),
        key=lambda x: (-(x["bytes_out"] + x["bytes_in"]), -x["flows"], x["ip"]),
    )[:8]
    top_external = []
    for item in sorted(
        external_stats.values(),
        key=lambda x: (-(x["bytes_out"] + x["bytes_in"]), -x["flows"], x["ip"]),
    )[:8]:
        entry = dict(item)
        entry["domains"] = sorted(ip_domains.get(item["ip"], ()))[:3]
        top_external.append(entry)

    qtypes: Counter[str] = Counter(str(r.get("qtype_name") or "A").upper() for r in dns)
    qdomains: Counter[str] = Counter(str(r.get("query") or "").strip().rstrip(".") for r in dns if r.get("query"))
    http_methods: Counter[str] = Counter(str(r.get("method") or "GET").upper() for r in http)
    http_hosts = sorted({str(r.get("host") or "").strip() for r in http if r.get("host")})[:12]
    http_uas = sorted({str(r.get("user_agent") or "").strip() for r in http if r.get("user_agent")})[:8]

    snis = sorted({str(r.get("server_name") or "").strip() for r in ssl if r.get("server_name")})[:12]
    ja4s = sorted({str(r.get("ja4") or "").strip() for r in ssl if r.get("ja4")})[:12]
    missing_sni = sum(1 for r in ssl if not str(r.get("server_name") or "").strip())
    self_signed = sum(
        1
        for r in ssl
        if "self signed" in str(r.get("validation_status") or "").lower()
        or "self-signed" in str(r.get("validation_status") or "").lower()
    )

    stats = {
        "has_zeek": True,
        "log_counts": {k: len(v) for k, v in cache.items()},
        "proto_counts": proto_counts.most_common(8),
        "service_counts": service_counts.most_common(8),
        "total_orig_bytes": total_orig,
        "total_resp_bytes": total_resp,
        "top_internal": top_internal,
        "top_external": top_external,
        "dns_summary": {
            "total_queries": len(dns),
            "unique_domains": len(qdomains),
            "top_qtypes": qtypes.most_common(5),
            "top_domains": qdomains.most_common(5),
        },
        "http_summary": {
            "total_requests": len(http),
            "methods": dict(http_methods),
            "hosts": http_hosts,
            "user_agents": http_uas,
        },
        "ssl_summary": {
            "total_handshakes": len(ssl),
            "snis": snis,
            "ja4s": ja4s,
            "missing_sni_count": missing_sni,
            "self_signed_count": self_signed,
        },
    }
    return stats, cache


def _load_azure_meta(case_dir: Path) -> dict | None:
    """Baca metadata STIX 2.1, RFC 3161 (.tsr), dan run.json bila kasus berasal dari Azure."""
    search_dirs = [case_dir]
    if (case_dir / "azure").is_dir():
        search_dirs.insert(0, case_dir / "azure")
    stix_files = sorted(p for d in search_dirs for p in d.glob("*.stix.json") if p.is_file())
    tsr_files = sorted(p for d in search_dirs for p in d.glob("*.tsr") if p.is_file())
    run_data = None
    for d in search_dirs:
        rp = d / "run.json"
        if rp.is_file():
            try:
                parsed = json.loads(rp.read_text(encoding="utf-8-sig"))
                if isinstance(parsed, dict):
                    run_data = parsed
                    break
            except (OSError, ValueError):
                pass
    if not (stix_files or tsr_files or run_data):
        return None

    stix_bundle_id = None
    stix_count = 0
    stix_by_type: dict[str, int] = {}
    stix_indicators: list[str] = []
    if stix_files:
        try:
            b = json.loads(stix_files[0].read_text(encoding="utf-8-sig"))
            if isinstance(b, dict):
                stix_bundle_id = b.get("id")
                objs = b.get("objects") if isinstance(b.get("objects"), list) else []
                stix_count = len(objs)
                for o in objs:
                    if isinstance(o, dict):
                        t = str(o.get("type") or "unknown")
                        stix_by_type[t] = stix_by_type.get(t, 0) + 1
                        if t == "indicator" and o.get("id"):
                            stix_indicators.append(str(o["id"]))
        except (OSError, ValueError):
            pass

    return {
        "has_stix": bool(stix_files),
        "has_tsr": bool(tsr_files),
        "stix_file": stix_files[0].name if stix_files else None,
        "stix_bundle_id": stix_bundle_id,
        "stix_object_count": stix_count,
        "stix_by_type": stix_by_type,
        "stix_indicator_ids": stix_indicators[:12],
        "run_json": run_data,
    }


def _collect_defanged_iocs(
    alerts: list[dict],
    http_objects: list[dict],
    zeek_cache: dict[str, list[dict]],
    azure_meta: dict | None,
) -> list[dict]:
    """Kumpulkan IOC Atomic (ter-defang) dan Computed (SHA-256, JA4) terkait alert dan artefak."""
    iocs: dict[tuple[str, str], dict] = {}
    alert_uids: dict[str, list[str]] = defaultdict(list)
    stix_ref = (azure_meta or {}).get("stix_bundle_id") or "-"

    def add_ioc(category: str, ioc_type: str, value: str, context: str, finding_id: str) -> None:
        val = str(value or "").strip()
        if not val or len(val) > 220:
            return
        key = (ioc_type, val)
        entry = iocs.get(key)
        if entry is None:
            iocs[key] = {
                "category": category,
                "type": ioc_type,
                "value": val,
                "context": context[:140],
                "finding_ids": [finding_id] if finding_id else [],
                "stix_ref": stix_ref,
            }
        else:
            if finding_id and finding_id not in entry["finding_ids"]:
                entry["finding_ids"].append(finding_id)

    for a in alerts:
        aid = a["alert_id"]
        for u in a["zeek_uid"]:
            alert_uids[str(u)].append(aid)

        for raw_ep in (a["dst"], a["src"]):
            ip = host_ip(raw_ep)
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not _in_lan(ip) and not addr.is_loopback and not addr.is_link_local:
                add_ioc(
                    "Atomic",
                    "IPv6" if addr.version == 6 else "IPv4",
                    defang_ip(ip),
                    f"Tujuan/indikator eksternal ({a['label']})",
                    aid,
                )

        # Ekstrak SHA-256 atau JA4 yang tercatat pada alasan alert
        for reason in a["reasons"]:
            rtxt = str(reason)
            for sha in re.findall(r"\b[a-fA-F0-9]{64}\b", rtxt):
                add_ioc("Computed", "SHA-256", sha.lower(), f"Hash artefak ({a['label']})", aid)
            for ja4 in re.findall(r"\b[tq][0-9a-z]{8,12}_[0-9a-f]{12}_[0-9a-f]{12}\b", rtxt):
                add_ioc("Computed", "JA4", ja4, f"TLS JA4 ({a['label']})", aid)

    # Kumpulkan domain, URL, JA4, dan SHA-256 dari log Zeek yang tertaut ke UID alert
    for hrec in zeek_cache.get("http", []):
        uid = str(hrec.get("uid") or "")
        aids = alert_uids.get(uid)
        if not aids:
            continue
        host_hdr = str(hrec.get("host") or "").strip().split(":", 1)[0].rstrip(".")
        uri = str(hrec.get("uri") or "")
        is_raw_ip = False
        if host_hdr:
            try:
                ipaddress.ip_address(host_hdr)
                is_raw_ip = True
            except ValueError:
                is_raw_ip = False
        for aid in aids:
            if host_hdr and not is_raw_ip:
                add_ioc("Atomic", "Domain", defang_domain(host_hdr), "HTTP Host pada alert", aid)
            if host_hdr and uri:
                add_ioc("Atomic", "URL", defang_url("http", host_hdr, uri), "HTTP URI terkait alert", aid)

    for srec in zeek_cache.get("ssl", []):
        uid = str(srec.get("uid") or "")
        aids = alert_uids.get(uid)
        if not aids:
            continue
        sni = str(srec.get("server_name") or "").strip().rstrip(".")
        ja4 = str(srec.get("ja4") or "").strip()
        for aid in aids:
            if sni:
                add_ioc("Atomic", "Domain", defang_domain(sni), "TLS SNI pada alert", aid)
            if ja4:
                add_ioc("Computed", "JA4", ja4, "TLS JA4 pada alert", aid)

    for drec in zeek_cache.get("dns", []):
        uid = str(drec.get("uid") or "")
        aids = alert_uids.get(uid)
        if not aids:
            continue
        q = str(drec.get("query") or "").strip().rstrip(".")
        if q:
            for aid in aids:
                add_ioc("Atomic", "Domain", defang_domain(q), "Kueri DNS terkait alert", aid)
                if len(iocs) >= 60:
                    break
        if len(iocs) >= 60:
            break

    for obj in http_objects[:30]:
        sha = str(obj.get("sha256") or "").strip().lower()
        uid = str(obj.get("zeek_uid") or obj.get("uid") or "")
        aids = alert_uids.get(uid) or []
        fname = str(obj.get("filename") or obj.get("quarantine_file") or "-")
        if sha and len(sha) == 64:
            add_ioc(
                "Computed",
                "SHA-256",
                sha,
                f"Objek HTTP terkarantina ({fname})",
                aids[0] if aids else "-",
            )

    order = {"Atomic": 0, "Computed": 1}
    return sorted(iocs.values(), key=lambda x: (order.get(x["category"], 9), x["type"], x["value"]))[:60]
