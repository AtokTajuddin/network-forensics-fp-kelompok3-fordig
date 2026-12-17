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
from dataclasses import dataclass
from pathlib import Path

from nfp.protect.chain import read_chain, sha256_file
from nfp.protect.custody import LOG_NAME
from nfp.protect.verify import VerifyResult, verify_case

SEVERITIES = ("critical", "high", "medium", "low")
REQUIRED = ("alert_id", "type", "severity", "src", "dst", "start_utc", "end_utc",
            "reasons", "zeek_uid", "frame_number")
TYPE_LABELS = {
    "c2_beacon": "Beacon C2",
    "dns_tunneling": "DNS tunneling",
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

    def __post_init__(self):
        if self.http_objects is None:
            self.http_objects = []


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
    return CaseData(
        name=case_dir.name,
        manifest=manifest,
        hosts=_hosts(_read_json(case_dir / "hosts.json", list), alerts),
        alerts=alerts,
        evidence=_evidence(custody),
        custody=custody,
        agent_findings=agent_findings,
        integrity=integrity,
        http_objects=_http_objects(case_dir),
        agent_mode=agent_meta["mode"],
        agent_requested_mode=agent_meta["requested_mode"],
        agent_status=agent_meta["status"],
        agent_truncated=agent_meta["truncated"],
        agent_trace_sha256=agent_meta["trace_sha256"],
        agent_handoff_verified=agent_meta["handoff_verified"],
        agent_handoff_error=agent_meta["handoff_error"],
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
