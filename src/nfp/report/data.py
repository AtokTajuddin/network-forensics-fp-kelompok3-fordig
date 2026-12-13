"""Baca keluaran modul lain dan rapikan jadi satu bentuk untuk HTML dan PDF.

Field yang dibaca (contoh lengkap: tests/fixtures/kasus_contoh/):

alerts.json    daftar objek. Wajib: alert_id, type, severity (critical|high|medium|low),
               src, dst ("ip" atau "ip:port"), start_utc, end_utc, reasons, zeek_uid, frame_number.
               Opsional: score, attack (daftar ID teknik MITRE ATT&CK).
hosts.json     daftar objek. Wajib: ip. Opsional: mac, hostname, role, user_agents.
manifest.json  satu objek: file_name, size_bytes, format, packet_count, first_packet_utc,
               last_packet_utc, keylog_status.
agent_findings.json  opsional (Lapisan 5b): {"findings": [{tactic, claim, attack, citations, verified}]}.
"""
import datetime as dt
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from nfp.protect.chain import read_chain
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


def load_case(case_dir, evidence_dir=None):
    case_dir = Path(case_dir).resolve()
    manifest = _read_json(case_dir / "manifest.json", dict)
    alerts = [_alert(a, i) for i, a in enumerate(_read_json(case_dir / "alerts.json", list), 1)]
    alerts.sort(key=lambda a: (a["start"], a["end"], a["alert_id"]))
    log_path = case_dir / LOG_NAME
    custody = read_chain(log_path.read_bytes())[0] if log_path.is_file() else []
    return CaseData(
        name=case_dir.name,
        manifest=manifest,
        hosts=_hosts(_read_json(case_dir / "hosts.json", list), alerts),
        alerts=alerts,
        evidence=_evidence(custody),
        custody=custody,
        agent_findings=_agent_findings(case_dir / "agent_findings.json"),
        # Report dibuat sebelum kasus ditutup, jadi case_closed belum ada.
        integrity=verify_case(case_dir, evidence_dir, require_closed=False),
    )


def _read_json(path, expected_type):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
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


def _agent_findings(path):
    if not path.is_file():
        return None
    findings = _read_json(path, dict).get("findings")
    if not isinstance(findings, list) or not all(isinstance(f, dict) and "claim" in f for f in findings):
        raise ReportError("agent_findings.json: 'findings' harus berupa daftar objek yang punya field claim")
    return [{"tactic": f.get("tactic") or "Temuan", "claim": f["claim"], "attack": _as_list(f.get("attack")),
             "citations": _as_list(f.get("citations")),
             "verified": f.get("verified") is True}  # selain true dianggap tidak terverifikasi
            for f in findings]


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
