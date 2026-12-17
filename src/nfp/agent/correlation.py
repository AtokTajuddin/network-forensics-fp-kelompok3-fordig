"""Korelasi memakai sitasi yang telah diverifikasi. Selisih waktu dalam detik UTC."""

import re
from ipaddress import ip_address

from .evidence import domain_key, epoch, flow, span

WINDOW = 1800
TARGET_CLASSES = {
    "desktop": "berkas Desktop",
    "documents": "berkas Documents",
    "browsers": "data peramban",
    "wallets": "dompet digital",
    "api_keys": "kunci API",
    "logins": "informasi login",
    "camera": "kamera",
    "audio": "audio",
}
PROFILE_FIELDS = {
    "hostname": ("nbns_name", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", "Host"),
    "username": ("kerberos_client", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", "Akun"),
    "mac": ("src_mac", r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", "MAC"),
}


def _extend_unique(items, additions):
    seen = set(items)
    for val in additions:
        if val not in seen:
            items.append(val)
            seen.add(val)


def _fmt_seconds(delta):
    rounded = round(float(delta), 6)
    if abs(rounded - round(rounded)) < 1e-6:
        return str(int(round(rounded)))
    return f"{rounded:.6f}".rstrip("0").rstrip(".")


def attach_profile(data, finding):
    """Tampilkan identitas hanya pada permintaan eksplisit dengan bukti paket sumber."""
    hosts = [h for h in data.hosts if h.get("ip") == finding["src"]]
    if len(hosts) != 1 or not isinstance(hosts[0].get("profile_frames"), dict):
        return
    host = hosts[0]
    for key, (column, pattern, label) in PROFILE_FIELDS.items():
        n = host["profile_frames"].get(key)
        value = host.get(key)
        if type(n) is not int or n < 1 or not isinstance(value, str) or not re.fullmatch(pattern, value):
            continue
        packets = list(data.packets(numbers=[n]))
        if len(packets) != 1:
            continue
        packet = packets[0]
        if packet["src_ip"] != finding["src"] or packet.get(column) != value:
            continue
        if abs(epoch(packet["ts_utc"]) - epoch(finding["start_utc"])) > WINDOW:
            continue
        finding.setdefault("host_evidence", {})[key] = {"value": value, "frame_number": n}
        _extend_unique(finding["citations"], [value, f"frame {n}"])
        finding["claim"] += f" {label} {value} (frame {n})."


def attach_targets(data, finding):
    """Indikator terstruktur dari indeks, tanpa mengirim isi paket ke model."""
    conn = data.connection(finding["zeek_uid"])
    (src, port), (peer, _) = flow(conn)
    start, end = span(conn)
    facts = {}
    for p in data.packets(ip=src, port=port):
        labels = p.get("target_classes")
        if not labels or not isinstance(labels, str) or len(labels) > 256 or p["src_ip"] != peer:
            continue
        if not (start <= epoch(p["ts_utc"]) <= end and data.belongs(p, conn)):
            continue
        items = set(labels.split(","))
        if not items <= TARGET_CLASSES.keys():
            continue
        for name in sorted(items):
            facts.setdefault(name, p["frame_number"])
    if facts:
        finding["target_evidence"] = facts
        listing = ", ".join(f"{TARGET_CLASSES[k]} (frame {v})" for k, v in facts.items())
        finding["claim"] += (
            f" Indikator permintaan data meliputi {listing}. Keberhasilan transfer belum terbukti."
        )
        _extend_unique(finding["citations"], [f"frame {n}" for n in sorted(set(facts.values()))])


def _resolutions(data, f):
    """Pakai jawaban A/AAAA untuk pertanyaan yang sama, bukan semua nama pada UID."""
    if not data or not f.get("domain"):
        return
    for row in data.by_uid[f["zeek_uid"]]["dns"]:
        if not isinstance(row.get("query"), str) or row.get("id.orig_h") != f["src"]:
            continue
        if domain_key(row["query"]) != f["domain"]:
            continue
        if "ts" not in row or abs(epoch(row["ts"]) - epoch(f["start_utc"])) > 1e-6:
            continue
        answers = row.get("answers")
        if not isinstance(answers, list):
            continue
        for value in answers:
            try:
                if isinstance(value, str):
                    yield str(ip_address(value))
            except ValueError:
                continue


def chronological(findings, data=None):
    """Satu tautan terkuat per temuan. Kesamaan host saja hanya menyatakan urutan."""
    latest = {}
    seen = set()
    result = []
    for f in sorted(
        (v for v in findings if v["verified"]), key=lambda v: (epoch(v["start_utc"]), v["alert_id"])
    ):
        if f["alert_id"] in seen:
            continue
        seen.add(f["alert_id"])
        source = f["src"]
        instant = epoch(f["start_utc"])
        keys = [
            ("connection", f["zeek_uid"], "Koneksi Zeek sama"),
            ("sha256", f.get("sha256"), "Hash berkas sama"),
            (
                "dns_resolution",
                (f.get("domain"), f["dst"]) if f.get("domain") else None,
                "Nama dan IP tujuan sesuai jawaban DNS",
            ),
            ("domain", f.get("domain"), "Domain sama"),
            ("destination", f["dst"], "IP tujuan sama"),
            ("sequence", source, "Urutan waktu pada IP sumber yang sama"),
        ]
        for basis, value, description in keys:
            if not value:
                continue
            previous = latest.get((source, basis, value))
            if previous is None:
                continue
            delta = instant - epoch(previous["start_utc"])
            valid_delta = (0 <= delta <= WINDOW) if basis == "connection" else (0 < delta <= WINDOW)
            if not valid_delta:
                continue
            f["previous_alert_id"] = previous["alert_id"]
            f["relation"] = {"basis": basis, "elapsed_seconds": round(delta, 6)}
            f["claim"] += f" {description} dengan {previous['alert_id']} ({_fmt_seconds(delta)} detik sebelumnya)."
            _extend_unique(
                f["citations"],
                [previous["alert_id"], previous["zeek_uid"], f"frame {previous['frame_number']}"],
            )
            break
        for basis, value, _ in keys:
            if value and basis != "dns_resolution":
                latest[(source, basis, value)] = f
        for ip in _resolutions(data, f):
            latest[(source, "dns_resolution", (f["domain"], ip))] = f
        result.append(f)
    return result + [v for v in findings if not v["verified"]]
