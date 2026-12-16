"""Pencarian terstruktur yang tetap tersedia saat model lokal mati."""

import re
from ipaddress import ip_address

from .evidence import endpoint, epoch
from .verifier import rejected, representative, verify_candidate

KEYWORDS = {
    "executable_download": r"unduh|download|payload|executable",
    "c2_beacon": r"beacon|\bc2\b",
    "data_exfiltration": r"eksfil|exfil|kebocoran|data leak",
    "dns_tunneling": r"\bdns\b|tunnel",
    "tls_anomaly": r"\btls\b|sertifikat",
    "http_request": r"\bhttp\b",
}


def requested_frame(text):
    match = re.search(r"\b(?:frame(?:\.number)?|paket)[ #:=]+(\d+)", text, re.IGNORECASE)
    return int(match[1]) if match else None


def _scope(tools, alerts, text):
    kinds = {k for k, pattern in KEYWORDS.items() if re.search(pattern, text, re.IGNORECASE)}
    constraints = {}
    frame = requested_frame(text)
    if frame is not None:
        constraints["frame_number"] = frame
    digest = re.search(r"\b[0-9a-fA-F]{64}\b", text)
    if digest:
        constraints["sha256"] = digest[0].lower()
    uid = re.search(r"\b(?:zeek_)?uid[ :=]+([\w.-]+)", text, re.IGNORECASE)
    if uid:
        constraints["zeek_uid"] = uid[1].rstrip(".")
    tokens = [w.rstrip(".").casefold() for w in re.findall(r"[\w.:-]+", text)]
    ids = {w for w in tokens if re.fullmatch(r"a-\d+", w)}
    ids.update(a["alert_id"].casefold() for a in alerts if a["alert_id"].casefold() in tokens)
    names = {h["hostname"].casefold() for h in tools.data.hosts if h.get("hostname")}
    hosts = {h["ip"] for h in tools.data.hosts if h.get("hostname") and h["hostname"].casefold() in tokens}
    for word in tokens:
        if word in names:
            continue
        if word.count(".") == 3 or ":" in word:
            try:
                constraints["ip"] = str(ip_address(word))
                continue
            except ValueError:
                pass
        if re.fullmatch(r"[\w.-]+\.[a-zA-Z]{2,}", word) and word.lower() != "frame.number":
            constraints["domain"] = word
    understood = (
        not text
        or constraints
        or kinds
        or ids
        or hosts
        or re.search(r"\b(alert|linimasa|timeline|ringkas|triase|temuan)\b", text, re.IGNORECASE)
    )
    scoped = []
    for a in alerts:
        if (kinds and a["type"] not in kinds) or (ids and a["alert_id"].casefold() not in ids):
            continue
        ips = {endpoint(a[k])[0] for k in ("src", "dst")}
        if hosts and not hosts.intersection(ips) or "ip" in constraints and constraints["ip"] not in ips:
            continue
        if "frame_number" in constraints and constraints["frame_number"] not in a["frame_number"]:
            continue
        if "zeek_uid" in constraints and constraints["zeek_uid"] not in a["zeek_uid"]:
            continue
        scoped.append(a)
    return sorted(scoped, key=lambda a: (epoch(a["start_utc"]), a["alert_id"])), constraints, understood


def answer(tools, alerts, query, selected=None):
    """Kueri eksplisit membatasi baik hasil pencarian luring maupun usul dari model."""
    text = query or ""
    scoped, constraints, understood = _scope(tools, alerts, text)
    first = re.search(r"\b(pertama|awal|first|earliest)\b", text, re.IGNORECASE)
    if selected is not None:
        allowed = {a["alert_id"] for a in scoped}
        if first:
            earliest = next((a for a in scoped if representative(tools, a, constraints)["verified"]), None)
            allowed = {earliest["alert_id"]} if earliest else set()
        results = []
        for c in selected:
            item = verify_candidate(tools, c)
            if item["verified"] and (
                item["alert_id"] not in allowed
                or any(item.get(k) != v for k, v in constraints.items() if k != "ip")
            ):
                item = rejected("Sitasi tidak sesuai dengan pertanyaan.")
            results.append(item)
        return results
    if not understood:
        return []
    results = []
    for a in scoped:
        item = representative(tools, a, constraints)
        if not item["verified"]:
            item["alert_id"] = a["alert_id"]
        results.append(item)
        if first and item["verified"]:
            break
    return results
