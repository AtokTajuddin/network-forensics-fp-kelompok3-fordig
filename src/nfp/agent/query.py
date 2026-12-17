"""Parse pertanyaan yang didukung. Model dan pencarian luring memakai batas yang sama."""

import re

from .evidence import endpoint, epoch
from .verifier import rejected, representative, verify_candidate

KEYWORDS = {
    "executable_download": r"unduh|download|payload|executable|berkas eksekusi|malware|dropper|eksekusi",
    "c2_beacon": r"beacon|\bc2\b|berkala|periodik|berulang|rutin",
    "data_exfiltration": r"eksfil|exfil|kebocoran|data (?:leak|bocor|dicuri|keluar)|pencurian data|unggah|upload|\bpost\b",
    "dns_tunneling": r"\bdns\b|tunnel",
    "dns_query": r"\bdns\b|resolusi|pencarian domain",
    "tls_anomaly": r"\b(?:tls|https|ja4)\b|sertifikat",
    "tls_handshake": r"\b(?:tls|https)\b|sertifikat",
    "http_request": r"\bhttp\b|permintaan web",
    "external_tcp": r"\btcp\b",
}
FILE_EXTENSIONS = {
    "exe", "dll", "ps1", "bat", "sh", "msi", "zip", "rar", "iso", "cab",
    "jar", "lnk", "hta", "js", "jse", "pcap", "pcapng", "json", "log",
    "pdf", "html", "sqlite", "txt", "yaml", "yml",
}
FRAME = re.compile(
    r"\b(?:frame(?:\.number)?|paket|bingkai)[ #:=]+(?:(?:nomor|no\.?|ke)[ #:\-]*)?(\d+)\b", re.IGNORECASE
)
FRAME_RANGE = re.compile(
    r"\b(?:frame(?:\.number)?|paket|bingkai)[ #:=]+(?:(?:nomor|no\.?|ke)[ #:\-]*)?\d+\s*(?:dan|atau|,|-|sampai)\s*\d+",
    re.IGNORECASE,
)
PROFILE = re.compile(
    r"\b(?:identitas|profil|akun|pengguna|username|hostname|mac|nama (?:host|komputer|perangkat))\b",
    re.IGNORECASE,
)
FIRST = re.compile(r"\b(?:pertama|awal|terawal|first|earliest|mula-mula)\b", re.IGNORECASE)
TARGETS = re.compile(
    r"\b(?:diincar|diminta|ditargetkan|sasaran data|target data|dicoba dicuri)\b", re.IGNORECASE
)
LAST = re.compile(r"\b(?:terakhir|terbaru|latest|last|paling akhir|paling baru)\b", re.IGNORECASE)
TOKEN_RE = re.compile(r"\[[0-9a-fA-F:]+\](?::\d+)?|[\w.:-]+")


def requested_frame(text):
    match = FRAME.search(text)
    return int(match[1]) if match else None


def _scope(tools, alerts, text):
    text = text.replace("[.]", ".")
    tokens = [m[0].rstrip(".").casefold() for m in TOKEN_RE.finditer(text)]
    ids = {w for w in tokens if re.fullmatch(r"(?:a|alert|dns|tls|http|external)-\d+", w)}
    ids.update(a["alert_id"].casefold() for a in alerts if a["alert_id"].casefold() in tokens)
    constraints = {}
    frame = requested_frame(text)
    if frame is not None:
        if len(FRAME.findall(text)) > 1 or FRAME_RANGE.search(text):
            return [], {}, False
        constraints["frame_number"] = frame
    digest = re.search(r"\b[0-9a-fA-F]{64}\b", text)
    if digest:
        constraints["sha256"] = digest[0].lower()
    uid = re.search(r"\b(?:zeek_)?uid[ :=]+([\w.-]+)", text, re.IGNORECASE)
    if uid:
        constraints["zeek_uid"] = uid[1].rstrip(".")
    names = {h["hostname"].casefold() for h in tools.data.hosts if h.get("hostname")}
    hosts = {h["ip"] for h in tools.data.hosts if h.get("hostname") and h["hostname"].casefold() in tokens}
    ids.difference_update(names)
    target = {}
    for match in TOKEN_RE.finditer(text):
        word = match[0].rstrip(".").casefold()
        if word in names or word in ids or word == "frame.number":
            continue
        if word.count(".") == 3 or ":" in word:
            try:
                ip, _ = endpoint(word)
            except ValueError:
                if re.fullmatch(r"[\d.]+", word):
                    return [], {}, False
            else:
                before = text[: match.start()]
                direction = re.search(
                    r"\b(dari|sumber|asal|ke|menuju|tujuan)(?:\s+(?:ip|host|alamat)){0,2}[: ]+$",
                    before,
                    re.IGNORECASE,
                )
                if direction:
                    key = "src" if direction[1].lower() in {"dari", "sumber", "asal"} else "dst"
                    if key in target and target[key] != ip:
                        return [], {}, False
                    target[key] = ip
                elif constraints.get("ip", ip) != ip:
                    return [], {}, False
                else:
                    constraints["ip"] = ip
                continue
        if re.fullmatch(r"[\w.-]+\.[a-z]{2,}", word):
            ext = word.rsplit(".", 1)[-1]
            if ext in FILE_EXTENSIONS:
                continue
            if constraints.get("domain", word) != word:
                return [], {}, False
            constraints["domain"] = word
    if re.search(r"\bhost\s+[a-z0-9]+-[\w-]+", text, re.IGNORECASE) and not hosts:
        return [], {}, False
    # Domain seperti dns.example dan ID seperti TLS-4 bukan kata kunci kategori.
    words = re.sub(r"[\w-]+(?:\.[\w-]+)+|\b\w+-\d+\b", " ", text)
    kinds = {k for k, pattern in KEYWORDS.items() if re.search(pattern, words, re.IGNORECASE)}
    if TARGETS.search(text):
        kinds = {"external_tcp", "data_exfiltration", "c2_beacon"}
    if re.search(r"tunnel|terowongan", words, re.IGNORECASE):
        kinds.discard("dns_query")
        kinds.add("dns_tunneling")
    understood = bool(
        not text
        or constraints
        or target
        or kinds
        or ids
        or hosts
        or PROFILE.search(text)
        or re.search(
            r"\b(alert|linimasa|timeline|ringkas|ringkasan|serangan|semua|triase|temuan|kronologi|urutan|kejadian|aktivitas|koneksi|komunikasi)\b",
            text,
            re.IGNORECASE,
        )
    )
    scoped = []
    for a in alerts:
        if (kinds and a["type"] not in kinds) or (ids and a["alert_id"].casefold() not in ids):
            continue
        ips = {k: endpoint(a[k])[0] for k in ("src", "dst")}
        if any(ips[k] != ip for k, ip in target.items()):
            continue
        if (hosts and not hosts.intersection(ips.values())) or (
            "ip" in constraints and constraints["ip"] not in ips.values()
        ):
            continue
        if frame is not None and frame not in a["frame_number"]:
            continue
        if "zeek_uid" in constraints and constraints["zeek_uid"] not in a["zeek_uid"]:
            continue
        scoped.append(a)
    reverse = bool(LAST.search(text))
    if reverse and FIRST.search(text):
        return [], {}, False
    return (
        sorted(scoped, key=lambda a: (epoch(a["start_utc"]), a["alert_id"]), reverse=reverse),
        constraints,
        understood,
    )


def scope_for_request(tools, query, local):
    """Batasi konteks sebelum paginasi, termasuk ketika pengguna meminta kejadian terakhir."""
    if not query:
        return None
    scoped, constraints, understood = _scope(tools, tools.data.alerts.values(), query)
    if not understood:
        return []
    if FIRST.search(query) or LAST.search(query):
        for alert in scoped:
            if representative(tools, alert, constraints)["verified"]:
                return [alert]
        return scoped[:1]
    return scoped if local else None


def answer(tools, alerts, query, selected=None):
    """Cek lingkup pertanyaan sekali lagi sesudah model mengusulkan sitasi."""
    text = query or ""
    scoped, constraints, understood = _scope(tools, alerts, text)
    if not understood:
        return []
    single = FIRST.search(text) or LAST.search(text)
    if selected is not None:
        allowed = {a["alert_id"] for a in scoped}
        if single:
            first = next((a for a in scoped if representative(tools, a, constraints)["verified"]), None)
            allowed = {first["alert_id"]} if first else set()
        results = []
        for c in selected:
            item = verify_candidate(tools, c)
            if item["verified"] and (
                item["alert_id"] not in allowed
                or any(item.get(k) != v for k, v in constraints.items() if k != "ip")
            ):
                item = rejected(
                    f"Klaim pada {item['alert_id']} (UID {item['zeek_uid']}, frame {item['frame_number']}) "
                    f"ditolak: sitasi berada di luar cakupan pertanyaan yang diminta.",
                    alert_id=item["alert_id"],
                    zeek_uid=item["zeek_uid"],
                    frame_number=item["frame_number"],
                    mismatch={
                        "checks_failed": ["scope_mismatch"],
                        "candidate": {
                            "alert_id": item["alert_id"],
                            "zeek_uid": item["zeek_uid"],
                            "frame_number": item["frame_number"],
                        },
                        "expected": {"allowed_alerts": ", ".join(sorted(allowed)[:5]) or "tidak ada"},
                        "observed": {"alert_id": item["alert_id"]},
                    },
                )
            results.append(item)
        return results

    # Pra-filter kueri domain/SHA-256 pada mode off agar alert yang tidak terkait tidak membanjiri daftar ditolak.
    narrow_filter = bool(text) and ("domain" in constraints or "sha256" in constraints)
    verified_results = []
    rejected_results = []
    results = []
    for a in scoped:
        item = representative(tools, a, constraints)
        if not item["verified"]:
            item["alert_id"] = a["alert_id"]
            rejected_results.append(item)
        else:
            verified_results.append(item)
        results.append(item)
        if single and item["verified"]:
            break
    if narrow_filter and verified_results:
        return verified_results
    return results
