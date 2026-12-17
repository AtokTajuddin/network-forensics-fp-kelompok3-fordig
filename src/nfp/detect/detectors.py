"""Empat detektor deterministik Modul 4: C2 Beacon, DNS Tunneling, Eksfiltrasi, dan Eksekusi/TLS."""
from collections import Counter, defaultdict
from contextlib import closing
import ipaddress
import math
from pathlib import Path
import re
import sqlite3
import statistics

from nfp.detect.config import DetectConfig
from nfp.detect.io import (
    format_utc,
    lookup_frame_numbers,
    open_packets_db,
    parse_ts,
    read_http_objects,
    read_zeek_jsonl,
)

NON_EXTERNAL_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

MULTI_PART_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "co.id",
    "ac.id",
    "or.id",
    "go.id",
    "sch.id",
    "web.id",
    "my.id",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.sg",
    "com.my",
    "com.br",
    "com.cn",
}

AD_SRV_PREFIX_RE = re.compile(r"^_[a-z0-9-]+\._(?:tcp|udp)\.", re.IGNORECASE)
HTTP_C2_URI_RE = re.compile(
    r"(?:^|/)(?:c2|c2sock|sock|gate|panel|beacon|cmd)(?:[/?&#._-]|$)",
    re.IGNORECASE,
)
HTTP_SCRIPTING_UA_TOKENS = (
    "windowspowershell",
    "powershell",
    "certutil",
    "bitsadmin",
    "mshta",
    "wscript",
    "cscript",
)
HTTP_RECON_QUERY_RE = re.compile(
    r"(?:[?&](?:status=(?:start|install)|av=))",
    re.IGNORECASE,
)
HTTP_MASQ_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".txt")
HTTP_MASQ_MIMES = {
    "text/html",
    "application/x-dosexec",
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-executable",
}
STANDARD_BROWSER_UA_TOKENS = (
    "mozilla/5.0",
    "chrome/",
    "firefox/",
    "safari/",
    "edg/",
    "microsoft bits/",
    "windows-update-agent",
)


def shannon_entropy(text: str) -> float:
    """Hitung entropi Shannon (bit per karakter) untuk mendeteksi string acak/terenkode."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _format_endpoint(ip: str | None, port: int | str | None = None) -> str:
    """Validasi IP dengan ipaddress dan format IPv4:port atau [IPv6]:port."""
    if not ip:
        return ""
    raw = str(ip).strip()
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:].split("]", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    norm = str(addr)
    if port is None or port == "":
        return norm
    try:
        p = int(port)
    except (TypeError, ValueError):
        return norm
    if not 0 <= p <= 65535:
        return norm
    return f"[{norm}]:{p}" if addr.version == 6 else f"{norm}:{p}"


def _is_external_ip(ip: str | None) -> bool:
    """True bila IP valid dan bukan RFC1918/ULA/loopback/link-local/multicast/broadcast.

    RFC 5737 TEST-NET (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) diperlakukan sebagai
    eksternal agar skenario pengujian tetap realistis.
    """
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return not any(addr.version == net.version and addr in net for net in NON_EXTERNAL_NETS)


def _etld_plus_one(domain: str) -> str:
    parts = [p for p in domain.lower().strip().rstrip(".").split(".") if p]
    if len(parts) < 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _is_allowlisted_domain(domain: str, allowlist: list[str]) -> bool:
    d = domain.lower().strip().rstrip(".")
    if not d:
        return False
    return any(
        d == a.lower().strip().rstrip(".") or d.endswith("." + a.lower().strip().rstrip("."))
        for a in allowlist
        if a
    )


def _is_allowlisted_ip_via_domains(ip: str, ip_domains: dict[str, set[str]] | None, allowlist: list[str]) -> bool:
    if not ip_domains or not allowlist:
        return False
    return any(_is_allowlisted_domain(dom, allowlist) for dom in ip_domains.get(ip, ()))


def _build_ip_domain_map(
    dns_records: list[dict] | None = None,
    ssl_records: list[dict] | None = None,
    http_records: list[dict] | None = None,
) -> dict[str, set[str]]:
    mapping: dict[str, set[str]] = defaultdict(set)
    for rec in dns_records or []:
        q = str(rec.get("query") or "").strip().rstrip(".").lower()
        answers = rec.get("answers")
        if q and isinstance(answers, list):
            for ans in answers:
                if isinstance(ans, str):
                    try:
                        ip = str(ipaddress.ip_address(ans.strip()))
                    except ValueError:
                        continue
                    mapping[ip].add(q)
    for rec in ssl_records or []:
        ip = _format_endpoint(rec.get("id.resp_h"))
        sni = str(rec.get("server_name") or "").strip().rstrip(".").lower()
        if ip and sni:
            mapping[ip].add(sni)
    for rec in http_records or []:
        ip = _format_endpoint(rec.get("id.resp_h"))
        host = str(rec.get("host") or "").strip().split(":", 1)[0].rstrip(".").lower()
        if ip and host:
            mapping[ip].add(host)
    return mapping


def _record_bounds(records: list[dict]) -> tuple[list[float], list[float]]:
    starts: list[float] = []
    ends: list[float] = []
    for r in records:
        ts = parse_ts(r.get("ts"))
        if ts is None:
            continue
        dur_raw = r.get("duration")
        try:
            dur = max(0.0, float(dur_raw)) if dur_raw is not None and not isinstance(dur_raw, bool) else 0.0
        except (TypeError, ValueError):
            dur = 0.0
        if not math.isfinite(dur):
            dur = 0.0
        starts.append(ts)
        ends.append(ts + dur)
    return starts, ends


def _cn_matches_sni(subject: str, sni: str) -> bool:
    """Periksa apakah CN pada subject sertifikat cocok dengan SNI (termasuk wildcard satu label)."""
    m = re.search(r"(?:^|,|/)\s*CN\s*=\s*([^,/]+)", subject, re.IGNORECASE)
    if not m:
        return True  # tidak ada CN untuk dibandingkan
    cn = m.group(1).strip().rstrip(".").lower()
    host = sni.strip().rstrip(".").lower()
    if not cn or not host:
        return True
    if cn == host:
        return True
    if cn.startswith("*.") and len(cn) > 2:
        suffix = cn[1:]  # ".example.com"
        if host.endswith(suffix) and "." not in host[: -len(suffix)]:
            return True
    return False


def _make_alert(
    alert_type: str,
    severity: str,
    score: int,
    attack: list[str],
    src: str,
    dst: str,
    timestamps: list[float | int | str],
    reasons: list[str],
    uids: list[str],
    sqlite_path: Path | None = None,
    *,
    end_timestamps: list[float | int | str] | None = None,
    conn_records: list[dict] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> dict:
    clean_starts = [t for raw in timestamps if (t := parse_ts(raw)) is not None]
    clean_ends = [t for raw in (end_timestamps if end_timestamps is not None else timestamps) if (t := parse_ts(raw)) is not None]
    start_utc = format_utc(min(clean_starts)) if clean_starts else ""
    if clean_ends:
        end_val = max(clean_ends)
        if clean_starts and end_val < min(clean_starts):
            end_val = max(clean_starts)
        end_utc = format_utc(end_val)
    else:
        end_utc = start_utc
    unique_uids = sorted({str(u) for u in uids if u})
    return {
        "alert_id": "",
        "type": alert_type,
        "severity": severity,
        "score": score,
        "attack": attack,
        "src": src,
        "dst": dst,
        "start_utc": start_utc,
        "end_utc": end_utc,
        "reasons": reasons,
        "zeek_uid": unique_uids,
        "frame_number": lookup_frame_numbers(
            sqlite_path, unique_uids, conn_records=conn_records, db_conn=db_conn
        ),
    }


def detect_c2_beacon(
    conn_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
    *,
    ip_domains: dict[str, set[str]] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> list[dict]:
    """Detektor 1: Beacon C2 berdasarkan keteraturan interval antarkoneksi (koefisien variasi)."""
    excluded_ports = set(cfg.c2_beacon.excluded_ports)
    grouped: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    for rec in conn_records:
        src = _format_endpoint(rec.get("id.orig_h"))
        dst = _format_endpoint(rec.get("id.resp_h"))
        port = rec.get("id.resp_p")
        ts = parse_ts(rec.get("ts"))
        if not (src and dst and port is not None and ts is not None):
            continue
        p = int(port)
        if p in excluded_ports:
            continue
        if cfg.c2_beacon.exclude_private_dst and not _is_external_ip(dst):
            continue
        if dst in cfg.allowlist.ips or _is_allowlisted_ip_via_domains(dst, ip_domains, cfg.allowlist.domains):
            continue
        grouped[(src, dst, p)].append(rec)

    alerts = []
    for (src, dst, port), recs in sorted(grouped.items()):
        if len(recs) < cfg.c2_beacon.min_connections:
            continue
        recs.sort(key=lambda r: parse_ts(r["ts"]) or 0.0)
        ts_vals = [parse_ts(r["ts"]) for r in recs]
        ts_list = [t for t in ts_vals if t is not None]
        intervals = [
            ts_list[i] - ts_list[i - 1]
            for i in range(1, len(ts_list))
            if ts_list[i] > ts_list[i - 1]
        ]
        # Cegah burst dengan stempel waktu identik yang menghasilkan CV = 0.0
        if len(intervals) < cfg.c2_beacon.min_connections - 1:
            continue
        mean_iv = statistics.mean(intervals)
        span_sec = ts_list[-1] - ts_list[0]
        if mean_iv < cfg.c2_beacon.min_interval_sec or span_sec < cfg.c2_beacon.min_span_sec:
            continue
        cv = statistics.pstdev(intervals) / mean_iv if len(intervals) > 1 else 0.0
        if cv >= cfg.c2_beacon.max_cv:
            continue

        payloads = [
            float(r.get("orig_bytes", 0) or 0) + float(r.get("resp_bytes", 0) or 0)
            for r in recs
        ]
        mean_pl = statistics.mean(payloads) if payloads else 0.0
        pl_cv = (statistics.pstdev(payloads) / mean_pl) if mean_pl > 0 and len(payloads) > 1 else 1.0
        uniform_payload = pl_cv <= cfg.c2_beacon.max_payload_cv

        score = 80 + (12 if uniform_payload else 0)
        reasons = [
            f"{len(recs)} koneksi ke tujuan yang sama",
            f"interval rata-rata {mean_iv:.1f} detik, koefisien variasi {cv:.2f} (ambang {cfg.c2_beacon.max_cv:.2f})",
        ]
        if uniform_payload:
            reasons.append(f"ukuran payload seragam (CV {pl_cv:.2f})")

        starts, ends = _record_bounds(recs)
        alerts.append(
            _make_alert(
                alert_type="c2_beacon",
                severity="critical" if score >= 85 else "high",
                score=min(score, 100),
                attack=["T1071.001"],
                src=src,
                dst=_format_endpoint(dst, port),
                timestamps=starts,
                end_timestamps=ends,
                reasons=reasons,
                uids=[r.get("uid", "") for r in recs],
                sqlite_path=sqlite_path,
                conn_records=conn_records,
                db_conn=db_conn,
            )
        )
    return alerts


def detect_dns_tunneling(
    dns_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
    *,
    conn_records: list[dict] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> list[dict]:
    """Detektor 2: DNS Tunneling berdasarkan panjang kueri, entropi subdomain, dan jumlah subdomain unik."""
    by_group: dict[tuple[str, str, str, int], list[dict]] = defaultdict(list)
    for rec in dns_records:
        src = _format_endpoint(rec.get("id.orig_h"))
        dst_ip = _format_endpoint(rec.get("id.resp_h"))
        dst_port = int(rec.get("id.resp_p") or 53)
        raw_query = str(rec.get("query") or "").strip().rstrip(".")
        if not (src and dst_ip and raw_query):
            continue
        q_lower = raw_query.lower()
        qtype_name = str(rec.get("qtype_name") or "").upper()
        if (
            qtype_name == "SRV"
            or AD_SRV_PREFIX_RE.match(q_lower)
            or "._msdcs." in q_lower
        ):
            continue
        if q_lower.endswith((".in-addr.arpa", ".ip6.arpa", ".local")) or q_lower in ("in-addr.arpa", "ip6.arpa"):
            continue
        parent = _etld_plus_one(q_lower)
        if not parent:
            continue
        if _is_allowlisted_domain(q_lower, cfg.allowlist.domains) or _is_allowlisted_domain(
            parent, cfg.allowlist.domains
        ):
            continue
        if dst_ip in cfg.allowlist.ips:
            continue
        by_group[(src, parent, dst_ip, dst_port)].append(rec)

    alerts = []
    for (src, parent, dst_ip, dst_port), recs in sorted(by_group.items()):
        if len(recs) < cfg.dns_tunneling.min_queries:
            continue
        queries = [str(r["query"]).strip().rstrip(".") for r in recs]
        unique_subs = {q.lower() for q in queries}
        avg_len = statistics.mean(len(q) for q in queries)
        labels = [q[: -(len(parent) + 1)] if q.lower().endswith("." + parent) else q for q in queries]
        avg_entropy = statistics.mean(shannon_entropy(lbl) for lbl in labels)
        txt_null = sum(1 for r in recs if str(r.get("qtype_name", "")).upper() in {"TXT", "NULL"})
        txt_ratio = txt_null / len(recs)

        hits = []
        if len(unique_subs) > cfg.dns_tunneling.min_unique_subdomains:
            hits.append(
                f"{len(unique_subs)} subdomain unik di bawah {parent} (ambang {cfg.dns_tunneling.min_unique_subdomains})"
            )
        if avg_len > cfg.dns_tunneling.min_avg_query_len:
            hits.append(
                f"panjang kueri rata-rata {avg_len:.0f} karakter (ambang {cfg.dns_tunneling.min_avg_query_len})"
            )
        if avg_entropy > cfg.dns_tunneling.min_entropy:
            hits.append(f"entropi subdomain {avg_entropy:.2f} bit/karakter (ambang {cfg.dns_tunneling.min_entropy})")
        if txt_ratio >= cfg.dns_tunneling.min_txt_null_ratio:
            hits.append(f"proporsi kueri TXT/NULL {txt_ratio:.0%}")

        if len(hits) < 2:
            continue

        starts, ends = _record_bounds(recs)
        score = min(60 + 10 * len(hits), 95)
        alerts.append(
            _make_alert(
                alert_type="dns_tunneling",
                severity="high" if score >= 70 else "medium",
                score=score,
                attack=["T1071.004"],
                src=src,
                dst=_format_endpoint(dst_ip, dst_port),
                timestamps=starts,
                end_timestamps=ends,
                reasons=hits,
                uids=[r.get("uid", "") for r in recs],
                sqlite_path=sqlite_path,
                conn_records=conn_records,
                db_conn=db_conn,
            )
        )
    return alerts


def detect_data_exfiltration(
    conn_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
    http_records: list[dict] | None = None,
    *,
    ip_domains: dict[str, set[str]] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> list[dict]:
    """Detektor 3: Kebocoran/eksfiltrasi data berdasarkan rasio volume keluar/masuk dan unggahan HTTP POST."""
    grouped: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    dst_sources: dict[str, set[str]] = defaultdict(set)
    for rec in conn_records:
        src = _format_endpoint(rec.get("id.orig_h"))
        dst = _format_endpoint(rec.get("id.resp_h"))
        port = rec.get("id.resp_p")
        if not (src and dst and port is not None):
            continue
        dst_sources[dst].add(src)
        if cfg.data_exfiltration.only_external and not _is_external_ip(dst):
            continue
        if dst in cfg.allowlist.ips or _is_allowlisted_ip_via_domains(dst, ip_domains, cfg.allowlist.domains):
            continue
        grouped[(src, dst, int(port))].append(rec)

    post_by_flow: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    for hrec in http_records or []:
        if str(hrec.get("method", "")).upper() != "POST":
            continue
        body_len = int(hrec.get("request_body_len", 0) or 0)
        if body_len < cfg.data_exfiltration.min_post_bytes:
            continue
        src = _format_endpoint(hrec.get("id.orig_h"))
        dst = _format_endpoint(hrec.get("id.resp_h"))
        port = hrec.get("id.resp_p")
        host = str(hrec.get("host", "")).split(":", 1)[0]
        if not (src and dst and port is not None):
            continue
        dst_sources[dst].add(src)
        if cfg.data_exfiltration.only_external and not _is_external_ip(dst):
            continue
        if (
            dst in cfg.allowlist.ips
            or (host and _is_allowlisted_domain(host, cfg.allowlist.domains))
            or _is_allowlisted_ip_via_domains(dst, ip_domains, cfg.allowlist.domains)
        ):
            continue
        post_by_flow[(src, dst, int(port))].append(hrec)

    alerts = []
    for key in sorted(set(grouped) | set(post_by_flow)):
        src, dst, port = key
        recs = grouped.get(key, [])
        posts = post_by_flow.get(key, [])

        out_bytes = sum(int(r.get("orig_bytes", 0) or 0) for r in recs)
        in_bytes = sum(int(r.get("resp_bytes", 0) or 0) for r in recs)
        ratio = out_bytes / max(in_bytes, 1)
        volume_hit = out_bytes > cfg.data_exfiltration.min_out_bytes and ratio > cfg.data_exfiltration.min_out_in_ratio

        if not volume_hit and not posts:
            continue

        reasons = []
        if volume_hit:
            mb_out = out_bytes / (1024 * 1024)
            reasons.append(
                f"{mb_out:.1f} MB keluar, rasio keluar/masuk {ratio:.1f} (ambang {cfg.data_exfiltration.min_out_in_ratio:.0f})"
            )
        if posts:
            total_post = sum(int(p.get("request_body_len", 0) or 0) for p in posts)
            reasons.append(
                f"{len(posts)} unggahan HTTP POST besar (total {total_post / 1024:.0f} KB, ambang {cfg.data_exfiltration.min_post_bytes / 1024:.0f} KB)"
            )

        rare_dst = len(dst_sources.get(dst, {src})) == 1
        if rare_dst:
            reasons.append("tujuan jarang (hanya dihubungi 1 host internal)")

        # Untuk hit HTTP-POST saja, jangan tarik UID GET yang tidak terkait dari conn.log.
        if volume_hit:
            all_recs = recs + posts
        else:
            post_uids = {p.get("uid") for p in posts if p.get("uid")}
            matching_conns = [r for r in recs if r.get("uid") in post_uids]
            all_recs = posts + matching_conns

        starts, ends = _record_bounds(all_recs)
        severity = "critical" if (volume_hit and out_bytes >= 10 * 1024 * 1024) or (volume_hit and posts) else "high"
        base_score = 88 if severity == "critical" else 76
        score = min(base_score + (5 if rare_dst else 0), 100)
        alerts.append(
            _make_alert(
                alert_type="data_exfiltration",
                severity=severity,
                score=score,
                attack=["T1041"],
                src=src,
                dst=_format_endpoint(dst, port),
                timestamps=starts,
                end_timestamps=ends,
                reasons=reasons,
                uids=[r.get("uid", "") for r in all_recs],
                sqlite_path=sqlite_path,
                conn_records=conn_records,
                db_conn=db_conn,
            )
        )
    return alerts


def detect_exec_and_tls(
    http_records: list[dict],
    files_records: list[dict],
    ssl_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
    ja4_watchlist: dict[str, str] | None = None,
    *,
    conn_records: list[dict] | None = None,
    http_objects: list[dict] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> list[dict]:
    """Detektor 4: Unduhan berkas eksekusi berbahaya, anomali sertifikat/SNI TLS, dan JA4 watchlist."""
    alerts = []
    susp_exts = tuple(e.lower() for e in cfg.executable_download.suspicious_extensions)
    susp_mimes = {m.lower() for m in cfg.executable_download.suspicious_mimes}

    conn_by_uid = {str(r["uid"]): r for r in (conn_records or []) if r.get("uid")}
    http_by_fuid: dict[str, dict] = {}
    http_by_uid: dict[str, list[dict]] = defaultdict(list)
    for hrec in http_records:
        uid = hrec.get("uid")
        if uid:
            http_by_uid[str(uid)].append(hrec)
        for fuid in _as_str_list(hrec.get("resp_fuids")):
            http_by_fuid[fuid] = hrec

    def pick_http(frec: dict, conn_uids: list[str]) -> dict | None:
        fuid = frec.get("fuid")
        if fuid and str(fuid) in http_by_fuid:
            return http_by_fuid[str(fuid)]
        fname = str(frec.get("filename") or "").lower()
        fts = parse_ts(frec.get("ts"))
        candidates: list[dict] = []
        for u in conn_uids:
            candidates.extend(http_by_uid.get(u, []))
        if not candidates:
            return None
        if len(candidates) == 1:
            return candidates[0]
        if fname:
            for c in candidates:
                if Path(str(c.get("uri") or "").split("?", 1)[0]).name.lower() == fname:
                    return c
        if fts is not None:
            return min(candidates, key=lambda c: abs((parse_ts(c.get("ts")) or 0.0) - fts))
        return candidates[0]

    # Gabungkan files.log dan http_objects/index.json (deduplikasi berdasarkan (uid, sha256))
    combined_files: list[tuple[dict, bool]] = [(f, False) for f in files_records]
    seen_file_keys: set[tuple[str, str]] = set()
    for frec in files_records:
        sha = str(frec.get("sha256") or "").lower()
        cuids = _as_str_list(frec.get("conn_uids")) or _as_str_list(frec.get("uid"))
        if sha:
            for u in cuids or [""]:
                seen_file_keys.add((u, sha))

    for obj in http_objects or []:
        uid = str(obj.get("zeek_uid") or obj.get("uid") or "")
        sha = str(obj.get("sha256") or "").lower()
        if sha and ((uid, sha) in seen_file_keys or ("", sha) in seen_file_keys):
            continue
        if sha:
            seen_file_keys.add((uid, sha))
        synth = {
            "ts": obj.get("ts"),
            "conn_uids": [uid] if uid else [],
            "mime_type": obj.get("mime_type", ""),
            "filename": obj.get("filename", ""),
            "uri": obj.get("uri", ""),
            "sha256": sha,
            "decrypted_tls": bool(obj.get("decrypted_tls", False)),
        }
        combined_files.append((synth, True))

    for frec, from_obj in combined_files:
        mime = str(frec.get("mime_type") or "").lower()
        filename = str(frec.get("filename") or "").lower()
        conn_uids = _as_str_list(frec.get("conn_uids")) or _as_str_list(frec.get("uid"))
        matched_http = pick_http(frec, conn_uids)
        matched_conn = next((conn_by_uid[u] for u in conn_uids if u in conn_by_uid), None)
        uri = str((matched_http or {}).get("uri") or frec.get("uri") or "").lower()

        if not (mime in susp_mimes or filename.endswith(susp_exts) or uri.split("?", 1)[0].endswith(susp_exts)):
            continue

        rx_hosts = frec.get("rx_hosts") or []
        tx_hosts = frec.get("tx_hosts") or []
        raw_src = (
            (matched_http or {}).get("id.orig_h")
            or (matched_conn or {}).get("id.orig_h")
            or frec.get("id.orig_h")
            or (rx_hosts[0] if rx_hosts else "")
        )
        raw_dst = (
            (matched_http or {}).get("id.resp_h")
            or (matched_conn or {}).get("id.resp_h")
            or frec.get("id.resp_h")
            or (tx_hosts[0] if tx_hosts else "")
        )
        dst_port = (
            (matched_http or {}).get("id.resp_p")
            or (matched_conn or {}).get("id.resp_p")
            or frec.get("id.resp_p")
            or (443 if frec.get("decrypted_tls") else 80)
        )
        src = _format_endpoint(raw_src)
        dst = _format_endpoint(raw_dst)
        if not (src and dst):
            continue

        host_hdr = str((matched_http or {}).get("host") or "").split(":", 1)[0]
        if dst in cfg.allowlist.ips or (host_hdr and _is_allowlisted_domain(host_hdr, cfg.allowlist.domains)):
            continue

        reasons = [f"unduhan eksekusi terdeteksi (MIME {mime or '-'}, berkas {filename or uri or '-'})"]
        if from_obj and frec.get("decrypted_tls"):
            reasons.append("objek terekspor dari sesi HTTPS terdekripsi (TLS key log)")
        if frec.get("sha256"):
            reasons.append(f"SHA-256 objek: {frec['sha256']}")

        time_sources = [r for r in (frec, matched_http, matched_conn) if r]
        starts, ends = _record_bounds(time_sources)
        alerts.append(
            _make_alert(
                alert_type="executable_download",
                severity="high",
                score=80,
                attack=["T1105"],
                src=src,
                dst=_format_endpoint(dst, dst_port),
                timestamps=starts,
                end_timestamps=ends,
                reasons=reasons,
                uids=conn_uids,
                sqlite_path=sqlite_path,
                conn_records=conn_records,
                db_conn=db_conn,
            )
        )

    watchlist = ja4_watchlist or {}
    tls_groups: dict[tuple[str, str, int], dict] = {}
    for srec in ssl_records:
        src = _format_endpoint(srec.get("id.orig_h"))
        dst = _format_endpoint(srec.get("id.resp_h"))
        port = int(srec.get("id.resp_p") or 443)
        if not (src and dst) or dst in cfg.allowlist.ips:
            continue
        sni = str(srec.get("server_name") or "").strip()
        if sni and _is_allowlisted_domain(sni, cfg.allowlist.domains):
            continue

        reasons: list[str] = []
        val_status = str(srec.get("validation_status") or "").lower()
        if cfg.tls_anomaly.flag_self_signed:
            if "self signed" in val_status or "self-signed" in val_status:
                reasons.append("sertifikat self-signed")
            if "expired" in val_status:
                reasons.append("sertifikat kedaluwarsa (expired)")

        # Abaikan handshake yang gagal terbentuk (established=False) untuk missing_sni
        established = srec.get("established")
        if cfg.tls_anomaly.flag_missing_sni and not sni and established is not False:
            reasons.append("SNI kosong")

        if cfg.tls_anomaly.flag_sni_mismatch:
            subject = str(srec.get("subject") or "")
            val_mismatch = any(k in val_status for k in ("mismatch", "hostname"))
            cn_mismatch = bool(sni and subject and not _cn_matches_sni(subject, sni))
            if val_mismatch or cn_mismatch:
                reasons.append(f"sertifikat tidak cocok dengan SNI ({sni or '-'})")

        ja4 = str(srec.get("ja4") or "")
        ja4_hit = bool(ja4 and ja4 in watchlist)
        if ja4_hit:
            reasons.append(f"fingerprint JA4 cocok watchlist ({ja4}: {watchlist[ja4]})")

        if not reasons:
            continue

        gkey = (src, dst, port)
        grp = tls_groups.setdefault(
            gkey,
            {"reasons": [], "reason_set": set(), "uids": [], "recs": [], "ja4_hit": False},
        )
        for r in reasons:
            if r not in grp["reason_set"]:
                grp["reason_set"].add(r)
                grp["reasons"].append(r)
        uid = srec.get("uid")
        if uid:
            grp["uids"].append(str(uid))
            if str(uid) in conn_by_uid:
                grp["recs"].append(conn_by_uid[str(uid)])
        grp["recs"].append(srec)
        if ja4_hit:
            grp["ja4_hit"] = True

    for (src, dst, port), grp in sorted(tls_groups.items()):
        starts, ends = _record_bounds(grp["recs"])
        ja4_hit = grp["ja4_hit"]
        alerts.append(
            _make_alert(
                alert_type="tls_anomaly",
                severity="high" if ja4_hit else "medium",
                score=75 if ja4_hit else 45,
                attack=["T1071.001"] if ja4_hit else [],
                src=src,
                dst=_format_endpoint(dst, port),
                timestamps=starts,
                end_timestamps=ends,
                reasons=grp["reasons"],
                uids=grp["uids"],
                sqlite_path=sqlite_path,
                conn_records=conn_records,
                db_conn=db_conn,
            )
        )

    return alerts


def _strip_host_port(host_header: str) -> str:
    raw = str(host_header or "").strip()
    if not raw:
        return ""
    if raw.startswith("[") and "]" in raw:
        return raw[1:].split("]", 1)[0].strip().rstrip(".")
    if raw.count(":") == 1:
        return raw.split(":", 1)[0].strip().rstrip(".")
    return raw.rstrip(".")


def _safe_port(port_raw, default: int = 80) -> int:
    if port_raw is None or isinstance(port_raw, bool):
        return default
    try:
        p = int(port_raw)
    except (TypeError, ValueError):
        return default
    return p if 0 <= p <= 65535 else default


def _as_str_list(raw) -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if x is not None and not isinstance(x, bool) and str(x).strip()]
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    return []


def detect_http_c2(
    http_records: list[dict],
    files_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
    *,
    conn_records: list[dict] | None = None,
    http_objects: list[dict] | None = None,
    ip_domains: dict[str, set[str]] | None = None,
    db_conn: sqlite3.Connection | None = None,
) -> list[dict]:
    """Detektor 5: Komunikasi C2 / staging HTTP eksternal berkeyakinan tinggi.

    Mencakup tiga pola nyata tanpa mengubah skema rules/detectors.json:
    1. HTTP langsung ke IP eksternal (Direct-IP C2) dengan POST, URI C2, atau UA non-standar.
    2. User-Agent scripting/LOLBin (PowerShell/certutil/bitsadmin/mshta/wscript/cscript)
       atau parameter recon/staging AV pada HTTP eksternal.
    3. Unduhan berkamuflase ekstensi media/dokumen dengan User-Agent kosong atau MIME respons
       tidak cocok (mis. text/html atau biner eksekusi).
    """
    conn_by_uid = {str(r["uid"]): r for r in (conn_records or []) if r.get("uid")}
    mime_by_fuid: dict[str, set[str]] = defaultdict(set)
    mime_by_uid: dict[str, set[str]] = defaultdict(set)
    for frec in files_records or []:
        m = str(frec.get("mime_type") or "").split(";", 1)[0].strip().lower()
        if not m:
            continue
        fuid = frec.get("fuid")
        if fuid:
            mime_by_fuid[str(fuid)].add(m)
        cuids = _as_str_list(frec.get("conn_uids")) or _as_str_list(frec.get("uid"))
        for u in cuids:
            mime_by_uid[u].add(m)

    obj_mime_by_uid_uri: dict[tuple[str, str], set[str]] = defaultdict(set)
    obj_mime_by_uid: dict[str, set[str]] = defaultdict(set)
    for obj in http_objects or []:
        m = str(obj.get("mime_type") or "").split(";", 1)[0].strip().lower()
        uid = str(obj.get("zeek_uid") or obj.get("uid") or "")
        ouri = str(obj.get("uri") or "")
        if m and uid:
            obj_mime_by_uid[uid].add(m)
            if ouri:
                obj_mime_by_uid_uri[(uid, ouri)].add(m)

    grouped: dict[tuple[str, str, int], dict] = {}
    for hrec in http_records or []:
        src = _format_endpoint(hrec.get("id.orig_h"))
        dst = _format_endpoint(hrec.get("id.resp_h"))
        port = _safe_port(hrec.get("id.resp_p"), 80)
        if not (src and dst) or not _is_external_ip(dst):
            continue

        host_clean = _strip_host_port(str(hrec.get("host") or ""))
        if (
            dst in cfg.allowlist.ips
            or (host_clean and _is_allowlisted_domain(host_clean, cfg.allowlist.domains))
            or _is_allowlisted_ip_via_domains(dst, ip_domains, cfg.allowlist.domains)
        ):
            continue

        method = str(hrec.get("method") or "").upper()
        uri = str(hrec.get("uri") or "")
        uri_path = uri.split("?", 1)[0]
        ua = str(hrec.get("user_agent") or "").strip()
        ua_low = ua.lower()
        uid = str(hrec.get("uid") or "")

        resp_mimes: set[str] = set()
        raw_rm = hrec.get("resp_mime_types")
        if isinstance(raw_rm, list):
            for rm in raw_rm:
                m = str(rm or "").split(";", 1)[0].strip().lower()
                if m:
                    resp_mimes.add(m)
        elif isinstance(raw_rm, str) and raw_rm.strip():
            resp_mimes.add(raw_rm.split(";", 1)[0].strip().lower())
        for fuid in _as_str_list(hrec.get("resp_fuids")):
            if fuid in mime_by_fuid:
                resp_mimes.update(mime_by_fuid[fuid])
        if uid:
            if (uid, uri) in obj_mime_by_uid_uri:
                resp_mimes.update(obj_mime_by_uid_uri[(uid, uri)])
            elif not resp_mimes:
                resp_mimes.update(obj_mime_by_uid.get(uid, set()))
                resp_mimes.update(mime_by_uid.get(uid, set()))

        hit_reasons: list[str] = []
        hit_attacks: list[str] = []
        hit_score = 0

        # Pola 1: Direct-IP HTTP C2 (Host header adalah IP mentah cocok dst eksternal)
        host_is_dst_ip = False
        if host_clean:
            try:
                host_is_dst_ip = str(ipaddress.ip_address(host_clean)) == dst
            except ValueError:
                host_is_dst_ip = False

        if host_is_dst_ip:
            has_c2_uri = bool(HTTP_C2_URI_RE.search(uri_path))
            non_standard_ua = (not ua) or not any(tok in ua_low for tok in STANDARD_BROWSER_UA_TOKENS)
            if method == "POST" or has_c2_uri or non_standard_ua:
                hit_score = max(hit_score, 82)
                for tid in ("T1071.001",):
                    if tid not in hit_attacks:
                        hit_attacks.append(tid)
                hit_reasons.append(
                    f"HTTP {method or 'GET'} langsung ke IP eksternal {dst} "
                    f"(URI {uri or '/'}, User-Agent {ua or 'kosong'})"
                )

        # Pola 2: Scripting / LOLBin User-Agent atau parameter recon/staging AV
        matched_ua_tok = next((tok for tok in HTTP_SCRIPTING_UA_TOKENS if tok in ua_low), None)
        matched_recon = bool(HTTP_RECON_QUERY_RE.search(uri))
        if matched_ua_tok or matched_recon:
            hit_score = max(hit_score, 85)
            for tid in ("T1071.001", "T1059.001"):
                if tid not in hit_attacks:
                    hit_attacks.append(tid)
            target_label = f"{host_clean or dst}{uri}"
            if matched_ua_tok:
                hit_reasons.append(
                    f"User-Agent scripting/LOLBin ({ua}) pada HTTP eksternal ke {target_label}"
                )
            if matched_recon:
                hit_reasons.append(
                    f"parameter recon/staging AV terdeteksi pada URI HTTP eksternal ({target_label})"
                )

        # Pola 3: Unduhan berkamuflase ekstensi media/dokumen (UA kosong atau MIME tidak cocok)
        has_media_ext = uri_path.lower().endswith(HTTP_MASQ_EXTS)
        bad_mimes = sorted(m for m in resp_mimes if m in HTTP_MASQ_MIMES)
        if has_media_ext and (not ua or bad_mimes):
            hit_score = max(hit_score, 78)
            for tid in ("T1105", "T1036"):
                if tid not in hit_attacks:
                    hit_attacks.append(tid)
            details = []
            if not ua:
                details.append("User-Agent kosong")
            if bad_mimes:
                details.append(f"MIME respons {', '.join(bad_mimes)}")
            hit_reasons.append(
                f"unduhan berkamuflase ekstensi media/dokumen ke {host_clean or dst}{uri} ({'; '.join(details)})"
            )

        if not hit_reasons:
            continue

        gkey = (src, dst, port)
        grp = grouped.setdefault(
            gkey,
            {"score": 0, "reasons": [], "reason_set": set(), "attacks": [], "uids": [], "recs": []},
        )
        grp["score"] = max(grp["score"], hit_score)
        for r in hit_reasons:
            if r not in grp["reason_set"]:
                grp["reason_set"].add(r)
                grp["reasons"].append(r)
        for tid in hit_attacks:
            if tid not in grp["attacks"]:
                grp["attacks"].append(tid)
        if uid:
            grp["uids"].append(uid)
            if uid in conn_by_uid:
                grp["recs"].append(conn_by_uid[uid])
        grp["recs"].append(hrec)

    alerts = []
    for (src, dst, port), grp in sorted(grouped.items()):
        starts, ends = _record_bounds(grp["recs"])
        alerts.append(
            _make_alert(
                alert_type="http_c2",
                severity="high",
                score=grp["score"],
                attack=grp["attacks"],
                src=src,
                dst=_format_endpoint(dst, port),
                timestamps=starts,
                end_timestamps=ends,
                reasons=grp["reasons"],
                uids=grp["uids"],
                sqlite_path=sqlite_path,
                conn_records=conn_records,
                db_conn=db_conn,
            )
        )
    return alerts


def run_detectors(
    case_dir: Path,
    config: DetectConfig | None = None,
    ja4_watchlist: dict[str, str] | None = None,
) -> list[dict]:
    """Jalankan keempat detektor pada direktori kasus dan kembalikan daftar alert terurut."""
    cfg = config or DetectConfig()
    root = Path(case_dir)
    zeek_dir = root / "zeek"
    sqlite_path = root / "packets.sqlite"

    conn_records = read_zeek_jsonl(zeek_dir / "conn.log")
    dns_records = read_zeek_jsonl(zeek_dir / "dns.log")
    http_records = read_zeek_jsonl(zeek_dir / "http.log")
    files_records = read_zeek_jsonl(zeek_dir / "files.log")
    ssl_records = read_zeek_jsonl(zeek_dir / "ssl.log")
    http_objects = read_http_objects(root)
    ip_domains = _build_ip_domain_map(dns_records, ssl_records, http_records)

    db_conn = open_packets_db(sqlite_path)
    try:
        alerts = []
        alerts.extend(
            detect_c2_beacon(conn_records, cfg, sqlite_path, ip_domains=ip_domains, db_conn=db_conn)
        )
        alerts.extend(
            detect_dns_tunneling(dns_records, cfg, sqlite_path, conn_records=conn_records, db_conn=db_conn)
        )
        alerts.extend(
            detect_data_exfiltration(
                conn_records,
                cfg,
                sqlite_path,
                http_records=http_records,
                ip_domains=ip_domains,
                db_conn=db_conn,
            )
        )
        alerts.extend(
            detect_exec_and_tls(
                http_records,
                files_records,
                ssl_records,
                cfg,
                sqlite_path,
                ja4_watchlist=ja4_watchlist,
                conn_records=conn_records,
                http_objects=http_objects,
                db_conn=db_conn,
            )
        )
        alerts.extend(
            detect_http_c2(
                http_records,
                files_records,
                cfg,
                sqlite_path,
                conn_records=conn_records,
                http_objects=http_objects,
                ip_domains=ip_domains,
                db_conn=db_conn,
            )
        )
    finally:
        if db_conn is not None:
            db_conn.close()

    alerts.sort(key=lambda a: (-a["score"], a["start_utc"], a["type"], a["src"], a["dst"]))
    for idx, alert in enumerate(alerts, start=1):
        alert["alert_id"] = f"A-{idx:04d}"
    return alerts
