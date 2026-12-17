"""Empat detektor deterministik Modul 4: C2 Beacon, DNS Tunneling, Eksfiltrasi, dan Eksekusi/TLS."""
from collections import Counter, defaultdict
import math
from pathlib import Path
import statistics

from nfp.detect.config import DetectConfig
from nfp.detect.io import format_utc, lookup_frame_numbers, read_zeek_jsonl


def shannon_entropy(text: str) -> float:
    """Hitung entropi Shannon (bit per karakter) untuk mendeteksi string acak/terenkode."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _etld_plus_one(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def _is_allowlisted_domain(domain: str, allowlist: list[str]) -> bool:
    d = domain.lower().strip(".")
    return any(d == a.lower() or d.endswith("." + a.lower()) for a in allowlist)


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
) -> dict:
    clean_ts = [float(t) for t in timestamps if isinstance(t, (int, float))]
    start_utc = format_utc(min(clean_ts)) if clean_ts else ""
    end_utc = format_utc(max(clean_ts)) if clean_ts else ""
    unique_uids = sorted(set(u for u in uids if u))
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
        "frame_number": lookup_frame_numbers(sqlite_path, unique_uids),
    }


def detect_c2_beacon(
    conn_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
) -> list[dict]:
    """Detektor 1: Beacon C2 berdasarkan keteraturan interval antarkoneksi (koefisien variasi)."""
    grouped: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    for rec in conn_records:
        src = rec.get("id.orig_h")
        dst = rec.get("id.resp_h")
        port = rec.get("id.resp_p")
        ts = rec.get("ts")
        if not (src and dst and port is not None and isinstance(ts, (int, float))):
            continue
        if dst in cfg.allowlist.ips:
            continue
        grouped[(src, dst, int(port))].append(rec)

    alerts = []
    for (src, dst, port), recs in sorted(grouped.items()):
        if len(recs) < cfg.c2_beacon.min_connections:
            continue
        recs.sort(key=lambda r: float(r["ts"]))
        intervals = [
            float(recs[i]["ts"]) - float(recs[i - 1]["ts"])
            for i in range(1, len(recs))
            if float(recs[i]["ts"]) > float(recs[i - 1]["ts"])
        ]
        if not intervals:
            continue
        mean_iv = statistics.mean(intervals)
        if mean_iv <= 0:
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

        alerts.append(
            _make_alert(
                alert_type="c2_beacon",
                severity="critical" if score >= 85 else "high",
                score=min(score, 100),
                attack=["T1071.001"],
                src=src,
                dst=f"{dst}:{port}",
                timestamps=[r["ts"] for r in recs],
                reasons=reasons,
                uids=[r.get("uid", "") for r in recs],
                sqlite_path=sqlite_path,
            )
        )
    return alerts


def detect_dns_tunneling(
    dns_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
) -> list[dict]:
    """Detektor 2: DNS Tunneling berdasarkan panjang kueri, entropi subdomain, dan jumlah subdomain unik."""
    by_parent: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for rec in dns_records:
        src = rec.get("id.orig_h")
        query = rec.get("query")
        if not (src and query):
            continue
        parent = _etld_plus_one(query)
        if _is_allowlisted_domain(parent, cfg.allowlist.domains):
            continue
        by_parent[(src, parent)].append(rec)

    alerts = []
    for (src, parent), recs in sorted(by_parent.items()):
        queries = [str(r["query"]) for r in recs]
        unique_subs = set(q.lower() for q in queries)
        avg_len = statistics.mean(len(q) for q in queries)
        labels = [q[: -(len(parent) + 1)] if q.lower().endswith("." + parent) else q for q in queries]
        avg_entropy = statistics.mean(shannon_entropy(lbl) for lbl in labels)
        txt_null = sum(1 for r in recs if str(r.get("qtype_name", "")).upper() in {"TXT", "NULL"})
        txt_ratio = txt_null / len(recs)

        hits = []
        if len(unique_subs) > cfg.dns_tunneling.min_unique_subdomains:
            hits.append(f"{len(unique_subs)} subdomain unik di bawah {parent} (ambang {cfg.dns_tunneling.min_unique_subdomains})")
        if avg_len > cfg.dns_tunneling.min_avg_query_len:
            hits.append(f"panjang kueri rata-rata {avg_len:.0f} karakter (ambang {cfg.dns_tunneling.min_avg_query_len})")
        if avg_entropy > cfg.dns_tunneling.min_entropy:
            hits.append(f"entropi subdomain {avg_entropy:.2f} bit/karakter (ambang {cfg.dns_tunneling.min_entropy})")
        if txt_ratio >= cfg.dns_tunneling.min_txt_null_ratio:
            hits.append(f"proporsi kueri TXT/NULL {txt_ratio:.0%}")

        if len(hits) < 2:
            continue

        dst_ip = str(recs[0].get("id.resp_h", ""))
        dst_port = recs[0].get("id.resp_p", 53)
        score = min(60 + 10 * len(hits), 95)
        alerts.append(
            _make_alert(
                alert_type="dns_tunneling",
                severity="high" if score >= 70 else "medium",
                score=score,
                attack=["T1071.004"],
                src=src,
                dst=f"{dst_ip}:{dst_port}" if dst_ip else parent,
                timestamps=[r["ts"] for r in recs if "ts" in r],
                reasons=hits,
                uids=[r.get("uid", "") for r in recs],
                sqlite_path=sqlite_path,
            )
        )
    return alerts


def detect_data_exfiltration(
    conn_records: list[dict],
    cfg: DetectConfig,
    sqlite_path: Path | None = None,
    http_records: list[dict] | None = None,
) -> list[dict]:
    """Detektor 3: Kebocoran/eksfiltrasi data berdasarkan rasio volume keluar/masuk dan unggahan HTTP POST."""
    grouped: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    for rec in conn_records:
        src = rec.get("id.orig_h")
        dst = rec.get("id.resp_h")
        port = rec.get("id.resp_p")
        if not (src and dst and port is not None):
            continue
        if dst in cfg.allowlist.ips:
            continue
        grouped[(src, dst, int(port))].append(rec)

    post_by_flow: dict[tuple[str, str, int], list[dict]] = defaultdict(list)
    for hrec in http_records or []:
        if str(hrec.get("method", "")).upper() != "POST":
            continue
        body_len = int(hrec.get("request_body_len", 0) or 0)
        if body_len < cfg.data_exfiltration.min_post_bytes:
            continue
        src = hrec.get("id.orig_h")
        dst = hrec.get("id.resp_h")
        port = hrec.get("id.resp_p")
        host = str(hrec.get("host", ""))
        if not (src and dst and port is not None):
            continue
        if dst in cfg.allowlist.ips or (host and _is_allowlisted_domain(host, cfg.allowlist.domains)):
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

        all_recs = recs + posts
        severity = "critical" if (volume_hit and out_bytes >= 10 * 1024 * 1024) or (volume_hit and posts) else "high"
        score = 88 if severity == "critical" else 76
        alerts.append(
            _make_alert(
                alert_type="data_exfiltration",
                severity=severity,
                score=score,
                attack=["T1041"],
                src=src,
                dst=f"{dst}:{port}",
                timestamps=[r["ts"] for r in all_recs if "ts" in r],
                reasons=reasons,
                uids=[r.get("uid", "") for r in all_recs],
                sqlite_path=sqlite_path,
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
) -> list[dict]:
    """Detektor 4: Unduhan berkas eksekusi berbahaya, anomali sertifikat/SNI TLS, dan JA4 watchlist."""
    alerts = []
    susp_exts = tuple(e.lower() for e in cfg.executable_download.suspicious_extensions)
    susp_mimes = {m.lower() for m in cfg.executable_download.suspicious_mimes}
    http_by_uid = {r.get("uid"): r for r in http_records if r.get("uid")}

    for frec in files_records:
        mime = str(frec.get("mime_type", "")).lower()
        filename = str(frec.get("filename", "")).lower()
        conn_uids = frec.get("conn_uids") or ([frec["uid"]] if frec.get("uid") else [])
        matched_http = next((http_by_uid[u] for u in conn_uids if u in http_by_uid), None)
        uri = str((matched_http or {}).get("uri", "")).lower()

        if mime in susp_mimes or filename.endswith(susp_exts) or uri.split("?", 1)[0].endswith(susp_exts):
            src = str((matched_http or frec).get("id.orig_h", frec.get("rx_hosts", [""])[0] if frec.get("rx_hosts") else ""))
            dst_ip = str((matched_http or frec).get("id.resp_h", frec.get("tx_hosts", [""])[0] if frec.get("tx_hosts") else ""))
            dst_port = (matched_http or frec).get("id.resp_p", 80)
            host_hdr = str((matched_http or {}).get("host", dst_ip))
            reasons = [f"unduhan eksekusi terdeteksi (MIME {mime or '-'}, berkas {filename or uri or '-'})"]
            if frec.get("sha256"):
                reasons.append(f"SHA-256 objek: {frec['sha256']}")
            alerts.append(
                _make_alert(
                    alert_type="executable_download",
                    severity="high",
                    score=80,
                    attack=["T1105"],
                    src=src,
                    dst=f"{dst_ip}:{dst_port}" if dst_ip else host_hdr,
                    timestamps=[t for t in [frec.get("ts"), (matched_http or {}).get("ts")] if t is not None],
                    reasons=reasons,
                    uids=conn_uids,
                    sqlite_path=sqlite_path,
                )
            )

    watchlist = ja4_watchlist or {}
    for srec in ssl_records:
        src = str(srec.get("id.orig_h", ""))
        dst = str(srec.get("id.resp_h", ""))
        port = srec.get("id.resp_p", 443)
        if not (src and dst) or dst in cfg.allowlist.ips:
            continue
        sni = str(srec.get("server_name", "") or "")
        if sni and _is_allowlisted_domain(sni, cfg.allowlist.domains):
            continue

        reasons = []
        val_status = str(srec.get("validation_status", "")).lower()
        if cfg.tls_anomaly.flag_self_signed and "self signed" in val_status:
            reasons.append("sertifikat self-signed")
        if cfg.tls_anomaly.flag_missing_sni and not sni:
            reasons.append("SNI kosong")
        if cfg.tls_anomaly.flag_sni_mismatch and any(k in val_status for k in ("mismatch", "hostname")):
            reasons.append(f"sertifikat tidak cocok dengan SNI ({sni or '-'})")

        ja4 = str(srec.get("ja4", "") or "")
        if ja4 and ja4 in watchlist:
            reasons.append(f"fingerprint JA4 cocok watchlist ({ja4}: {watchlist[ja4]})")

        if reasons:
            ja4_hit = ja4 and ja4 in watchlist
            alerts.append(
                _make_alert(
                    alert_type="tls_anomaly",
                    severity="high" if ja4_hit else "medium",
                    score=75 if ja4_hit else 45,
                    attack=["T1071.001"] if ja4_hit else [],
                    src=src,
                    dst=f"{dst}:{port}",
                    timestamps=[srec["ts"]] if "ts" in srec else [],
                    reasons=reasons,
                    uids=[srec.get("uid", "")],
                    sqlite_path=sqlite_path,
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
    zeek_dir = Path(case_dir) / "zeek"
    sqlite_path = Path(case_dir) / "packets.sqlite"

    conn_records = read_zeek_jsonl(zeek_dir / "conn.log")
    dns_records = read_zeek_jsonl(zeek_dir / "dns.log")
    http_records = read_zeek_jsonl(zeek_dir / "http.log")
    files_records = read_zeek_jsonl(zeek_dir / "files.log")
    ssl_records = read_zeek_jsonl(zeek_dir / "ssl.log")

    alerts = []
    alerts.extend(detect_c2_beacon(conn_records, cfg, sqlite_path))
    alerts.extend(detect_dns_tunneling(dns_records, cfg, sqlite_path))
    alerts.extend(detect_data_exfiltration(conn_records, cfg, sqlite_path, http_records=http_records))
    alerts.extend(detect_exec_and_tls(http_records, files_records, ssl_records, cfg, sqlite_path, ja4_watchlist=ja4_watchlist))

    alerts.sort(key=lambda a: (-a["score"], a["type"], a["src"], a["dst"]))
    for idx, alert in enumerate(alerts, start=1):
        alert["alert_id"] = f"A-{idx:04d}"
    return alerts

