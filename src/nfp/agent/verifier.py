"""Klaim berbentuk referensi. Hanya renderer ini yang boleh membuat teks temuan."""

import re
import sqlite3
from ipaddress import ip_address

from .evidence import domain_key, domains, endpoint, epoch, flow, same_flow, span, uids, utc
from .tools import packet_filter

LABELS = {
    "executable_download": ("unduhan berkas eksekusi", "Command and Control"),
    "c2_beacon": ("beacon C2", "Command and Control"),
    "dns_tunneling": ("DNS tunneling", "Command and Control"),
    "http_c2": ("komunikasi C2 / staging HTTP", "Command and Control"),
    "data_exfiltration": ("eksfiltrasi data", "Exfiltration"),
    "tls_anomaly": ("anomali TLS", "Observasi TLS"),
    "http_request": ("permintaan HTTP", "Observasi HTTP"),
    "dns_query": ("permintaan DNS", "Observasi DNS"),
    "tls_handshake": ("negosiasi TLS", "Observasi TLS"),
    "external_tcp": ("koneksi TCP eksternal", "Observasi TCP"),
}
REQUIRED = {"alert_id", "zeek_uid", "frame_number"}
OPTIONAL = {"ip", "domain", "sha256"}
DATA_ERRORS = (KeyError, TypeError, ValueError, OSError, sqlite3.Error, AttributeError, OverflowError)


def _clean_scalar(value):
    if type(value) is int:
        return value
    if isinstance(value, str):
        cleaned = re.sub(r"[^A-Za-z0-9_.:/\[\]-]", "", value.strip())[:128]
        return cleaned if cleaned else None
    return None


def _clean_candidate(candidate):
    if not isinstance(candidate, dict):
        return {}
    out = {}
    for key in ("alert_id", "zeek_uid", "frame_number", "ip", "domain", "sha256"):
        if key in candidate:
            val = _clean_scalar(candidate[key])
            if val is not None:
                out[key] = val
    return out


def _fmt_ep(ip, port):
    host = str(ip)
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _fmt_conn(conn):
    (sh, sp), (dh, dp) = flow(conn)
    proto = str(conn.get("proto", "")).upper() or "?"
    t0 = utc(conn["ts"])
    t1 = utc(epoch(conn["ts"]) + float(conn.get("duration") or 0))
    window = t0 if t0 == t1 else f"{t0}..{t1}"
    return f"{proto} {_fmt_ep(sh, sp)} -> {_fmt_ep(dh, dp)}, {window}"


def _fmt_packet(packet):
    proto = str(packet.get("proto", "")).upper() or "?"
    return f"{proto} {_fmt_ep(packet['src_ip'], packet['src_port'])} -> {_fmt_ep(packet['dst_ip'], packet['dst_port'])}"


def _fmt_window(start_utc, end_utc):
    return start_utc if start_utc == end_utc else f"{start_utc}..{end_utc}"


def _candidate_label(alert_id, zeek_uid, frame_number):
    parts = []
    if zeek_uid:
        parts.append(f"UID {zeek_uid}")
    if type(frame_number) is int and frame_number >= 1:
        parts.append(f"frame {frame_number}")
    detail = f" ({', '.join(parts)})" if parts else ""
    prefix = f"Klaim pada {alert_id}" if alert_id else "Klaim"
    return f"{prefix}{detail}"


def rejected(reason, *, alert_id=None, zeek_uid=None, frame_number=None, mismatch=None):
    item = {
        "verified": False,
        "claim": "TIDAK TERVERIFIKASI",
        "reason": reason,
        "tactic": "",
        "attack": [],
        "citations": [],
    }
    if isinstance(alert_id, str) and re.fullmatch(r"[\w.:-]{1,100}", alert_id):
        item["alert_id"] = alert_id
    if isinstance(zeek_uid, str) and re.fullmatch(r"[\w.-]{1,100}", zeek_uid):
        item["zeek_uid"] = zeek_uid
    if type(frame_number) is int and frame_number >= 1:
        item["frame_number"] = frame_number
    if isinstance(mismatch, dict) and mismatch.get("checks_failed"):
        item["mismatch"] = mismatch
    return item


def _diagnose_match_alert(data, alert, conn, packet):
    """Periksa konsistensi penuh alert, conn.log, dan packets.sqlite beserta rincian konflik."""
    checks_failed = []
    details = []
    expected = {
        "alert_endpoints": f"{alert['src']} -> {alert['dst']}",
        "alert_window": _fmt_window(alert["start_utc"], alert["end_utc"]),
        "zeek_conn": _fmt_conn(conn),
    }
    pkt_flow = _fmt_packet(packet)
    pkt_ts = utc(packet["ts_utc"])
    observed = {
        "packet_flow": pkt_flow,
        "packet_ts": pkt_ts,
        "packet_proto": str(packet.get("proto", "")).lower(),
    }
    if packet.get("zeek_uid"):
        observed["packet_zeek_uid"] = _clean_scalar(packet["zeek_uid"]) or ""

    # 1. Kesesuaian endpoint alert vs koneksi Zeek
    ep_ok = True
    for field, (ip, port) in zip(("src", "dst"), flow(conn)):
        host, expected_port = endpoint(alert[field])
        if host != ip or expected_port not in (None, port):
            ep_ok = False
            break
    if not ep_ok:
        checks_failed.append("endpoint_mismatch")
        details.append(
            f"endpoint alert {expected['alert_endpoints']} tidak cocok dengan koneksi Zeek {expected['zeek_conn']}"
        )

    # 2. Timestamp paket dalam jendela waktu alert
    ts = epoch(packet["ts_utc"])
    if not (epoch(alert["start_utc"]) - 1e-6 <= ts <= epoch(alert["end_utc"]) + 1e-6):
        checks_failed.append("time_out_of_window")
        details.append(
            f"waktu frame {packet['frame_number']} ({pkt_ts}) berada di luar jendela alert {alert['alert_id']} ({expected['alert_window']})"
        )

    # 3. Paket di packets.sqlite benar-benar milik koneksi Zeek conn
    if not data.belongs(packet, conn):
        checks_failed.append("packet_not_in_conn")
        if not same_flow(packet, conn):
            uid_note = (
                f", zeek_uid={observed['packet_zeek_uid']}"
                if observed.get("packet_zeek_uid") and observed["packet_zeek_uid"] != conn["uid"]
                else ""
            )
            details.append(
                f"frame {packet['frame_number']} di packets.sqlite adalah aliran {pkt_flow} ({pkt_ts}{uid_note}), "
                f"bukan koneksi Zeek {conn['uid']} ({expected['zeek_conn']})"
            )
        else:
            start_s, end_s = span(conn)
            details.append(
                f"frame {packet['frame_number']} ({pkt_ts}) di luar rentang durasi koneksi Zeek {conn['uid']} "
                f"({utc(start_s)}..{utc(end_s)})"
            )

    return checks_failed, details, expected, observed


def _match_alert(data, alert, conn, packet):
    for field, (ip, port) in zip(("src", "dst"), flow(conn)):
        host, expected_port = endpoint(alert[field])
        if host != ip or expected_port not in (None, port):
            return False
    ts = epoch(packet["ts_utc"])
    return epoch(alert["start_utc"]) - 1e-6 <= ts <= epoch(alert["end_utc"]) + 1e-6 and data.belongs(
        packet, conn
    )


def _extra(data, uid, packet):
    """Indikator harus berasal dari UID ini, meskipun kasus memuat host lain."""
    logs = data.by_uid[uid]
    names = {
        name
        for kind in ("http", "dns", "ssl")
        for r in logs[kind]
        for name in domains(r)
        if re.fullmatch(r"[a-z0-9_.-]{1,253}", name)
    }
    if len(names) > 1:
        # HTTP keep-alive dan DNS dapat memiliki banyak transaksi pada satu UID.
        ts = epoch(packet["ts_utc"])
        names = {
            name
            for kind in ("http", "dns", "ssl")
            for row in logs[kind]
            if "ts" in row and abs(epoch(row["ts"]) - ts) <= 1e-6
            for name in domains(row)
            if name in names
        }
        if len(names) != 1:
            names.clear()
    files = [*logs["files"], *(r for r in data.objects if uid in uids(r))]
    hashes = {r["sha256"].lower() for r in files if re.fullmatch("[a-fA-F0-9]{64}", r.get("sha256") or "")}
    return names, hashes


def _render(data, alert, uid, frame, extras):
    src, dst = endpoint(alert["src"])[0], endpoint(alert["dst"])[0]
    label, tactic = LABELS.get(alert["type"], ("aktivitas yang ditandai detektor", "Observasi jaringan"))
    names = {
        h["hostname"]
        for h in data.hosts
        if h["ip"] == src
        and not h.get("profile_frames")
        and re.fullmatch(r"[\w.-]{1,253}", h.get("hostname") or "")
    }
    origin = f"{src} ({next(iter(names))})" if len(names) == 1 else src
    claim = f"{alert['start_utc']} | Indikasi {label} pada koneksi dari {origin} ke {dst}."
    citations = [alert["alert_id"], uid, f"frame {frame}", src, dst]
    for k, label in [("domain", "Domain"), ("sha256", "SHA-256")]:
        if k in extras:
            citations.append(extras[k])
            claim += f" {label} pada UID ini: {extras[k]}."
    attack = [t for t in alert["attack"] if re.fullmatch(r"T\d{4}(?:\.\d{3})?", t)]
    return {
        "verified": True,
        "claim": claim,
        "citations": citations,
        "attack": attack,
        "tactic": tactic,
        "alert_id": alert["alert_id"],
        "start_utc": alert["start_utc"],
        "src": src,
        "dst": dst,
        "zeek_uid": uid,
        "frame_number": frame,
        "filter": packet_filter([frame]),
        **extras,
    }


def verify_candidate(tools, candidate):
    """Tolak teks bebas, field ekstra, dan rujukan yang hanya cocok secara terpisah."""
    clean_cand = _clean_candidate(candidate)
    cand_aid = clean_cand.get("alert_id") if isinstance(clean_cand.get("alert_id"), str) else None
    cand_uid = clean_cand.get("zeek_uid") if isinstance(clean_cand.get("zeek_uid"), str) else None
    cand_frame = clean_cand.get("frame_number") if type(clean_cand.get("frame_number")) is int else None

    if (
        not isinstance(candidate, dict)
        or not REQUIRED <= candidate.keys()
        or candidate.keys() - REQUIRED - OPTIONAL
    ):
        return rejected(
            f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: format sitasi memuat field tidak diizinkan atau kurang field wajib.",
            alert_id=cand_aid,
            zeek_uid=cand_uid,
            frame_number=cand_frame,
            mismatch={
                "checks_failed": ["format_invalid"],
                "candidate": clean_cand,
                "expected": {"required_fields": ",".join(sorted(REQUIRED))},
                "observed": {},
            },
        )
    try:
        data = tools.data
        alert = data.alerts.get(candidate["alert_id"])
        uid, frame = candidate["zeek_uid"], candidate["frame_number"]
        if not alert:
            return rejected(
                f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: alert {cand_aid or '?'} tidak ditemukan di alerts.json.",
                alert_id=cand_aid,
                zeek_uid=cand_uid,
                frame_number=cand_frame,
                mismatch={
                    "checks_failed": ["uid_not_in_alert"],
                    "candidate": clean_cand,
                    "expected": {"alert_exists": "ya"},
                    "observed": {"alert_id": cand_aid or "-"},
                },
            )
        if uid not in alert["zeek_uid"]:
            allowed_uids = ", ".join(alert["zeek_uid"][:5]) or "-"
            return rejected(
                f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: UID {cand_uid or '?'} tidak terdaftar pada {alert['alert_id']} (UID terdaftar: {allowed_uids}).",
                alert_id=cand_aid,
                zeek_uid=cand_uid,
                frame_number=cand_frame,
                mismatch={
                    "checks_failed": ["uid_not_in_alert"],
                    "candidate": clean_cand,
                    "expected": {"alert_uids": allowed_uids},
                    "observed": {"zeek_uid": cand_uid or "-"},
                },
            )
        if type(frame) is not int or frame not in alert["frame_number"]:
            allowed_frames = ", ".join(str(n) for n in alert["frame_number"][:8]) or "-"
            return rejected(
                f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: nomor paket {cand_frame if cand_frame is not None else '?'} tidak terdaftar pada {alert['alert_id']} (frame terdaftar: {allowed_frames}).",
                alert_id=cand_aid,
                zeek_uid=cand_uid,
                frame_number=cand_frame,
                mismatch={
                    "checks_failed": ["frame_not_in_alert"],
                    "candidate": clean_cand,
                    "expected": {"alert_frames": allowed_frames},
                    "observed": {"frame_number": cand_frame if cand_frame is not None else -1},
                },
            )
        try:
            conn = data.connection(uid)
        except ValueError:
            return rejected(
                f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: UID {cand_uid} tidak ditemukan atau duplikat di zeek/conn.log.",
                alert_id=cand_aid,
                zeek_uid=cand_uid,
                frame_number=cand_frame,
                mismatch={
                    "checks_failed": ["conn_missing"],
                    "candidate": clean_cand,
                    "expected": {"zeek_uid": cand_uid or "-"},
                    "observed": {"conn_log_matches": 0},
                },
            )
        packets = list(data.packets(numbers=[frame]))
        if len(packets) != 1:
            return rejected(
                f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: frame {frame} tidak ditemukan di packets.sqlite.",
                alert_id=cand_aid,
                zeek_uid=cand_uid,
                frame_number=cand_frame,
                mismatch={
                    "checks_failed": ["packet_missing"],
                    "candidate": clean_cand,
                    "expected": {"frame_number": frame, "zeek_conn": _fmt_conn(conn)},
                    "observed": {"packets_found": len(packets)},
                },
            )
        checks_failed, details, expected, observed = _diagnose_match_alert(data, alert, conn, packets[0])
        if checks_failed:
            return rejected(
                f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: {'; '.join(details)}.",
                alert_id=cand_aid,
                zeek_uid=cand_uid,
                frame_number=cand_frame,
                mismatch={
                    "checks_failed": checks_failed,
                    "candidate": clean_cand,
                    "expected": expected,
                    "observed": observed,
                },
            )
        if "ip" in candidate:
            conn_ips = {e[0] for e in flow(conn)}
            if not isinstance(candidate["ip"], str) or str(ip_address(candidate["ip"])) not in conn_ips:
                cand_ip = _clean_scalar(candidate["ip"]) or "-"
                return rejected(
                    f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: IP kandidat {cand_ip} bukan bagian dari koneksi {uid} ({', '.join(sorted(conn_ips))}).",
                    alert_id=cand_aid,
                    zeek_uid=cand_uid,
                    frame_number=cand_frame,
                    mismatch={
                        "checks_failed": ["ip_mismatch"],
                        "candidate": clean_cand,
                        "expected": {"conn_ips": ", ".join(sorted(conn_ips))},
                        "observed": {"ip": cand_ip},
                    },
                )
        names, hashes = _extra(data, uid, packets[0])
        extras = {}
        for key, values, normalize, code in [
            ("domain", names, domain_key, "domain_mismatch"),
            ("sha256", hashes, str.lower, "sha256_mismatch"),
        ]:
            if key in candidate:
                value = normalize(candidate[key])
                if value not in values:
                    avail = ", ".join(sorted(values)[:4]) or "tidak ada"
                    safe_val = _clean_scalar(value) or "-"
                    return rejected(
                        f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: {key} '{safe_val}' tidak ditemukan pada UID {uid} (nilai di log: {avail}).",
                        alert_id=cand_aid,
                        zeek_uid=cand_uid,
                        frame_number=cand_frame,
                        mismatch={
                            "checks_failed": [code],
                            "candidate": clean_cand,
                            "expected": {f"uid_{key}s": avail},
                            "observed": {key: safe_val},
                        },
                    )
                extras[key] = value
            elif len(values) == 1:
                extras[key] = next(iter(values))
        return _render(data, alert, uid, frame, extras)
    except DATA_ERRORS:
        return rejected(
            f"{_candidate_label(cand_aid, cand_uid, cand_frame)} ditolak: bukti sumber tidak tersedia, ambigu, atau formatnya tidak valid.",
            alert_id=cand_aid,
            zeek_uid=cand_uid,
            frame_number=cand_frame,
            mismatch={
                "checks_failed": ["data_error"],
                "candidate": clean_cand,
                "expected": {},
                "observed": {},
            },
        )


def representative(tools, alert, constraints):
    """Cari satu paket pendukung per alert tanpa mengasumsikan urutan UID = urutan frame."""
    data = tools.data
    aid = alert["alert_id"]
    first_uid = (
        constraints["zeek_uid"]
        if "zeek_uid" in constraints
        else (alert["zeek_uid"][0] if alert["zeek_uid"] else None)
    )
    first_frame = (
        constraints["frame_number"]
        if "frame_number" in constraints
        else (alert["frame_number"][0] if alert["frame_number"] else None)
    )
    try:
        conns = {}
        for uid in alert["zeek_uid"]:
            if "zeek_uid" in constraints and uid != constraints["zeek_uid"]:
                continue
            try:
                conn = data.connection(uid)
            except ValueError:
                continue
            conns.setdefault(flow(conn), []).append(conn)
        numbers = alert["frame_number"]
        if "frame_number" in constraints:
            numbers = [constraints["frame_number"]] if constraints["frame_number"] in numbers else []
        for start in range(0, len(numbers), 500):
            for p in data.packets(numbers=numbers[start : start + 500]):
                pair = (
                    (str(ip_address(p["src_ip"])), p["src_port"]),
                    (str(ip_address(p["dst_ip"])), p["dst_port"]),
                )
                for key in (pair, pair[::-1]):
                    for conn in conns.get(key, []):
                        if _match_alert(data, alert, conn, p):
                            item = verify_candidate(
                                tools,
                                {
                                    "alert_id": aid,
                                    "zeek_uid": conn["uid"],
                                    "frame_number": p["frame_number"],
                                    **constraints,
                                },
                            )
                            if item["verified"]:
                                return item
    except DATA_ERRORS:
        return rejected(
            f"{_candidate_label(aid, first_uid, first_frame)} ditolak: artefak kasus tidak lengkap atau rusak.",
            alert_id=aid,
            zeek_uid=first_uid,
            frame_number=first_frame,
            mismatch={
                "checks_failed": ["data_error"],
                "candidate": _clean_candidate({"alert_id": aid, "zeek_uid": first_uid, "frame_number": first_frame}),
                "expected": {},
                "observed": {},
            },
        )

    # Tidak ada pasangan terverifikasi: jalankan diagnostik spesifik pada pasangan UID+frame representatif
    if first_uid and type(first_frame) is int and first_frame >= 1:
        diag = verify_candidate(
            tools,
            {"alert_id": aid, "zeek_uid": first_uid, "frame_number": first_frame, **constraints},
        )
        if not diag["verified"]:
            return diag

    return rejected(
        f"{_candidate_label(aid, first_uid, first_frame)} ditolak: tidak ditemukan pasangan UID dan nomor paket yang konsisten pada {aid}.",
        alert_id=aid,
        zeek_uid=first_uid,
        frame_number=first_frame,
        mismatch={
            "checks_failed": ["no_matching_pair"],
            "candidate": _clean_candidate({"alert_id": aid, "zeek_uid": first_uid, "frame_number": first_frame}),
            "expected": {
                "alert_uids": ", ".join(alert["zeek_uid"][:5]) or "-",
                "alert_frames": ", ".join(str(n) for n in alert["frame_number"][:8]) or "-",
            },
            "observed": {},
        },
    )
