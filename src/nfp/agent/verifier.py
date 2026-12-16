"""Klaim berbentuk referensi. Hanya renderer ini yang boleh membuat teks temuan."""

import re
import sqlite3
from ipaddress import ip_address

from .evidence import domain_key, domains, endpoint, epoch, flow, uids
from .tools import packet_filter

LABELS = {
    "executable_download": ("unduhan berkas eksekusi", "Command and Control"),
    "c2_beacon": ("beacon C2", "Command and Control"),
    "dns_tunneling": ("DNS tunneling", "Command and Control"),
    "data_exfiltration": ("eksfiltrasi data", "Exfiltration"),
    "tls_anomaly": ("anomali TLS", "Observasi TLS"),
    "http_request": ("permintaan HTTP", "Observasi HTTP"),
}
REQUIRED = {"alert_id", "zeek_uid", "frame_number"}
OPTIONAL = {"ip", "domain", "sha256"}
DATA_ERRORS = (KeyError, TypeError, ValueError, OSError, sqlite3.Error, AttributeError, OverflowError)


def rejected(reason):
    return {
        "verified": False,
        "claim": "TIDAK TERVERIFIKASI",
        "reason": reason,
        "tactic": "",
        "attack": [],
        "citations": [],
    }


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
        if h["ip"] == src and re.fullmatch(r"[\w.-]{1,253}", h.get("hostname") or "")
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
    if (
        not isinstance(candidate, dict)
        or not REQUIRED <= candidate.keys()
        or candidate.keys() - REQUIRED - OPTIONAL
    ):
        return rejected("Format sitasi tidak sesuai.")
    try:
        data = tools.data
        alert = data.alerts.get(candidate["alert_id"])
        uid, frame = candidate["zeek_uid"], candidate["frame_number"]
        if not alert or uid not in alert["zeek_uid"]:
            return rejected("UID tidak terdaftar pada alert.")
        if type(frame) is not int or frame not in alert["frame_number"]:
            return rejected("Nomor paket tidak terdaftar pada alert.")
        conn = data.connection(uid)
        packets = list(data.packets(numbers=[frame]))
        if len(packets) != 1 or not _match_alert(data, alert, conn, packets[0]):
            return rejected("Alert, koneksi Zeek, dan paket tidak konsisten.")
        if "ip" in candidate and (
            not isinstance(candidate["ip"], str)
            or str(ip_address(candidate["ip"])) not in {e[0] for e in flow(conn)}
        ):
            return rejected("IP tidak sesuai dengan koneksi.")
        names, hashes = _extra(data, uid, packets[0])
        extras = {}
        for key, values, normalize in [("domain", names, domain_key), ("sha256", hashes, str.lower)]:
            if key in candidate:
                value = normalize(candidate[key])
                if value not in values:
                    return rejected(f"{key} tidak ditemukan pada UID ini.")
                extras[key] = value
            elif len(values) == 1:
                extras[key] = next(iter(values))
        return _render(data, alert, uid, frame, extras)
    except DATA_ERRORS:
        return rejected("Bukti tidak tersedia, ambigu, atau formatnya tidak valid.")


def representative(tools, alert, constraints):
    """Cari satu paket pendukung per alert tanpa mengasumsikan urutan UID = urutan frame."""
    data = tools.data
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
                                    "alert_id": alert["alert_id"],
                                    "zeek_uid": conn["uid"],
                                    "frame_number": p["frame_number"],
                                    **constraints,
                                },
                            )
                            if item["verified"]:
                                return item
    except DATA_ERRORS:
        return rejected("Artefak tidak lengkap atau rusak.")
    return rejected("Tidak ditemukan pasangan UID dan paket yang sesuai.")


def chronological(findings):
    """Urutkan dengan waktu sumber dan tautkan kejadian untuk host yang sama, tanpa menyimpulkan sebab."""
    seen = {}
    result = []
    for f in sorted(
        (f for f in findings if f["verified"]), key=lambda f: (epoch(f["start_utc"]), f["alert_id"])
    ):
        if f["alert_id"] in seen:
            continue
        previous = next(
            (
                p
                for p in reversed(result)
                if p["src"] == f["src"] and epoch(p["start_utc"]) < epoch(f["start_utc"])
            ),
            None,
        )
        if previous:
            f["previous_alert_id"] = previous["alert_id"]
            f["claim"] += f" Host sumber juga muncul lebih awal pada {previous['alert_id']}."
            f["citations"].extend(
                [previous["alert_id"], previous["zeek_uid"], f"frame {previous['frame_number']}"]
            )
        seen[f["alert_id"]] = f
        result.append(f)
    return result + [f for f in findings if not f["verified"]]
