"""Susun hosts.json: profil host internal dari packets.sqlite (baris di memori) dan log Zeek.

Setiap identitas menyimpan frame sumbernya di profile_frames supaya Lapisan 5b bisa
memverifikasi ulang ke packets.sqlite:
    mac      -> frame dengan src_ip = host dan src_mac = nilai
    hostname -> frame NBNS dengan nbns_name = nilai (hanya bila sumbernya NBNS)
    username -> frame Kerberos AS-REQ dengan kerberos_client = nilai
"""
import ipaddress
from collections import Counter, defaultdict

DNS, DHCP_SERVER, KDC = 53, 67, 88


# Sama dengan Modul 5. Bukan ipaddress.is_private, karena itu juga memuat 203.0.113.0/24 dan sejenisnya.
LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                         "fc00::/7", "fe80::/10")]


def _addr(ip):
    try:
        return ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return None


def is_internal(ip):
    a = _addr(ip)
    return bool(a) and any(a.version == n.version and a in n for n in LAN)


def is_external(ip):
    """Alamat publik yang sungguhan bisa berada di balik router (bukan 0.0.0.0, broadcast, multicast)."""
    a = _addr(ip)
    return bool(a) and not is_internal(ip) and not (a.is_multicast or a.is_unspecified or a.is_loopback
                                                    or a.is_reserved or str(a) == "255.255.255.255")


def _ip_key(ip):
    a = ipaddress.ip_address(ip)
    return (a.version, int(a))


def build_hosts(rows, zeek_logs):
    """rows: keluaran packets.parse_rows; zeek_logs: {"http": [...], "dhcp": [...], "kerberos": [...]}."""
    sent = defaultdict(list)
    for r in rows:
        if r["src_ip"] and is_internal(r["src_ip"]):
            sent[r["src_ip"]].append(r)
    if not sent:
        return []

    # MAC router = MAC sumber paling umum dari paket yang datang dari IP eksternal.
    external_macs = Counter(r["src_mac"] for r in rows if is_external(r["src_ip"]) and r["src_mac"])
    router_mac = external_macs.most_common(1)[0][0] if external_macs else None

    dhcp_names = _dhcp_names(rows, zeek_logs.get("dhcp", []))
    agents = defaultdict(set)
    for h in zeek_logs.get("http", []):
        if h.get("user_agent") and h.get("id.orig_h"):
            agents[h["id.orig_h"]].add(h["user_agent"])
    krb_log = defaultdict(set)
    for k in zeek_logs.get("kerberos", []):
        client = (k.get("client") or "").split("/")[0].split("@")[0]
        if client and k.get("id.orig_h"):
            krb_log[k["id.orig_h"]].add(client)

    hosts = []
    for ip, pkts in sent.items():
        frames = {}
        macs = Counter(r["src_mac"] for r in pkts if r["src_mac"])
        mac = macs.most_common(1)[0][0] if macs else None
        if mac:
            frames["mac"] = next(r["frame_number"] for r in pkts if r["src_mac"] == mac)

        hostname = source = None
        nb = next((r for r in pkts if r["nbns_name"]), None)
        if nb:
            hostname, source, frames["hostname"] = nb["nbns_name"], "nbns", nb["frame_number"]
        elif dhcp_names.get(ip) or (mac and dhcp_names.get(mac)):
            hostname, source = dhcp_names.get(ip) or dhcp_names[mac], "dhcp"

        users = [r for r in pkts if r["kerberos_client"] and not r["kerberos_client"].endswith("$")]
        machine = next((r["kerberos_client"][:-1] for r in pkts if (r["kerberos_client"] or "").endswith("$")), None)
        if not hostname and machine:
            hostname, source = machine, "kerberos"
        username = None
        if users:
            username, frames["username"] = users[0]["kerberos_client"], users[0]["frame_number"]
        elif any(not u.endswith("$") for u in krb_log.get(ip, ())):
            username = min(u for u in krb_log[ip] if not u.endswith("$"))

        for r in pkts:
            if r["http_user_agent"]:
                agents[ip].add(r["http_user_agent"])
        host = {
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "hostname_source": source,
            "username": username,
            "role": _role(ip, pkts, mac, router_mac, hostname, agents.get(ip)),
            "user_agents": sorted(agents.get(ip, ())),
            "first_seen_utc": min(pkts, key=lambda r: r["ts_ns"])["ts_utc"],
            "last_seen_utc": max(pkts, key=lambda r: r["ts_ns"])["ts_utc"],
            "packets_sent": len(pkts),
            "profile_frames": frames,
        }
        hosts.append(host)
    return sorted(hosts, key=lambda h: _ip_key(h["ip"]))


def _dhcp_names(rows, dhcp_log):
    """Nama host dari DHCP, dipetakan per IP yang diberikan dan per MAC klien."""
    names = {}
    for d in dhcp_log:
        name = d.get("host_name")
        if not name:
            continue
        for key in (d.get("assigned_addr"), d.get("requested_addr"), d.get("client_addr"), d.get("mac")):
            if key and key != "0.0.0.0":
                names.setdefault(key.lower(), name)
    for r in rows:  # permintaan DHCP dikirim dari 0.0.0.0, jadi kaitkan lewat MAC
        if r["dhcp_hostname"] and r["src_port"] == 68 and r["src_mac"]:
            names.setdefault(r["src_mac"], r["dhcp_hostname"])
    return names


def _role(ip, pkts, mac, router_mac, hostname, agents):
    roles = []
    if router_mac and mac == router_mac:
        roles.append("gateway")
    served = {r["src_port"] for r in pkts if r["proto"] in ("udp", "tcp")}
    if DNS in served:
        roles.append("server DNS")
    if DHCP_SERVER in served:
        roles.append("server DHCP")
    if KDC in served:
        roles.append("domain controller (Kerberos)")
    if not roles:
        windows = any("windows" in a.lower() for a in agents or ()) or any(r["nbns_name"] for r in pkts)
        roles.append("klien Windows" if windows else "klien" if (hostname or agents) else "host internal")
    return ", ".join(roles)
