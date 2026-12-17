"""Bangun packets.sqlite: indeks satu baris per frame dari satu lintasan tshark.

Kolom wajib kontrak: frame_number, ts_utc, src_ip, dst_ip, src_port, dst_port, proto.
Kolom tambahan dipakai Detect dan Lapisan 5b: zeek_uid, tcp_stream, src_mac, nbns_name,
kerberos_client, dan metadata aplikasi (DNS, HTTP, SNI). Frame non-IP (mis. ARP) tetap
tercatat dengan kolom IP kosong supaya nomor frame tetap lengkap.

proto memakai nama yang sama dengan Zeek (tcp/udp/icmp) agar paket dan conn.log bisa dicocokkan.
Untuk ICMP, src_port = type dan dst_port = code.
"""
import bisect
import os
import sqlite3
from contextlib import closing

from nfp.extract.common import ExtractError, epoch_ns, iter_rows, ns_utc, run, truthy, tshark_cmd, zeek_ns

FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.protocols", "_ws.col.Protocol",
    "eth.src", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream", "udp.srcport", "udp.dstport",
    "icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code",
    "nbns.name", "nbns.flags.opcode", "nbns.flags.response", "nbns.flags.rcode", "nbns.nb_flags.group",
    "kerberos.msg_type", "kerberos.CNameString",
    "dhcp.option.hostname",
    "dns.qry.name",
    "http.request.method", "http.host", "http.request.uri", "http.user_agent",
    "http2.headers.authority", "http2.headers.user_agent",
    "tls.handshake.extensions_server_name",
]

COLUMNS = [
    ("frame_number", "INTEGER PRIMARY KEY"),
    ("ts_utc", "TEXT NOT NULL"),
    ("ts_epoch", "REAL NOT NULL"),
    ("length", "INTEGER"),
    ("src_mac", "TEXT"),
    ("src_ip", "TEXT"),
    ("dst_ip", "TEXT"),
    ("src_port", "INTEGER"),
    ("dst_port", "INTEGER"),
    ("proto", "TEXT"),
    ("tcp_stream", "INTEGER"),
    ("zeek_uid", "TEXT"),
    ("protocols", "TEXT"),
    ("app_proto", "TEXT"),
    ("decrypted", "INTEGER NOT NULL DEFAULT 0"),
    ("nbns_name", "TEXT"),
    ("kerberos_client", "TEXT"),
    ("dhcp_hostname", "TEXT"),
    ("dns_query", "TEXT"),
    ("http_method", "TEXT"),
    ("http_host", "TEXT"),
    ("http_uri", "TEXT"),
    ("http_user_agent", "TEXT"),
    ("tls_sni", "TEXT"),
]
NETBIOS_HOST_SUFFIX = ("<00>", "<20>")  # workstation dan server; <1b>/<1c>/<1e> adalah nama domain/grup
APP_LAYERS = ("http", "http2", "data-text-lines", "media", "json", "xml", "png", "image-jfif", "image-gif")


def _pick(values, use_first):
    if not values:
        return None
    return values[0] if use_first else values[-1]


def parse_rows(output, used):
    """Keluaran tshark -> daftar dict siap ditulis (zeek_uid belum diisi)."""
    rows = []
    for f in iter_rows(output, used, FIELDS):
        if not f["frame.number"] or not f["frame.time_epoch"]:
            continue
        layers = f["frame.protocols"][0].split(":") if f["frame.protocols"] else []
        # Paket ICMP error membawa header IP/TCP paket asal di dalamnya. Zeek memakai header terluar
        # untuk ICMP, sedangkan untuk tunnel (GRE, VXLAN) memakai header terdalam.
        icmp_at = next((i for i, x in enumerate(layers) if x in ("icmp", "icmpv6")), None)
        ip_layers = [i for i, x in enumerate(layers) if x in ("ip", "ipv6")]
        outer = icmp_at is not None and ip_layers and icmp_at < ip_layers[-1]
        src = _pick(f["ip.src"], outer) or _pick(f["ipv6.src"], outer)
        dst = _pick(f["ip.dst"], outer) or _pick(f["ipv6.dst"], outer)
        proto = sport = dport = stream = None
        transport = [x for x in layers if x in ("tcp", "udp", "icmp", "icmpv6", "sctp")]
        kind = transport[0] if outer else (transport[-1] if transport else None)
        if src and kind == "tcp" and f["tcp.srcport"]:
            proto, sport, dport = "tcp", int(_pick(f["tcp.srcport"], False)), int(_pick(f["tcp.dstport"], False))
            stream = int(_pick(f["tcp.stream"], False)) if f["tcp.stream"] else None
        elif src and kind == "udp" and f["udp.srcport"]:
            proto, sport, dport = "udp", int(_pick(f["udp.srcport"], False)), int(_pick(f["udp.dstport"], False))
        elif src and kind in ("icmp", "icmpv6"):
            p = "icmp" if kind == "icmp" else "icmpv6"
            proto = "icmp"  # Zeek mencatat ICMPv4 dan ICMPv6 sebagai "icmp"
            t, c = f[f"{p}.type"], f[f"{p}.code"]
            sport, dport = (int(t[0]) if t else None), (int(c[0]) if c else None)
        elif src and kind == "sctp":
            proto = "sctp"
        decrypted = "tls" in layers and any(x in APP_LAYERS for x in layers[layers.index("tls") + 1:])
        ns = epoch_ns(f["frame.time_epoch"][0])
        rows.append({
            "frame_number": int(f["frame.number"][0]),
            "ts_ns": ns,
            "ts_utc": ns_utc(ns),
            "ts_epoch": ns / 1e9,
            "length": int(f["frame.len"][0]) if f["frame.len"] else None,
            "src_mac": f["eth.src"][0].lower() if f["eth.src"] else None,
            "src_ip": src,
            "dst_ip": dst,
            "src_port": sport,
            "dst_port": dport,
            "proto": proto,
            "tcp_stream": stream,
            "zeek_uid": None,
            "protocols": ":".join(layers) or None,
            "app_proto": f["_ws.col.Protocol"][0] if f["_ws.col.Protocol"] else None,
            "decrypted": int(decrypted),
            "nbns_name": _nbns_name(f),
            "kerberos_client": _kerberos_client(f),
            "dhcp_hostname": f["dhcp.option.hostname"][0] if f["dhcp.option.hostname"] else None,
            "dns_query": f["dns.qry.name"][0] if f["dns.qry.name"] else None,
            "http_method": _first(f["http.request.method"]),
            "http_host": _first(f["http.host"]) or _first(f["http2.headers.authority"]),
            "http_uri": _first(f["http.request.uri"]),
            "http_user_agent": _first(f["http.user_agent"]) or _first(f["http2.headers.user_agent"]),
            "tls_sni": _first(f["tls.handshake.extensions_server_name"]),
        })
    return rows


def _first(values):
    return values[0] if values else None


def _nbns_name(f):
    """Nama NetBIOS milik pengirim: registrasi/refresh, atau jawaban positif atas query."""
    if not f["nbns.name"] or not f["nbns.flags.opcode"]:
        return None
    opcode = int(f["nbns.flags.opcode"][0])
    response = truthy(f["nbns.flags.response"][0]) if f["nbns.flags.response"] else False
    rcode = int(f["nbns.flags.rcode"][0]) if f["nbns.flags.rcode"] else 0
    group = any(truthy(v) for v in f["nbns.nb_flags.group"])
    owner = (opcode in (5, 8, 9) and not response) or (opcode == 0 and response and rcode == 0)
    name = f["nbns.name"][0]
    if not owner or group or not name.endswith(NETBIOS_HOST_SUFFIX):
        return None
    return name[:-4].strip() or None


def _kerberos_client(f):
    """cname dari AS-REQ (msg_type 10): dikirim oleh klien itu sendiri, jadi milik src_ip."""
    if "10" not in f["kerberos.msg_type"] or not f["kerberos.CNameString"]:
        return None
    return f["kerberos.CNameString"][0]


def _conn_index(conns):
    """{(proto, ujung_a, ujung_b): ([start_ns], [uid])} terurut menurut waktu mulai."""
    index = {}
    for c in conns:
        try:
            proto = c["proto"]
            a = (c["id.orig_h"], c["id.orig_p"] if proto != "icmp" else None)
            b = (c["id.resp_h"], c["id.resp_p"] if proto != "icmp" else None)
            start = zeek_ns(c["ts"])
        except (KeyError, TypeError, ValueError, ArithmeticError):
            continue
        index.setdefault((proto, *sorted((a, b), key=str)), []).append((start, c["uid"]))
    return {k: ([s for s, _ in sorted(v)], [u for _, u in sorted(v)]) for k, v in index.items()}


def assign_uids(rows, conns):
    """Isi zeek_uid: koneksi Zeek dengan 5-tuple sama dan waktu mulai terakhir <= waktu paket.

    Toleransi 1 mikrodetik karena Zeek mencetak waktu dengan 6 digit. Untuk TCP, semua paket
    dalam satu tcp.stream mengikuti uid paket pertamanya (ACK penutup ada di luar duration Zeek).
    """
    index = _conn_index(conns)
    by_stream = {}
    for r in rows:
        if not r["src_ip"] or r["proto"] not in ("tcp", "udp", "icmp"):
            continue
        ports = (r["src_port"], r["dst_port"]) if r["proto"] != "icmp" else (None, None)
        key = (r["proto"], *sorted(((r["src_ip"], ports[0]), (r["dst_ip"], ports[1])), key=str))
        if r["proto"] == "tcp" and r["tcp_stream"] in by_stream:
            r["zeek_uid"] = by_stream[r["tcp_stream"]]
            continue
        starts, uids = index.get(key, ([], []))
        i = bisect.bisect_right(starts, r["ts_ns"] + 1000) - 1
        if i >= 0:
            r["zeek_uid"] = uids[i]
            if r["proto"] == "tcp" and r["tcp_stream"] is not None:
                by_stream[r["tcp_stream"]] = uids[i]
    return rows


def write_db(rows, path, meta):
    """Tulis ke berkas sementara lalu rename, jadi tidak ada indeks setengah jadi atau -journal tersisa."""
    tmp = path.with_name(path.name + ".tmp")
    for p in (tmp, tmp.with_name(tmp.name + "-journal")):
        if p.exists():
            p.unlink()
    names = [c for c, _ in COLUMNS]
    with closing(sqlite3.connect(tmp)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute(f"CREATE TABLE packets ({', '.join(f'{c} {t}' for c, t in COLUMNS)})")
        db.executemany(
            f"INSERT INTO packets ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})",
            ([r[c] for c in names] for r in rows),
        )
        for cols in (("src_ip", "src_port"), ("dst_ip", "dst_port"), ("tcp_stream",), ("zeek_uid",), ("ts_epoch",)):
            db.execute(f"CREATE INDEX idx_{'_'.join(cols)} ON packets ({', '.join(cols)})")
        db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        db.executemany("INSERT INTO meta VALUES (?, ?)", sorted((k, str(v)) for k, v in meta.items()))
        db.commit()
    os.replace(tmp, path)


def build_index(pcap, path, conns, tshark, keylog=None, meta=None):
    """Return daftar baris (dipakai juga untuk hosts.json dan ringkasan)."""
    if path.exists():
        raise ExtractError(f"{path} sudah ada; ekstraksi tidak menimpa artefak lama")
    cmd, used = tshark_cmd(tshark, pcap, FIELDS, keylog=keylog)
    rows = parse_rows(run(cmd, "tshark (indeks paket)").stdout, used)
    if not rows:
        raise ExtractError("tshark tidak menghasilkan satu frame pun")
    assign_uids(rows, conns)
    write_db(rows, path, meta or {})
    return rows
