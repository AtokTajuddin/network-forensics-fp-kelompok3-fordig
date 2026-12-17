"""Fallback ekstraktor pure-Python streaming (extractor_engine='python-fallback').

Memproses .pcap dan .pcapng secara streaming tanpa Zeek/tshark lokal, menghasilkan:
- zeek/{conn,dns,http,ssl,files}.log (JSON Lines dengan UID deterministik)
- hosts.json (IP, MAC, hostname DHCP/NBNS/ARP, User-Agent, profile_frames)
- http_objects/index.json (+ payload karantina *.bin.quarantine non-eksekusi)
- packets.sqlite sesuai skema kontrak Section 1.1
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import sqlite3
import struct
from contextlib import closing
from pathlib import Path

from nfp.collect.collector import iter_capture_packets

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
MAX_STREAM_BUF = 8 * 1024 * 1024  # batas buffer reassembly per arah (8 MiB)
UDP_IDLE_TIMEOUT = 60.0

DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}
DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


_XOR_0X5A_TABLE = bytes(b ^ 0x5A for b in range(256))
_EXEC_SNIFF_MIMES = frozenset({"application/x-dosexec", "application/x-executable"})


def _sniff_magic_mime(data: bytes) -> str:
    """Deteksi tipe berkas primer berdasarkan magic bytes (menangkap masquerading ekstensi/MIME)."""
    if len(data) >= 64 and data.startswith(b"MZ"):
        return "application/x-dosexec"
    if len(data) >= 4 and data.startswith(b"\x7fELF"):
        return "application/x-executable"
    if len(data) >= 5 and data.startswith(b"%PDF-"):
        return "application/pdf"
    if len(data) >= 4 and data.startswith(b"PK\x03\x04"):
        return "application/zip"
    return ""


def _write_quarantine_file(path: Path, body_bytes: bytes, *, sniffed_mime: str = "") -> str:
    """Tulis objek HTTP ke berkas karantina secara aman dari eksekusi maupun blokir OS/AV.

    Biner eksekusi (PE MZ / ELF) langsung dinetralkan dengan header 'NFPQ' + XOR 0x5A
    sebelum menyentuh disk agar tidak dieksekusi tak sengaja atau dikunci Windows Defender
    saat proses hashing custody.jsonl; berkas lain dicoba tulis mentah + uji baca-balik,
    dengan fallback otomatis ke XOR 0x5A bila OS/AV menolak akses.
    """
    if sniffed_mime in _EXEC_SNIFF_MIMES:
        path.write_bytes(b"NFPQ" + body_bytes.translate(_XOR_0X5A_TABLE))
        return "xor-0x5a"
    try:
        path.write_bytes(body_bytes)
        with path.open("rb") as fh:
            fh.read(16)
        return "raw"
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        path.write_bytes(b"NFPQ" + body_bytes.translate(_XOR_0X5A_TABLE))
        return "xor-0x5a"


def _utc_iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _det_id(prefix: str, *parts) -> str:
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).digest()
    num = int.from_bytes(digest[:14], "big")
    chars = []
    for _ in range(17):
        num, rem = divmod(num, 62)
        chars.append(BASE62[rem])
    return prefix + "".join(chars)


def _fmt_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw) if len(raw) == 6 else ""


def _is_lan(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in LAN_NETS)


def _decode_link(linktype: int, raw: bytes) -> tuple[int, str, bytes]:
    """Return (ethertype, src_mac, l3_payload)."""
    if linktype == 1:  # Ethernet II
        if len(raw) < 14:
            return 0, "", b""
        src_mac = _fmt_mac(raw[6:12])
        ethertype = struct.unpack("!H", raw[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88A8, 0x9100) and off + 4 <= len(raw):
            ethertype = struct.unpack("!H", raw[off + 2 : off + 4])[0]
            off += 4
        return ethertype, src_mac, raw[off:]
    if linktype == 113:  # Linux SLL v1
        if len(raw) < 16:
            return 0, "", b""
        addrlen = struct.unpack("!H", raw[4:6])[0]
        src_mac = _fmt_mac(raw[6:12]) if addrlen == 6 else ""
        ethertype = struct.unpack("!H", raw[14:16])[0]
        return ethertype, src_mac, raw[16:]
    if linktype == 276:  # Linux SLL2
        if len(raw) < 20:
            return 0, "", b""
        ethertype = struct.unpack("!H", raw[0:2])[0]
        addrlen = raw[11]
        src_mac = _fmt_mac(raw[12:18]) if addrlen == 6 else ""
        return ethertype, src_mac, raw[20:]
    if linktype in (101, 12):  # Raw IP
        if not raw:
            return 0, "", b""
        ver = raw[0] >> 4
        if ver == 4:
            return 0x0800, "", raw
        if ver == 6:
            return 0x86DD, "", raw
        return 0, "", b""
    if linktype == 228:  # Raw IPv4
        return 0x0800, "", raw
    if linktype == 229:  # Raw IPv6
        return 0x86DD, "", raw
    if linktype == 0:  # BSD Loopback
        if len(raw) < 4:
            return 0, "", b""
        fam = struct.unpack("<I", raw[0:4])[0]
        if fam == 2:
            return 0x0800, "", raw[4:]
        if fam in (24, 28, 30):
            return 0x86DD, "", raw[4:]
    return 0, "", b""


def _decode_ip(ethertype: int, payload: bytes) -> tuple[str, str, int, bytes] | None:
    """Return (src_ip, dst_ip, ip_proto, l4_payload) atau None."""
    if ethertype == 0x0800:  # IPv4
        if len(payload) < 20:
            return None
        ver = payload[0] >> 4
        ihl = (payload[0] & 0x0F) * 4
        if ver != 4 or ihl < 20 or len(payload) < ihl:
            return None
        total_len = struct.unpack("!H", payload[2:4])[0]
        proto = payload[9]
        src_ip = str(ipaddress.IPv4Address(payload[12:16]))
        dst_ip = str(ipaddress.IPv4Address(payload[16:20]))
        end = min(len(payload), total_len) if total_len >= ihl else len(payload)
        return src_ip, dst_ip, proto, payload[ihl:end]
    if ethertype == 0x86DD:  # IPv6
        if len(payload) < 40:
            return None
        if (payload[0] >> 4) != 6:
            return None
        plen = struct.unpack("!H", payload[4:6])[0]
        next_hdr = payload[6]
        src_ip = str(ipaddress.IPv6Address(payload[8:24]))
        dst_ip = str(ipaddress.IPv6Address(payload[24:40]))
        off = 40
        end = min(len(payload), 40 + plen) if plen > 0 else len(payload)
        hops = 0
        while next_hdr in (0, 43, 44, 60) and hops < 8:
            hops += 1
            if next_hdr == 44:  # Fragment
                if off + 8 > end:
                    return None
                next_hdr = payload[off]
                off += 8
            else:
                if off + 2 > end:
                    return None
                next_hdr = payload[off]
                hdr_len = (payload[off + 1] + 1) * 8
                off += hdr_len
                if off > end:
                    return None
        return src_ip, dst_ip, next_hdr, payload[off:end]
    return None


def _decode_arp(payload: bytes) -> tuple[str, str] | None:
    if len(payload) < 28:
        return None
    htype, ptype, hlen, plen = struct.unpack("!HHBB", payload[0:6])
    if htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4:
        mac = _fmt_mac(payload[8:14])
        ip = str(ipaddress.IPv4Address(payload[14:18]))
        return ip, mac
    return None


def _read_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    pos = offset
    length = len(buf)
    steps = 0
    while pos < length and steps < 64:
        steps += 1
        ln = buf[pos]
        if ln == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (ln & 0xC0) == 0xC0:
            if pos + 2 > length:
                return "", length
            ptr = ((ln & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                orig_next = pos + 2
            jumped = True
            pos = ptr
            continue
        if pos + 1 + ln > length:
            return "", length
        labels.append(buf[pos + 1 : pos + 1 + ln].decode("utf-8", errors="replace"))
        pos += 1 + ln
    else:
        if not jumped:
            orig_next = pos
    return ".".join(labels), orig_next


def _parse_dns(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", payload[:12])
    qr = (flags >> 15) & 1
    rcode = flags & 0x0F
    off = 12
    query = ""
    qtype = 0
    for i in range(min(qdcount, 4)):
        name, off = _read_dns_name(payload, off)
        if off + 4 > len(payload):
            break
        qt, _ = struct.unpack("!HH", payload[off : off + 4])
        off += 4
        if i == 0:
            query, qtype = name, qt
    answers: list[str] = []
    if qr == 1 and ancount > 0:
        for _ in range(min(ancount, 32)):
            _, off = _read_dns_name(payload, off)
            if off + 10 > len(payload):
                break
            atype, _, _, rdlen = struct.unpack("!HHIH", payload[off : off + 10])
            off += 10
            if off + rdlen > len(payload):
                break
            rdata = payload[off : off + rdlen]
            if atype == 1 and rdlen == 4:
                answers.append(str(ipaddress.IPv4Address(rdata)))
            elif atype == 28 and rdlen == 16:
                answers.append(str(ipaddress.IPv6Address(rdata)))
            elif atype == 5:
                cname, _ = _read_dns_name(payload, off)
                if cname:
                    answers.append(cname)
            elif atype == 16 and rdlen >= 1:
                tpos = 0
                parts = []
                while tpos < rdlen:
                    tlen = rdata[tpos]
                    tpos += 1
                    parts.append(rdata[tpos : tpos + tlen].decode("utf-8", errors="replace"))
                    tpos += tlen
                if parts:
                    answers.append("".join(parts))
            off += rdlen
    if not query and not answers:
        return None
    return {
        "trans_id": txid,
        "qr": qr,
        "query": query,
        "qtype": qtype,
        "qtype_name": DNS_QTYPES.get(qtype, str(qtype)),
        "rcode": rcode,
        "rcode_name": DNS_RCODES.get(rcode, str(rcode)),
        "answers": answers,
    }


def _parse_nbns_name(payload: bytes) -> str | None:
    """Ekstrak nama host dari paket NBNS Registration/Query (UDP 137)."""
    if len(payload) < 46:
        return None
    # Question section mulai di offset 12, label length 0x20 (32 byte encoded)
    if payload[12] != 0x20:
        return None
    enc = payload[13:45]
    if any(b < 0x41 or b > 0x50 for b in enc):
        return None
    decoded = bytes(((enc[i] - 0x41) << 4) | (enc[i + 1] - 0x41) for i in range(0, 32, 2))
    name = decoded[:15].decode("ascii", errors="ignore").strip()
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name):
        return name
    return None


def _parse_dhcp_hostname(payload: bytes) -> str | None:
    if len(payload) < 244 or payload[236:240] != b"\x63\x82\x53\x63":
        return None
    pos = 240
    while pos < len(payload):
        opt = payload[pos]
        if opt == 255:
            break
        if opt == 0:
            pos += 1
            continue
        if pos + 2 > len(payload):
            break
        ln = payload[pos + 1]
        val = payload[pos + 2 : pos + 2 + ln]
        if opt == 12 and val:
            name = val.decode("ascii", errors="ignore").strip()
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name):
                return name
        pos += 2 + ln
    return None


def _parse_tls_handshake(buf: bytes) -> dict | None:
    """Parse TLS ClientHello (SNI, versi) atau ServerHello dari awal stream TCP."""
    if len(buf) < 9 or buf[0] != 0x16 or buf[1] != 0x03:
        return None
    rec_len = struct.unpack("!H", buf[3:5])[0]
    hs = buf[5 : min(len(buf), 5 + rec_len)]
    if len(hs) < 4:
        return None
    hs_type = hs[0]
    if hs_type == 0x02:  # ServerHello
        return {"kind": "server_hello"}
    if hs_type != 0x01 or len(hs) < 38:
        return None
    legacy_ver = struct.unpack("!H", hs[4:6])[0]
    ver_map = {0x0301: "TLSv10", 0x0302: "TLSv11", 0x0303: "TLSv12", 0x0304: "TLSv13"}
    version = ver_map.get(legacy_ver, "TLSv12")
    pos = 38  # 4 hdr + 2 ver + 32 random
    if pos + 1 > len(hs):
        return {"kind": "client_hello", "version": version, "server_name": ""}
    sid_len = hs[pos]
    pos += 1 + sid_len
    if pos + 2 > len(hs):
        return {"kind": "client_hello", "version": version, "server_name": ""}
    cs_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(hs):
        return {"kind": "client_hello", "version": version, "server_name": ""}
    cm_len = hs[pos]
    pos += 1 + cm_len
    sni = ""
    if pos + 2 <= len(hs):
        ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(hs), pos + ext_total)
        while pos + 4 <= ext_end:
            etype, elen = struct.unpack("!HH", hs[pos : pos + 4])
            pos += 4
            edata = hs[pos : min(ext_end, pos + elen)]
            pos += elen
            if etype == 0x0000 and len(edata) >= 5:  # SNI
                name_type = edata[2]
                name_len = struct.unpack("!H", edata[3:5])[0]
                if name_type == 0 and 5 + name_len <= len(edata):
                    sni = edata[5 : 5 + name_len].decode("utf-8", errors="ignore").strip()
            elif etype == 0x002B and len(edata) >= 3:  # supported_versions
                sv_len = edata[0]
                for i in range(1, min(len(edata) - 1, 1 + sv_len), 2):
                    if struct.unpack("!H", edata[i : i + 2])[0] == 0x0304:
                        version = "TLSv13"
                        break
    return {"kind": "client_hello", "version": version, "server_name": sni}


def _decode_chunked(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    total = len(body)
    while pos < total:
        nl = body.find(b"\r\n", pos)
        if nl == -1:
            break
        size_token = body[pos:nl].split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9a-fA-F]+", size_token):
            break
        chunk_size = int(size_token, 16)
        pos = nl + 2
        if chunk_size <= 0:
            break
        if pos + chunk_size > total:
            out.extend(body[pos:total])
            break
        out.extend(body[pos : pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out)


def _parse_http_requests(chunks: list[tuple[float, bytes]]) -> list[dict]:
    """Parse satu atau lebih permintaan HTTP/1.x dari segmen klien."""
    if not chunks:
        return []
    combined = bytearray()
    offsets: list[tuple[int, float]] = []
    for ts, data in chunks:
        offsets.append((len(combined), ts))
        combined.extend(data)
    raw = bytes(combined)

    def ts_at(pos: int) -> float:
        chosen = offsets[0][1]
        for off, t in offsets:
            if off <= pos:
                chosen = t
            else:
                break
        return chosen

    requests: list[dict] = []
    pos = 0
    n = len(raw)
    while pos < n:
        if not any(raw.startswith(m, pos) for m in HTTP_METHODS):
            break
        hdr_end = raw.find(b"\r\n\r\n", pos)
        if hdr_end == -1:
            break
        hdr_block = raw[pos:hdr_end].decode("iso-8859-1", errors="replace")
        lines = hdr_block.split("\r\n")
        parts = lines[0].split(" ", 2)
        if len(parts) < 2:
            break
        method, uri = parts[0].strip(), parts[1].strip()
        headers: dict[str, str] = {}
        for line in lines[1:]:
            k, sep, v = line.partition(":")
            if sep:
                headers[k.strip().lower()] = v.strip()
        body_start = hdr_end + 4
        clen = 0
        if "content-length" in headers:
            try:
                clen = max(0, int(headers["content-length"]))
            except ValueError:
                clen = 0
        actual_body = min(clen, n - body_start) if clen else 0
        next_pos = body_start + actual_body
        if clen == 0 and method.upper() in {"POST", "PUT", "PATCH"}:
            # Cari permintaan berikutnya atau ambil sisa buffer sebagai body.
            nxt = n
            for m in HTTP_METHODS:
                idx = raw.find(m, body_start)
                if idx != -1 and idx < nxt:
                    nxt = idx
            actual_body = max(0, nxt - body_start)
            next_pos = nxt
        requests.append(
            {
                "ts": ts_at(pos),
                "method": method.upper(),
                "uri": uri,
                "host": headers.get("host", "").split(":", 1)[0],
                "user_agent": headers.get("user-agent", ""),
                "request_body_len": clen or actual_body,
            }
        )
        pos = next_pos
    return requests


def _parse_http_responses(chunks: list[tuple[float, bytes]]) -> list[dict]:
    """Parse satu atau lebih respons HTTP/1.x beserta payload untuk karantina."""
    if not chunks:
        return []
    combined = bytearray()
    offsets: list[tuple[int, float]] = []
    for ts, data in chunks:
        offsets.append((len(combined), ts))
        combined.extend(data)
    raw = bytes(combined)

    def ts_at(pos: int) -> float:
        chosen = offsets[0][1]
        for off, t in offsets:
            if off <= pos:
                chosen = t
            else:
                break
        return chosen

    responses: list[dict] = []
    pos = 0
    n = len(raw)
    while pos < n:
        if not raw.startswith(b"HTTP/", pos):
            break
        hdr_end = raw.find(b"\r\n\r\n", pos)
        if hdr_end == -1:
            break
        hdr_block = raw[pos:hdr_end].decode("iso-8859-1", errors="replace")
        lines = hdr_block.split("\r\n")
        parts = lines[0].split(" ", 2)
        try:
            status_code = int(parts[1]) if len(parts) >= 2 else 0
        except ValueError:
            status_code = 0
        headers: dict[str, str] = {}
        for line in lines[1:]:
            k, sep, v = line.partition(":")
            if sep:
                headers[k.strip().lower()] = v.strip()

        body_start = hdr_end + 4
        if "chunked" in headers.get("transfer-encoding", "").lower():
            end_marker = raw.find(b"0\r\n\r\n", body_start)
            slice_end = (end_marker + 5) if end_marker != -1 else n
            body = _decode_chunked(raw[body_start:slice_end])
            next_pos = slice_end
        elif "content-length" in headers:
            try:
                clen = max(0, int(headers["content-length"]))
            except ValueError:
                clen = 0
            body = raw[body_start : min(n, body_start + clen)]
            next_pos = min(n, body_start + clen)
        else:
            nxt = raw.find(b"HTTP/1.", body_start)
            next_pos = nxt if nxt != -1 else n
            body = raw[body_start:next_pos]

        mime = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        filename = ""
        disp = headers.get("content-disposition", "")
        m = re.search(r'filename="?([^";\r\n]+)"?', disp, re.IGNORECASE)
        if m:
            filename = Path(m.group(1)).name
        responses.append(
            {
                "ts": ts_at(pos),
                "status_code": status_code,
                "mime_type": mime,
                "filename": filename,
                "body": body,
            }
        )
        pos = next_pos
    return responses


def _derive_conn_state(flow: dict) -> str:
    if flow["proto"] == "udp":
        return "SF" if flow["resp_pkts"] > 0 else "S0"
    flags = flow["flags"]
    if flags["rst_orig"]:
        return "RSTO"
    if flags["rst_resp"]:
        return "RSTR" if flags["syn_ack"] else "REJ"
    if flags["syn"] and flags["syn_ack"]:
        return "SF" if (flags["fin_orig"] or flags["fin_resp"]) else "S1"
    if flags["syn"]:
        return "S0"
    return "OTH"


def extract_python(
    pcap_path: Path,
    case_dir: Path,
    *,
    keylog_path: Path | None = None,
) -> dict:
    """Jalankan ekstraksi streaming pure-Python pada .pcap/.pcapng nyata.

    Menghasilkan artefak sesuai contract.md Section 1.1:
    - zeek/{conn,dns,http,ssl,files}.log
    - hosts.json
    - http_objects/index.json (+ *.bin.quarantine)
    - packets.sqlite
    """
    _ = keylog_path  # dekripsi TLS tidak dilakukan di fallback pure-Python
    src_pcap = Path(pcap_path).resolve()
    case_root = Path(case_dir).resolve()
    zeek_dir = case_root / "zeek"
    obj_dir = case_root / "http_objects"
    zeek_dir.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)

    db_path = case_root / "packets.sqlite"
    if db_path.exists():
        db_path.unlink()
    for suffix in ("-wal", "-shm", "-journal"):
        p_extra = Path(str(db_path) + suffix)
        if p_extra.exists():
            p_extra.unlink()

    tcp_active: dict[tuple, dict] = {}
    udp_active: dict[tuple, dict] = {}
    all_flows: list[dict] = []
    tcp_stream_seq = 0

    dns_pending: dict[tuple[str, int], dict] = {}
    dns_records: list[dict] = []
    hosts_map: dict[str, dict] = {}
    packet_count = 0

    def ensure_host(ip: str) -> dict:
        h = hosts_map.get(ip)
        if h is None:
            h = {
                "ip": ip,
                "hostname": "",
                "mac": "",
                "role": "local_host" if _is_lan(ip) else "external",
                "user_agents": [],
                "profile_frames": {},
                "_ua_set": set(),
            }
            hosts_map[ip] = h
        return h

    def record_mac(ip: str, mac: str, frame_no: int | None = None) -> None:
        if not (ip and mac) or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return
        h = ensure_host(ip)
        if not h["mac"]:
            h["mac"] = mac
            if frame_no is not None:
                h["profile_frames"]["mac"] = frame_no

    def record_hostname(ip: str, name: str, frame_no: int | None = None) -> None:
        if not (ip and name):
            return
        h = ensure_host(ip)
        if not h["hostname"]:
            h["hostname"] = name
            if frame_no is not None:
                h["profile_frames"]["hostname"] = frame_no

    with closing(sqlite3.connect(db_path)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=OFF")
        db.execute(
            """CREATE TABLE packets (
                frame_number INTEGER PRIMARY KEY,
                ts_utc TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                proto TEXT,
                tcp_stream INTEGER,
                zeek_uid TEXT,
                src_mac TEXT,
                nbns_name TEXT,
                kerberos_client TEXT
            )"""
        )

        batch_rows: list[tuple] = []

        def flush_rows() -> None:
            if batch_rows:
                db.executemany(
                    "INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    batch_rows,
                )
                batch_rows.clear()

        for frame_no, ts, linktype, raw in iter_capture_packets(src_pcap):
            packet_count += 1
            ethertype, src_mac, l3 = _decode_link(linktype, raw)

            if ethertype == 0x0806:  # ARP
                arp = _decode_arp(l3)
                if arp:
                    record_mac(arp[0], arp[1])
                continue

            decoded_ip = _decode_ip(ethertype, l3)
            if decoded_ip is None:
                continue
            src_ip, dst_ip, ip_proto, l4 = decoded_ip
            ensure_host(src_ip)
            ensure_host(dst_ip)
            record_mac(src_ip, src_mac, frame_no)

            src_port = 0
            dst_port = 0
            proto_name = "other"
            tcp_stream: int | None = None
            uid = ""
            nbns_name: str | None = None
            kerberos_client: str | None = None

            if ip_proto == 6 and len(l4) >= 20:  # TCP
                proto_name = "tcp"
                src_port, dst_port, _, _, off_flags = struct.unpack("!HHIIH", l4[:14])
                data_off = ((off_flags >> 12) & 0x0F) * 4
                flags = off_flags & 0x3F
                if data_off < 20 or data_off > len(l4):
                    data_off = 20
                payload = l4[data_off:]
                is_syn = bool(flags & 0x02)
                is_ack = bool(flags & 0x10)
                is_fin = bool(flags & 0x01)
                is_rst = bool(flags & 0x04)

                ep_a, ep_b = (src_ip, src_port), (dst_ip, dst_port)
                canon_key = (min(ep_a, ep_b), max(ep_a, ep_b))
                flow = tcp_active.get(canon_key)
                start_new = flow is None or (
                    is_syn and not is_ack and flow["ended"]
                )
                if start_new:
                    stream_idx = tcp_stream_seq
                    tcp_stream_seq += 1
                    uid = _det_id("C", "tcp", src_ip, src_port, dst_ip, dst_port, f"{ts:.6f}", stream_idx)
                    flow = {
                        "uid": uid,
                        "proto": "tcp",
                        "stream": stream_idx,
                        "orig_h": src_ip,
                        "orig_p": src_port,
                        "resp_h": dst_ip,
                        "resp_p": dst_port,
                        "ts": ts,
                        "last_ts": ts,
                        "orig_bytes": 0,
                        "resp_bytes": 0,
                        "orig_pkts": 0,
                        "resp_pkts": 0,
                        "ended": False,
                        "flags": {
                            "syn": False,
                            "syn_ack": False,
                            "fin_orig": False,
                            "fin_resp": False,
                            "rst_orig": False,
                            "rst_resp": False,
                        },
                        "orig_chunks": [],
                        "resp_chunks": [],
                        "orig_buf_len": 0,
                        "resp_buf_len": 0,
                        "tls": None,
                        "tls_established": False,
                    }
                    tcp_active[canon_key] = flow
                    all_flows.append(flow)
                else:
                    uid = flow["uid"]

                tcp_stream = flow["stream"]
                flow["last_ts"] = max(flow["last_ts"], ts)
                from_orig = (src_ip == flow["orig_h"] and src_port == flow["orig_p"])
                if from_orig:
                    flow["orig_pkts"] += 1
                    flow["orig_bytes"] += len(payload)
                    if is_syn and not is_ack:
                        flow["flags"]["syn"] = True
                    if is_fin:
                        flow["flags"]["fin_orig"] = True
                        flow["ended"] = True
                    if is_rst:
                        flow["flags"]["rst_orig"] = True
                        flow["ended"] = True
                    if payload and flow["orig_buf_len"] < MAX_STREAM_BUF:
                        keep = payload[: MAX_STREAM_BUF - flow["orig_buf_len"]]
                        flow["orig_chunks"].append((ts, keep))
                        flow["orig_buf_len"] += len(keep)
                        if flow["tls"] is None and len(payload) >= 9 and payload[0] == 0x16:
                            tls_info = _parse_tls_handshake(payload)
                            if tls_info and tls_info["kind"] == "client_hello":
                                flow["tls"] = {"ts": ts, **tls_info}
                else:
                    flow["resp_pkts"] += 1
                    flow["resp_bytes"] += len(payload)
                    if is_syn and is_ack:
                        flow["flags"]["syn_ack"] = True
                    if is_fin:
                        flow["flags"]["fin_resp"] = True
                        flow["ended"] = True
                    if is_rst:
                        flow["flags"]["rst_resp"] = True
                        flow["ended"] = True
                    if payload and flow["resp_buf_len"] < MAX_STREAM_BUF:
                        keep = payload[: MAX_STREAM_BUF - flow["resp_buf_len"]]
                        flow["resp_chunks"].append((ts, keep))
                        flow["resp_buf_len"] += len(keep)
                        if not flow["tls_established"] and len(payload) >= 9 and payload[0] == 0x16:
                            tls_info = _parse_tls_handshake(payload)
                            if tls_info and tls_info["kind"] == "server_hello":
                                flow["tls_established"] = True

            elif ip_proto == 17 and len(l4) >= 8:  # UDP
                proto_name = "udp"
                src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", l4[:8])
                end_udp = min(len(l4), udp_len) if udp_len >= 8 else len(l4)
                payload = l4[8:end_udp]

                ep_a, ep_b = (src_ip, src_port), (dst_ip, dst_port)
                canon_key = (min(ep_a, ep_b), max(ep_a, ep_b))
                flow = udp_active.get(canon_key)
                if flow is None or (ts - flow["last_ts"]) > UDP_IDLE_TIMEOUT:
                    uid = _det_id("C", "udp", src_ip, src_port, dst_ip, dst_port, f"{ts:.6f}", frame_no)
                    flow = {
                        "uid": uid,
                        "proto": "udp",
                        "stream": None,
                        "orig_h": src_ip,
                        "orig_p": src_port,
                        "resp_h": dst_ip,
                        "resp_p": dst_port,
                        "ts": ts,
                        "last_ts": ts,
                        "orig_bytes": 0,
                        "resp_bytes": 0,
                        "orig_pkts": 0,
                        "resp_pkts": 0,
                        "ended": False,
                        "flags": {},
                        "orig_chunks": [],
                        "resp_chunks": [],
                        "orig_buf_len": 0,
                        "resp_buf_len": 0,
                        "tls": None,
                        "tls_established": False,
                    }
                    udp_active[canon_key] = flow
                    all_flows.append(flow)
                else:
                    uid = flow["uid"]

                flow["last_ts"] = max(flow["last_ts"], ts)
                if src_ip == flow["orig_h"] and src_port == flow["orig_p"]:
                    flow["orig_pkts"] += 1
                    flow["orig_bytes"] += len(payload)
                else:
                    flow["resp_pkts"] += 1
                    flow["resp_bytes"] += len(payload)

                if dst_port == 53 or src_port == 53:
                    if dst_port == 53:
                        ensure_host(dst_ip)["role"] = "dns_server" if _is_lan(dst_ip) else "external_dns"
                    dns_msg = _parse_dns(payload)
                    if dns_msg:
                        tx_key = (uid, dns_msg["trans_id"])
                        if dns_msg["qr"] == 0:
                            rec = {
                                "ts": ts,
                                "uid": uid,
                                "id.orig_h": flow["orig_h"],
                                "id.orig_p": flow["orig_p"],
                                "id.resp_h": flow["resp_h"],
                                "id.resp_p": flow["resp_p"],
                                "proto": "udp",
                                "trans_id": dns_msg["trans_id"],
                                "query": dns_msg["query"],
                                "qtype": dns_msg["qtype"],
                                "qtype_name": dns_msg["qtype_name"],
                                "rcode": dns_msg["rcode"],
                                "rcode_name": dns_msg["rcode_name"],
                                "answers": [],
                            }
                            dns_records.append(rec)
                            dns_pending[tx_key] = rec
                        elif tx_key in dns_pending:
                            dns_pending[tx_key]["rcode"] = dns_msg["rcode"]
                            dns_pending[tx_key]["rcode_name"] = dns_msg["rcode_name"]
                            if dns_msg["answers"]:
                                dns_pending[tx_key]["answers"] = dns_msg["answers"]
                        elif dns_msg["query"]:
                            dns_records.append(
                                {
                                    "ts": ts,
                                    "uid": uid,
                                    "id.orig_h": flow["orig_h"],
                                    "id.orig_p": flow["orig_p"],
                                    "id.resp_h": flow["resp_h"],
                                    "id.resp_p": flow["resp_p"],
                                    "proto": "udp",
                                    "trans_id": dns_msg["trans_id"],
                                    "query": dns_msg["query"],
                                    "qtype": dns_msg["qtype"],
                                    "qtype_name": dns_msg["qtype_name"],
                                    "rcode": dns_msg["rcode"],
                                    "rcode_name": dns_msg["rcode_name"],
                                    "answers": dns_msg["answers"],
                                }
                            )
                elif dst_port == 137 or src_port == 137:
                    parsed_nb = _parse_nbns_name(payload)
                    if parsed_nb:
                        nbns_name = parsed_nb
                        record_hostname(src_ip, parsed_nb, frame_no)
                elif dst_port in (67, 68) or src_port in (67, 68):
                    dhcp_host = _parse_dhcp_hostname(payload)
                    if dhcp_host:
                        record_hostname(src_ip, dhcp_host)
            elif ip_proto == 1:
                proto_name = "icmp"
            elif ip_proto == 58:
                proto_name = "icmpv6"

            batch_rows.append(
                (
                    frame_no,
                    _utc_iso(ts),
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    proto_name,
                    tcp_stream,
                    uid or None,
                    src_mac or None,
                    nbns_name,
                    kerberos_client,
                )
            )
            if len(batch_rows) >= 2000:
                flush_rows()

        flush_rows()
        db.execute("CREATE INDEX idx_packets_uid ON packets(zeek_uid)")
        db.execute("CREATE INDEX idx_packets_src ON packets(src_ip, src_port)")
        db.execute("CREATE INDEX idx_packets_dst ON packets(dst_ip, dst_port)")
        db.execute("CREATE INDEX idx_packets_stream ON packets(tcp_stream)")
        db.commit()

    conn_records: list[dict] = []
    http_records: list[dict] = []
    ssl_records: list[dict] = []
    files_records: list[dict] = []
    http_objects: list[dict] = []

    for flow in all_flows:
        service = ""
        if flow["proto"] == "tcp":
            reqs = _parse_http_requests(flow["orig_chunks"])
            resps = _parse_http_responses(flow["resp_chunks"])
            if reqs:
                service = "http"
                host_entry = ensure_host(flow["orig_h"])
                for idx, req in enumerate(reqs):
                    ua = req["user_agent"]
                    if ua and ua not in host_entry["_ua_set"]:
                        host_entry["_ua_set"].add(ua)
                        host_entry["user_agents"].append(ua)
                    resp = resps[idx] if idx < len(resps) else None
                    resp_fuids: list[str] = []
                    if resp and resp["body"]:
                        body_bytes = resp["body"]
                        digest = hashlib.sha256(body_bytes).hexdigest()
                        fuid = _det_id("F", flow["uid"], idx, digest)
                        resp_fuids.append(fuid)
                        uri_name = Path(req["uri"].split("?", 1)[0]).name
                        fname = resp["filename"] or uri_name or f"{fuid}.bin"
                        qname = f"{fuid}.bin.quarantine"
                        http_mime = resp["mime_type"] or ""
                        sniffed_mime = _sniff_magic_mime(body_bytes)
                        q_encoding = _write_quarantine_file(obj_dir / qname, body_bytes, sniffed_mime=sniffed_mime)
                        if sniffed_mime in _EXEC_SNIFF_MIMES:
                            effective_mime = sniffed_mime
                        else:
                            effective_mime = http_mime or sniffed_mime or "application/octet-stream"
                        file_rec = {
                            "ts": resp["ts"],
                            "fuid": fuid,
                            "tx_hosts": [flow["resp_h"]],
                            "rx_hosts": [flow["orig_h"]],
                            "conn_uids": [flow["uid"]],
                            "source": "HTTP",
                            "mime_type": effective_mime,
                            "filename": fname,
                            "seen_bytes": len(body_bytes),
                            "sha256": digest,
                        }
                        obj_rec = {
                            "zeek_uid": flow["uid"],
                            "sha256": digest,
                            "filename": fname,
                            "quarantine_file": qname,
                            "mime_type": effective_mime,
                            "size_bytes": len(body_bytes),
                            "uri": req["uri"],
                            "decrypted_tls": False,
                            "quarantine_encoding": q_encoding,
                        }
                        if http_mime and http_mime != effective_mime:
                            file_rec["http_mime_type"] = http_mime
                            obj_rec["http_mime_type"] = http_mime
                        files_records.append(file_rec)
                        http_objects.append(obj_rec)
                    hrow = {
                        "ts": req["ts"],
                        "uid": flow["uid"],
                        "id.orig_h": flow["orig_h"],
                        "id.orig_p": flow["orig_p"],
                        "id.resp_h": flow["resp_h"],
                        "id.resp_p": flow["resp_p"],
                        "method": req["method"],
                        "host": req["host"] or flow["resp_h"],
                        "uri": req["uri"],
                        "user_agent": ua,
                        "request_body_len": req["request_body_len"],
                        "status_code": resp["status_code"] if resp else 0,
                        "resp_fuids": resp_fuids,
                    }
                    http_records.append(hrow)

            if flow["tls"] is not None:
                service = service or "ssl"
                ssl_row = {
                    "ts": flow["tls"]["ts"],
                    "uid": flow["uid"],
                    "id.orig_h": flow["orig_h"],
                    "id.orig_p": flow["orig_p"],
                    "id.resp_h": flow["resp_h"],
                    "id.resp_p": flow["resp_p"],
                    "version": flow["tls"]["version"],
                    "established": flow["tls_established"],
                }
                if flow["tls"]["server_name"]:
                    ssl_row["server_name"] = flow["tls"]["server_name"]
                ssl_records.append(ssl_row)
        elif flow["proto"] == "udp" and (flow["resp_p"] == 53 or flow["orig_p"] == 53):
            service = "dns"

        duration = max(0.0, round(flow["last_ts"] - flow["ts"], 6))
        crow = {
            "ts": flow["ts"],
            "uid": flow["uid"],
            "id.orig_h": flow["orig_h"],
            "id.orig_p": flow["orig_p"],
            "id.resp_h": flow["resp_h"],
            "id.resp_p": flow["resp_p"],
            "proto": flow["proto"],
            "duration": duration,
            "orig_bytes": flow["orig_bytes"],
            "resp_bytes": flow["resp_bytes"],
            "conn_state": _derive_conn_state(flow),
        }
        if service:
            crow["service"] = service
        conn_records.append(crow)

    def _write_jsonl(path: Path, rows: list[dict]) -> None:
        text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
        path.write_text(text, encoding="utf-8")

    _write_jsonl(zeek_dir / "conn.log", conn_records)
    _write_jsonl(zeek_dir / "dns.log", dns_records)
    _write_jsonl(zeek_dir / "http.log", http_records)
    _write_jsonl(zeek_dir / "ssl.log", ssl_records)
    _write_jsonl(zeek_dir / "files.log", files_records)

    hosts_out = []
    for ip in sorted(hosts_map):
        h = hosts_map[ip]
        item = {
            "ip": h["ip"],
            "hostname": h["hostname"],
            "mac": h["mac"],
            "role": h["role"],
            "user_agents": h["user_agents"],
        }
        if h["profile_frames"]:
            item["profile_frames"] = h["profile_frames"]
        hosts_out.append(item)

    (case_root / "hosts.json").write_text(
        json.dumps(hosts_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (obj_dir / "index.json").write_text(
        json.dumps(http_objects, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    return {
        "engine": "python-fallback",
        "zeek_counts": {
            "conn": len(conn_records),
            "dns": len(dns_records),
            "http": len(http_records),
            "ssl": len(ssl_records),
            "files": len(files_records),
        },
        "hosts_count": len(hosts_out),
        "http_objects_count": len(http_objects),
        "packet_count": packet_count,
    }
