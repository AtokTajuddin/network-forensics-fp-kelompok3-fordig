"""Pembuat rekaman sintetis untuk menguji Modul 1 dan 3 tanpa bukti asli.

Berkas .pcap tidak di-commit (lihat .gitignore), jadi uji membuat rekamannya sendiri.
Isinya lalu lintas kecil yang mudah dicek: DHCP, NBNS, Kerberos, DNS, HTTP, TLS ClientHello,
ICMP, dan ARP dari satu klien. Tidak ada muatan berbahaya: "payload.bin" hanya teks.

    python scripts/make_sample_pcap.py --out /tmp/contoh.pcap        # pcap mikrodetik
    python scripts/make_sample_pcap.py --out /tmp/contoh.pcapng --pcapng
"""
import struct

CLIENT_MAC = "00:11:22:33:44:55"
GATEWAY_MAC = "00:11:22:33:44:01"
DC_MAC = "00:11:22:33:44:05"
CLIENT_IP = "10.0.0.23"
GATEWAY_IP = "10.0.0.1"
DC_IP = "10.0.0.5"
WEB_IP = "203.0.113.10"
TLS_IP = "203.0.113.20"
HOSTNAME = "DESKTOP-NFP01"
USERNAME = "alice"
REALM = "CONTOH.LOCAL"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NFP-Uji/1.0"
HTTP_HOST = "unduh.contoh.test"
HTTP_URI = "/payload.bin"
HTTP_BODY = b"MZ" + b"BUKAN-MALWARE: objek uji Network Forensics Pipeline\n" * 8
TLS_SNI = "aman.contoh.test"
START = 1_793_329_200  # 2026-10-30T03:00:00Z


def mac(text):
    return bytes(int(x, 16) for x in text.split(":"))


def ip4(text):
    return bytes(int(x) for x in text.split("."))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ether(dst, src, ethertype, payload):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload, ident=1):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return head + payload


def pseudo(src, dst, proto, length):
    return ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, length)


def udp(src, dst, sport, dport, payload):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    csum = checksum(pseudo(src, dst, 17, len(seg)) + seg) or 0xFFFF
    return seg[:6] + struct.pack("!H", csum) + seg[8:]


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload
    csum = checksum(pseudo(src, dst, 6, len(seg)) + seg)
    return seg[:16] + struct.pack("!H", csum) + seg[18:]


SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def udp_frame(dst_mac, src_mac, src, dst, sport, dport, payload):
    return ether(dst_mac, src_mac, 0x0800, ipv4(src, dst, 17, udp(src, dst, sport, dport, payload)))


def nb_encode(name, suffix=0x00):
    raw = name.upper().ljust(15)[:15].encode() + bytes([suffix])
    out = bytearray([32])
    for b in raw:
        out += bytes([0x41 + (b >> 4), 0x41 + (b & 0x0F)])
    return bytes(out) + b"\0"


def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


# ---------- DER kecil untuk Kerberos AS-REQ ----------


def der(tag, body):
    n = len(body)
    if n < 0x80:
        size = bytes([n])
    else:
        enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(enc)]) + enc
    return bytes([tag]) + size + body


def ctx(n, body):
    return der(0xA0 + n, body)


def der_int(v):
    return der(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big"))


def principal(kind, *names):
    return der(0x30, ctx(0, der_int(kind)) + ctx(1, der(0x30, b"".join(der(0x1B, n.encode()) for n in names))))


def as_req():
    body = der(
        0x30,
        ctx(0, der(0x03, b"\0\x40\x81\0\x10"))
        + ctx(1, principal(1, USERNAME))
        + ctx(2, der(0x1B, REALM.encode()))
        + ctx(3, principal(2, "krbtgt", REALM))
        + ctx(5, der(0x18, b"20370913024805Z"))
        + ctx(7, der_int(12345678))
        + ctx(8, der(0x30, der_int(18) + der_int(17))),
    )
    return der(0x6A, der(0x30, ctx(1, der_int(5)) + ctx(2, der_int(10)) + ctx(4, body)))


def client_hello(sni):
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    exts = sni_ext + struct.pack("!HHH", 0x000D, 4, 2) + b"\x04\x01"
    body = (
        b"\x03\x03" + bytes(range(32)) + b"\0"
        + struct.pack("!H", 4) + b"\xc0\x2f\x00\x9c" + b"\x01\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def packets():
    """Daftar (detik_relatif, bytes_frame). Urutan = nomor frame tshark."""
    out = []

    def add(t, frame):
        out.append((t, frame))

    bcast = "ff:ff:ff:ff:ff:ff"
    # 1. ARP who-has gateway (frame non-IP: kolom IP di indeks kosong)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac(CLIENT_MAC) + ip4(CLIENT_IP) + bytes(6) + ip4(GATEWAY_IP)
    add(0.0, ether(bcast, CLIENT_MAC, 0x0806, arp))
    # 2-3. DHCP REQUEST dengan host name, lalu ACK
    opts = (
        b"\x63\x82\x53\x63" + b"\x35\x01\x03" + b"\x32\x04" + ip4(CLIENT_IP)
        + b"\x0c" + bytes([len(HOSTNAME)]) + HOSTNAME.encode() + b"\x3d\x07\x01" + mac(CLIENT_MAC) + b"\xff"
    )
    bootp = b"\x01\x01\x06\x00" + b"\x13\x57\x9b\xdf" + bytes(4) + bytes(4) * 4  # secs/flags, ci/yi/si/giaddr
    bootp += mac(CLIENT_MAC) + bytes(10) + bytes(192)
    add(0.10, udp_frame(bcast, CLIENT_MAC, "0.0.0.0", "255.255.255.255", 68, 67, bootp + opts))
    ack_opts = b"\x63\x82\x53\x63\x35\x01\x05\x36\x04" + ip4(GATEWAY_IP) + b"\x33\x04\x00\x01\x51\x80\xff"
    bootp_ack = b"\x02\x01\x06\x00" + b"\x13\x57\x9b\xdf" + bytes(8) + ip4(CLIENT_IP) + ip4(GATEWAY_IP) + bytes(4)
    bootp_ack += mac(CLIENT_MAC) + bytes(10) + bytes(192)
    add(0.11, udp_frame(CLIENT_MAC, GATEWAY_MAC, GATEWAY_IP, CLIENT_IP, 67, 68, bootp_ack + ack_opts))
    # 4. NBNS name registration
    nbns = struct.pack("!HHHHHH", 0x7001, 0x2910, 1, 0, 0, 1) + nb_encode(HOSTNAME) + b"\x00\x20\x00\x01"
    nbns += b"\xc0\x0c" + b"\x00\x20\x00\x01" + struct.pack("!I", 300000) + b"\x00\x06\x00\x00" + ip4(CLIENT_IP)
    add(0.50, udp_frame(bcast, CLIENT_MAC, CLIENT_IP, "10.0.0.255", 137, 137, nbns))
    # 5. Kerberos AS-REQ (UDP 88) ke domain controller
    add(1.00, udp_frame(DC_MAC, CLIENT_MAC, CLIENT_IP, DC_IP, 50001, 88, as_req()))
    # 6-7. DNS A query dan jawaban
    q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + dns_name(HTTP_HOST) + b"\x00\x01\x00\x01"
    r = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + dns_name(HTTP_HOST) + b"\x00\x01\x00\x01"
    r += b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", 60, 4) + ip4(WEB_IP)
    add(2.00, udp_frame(GATEWAY_MAC, CLIENT_MAC, CLIENT_IP, GATEWAY_IP, 53001, 53, q))
    add(2.02, udp_frame(CLIENT_MAC, GATEWAY_MAC, GATEWAY_IP, CLIENT_IP, 53, 53001, r))
    # 8-17. HTTP GET + respons 200 (TCP lengkap)
    c, s, cp, sp = CLIENT_IP, WEB_IP, 49200, 80
    cs, ss = 1000, 5000
    req = (
        f"GET {HTTP_URI} HTTP/1.1\r\nHost: {HTTP_HOST}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n\r\n"
    ).encode()
    resp = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
        + f"Content-Length: {len(HTTP_BODY)}\r\n\r\n".encode() + HTTP_BODY
    )

    def c2s(t, flags, payload=b""):
        add(t, ether(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(c, s, 6, tcp(c, s, cp, sp, cs, ss, flags, payload))))

    def s2c(t, flags, payload=b""):
        add(t, ether(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(s, c, 6, tcp(s, c, sp, cp, ss, cs, flags, payload))))

    c2s(2.10, SYN)
    cs += 1
    s2c(2.15, SYN | ACK)
    ss += 1
    c2s(2.16, ACK)
    c2s(2.17, PSH | ACK, req)
    cs += len(req)
    s2c(2.25, ACK)
    s2c(2.26, PSH | ACK, resp)
    ss += len(resp)
    c2s(2.27, ACK)
    c2s(2.30, FIN | ACK)
    cs += 1
    s2c(2.31, FIN | ACK)
    ss += 1
    c2s(2.32, ACK)
    # 18-20. TLS: handshake TCP + ClientHello ber-SNI, tanpa key log (tidak bisa didekripsi)
    c, s, cp, sp = CLIENT_IP, TLS_IP, 49201, 443
    cs, ss = 7000, 9000
    c2s(3.00, SYN)
    cs += 1
    s2c(3.05, SYN | ACK)
    ss += 1
    c2s(3.06, ACK)
    hello = client_hello(TLS_SNI)
    c2s(3.07, PSH | ACK, hello)
    # 22-23. ICMP echo
    icmp = b"\x08\x00\x00\x00\x00\x01\x00\x01" + b"nfp-uji"
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    add(4.00, ether(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(CLIENT_IP, "198.51.100.7", 1, icmp)))
    return out


def write_pcap(path, nanosecond=False, big_endian=False, extra=()):
    """extra: paket tambahan (mis. tls_packets) yang disisipkan setelah lalu lintas dasar."""
    e = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    data = bytearray(struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 262144, 1))
    for t, frame in [*packets(), *extra]:
        sec = START + int(t)
        frac = round((t - int(t)) * (1_000_000_000 if nanosecond else 1_000_000))
        data += struct.pack(e + "IIII", sec, frac, len(frame), len(frame)) + frame
    path.write_bytes(bytes(data))
    return path


def _block(btype, body):
    pad = body + b"\0" * (-len(body) % 4)
    n = 12 + len(pad)
    return struct.pack("<II", btype, n) + pad + struct.pack("<I", n)


def _opt(code, value):
    return struct.pack("<HH", code, len(value)) + value + b"\0" * (-len(value) % 4)


def write_pcapng(path, keylog=None, extra=()):
    """pcapng dengan resolusi waktu nanodetik. keylog (bytes) ditanam sebagai DSB."""
    data = bytearray(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
    data += _block(1, struct.pack("<HHI", 1, 0, 262144) + _opt(9, b"\x09") + _opt(0, b""))
    if keylog is not None:
        data += _block(0x0A, struct.pack("<II", 0x544C534B, len(keylog)) + keylog)
    for t, frame in [*packets(), *extra]:
        ts = (START * 1_000_000_000) + round(t * 1_000_000_000)
        body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(frame), len(frame)) + frame
        data += _block(6, body)
    path.write_bytes(bytes(data))
    return path


PACKET_COUNT = len(packets())


# ---------- Sesi HTTPS sungguhan (untuk uji dekripsi key log / DSB) ----------

TLS_HOST = "rahasia.contoh.test"
TLS_URI = "/rahasia.txt"
TLS_BODY = b"ISI-TERDEKRIPSI: objek HTTPS uji Network Forensics Pipeline\n" * 4


def make_cert(workdir):
    """Sertifikat self-signed sekali pakai via openssl CLI. Return (cert, key) atau None bila openssl tidak ada."""
    import shutil
    import subprocess

    exe = shutil.which("openssl")
    if not exe:
        return None
    cert, key = workdir / "uji-cert.pem", workdir / "uji-key.pem"
    subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={TLS_HOST}",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return cert, key


def tls_packets(cert, key, keylog_path):
    """Handshake TLS + satu GET/200 lewat MemoryBIO, dibungkus TCP. Rahasia sesi ditulis ke keylog_path."""
    import ssl

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE
    client_ctx.keylog_filename = str(keylog_path)
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=TLS_HOST)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    chunks = []  # (arah, bytes)

    def shuttle():
        moved = False
        if c_out.pending:
            data = c_out.read()
            chunks.append(("c2s", data))
            s_in.write(data)
            moved = True
        if s_out.pending:
            data = s_out.read()
            chunks.append(("s2c", data))
            c_in.write(data)
            moved = True
        return moved

    done = {"c": False, "s": False}
    for _ in range(20):
        for side, obj in (("c", client), ("s", server)):
            if not done[side]:
                try:
                    obj.do_handshake()
                    done[side] = True
                except ssl.SSLWantReadError:
                    pass
        if not shuttle() and all(done.values()):
            break
    req = f"GET {TLS_URI} HTTP/1.1\r\nHost: {TLS_HOST}\r\nUser-Agent: {USER_AGENT}\r\n\r\n".encode()
    client.write(req)
    shuttle()
    server.read(65536)
    server.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                 + f"Content-Length: {len(TLS_BODY)}\r\n\r\n".encode() + TLS_BODY)
    shuttle()
    client.read(65536)

    out = []
    c, s, cp, sp = CLIENT_IP, "203.0.113.30", 49300, 443
    seq = {"c2s": 20000, "s2c": 40000}
    t = [5.0]

    def send(direction, flags, payload=b""):
        t[0] += 0.01
        src, dst, sport, dport = (c, s, cp, sp) if direction == "c2s" else (s, c, sp, cp)
        other = "s2c" if direction == "c2s" else "c2s"
        smac, dmac = (CLIENT_MAC, GATEWAY_MAC) if direction == "c2s" else (GATEWAY_MAC, CLIENT_MAC)
        seg = tcp(src, dst, sport, dport, seq[direction], seq[other], flags, payload)
        out.append((t[0], ether(dmac, smac, 0x0800, ipv4(src, dst, 6, seg))))
        seq[direction] += len(payload) + (1 if flags & (SYN | FIN) else 0)

    send("c2s", SYN)
    send("s2c", SYN | ACK)
    send("c2s", ACK)
    for direction, data in chunks:
        for i in range(0, len(data), 1400):
            send(direction, PSH | ACK, data[i:i + 1400])
    send("c2s", FIN | ACK)
    send("s2c", FIN | ACK)
    send("c2s", ACK)
    return out
