"""Baca struktur berkas pcap/pcapng tanpa pustaka luar, hanya untuk validasi dan ringkasan.

Format dikenali dari magic number, bukan ekstensi:
    pcap   : a1b2c3d4 (mikrodetik) / a1b23c4d (nanodetik), little atau big endian
    pcapng : 0a0d0d0a (Section Header Block) + byte-order magic 1a2b3c4d

Berkas dibuka hanya untuk dibaca. Struktur yang tidak konsisten (header salah, panjang blok
tidak cocok, paket terpotong) ditolak dengan CaptureError yang menyebut offset kerusakan.
"""
import datetime as dt
import struct
from dataclasses import dataclass, field

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),  # little endian, mikrodetik -> faktor ke nanodetik
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),  # nanodetik
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
DSB_TYPES = {0x544C534B: "TLS key log", 0x57474B4C: "WireGuard key log", 0x5A4E574B: "ZigBee NWK key",
             0x5A415053: "ZigBee APS key", 0x534B4A53: "SSH key log", 0x4F504643: "OPC UA key log"}
MAX_PACKET = 0x10000000  # 256 MiB, batas wajar satu paket; lebih dari itu pasti header rusak
LINKTYPES = {0: "NULL", 1: "ETHERNET", 101: "RAW", 105: "IEEE802_11", 113: "LINUX_SLL", 127: "IEEE802_11_RADIOTAP",
             228: "IPV4", 229: "IPV6", 276: "LINUX_SLL2"}


class CaptureError(Exception):
    """Berkas bukan pcap/pcapng yang utuh."""


@dataclass
class CaptureInfo:
    format: str  # "pcap" atau "pcapng"
    byte_order: str  # "little" atau "big"
    ts_resolution: str  # mis. "mikrodetik", "nanodetik", "campuran"
    packet_count: int = 0
    first_ns: int | None = None  # waktu paling awal (epoch nanodetik)
    last_ns: int | None = None  # waktu paling akhir
    out_of_order: int = 0  # paket yang waktunya mundur dari paket sebelumnya
    link_types: list = field(default_factory=list)
    snaplen: int | None = None
    thiszone: int | None = None  # pcap: koreksi GMT di header (hampir selalu 0)
    sections: int = 0
    interfaces: int = 0
    dsb: list = field(default_factory=list)  # Decryption Secrets Block: [{"type", "size_bytes"}]
    last_seen: int | None = field(default=None, repr=False)  # waktu paket sebelumnya, untuk out_of_order

    def as_dict(self):
        return {
            "byte_order": self.byte_order,
            "ts_resolution": self.ts_resolution,
            "link_types": [LINKTYPES.get(x, str(x)) for x in self.link_types],
            "snaplen": self.snaplen,
            "thiszone": self.thiszone,
            "sections": self.sections,
            "interfaces": self.interfaces,
            "out_of_order_packets": self.out_of_order,
        }


def ns_to_utc(ns):
    """Epoch nanodetik -> ISO 8601 UTC dengan 6 digit pecahan (sama dengan Zeek)."""
    if ns is None:
        return None
    sec, rem = divmod(ns, 1_000_000_000)
    t = dt.datetime.fromtimestamp(sec, dt.timezone.utc).replace(microsecond=rem // 1000)
    return t.isoformat(timespec="microseconds").replace("+00:00", "Z")


def sniff(head):
    """Kenali format dari 4 byte pertama. Return "pcap", "pcapng", atau None."""
    if head[:4] in PCAP_MAGIC:
        return "pcap"
    if head[:4] == PCAPNG_SHB:
        return "pcapng"
    return None


def read_capture(path):
    with open(path, "rb") as f:  # hanya baca; bukti asli tidak pernah dibuka untuk ditulis
        return parse_capture(f.read())


def parse_capture(data):
    """Validasi dan ringkas isi berkas yang sudah dibaca ke memori."""
    kind = sniff(data)
    if kind == "pcap":
        return _pcap(data)
    if kind == "pcapng":
        return _pcapng(data)
    hint = _guess(data)
    raise CaptureError(
        f"bukan berkas pcap/pcapng: magic number {data[:4].hex() or '(berkas kosong)'}{hint}"
    )


def _guess(data):
    for magic, name in ((b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "ZIP"), (b"7z\xbc\xaf", "7z"),
                        (b"\xfd7zXZ", "xz"), (b"(\xb5/\xfd", "zstd"), (b"\x00\x00\x01\xba", "MPEG"),
                        (b"XCP\x00", "NetMon"), (b"\x00\x00\x00\x00\x00\x00", "nol semua")):
        if data.startswith(magic):
            return f" (kemungkinan {name}; ekstrak dulu bila berupa arsip)"
    return ""


def _track(info, ns):
    if info.last_seen is not None and ns < info.last_seen:
        info.out_of_order += 1
    info.last_seen = ns
    info.first_ns = ns if info.first_ns is None else min(info.first_ns, ns)
    info.last_ns = ns if info.last_ns is None else max(info.last_ns, ns)


def _pcap(data):
    if len(data) < 24:
        raise CaptureError(f"header pcap terpotong: {len(data)} dari 24 byte")
    e, factor = PCAP_MAGIC[data[:4]]
    major, minor, thiszone, _sigfigs, snaplen, network = struct.unpack(e + "HHiIII", data[4:24])
    if major != 2:
        raise CaptureError(f"versi pcap {major}.{minor} tidak didukung (harus 2.x)")
    info = CaptureInfo("pcap", "little" if e == "<" else "big", "mikrodetik" if factor == 1000 else "nanodetik",
                       link_types=[network & 0x0FFFFFFF], snaplen=snaplen, thiszone=thiszone, sections=1, interfaces=1)
    off = 24
    while off < len(data):
        n = info.packet_count + 1
        if off + 16 > len(data):
            raise CaptureError(f"header paket ke-{n} terpotong di offset {off} (berkas tidak utuh)")
        sec, frac, incl, orig = struct.unpack(e + "IIII", data[off:off + 16])
        limit = max(snaplen, 262144) if snaplen else MAX_PACKET
        if incl > min(limit, MAX_PACKET):
            raise CaptureError(f"paket ke-{n} di offset {off}: panjang {incl} byte melebihi snaplen, header rusak")
        if frac >= 1_000_000_000 // factor:
            raise CaptureError(f"paket ke-{n} di offset {off}: pecahan detik {frac} tidak valid, header rusak")
        if off + 16 + incl > len(data):
            raise CaptureError(f"data paket ke-{n} terpotong di offset {off} (berkas tidak utuh)")
        # thiszone hanya dicatat; libpcap dan Wireshark juga mengabaikannya (stempel sudah UTC).
        _track(info, sec * 1_000_000_000 + frac * factor)
        info.packet_count = n
        off += 16 + incl
    return info


def _tsresol(raw):
    """Nilai opsi if_tsresol -> jumlah unit per detik."""
    return 2 ** (raw & 0x7F) if raw & 0x80 else 10 ** raw


def _options(body, e):
    """Pecah opsi pcapng menjadi {kode: [nilai]}."""
    out, off = {}, 0
    while off + 4 <= len(body):
        code, length = struct.unpack(e + "HH", body[off:off + 4])
        if code == 0:
            break
        value = body[off + 4:off + 4 + length]
        if len(value) != length:
            raise CaptureError("opsi pcapng terpotong")
        out.setdefault(code, []).append(value)
        off += 4 + length + (-length % 4)
    return out


def _pcapng(data):
    info = CaptureInfo("pcapng", "little", "")
    resolutions = set()
    ifaces = []  # (units_per_sec, tsoffset) per interface dalam section aktif
    e = "<"
    off = 0
    while off < len(data):
        if off + 12 > len(data):
            raise CaptureError(f"blok pcapng terpotong di offset {off} (berkas tidak utuh)")
        if data[off:off + 4] == PCAPNG_SHB:
            bom = data[off + 8:off + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                e = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                e = ">"
            else:
                raise CaptureError(f"byte-order magic pcapng tidak valid di offset {off}")
            if info.sections == 0:
                info.byte_order = "little" if e == "<" else "big"
            info.sections += 1
            ifaces = []
        btype, blen = struct.unpack(e + "II", data[off:off + 8])
        if blen < 12 or blen % 4 or off + blen > len(data):
            raise CaptureError(f"panjang blok pcapng tidak valid di offset {off}: {blen} byte")
        (tail,) = struct.unpack(e + "I", data[off + blen - 4:off + blen])
        if tail != blen:
            raise CaptureError(f"panjang akhir blok di offset {off} tidak cocok ({tail} != {blen}), berkas rusak")
        body = data[off + 8:off + blen - 4]
        if btype == 0x0A0D0D0A:
            major = struct.unpack(e + "H", body[4:6])[0]
            if major != 1:
                raise CaptureError(f"versi pcapng {major} tidak didukung (harus 1.x)")
        elif btype == 1:  # Interface Description Block
            if len(body) < 8:
                raise CaptureError(f"Interface Description Block di offset {off} terlalu pendek")
            link, _, snap = struct.unpack(e + "HHI", body[:8])
            opts = _options(body[8:], e)
            units = _tsresol(opts[9][0][0]) if 9 in opts and opts[9][0] else 1_000_000
            tsoff = struct.unpack(e + "q", opts[14][0])[0] if 14 in opts and len(opts[14][0]) == 8 else 0
            ifaces.append((units, tsoff))
            resolutions.add(units)
            info.interfaces += 1
            if link not in info.link_types:
                info.link_types.append(link)
            info.snaplen = snap if info.snaplen is None else max(info.snaplen, snap)
        elif btype in (6, 2):  # Enhanced Packet Block / Packet Block (lama)
            if len(body) < 20:
                raise CaptureError(f"blok paket di offset {off} terlalu pendek")
            if btype == 6:
                iface, hi, lo, cap, _orig = struct.unpack(e + "IIIII", body[:20])
            else:
                iface, _drops, hi, lo, cap, _orig = struct.unpack(e + "HHIIII", body[:20])
            if iface >= len(ifaces):
                raise CaptureError(f"paket di offset {off} menunjuk interface {iface} yang tidak ada")
            if 20 + cap > len(body):
                raise CaptureError(f"data paket di offset {off} melebihi panjang blok, berkas rusak")
            units, tsoff = ifaces[iface]
            raw = (hi << 32) | lo
            sec, rem = divmod(raw, units)
            _track(info, (sec + tsoff) * 1_000_000_000 + rem * 1_000_000_000 // units)
            info.packet_count += 1
        elif btype == 3:  # Simple Packet Block: tanpa waktu
            if not ifaces:
                raise CaptureError(f"Simple Packet Block di offset {off} tanpa interface")
            info.packet_count += 1
        elif btype == 0x0A:  # Decryption Secrets Block
            if len(body) < 8:
                raise CaptureError(f"Decryption Secrets Block di offset {off} terlalu pendek")
            stype, slen = struct.unpack(e + "II", body[:8])
            info.dsb.append({"type": DSB_TYPES.get(stype, f"0x{stype:08x}"), "size_bytes": slen})
        off += blen
    if info.sections == 0:
        raise CaptureError("pcapng tanpa Section Header Block")
    info.ts_resolution = _resolution_label(resolutions)
    return info


def _resolution_label(resolutions):
    names = {1_000_000: "mikrodetik", 1_000_000_000: "nanodetik", 1_000: "milidetik"}
    if not resolutions:
        return "-"
    if len(resolutions) > 1:
        return "campuran"
    (r,) = resolutions
    return names.get(r, f"1/{r} detik")
