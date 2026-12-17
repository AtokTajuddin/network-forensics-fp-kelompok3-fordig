"""Perintah `nfp collect`."""
from pathlib import Path

from nfp.collect.collect import CollectError, collect
from nfp.protect import CustodyError


def register_commands(sub):
    p = sub.add_parser("collect", help="Modul 1: validasi bukti, catat hash awal, salinan kerja, manifest.json")
    p.add_argument("--pcap", required=True, type=Path, help="berkas bukti .pcap/.pcapng (hanya dibaca)")
    p.add_argument("--keylog", type=Path, help="TLS key log opsional (format SSLKEYLOGFILE)")
    p.add_argument("--case", required=True, type=Path, help="direktori kasus baru")
    p.add_argument("--capinfos", default="capinfos", help="lokasi capinfos (default dari PATH)")
    p.set_defaults(func=cmd_collect)


def cmd_collect(args):
    try:
        m, log = collect(args.pcap, args.case, keylog=args.keylog, capinfos=args.capinfos)
    except (CollectError, CustodyError) as exc:
        print(f"Collect gagal: {exc}")
        return 2
    cap = m["capinfos"]
    print(f"Kasus        : {args.case.resolve()}")
    print(f"Bukti        : {m['file_name']} ({m['format']}, {m['size_bytes']} byte)")
    print(f"SHA-256      : {m['sha256']}")
    print(f"Paket        : {m['packet_count']}")
    print(f"Rentang UTC  : {m['first_packet_utc']} s.d. {m['last_packet_utc']}")
    print(f"TLS key log  : {m['keylog_status']}")
    print(f"Jam lokal    : UTC{m['local_clock']['utc_offset']} ({m['local_clock']['timezone']})")
    print(f"capinfos     : {'tidak tersedia' if not cap else 'cocok' if cap.get('match') else 'BERBEDA'}")
    print(f"Salinan kerja: {m['working_copy']}")
    for w in m["warnings"]:
        print(f"  [!] {w}")
    print(f"Hash log     : {log.head}")
    return 0
