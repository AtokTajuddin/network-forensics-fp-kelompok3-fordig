"""Perintah `nfp extract`."""
from pathlib import Path

from nfp.extract.common import ExtractError
from nfp.extract.extract import extract
from nfp.protect import CustodyError, CustodyLog


def register_commands(sub):
    p = sub.add_parser("extract", help="Modul 3: Zeek JSON, packets.sqlite, http_objects/, hosts.json")
    p.add_argument("--case", required=True, type=Path, help="direktori kasus hasil 'nfp collect'")
    p.add_argument("--zeek", default="zeek", help="lokasi zeek (default dari PATH)")
    p.add_argument("--tshark", default="tshark", help="lokasi tshark (default dari PATH)")
    p.add_argument("--close", action="store_true",
                   help="tutup custody.jsonl setelah ekstraksi (hanya untuk uji modul tanpa Detect/Report)")
    p.set_defaults(func=cmd_extract)


def cmd_extract(args):
    try:
        log = CustodyLog(args.case)
        s = extract(args.case, log=log, zeek=args.zeek, tshark=args.tshark)
    except (ExtractError, CustodyError) as exc:
        print(f"Extract gagal: {exc}")
        return 2
    print(f"Kasus        : {args.case.resolve()}")
    print(f"Zeek         : {s['tools']['zeek']} ({', '.join(f'{k}={v}' for k, v in s['zeek_logs'].items())})")
    print(f"tshark       : {s['tools']['tshark']}")
    p = s["packets"]
    print(f"Frame        : {p['frames']} (IP {p['ip_frames']}, ber-zeek_uid {p['with_zeek_uid']}, "
          f"terdekripsi {p['decrypted_frames']})")
    c = s["consistency"]
    print(f"Konsistensi  : koneksi TCP Zeek {c['zeek_tcp_connections']} vs tcp.stream {c['tshark_tcp_streams']} "
          f"-> {'cocok' if c['match'] else 'BERBEDA'}")
    tls = s["tls_sessions"]
    print(f"Sesi TLS     : {len(tls)} (terdekripsi {sum(t['decrypted'] for t in tls)}), key log: {s['keylog_status']}")
    o = s["http_objects"]
    print(f"Objek HTTP   : {o['entries']} entri, {o['unique_files']} berkas unik (terdekripsi {o['decrypted']})")
    print(f"Host         : {s['hosts']}")
    for w in s["warnings"]:
        print(f"  [!] {w}")
    if args.close:
        print(f"Kasus ditutup, hash akhir (simpan terpisah): {log.close()}")
    else:
        print(f"Hash log     : {log.head}")
    return 0
