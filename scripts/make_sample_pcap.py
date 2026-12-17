"""Buat rekaman sintetis untuk mencoba nfp collect/extract dan rule tanpa bukti asli.

    python scripts/make_sample_pcap.py --out sampel/contoh.pcap
    python scripts/make_sample_pcap.py --out sampel/https.pcap --tls          # + sesi HTTPS & sslkeys.log
    python scripts/make_sample_pcap.py --out sampel/https.pcapng --tls --dsb  # key log tertanam (DSB)

Isi: ARP, DHCP (host DESKTOP-NFP01), NBNS, Kerberos AS-REQ (alice), DNS, HTTP GET payload.bin,
TLS ClientHello ber-SNI tanpa key log, ICMP. Opsi --tls menambah satu sesi HTTPS sungguhan
(butuh openssl) beserta key log-nya. Tidak ada muatan berbahaya.
"""
import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "unit"))
import pcapgen  # noqa: E402


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True, type=Path, help="berkas keluaran (.pcap atau .pcapng)")
    p.add_argument("--pcapng", action="store_true", help="tulis pcapng (otomatis bila --out berakhiran .pcapng)")
    p.add_argument("--tls", action="store_true", help="tambah sesi HTTPS sungguhan + key log (butuh openssl)")
    p.add_argument("--dsb", action="store_true", help="tanam key log ke pcapng (Decryption Secrets Block)")
    p.add_argument("--keylog", type=Path, help="lokasi key log (default: <nama-out>.keylog, ikut di-ignore git)")
    a = p.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    pcapng = a.pcapng or a.dsb or a.out.suffix == ".pcapng"
    extra, keylog = [], None
    if a.tls or a.dsb:
        keylog = a.keylog or a.out.with_name(a.out.stem + ".keylog")
        with tempfile.TemporaryDirectory() as tmp:
            pair = pcapgen.make_cert(Path(tmp))
            if not pair:
                sys.exit("openssl tidak ditemukan; jalankan tanpa --tls atau di image worker")
            keylog.unlink(missing_ok=True)
            extra = pcapgen.tls_packets(*pair, keylog)
    if pcapng:
        pcapgen.write_pcapng(a.out, keylog=keylog.read_bytes() if a.dsb else None, extra=extra)
    else:
        pcapgen.write_pcap(a.out, extra=extra)
    print(f"rekaman : {a.out} ({pcapgen.PACKET_COUNT + len(extra)} paket, {'pcapng' if pcapng else 'pcap'})")
    if keylog:
        print(f"key log : {keylog}{' (juga tertanam sebagai DSB)' if a.dsb else ''}")


if __name__ == "__main__":
    main()
