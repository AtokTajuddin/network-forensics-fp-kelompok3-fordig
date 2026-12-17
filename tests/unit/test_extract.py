"""Uji Modul 3 (Extract) yang tidak butuh Zeek: pemetaan zeek_uid, profil host, skema packets.sqlite.

Bagian yang memanggil tshark dilewati bila tshark tidak terpasang. Uji penuh dengan Zeek ada di
tests/integration/test_collect_extract.py.
Bash : PYTHONPATH=src python -m unittest discover -s tests/unit -p "test_extract.py" -v
"""
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import pcapgen

from nfp.agent.evidence import Evidence
from nfp.extract.common import AGG, SEP, epoch_ns, iso_ns, iter_rows, ns_utc, zeek_ns
from nfp.extract.hosts import build_hosts, is_external, is_internal
from nfp.extract.packets import FIELDS, assign_uids, parse_rows, write_db


def row(n, t, src, dst, sport=None, dport=None, proto=None, **extra):
    ns = (pcapgen.START + t) * 10**9
    base = {
        "frame_number": n, "ts_ns": ns, "ts_utc": ns_utc(ns), "ts_epoch": ns / 1e9, "length": 60,
        "src_mac": None, "src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "proto": proto,
        "tcp_stream": None, "zeek_uid": None, "protocols": None, "app_proto": None, "decrypted": 0,
        "nbns_name": None, "kerberos_client": None, "dhcp_hostname": None, "dns_query": None,
        "http_method": None, "http_host": None, "http_uri": None, "http_user_agent": None, "tls_sni": None,
    }
    base.update(extra)
    return base


def conn(uid, t, a, ap, b, bp, proto="tcp", duration=1.0):
    # ts berupa detik epoch (float), sama dengan keluaran Zeek
    return {"uid": uid, "ts": pcapgen.START + t + 0.0, "id.orig_h": a, "id.orig_p": ap,
            "id.resp_h": b, "id.resp_p": bp, "proto": proto, "duration": duration}


class TimeTest(unittest.TestCase):
    def test_conversions_keep_microseconds(self):
        self.assertEqual(epoch_ns("1793329200.123456789"), 1793329200123456789)
        self.assertEqual(epoch_ns("1793329200.5"), 1793329200500000000)
        self.assertEqual(ns_utc(1793329200123456789), "2026-10-30T03:00:00.123456Z")
        self.assertEqual(iso_ns("2026-10-30T03:00:00.123456Z"), 1793329200123456000)
        # ts Zeek: epoch (bawaan, dipakai Detect) maupun ISO; tanpa galat pembulatan float
        self.assertEqual(zeek_ns(1793329200.123456), 1793329200123456000)
        self.assertEqual(zeek_ns(1793329200), 1793329200000000000)
        self.assertEqual(zeek_ns("2026-10-30T03:00:00.123456Z"), 1793329200123456000)

    def test_iter_rows_does_not_split_on_aggregator(self):
        # str.splitlines() memotong di \x1e; iter_rows harus tetap satu baris.
        out = f"4{SEP}a{AGG}b{SEP}\n5{SEP}{SEP}\n"
        rows = list(iter_rows(out, ["frame.number", "x", "y"], ["frame.number", "x"]))
        self.assertEqual(rows, [{"frame.number": ["4"], "x": ["a", "b"]}, {"frame.number": ["5"], "x": []}])


class AssignUidTest(unittest.TestCase):
    def test_tuple_time_and_stream(self):
        conns = [
            conn("C1", 1, "10.0.0.23", 49200, "203.0.113.10", 80, duration=0.5),
            conn("C2", 10, "10.0.0.23", 49200, "203.0.113.10", 80),  # port dipakai ulang
            conn("D1", 2, "10.0.0.23", 53001, "10.0.0.1", 53, proto="udp", duration=0.1),
            conn("I1", 3, "10.0.0.23", 8, "198.51.100.7", 0, proto="icmp"),
        ]
        rows = [
            row(1, 1, "10.0.0.23", "203.0.113.10", 49200, 80, "tcp", tcp_stream=0),
            row(2, 1, "203.0.113.10", "10.0.0.23", 80, 49200, "tcp", tcp_stream=0),  # arah balik
            row(3, 5, "10.0.0.23", "203.0.113.10", 49200, 80, "tcp", tcp_stream=0),  # ACK penutup di luar duration
            row(4, 10, "10.0.0.23", "203.0.113.10", 49200, 80, "tcp", tcp_stream=1),
            row(5, 2, "10.0.0.1", "10.0.0.23", 53, 53001, "udp"),
            row(6, 3, "10.0.0.23", "198.51.100.7", 8, 0, "icmp"),
            row(7, 0, "10.0.0.23", "203.0.113.10", 49200, 80, "tcp", tcp_stream=9),  # sebelum koneksi mana pun
            row(8, 4, None, None),  # ARP
        ]
        assign_uids(rows, conns)
        self.assertEqual([r["zeek_uid"] for r in rows], ["C1", "C1", "C1", "C2", "D1", "I1", None, None])


class HostsTest(unittest.TestCase):
    def test_internal_ranges(self):
        self.assertTrue(is_internal("10.1.2.3"))
        self.assertTrue(is_internal("fe80::1"))
        self.assertFalse(is_internal("203.0.113.10"))  # TEST-NET bukan LAN walau is_private di Python
        self.assertTrue(is_external("203.0.113.10"))
        self.assertFalse(is_external("0.0.0.0"))
        self.assertFalse(is_external("255.255.255.255"))

    def test_profile_with_source_frames(self):
        c, g = "10.0.0.23", "10.0.0.1"
        rows = [
            row(1, 0, "0.0.0.0", "255.255.255.255", 68, 67, "udp", src_mac="00:11:22:33:44:55",
                dhcp_hostname="DHCP-NAMA"),
            row(2, 1, c, "10.0.0.255", 137, 137, "udp", src_mac="00:11:22:33:44:55", nbns_name="DESKTOP-NFP01"),
            row(3, 2, c, "10.0.0.5", 50001, 88, "udp", src_mac="00:11:22:33:44:55", kerberos_client="DESKTOP-NFP01$"),
            row(4, 3, c, "10.0.0.5", 50002, 88, "udp", src_mac="00:11:22:33:44:55", kerberos_client="alice"),
            row(5, 4, g, c, 53, 53001, "udp", src_mac="00:11:22:33:44:01"),
            row(6, 5, "203.0.113.10", c, 80, 49200, "tcp", src_mac="00:11:22:33:44:01"),
            row(7, 6, c, "203.0.113.10", 49200, 80, "tcp", src_mac="00:11:22:33:44:55", http_user_agent="UA-TLS"),
            row(8, 7, "10.0.0.50", "203.0.113.10", 1234, 80, "tcp", src_mac="00:11:22:33:44:50"),
        ]
        zeek = {"http": [{"id.orig_h": c, "user_agent": "Mozilla/5.0 (Windows NT 10.0)"}],
                "dhcp": [{"host_name": "LAPTOP-50", "assigned_addr": "10.0.0.50", "mac": "00:11:22:33:44:50"}],
                "kerberos": []}
        hosts = {h["ip"]: h for h in build_hosts(rows, zeek)}
        self.assertEqual(sorted(hosts), ["10.0.0.1", "10.0.0.23", "10.0.0.50"])  # tanpa IP publik / 0.0.0.0
        h = hosts[c]
        self.assertEqual((h["hostname"], h["hostname_source"], h["username"]), ("DESKTOP-NFP01", "nbns", "alice"))
        self.assertEqual(h["profile_frames"], {"mac": 2, "hostname": 2, "username": 4})
        self.assertEqual(h["user_agents"], ["Mozilla/5.0 (Windows NT 10.0)", "UA-TLS"])
        self.assertEqual(h["role"], "klien Windows")
        self.assertEqual(hosts[g]["role"], "gateway, server DNS")
        self.assertEqual((hosts["10.0.0.50"]["hostname"], hosts["10.0.0.50"]["hostname_source"]),
                         ("LAPTOP-50", "dhcp"))
        self.assertNotIn("hostname", hosts["10.0.0.50"]["profile_frames"])  # DHCP tidak dari frame host itu

    def test_machine_account_as_hostname_fallback(self):
        rows = [row(1, 0, "10.0.0.9", "10.0.0.5", 50001, 88, "udp", kerberos_client="SRV-01$")]
        (h,) = build_hosts(rows, {})
        self.assertEqual((h["hostname"], h["hostname_source"], h["username"]), ("SRV-01", "kerberos", None))


class PacketsDbTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.case = Path(tmp.name)

    def test_schema_readable_by_agent(self):
        rows = [row(1, 0, "10.0.0.23", "203.0.113.10", 49200, 80, "tcp", tcp_stream=0, zeek_uid="C1",
                    src_mac="00:11:22:33:44:55", nbns_name="DESKTOP-NFP01"),
                row(2, 1, None, None)]
        write_db(rows, self.case / "packets.sqlite", {"pcap_sha256": "x"})
        self.assertFalse((self.case / "packets.sqlite.tmp").exists())
        self.assertFalse(list(self.case.glob("*-journal")))
        packets = list(Evidence(self.case).packets(numbers=[1, 2]))
        self.assertEqual(packets[0]["zeek_uid"], "C1")
        self.assertEqual(packets[0]["tcp_stream"], 0)
        self.assertEqual(packets[0]["nbns_name"], "DESKTOP-NFP01")
        self.assertIsNone(packets[1]["src_ip"])
        with closing(sqlite3.connect(self.case / "packets.sqlite")) as db:
            self.assertEqual(dict(db.execute("SELECT key, value FROM meta")), {"pcap_sha256": "x"})


@unittest.skipUnless(shutil.which("tshark"), "tshark tidak terpasang")
class TsharkParseTest(unittest.TestCase):
    def test_synthetic_capture(self):
        from nfp.extract.common import run, tshark_cmd

        with tempfile.TemporaryDirectory() as tmp:
            pcap = pcapgen.write_pcap(Path(tmp) / "contoh.pcap")
            cmd, used = tshark_cmd(shutil.which("tshark"), pcap, FIELDS)
            rows = parse_rows(run(cmd, "tshark").stdout, used)
        self.assertEqual(len(rows), pcapgen.PACKET_COUNT)
        by = {r["frame_number"]: r for r in rows}
        self.assertIsNone(by[1]["src_ip"])  # ARP
        self.assertEqual(by[2]["dhcp_hostname"], pcapgen.HOSTNAME)
        self.assertEqual(by[4]["nbns_name"], pcapgen.HOSTNAME)
        self.assertEqual(by[5]["kerberos_client"], pcapgen.USERNAME)
        self.assertEqual(by[6]["dns_query"], pcapgen.HTTP_HOST)
        self.assertEqual((by[11]["http_method"], by[11]["http_uri"], by[11]["http_user_agent"]),
                         ("GET", pcapgen.HTTP_URI, pcapgen.USER_AGENT))
        self.assertEqual(by[21]["tls_sni"], pcapgen.TLS_SNI)
        self.assertEqual((by[22]["proto"], by[22]["src_port"], by[22]["dst_port"]), ("icmp", 8, 0))
        self.assertEqual(by[8]["ts_utc"], "2026-10-30T03:00:02.100000Z")
        json.dumps(rows)  # semua nilai bisa diserialisasi


if __name__ == "__main__":
    unittest.main()
