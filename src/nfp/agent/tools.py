"""Lima operasi baca. Argumen model tidak pernah menjadi path, ekspresi Python, atau SQL."""

import re
from contextlib import closing
from ipaddress import ip_address
from itertools import islice

from .evidence import (
    Evidence,
    domain_key,
    domains,
    endpoint,
    epoch,
    flow,
    uids,
)

TOOLS = {
    "query_alerts": "category?, min_score?, host?, frame_number?, limit?, offset?",
    "get_host_profile": "ip_or_hostname",
    "query_zeek": "log_type (conn/dns/http/ssl/files), filter_expr? {uid?,ip?,domain?,start_utc?,end_utc?}, limit?",
    "lookup_packets": "zeek_uid ATAU ip, port, window [start_utc,end_utc], limit?",
    "get_http_object_meta": "sha256 ATAU filename",
}


def page(rows, limit, offset=0):
    if type(limit) is not int or not 1 <= limit <= 100 or type(offset) is not int or not 0 <= offset < 10**9:
        raise ValueError("limit harus 1..100 dan offset bilangan nonnegatif.")
    return list(islice(rows, offset, offset + limit))


def packet_filter(frames):
    return "frame.number in {" + ", ".join(map(str, frames)) + "}" if frames else ""


class CaseTools:
    def __init__(self, case):
        self.data = Evidence(case)
        self.alert_scope = None

    def call(self, name, args):
        if name not in TOOLS or not isinstance(args, dict):
            raise ValueError("Tool atau argumen tidak diizinkan.")
        return getattr(self, name)(**args)

    def query_alerts(self, category=None, min_score=0, host=None, limit=20, offset=0, frame_number=None):
        if frame_number is not None and (type(frame_number) is not int or frame_number < 0):
            raise ValueError("Nomor frame harus bilangan bulat nonnegatif.")
        if type(min_score) not in (int, float) or not 0 <= min_score <= 100:
            raise ValueError("Skor harus antara 0 dan 100.")
        ips = {host}
        if host:
            ips.update(h["ip"] for h in self.get_host_profile(host))
        return page(
            (
                a
                for a in (self.data.alerts.values() if self.alert_scope is None else self.alert_scope)
                if (not category or a["type"] == category)
                and (frame_number is None or frame_number in a["frame_number"])
                and a["score"] >= min_score
                and (not host or any(endpoint(a[k])[0] in ips for k in ("src", "dst")))
            ),
            limit,
            offset,
        )

    def get_host_profile(self, ip_or_hostname):
        fields = {"ip", "mac", "hostname", "user_agents", "role"}
        key = ip_or_hostname.casefold()
        return page(
            (
                {k: v for k, v in h.items() if k in fields}
                for h in self.data.hosts
                if key and key in (h["ip"].casefold(), (h.get("hostname") or "").casefold())
            ),
            20,
        )

    def query_zeek(self, log_type, filter_expr=None, limit=20):
        f = {} if filter_expr is None else filter_expr
        if not isinstance(f, dict) or f.keys() - {"uid", "ip", "domain", "start_utc", "end_utc"}:
            raise ValueError("Filter Zeek tidak diizinkan.")
        start = epoch(f["start_utc"]) if "start_utc" in f else None
        end = epoch(f["end_utc"]) if "end_utc" in f else None

        def matches(r):
            return (
                ("uid" not in f or f["uid"] in uids(r))
                and ("ip" not in f or f["ip"] in (r.get("id.orig_h"), r.get("id.resp_h")))
                and ("domain" not in f or domain_key(f["domain"]) in domains(r))
                and (start is None or start <= epoch(r["ts"]))
                and (end is None or epoch(r["ts"]) <= end)
            )

        return page((r for r in self.data.log(log_type) if matches(r)), limit)

    def lookup_packets(self, zeek_uid=None, ip=None, port=None, window=None, limit=100):
        if zeek_uid and ip is port is window is None:
            conn = self.data.connection(zeek_uid)
            ip, port = flow(conn)[0]

            def matches(p):
                return self.data.belongs(p, conn)
        elif (
            zeek_uid is None
            and type(port) is int
            and 0 <= port <= 65535
            and isinstance(window, list)
            and len(window) == 2
        ):
            ip = str(ip_address(ip))
            start, end = map(epoch, window)
            if end < start:
                raise ValueError("Rentang waktu terbalik.")

            def matches(p):
                return start <= epoch(p["ts_utc"]) <= end
        else:
            raise ValueError("Gunakan zeek_uid atau ip + port + window.")
        with closing(self.data.packets(ip=ip, port=port)) as packets:
            numbers = page((p["frame_number"] for p in packets if matches(p)), limit)
        return {"frame_number": numbers, "filter": packet_filter(numbers)}

    def get_http_object_meta(self, sha256=None, filename=None):
        if bool(filename) == bool(sha256) or (sha256 and not re.fullmatch("[0-9a-fA-F]{64}", sha256)):
            raise ValueError("Gunakan filename atau SHA-256 lengkap.")
        return page(
            (
                r
                for r in self.data.objects
                if (filename and filename == r.get("filename"))
                or (sha256 and sha256.lower() == r.get("sha256", "").lower())
            ),
            20,
        )
