#!/usr/bin/env python3
"""nfp worker: pcap -> STIX 2.1 bundle proof-carrying + token RFC 3161 + retro-hunt.

  nfp.py queue
      Mode Azure (dipakai job-nfp). Ambil satu pesan BlobCreated dari NFP_QUEUE,
      proses pcap-nya, upload hasil ke cases/<case_id>/<sha256>/, lalu hapus pesan.
  nfp.py run PCAP --case ID --out DIR [--hunt-dir DIR] [--watchlist FILE] [--no-tsa]
      Mode lokal tanpa Azure, untuk tes di laptop.

Env (diisi job.tf): NFP_STORAGE_ACCOUNT, NFP_QUEUE, NFP_MI_CLIENT_ID, NFP_AI_MODE.
Opsional: NFP_TSA_URL (default FreeTSA), NFP_ZEEK_SCRIPTS (default "local ja4").
"""
import argparse
import base64
import datetime as dt
import hashlib
import json
import logging
import os
import re
import struct
import subprocess
import sys
import tempfile
import urllib.request
import uuid
from collections import defaultdict
from pathlib import Path

WORKER_VERSION = "0.1.0"
NS = uuid.UUID("6f1c2a7e-3b0d-5c8e-9a41-6e66702d6b33")  # namespace UUIDv5 pipeline nfp
IDENTITY_NAME = "FP Fordig Kelompok 3 - nfp"
IDENTITY_CREATED = "2026-12-01T00:00:00.000Z"
TSA_URL = os.environ.get("NFP_TSA_URL", "https://freetsa.org/tsr")
ZEEK_SCRIPTS = os.environ.get("NFP_ZEEK_SCRIPTS", "local ja4").split()
DETECTOR_VERSION = "0.1.0"

log = logging.getLogger("nfp")


# ---------- util ----------

def canon(obj) -> bytes:
    """Serialisasi stabil untuk hashing: key terurut, tanpa spasi."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sid(stix_type: str, *parts) -> str:
    """ID deterministik: UUIDv5 dari SHA-256 pcap plus bagian lain (uid Zeek, nama detector)."""
    return f"{stix_type}--{uuid.uuid5(NS, '|'.join(str(p) for p in parts))}"


def iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def safe_case_id(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_-]", "-", s).strip("-")
    return s[:64] or "nocase"


# ---------- pembaca pcap/pcapng (untuk hash per frame) ----------

def iter_frames(path):
    """Yield (frame_number, raw_bytes) dengan penomoran yang sama seperti tshark (mulai 1)."""
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    n = 0
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        off = 24
        while off + 16 <= len(data):
            _, _, incl, _ = struct.unpack(e + "IIII", data[off:off + 16])
            off += 16
            n += 1
            yield n, data[off:off + incl]
            off += incl
        return
    if magic != b"\x0a\x0d\x0d\x0a":
        raise ValueError("format capture tidak dikenal (bukan pcap/pcapng)")
    off, e = 0, "<"
    while off + 12 <= len(data):
        btype = struct.unpack(e + "I", data[off:off + 4])[0]
        if btype == 0x0A0D0D0A:
            e = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack(e + "I", data[off + 4:off + 8])[0]
        if blen < 12:
            raise ValueError("block pcapng rusak")
        body = data[off + 8:off + blen - 4]
        if btype == 6:  # Enhanced Packet Block
            caplen = struct.unpack(e + "I", body[12:16])[0]
            n += 1
            yield n, body[20:20 + caplen]
        elif btype == 3:  # Simple Packet Block
            n += 1
            yield n, body[4:]
        elif btype == 2:  # Packet Block (lama)
            caplen = struct.unpack(e + "I", body[12:16])[0]
            n += 1
            yield n, body[20:20 + caplen]
        off += blen


def frame_hashes(pcap, wanted):
    wanted = set(wanted)
    out = {}
    for num, raw in iter_frames(pcap):
        if num in wanted:
            out[str(num)] = sha256_bytes(raw)
    return out


# ---------- Zeek dan tshark ----------

def run_zeek(pcap: Path, zdir: Path) -> dict:
    zdir.mkdir(parents=True, exist_ok=True)
    # -D: seed nol, jadi uid Zeek sama setiap kali pcap yang sama dianalisis (perlu untuk nfp verify).
    cmd = ["zeek", "-D", "-C", "-r", str(pcap.resolve()), *ZEEK_SCRIPTS, "LogAscii::use_json=T"]
    log.info("zeek: %s", " ".join(cmd))
    subprocess.run(cmd, cwd=zdir, check=True, capture_output=True, text=True)
    logs = {}
    for name in ("conn", "ssl", "quic"):
        p = zdir / f"{name}.log"
        rows = []
        if p.exists():
            for line in p.read_text().splitlines():
                if line.startswith("{"):
                    rows.append(json.loads(line))
        logs[name] = rows
    return logs


def flow_key(a, ap, b, bp, proto):
    ends = sorted([(str(a), int(ap)), (str(b), int(bp))])
    return (proto, ends[0], ends[1])


def run_tshark(pcap: Path) -> dict:
    """Peta flow -> {"all": [frame], "hello": [frame ClientHello/ServerHello]}."""
    fields = ["frame.number", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
              "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "tls.handshake.type"]
    cmd = ["tshark", "-n", "-r", str(pcap), "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return parse_tshark(out)


def parse_tshark(out: str) -> dict:
    flows = defaultdict(lambda: {"all": [], "hello": []})
    for line in out.splitlines():
        c = line.split("\t")
        if len(c) < 10 or not c[0]:
            continue
        num = int(c[0])
        src = (c[1] or c[3]).split(",")[-1]
        dst = (c[2] or c[4]).split(",")[-1]
        if c[5] and c[6]:
            proto, sp, dp = "tcp", c[5].split(",")[0], c[6].split(",")[0]
        elif c[7] and c[8]:
            proto, sp, dp = "udp", c[7].split(",")[0], c[8].split(",")[0]
        else:
            continue
        if not src or not dst:
            continue
        k = flow_key(src, sp, dst, dp, proto)
        flows[k]["all"].append(num)
        hs = {x for x in c[9].split(",") if x}
        if hs & {"1", "2"}:
            flows[k]["hello"].append(num)
    return dict(flows)


def tool_versions() -> dict:
    def first_line(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.splitlines()[0].strip()
        except Exception:
            return "unknown"
    ja4 = "unknown"
    zkg = Path("/opt/zkg-installed.txt")
    if zkg.exists():
        for line in zkg.read_text().splitlines():
            if "ja4" in line:
                ja4 = line.strip()
    return {
        "nfp_worker": WORKER_VERSION,
        "git_commit": os.environ.get("NFP_GIT_COMMIT", "unknown"),
        "zeek": first_line(["zeek", "--version"]),
        "ja4_package": ja4,
        "tshark": first_line(["tshark", "--version"]),
    }


# ---------- STIX ----------

def build_connections(logs: dict) -> list:
    """Gabungkan conn/ssl/quic per uid. Hanya koneksi TLS atau QUIC yang diambil."""
    conn = {r["uid"]: r for r in logs.get("conn", [])}
    ssl = {r["uid"]: r for r in logs.get("ssl", [])}
    quic = {r["uid"]: r for r in logs.get("quic", [])}
    out = []
    for uid in sorted(set(ssl) | set(quic)):
        c = conn.get(uid) or ssl.get(uid) or quic.get(uid)
        s, q = ssl.get(uid, {}), quic.get(uid, {})
        proto = c.get("proto") or ("udp" if q else "tcp")
        out.append({
            "uid": uid,
            "ts": float(c["ts"]),
            "end": float(c["ts"]) + float(c.get("duration") or 0),
            "src": c["id.orig_h"], "sport": int(c["id.orig_p"]),
            "dst": c["id.resp_h"], "dport": int(c["id.resp_p"]),
            "proto": proto,
            "is_quic": bool(q) or proto == "udp",
            "sni": s.get("server_name") or q.get("server_name"),
            "ja4": s.get("ja4"), "ja4s": s.get("ja4s"),
            "quic_version": q.get("version"),
            "quic_dcid": q.get("client_initial_dcid"),
        })
    return out


def sco_objects(c: dict):
    import stix2
    IP = stix2.IPv6Address if ":" in c["src"] else stix2.IPv4Address
    src = IP(value=c["src"])
    IPd = stix2.IPv6Address if ":" in c["dst"] else stix2.IPv4Address
    dst = IPd(value=c["dst"])
    custom = {"x_nfp_zeek_uid": c["uid"]}
    for k_in, k_out in (("ja4", "x_nfp_ja4"), ("ja4s", "x_nfp_ja4s"), ("quic_dcid", "x_nfp_quic_dcid")):
        if c.get(k_in):
            custom[k_out] = c[k_in]
    ipver = "ipv6" if ":" in c["src"] else "ipv4"
    nt = stix2.NetworkTraffic(
        src_ref=src.id, dst_ref=dst.id, src_port=c["sport"], dst_port=c["dport"],
        protocols=[ipver, c["proto"], "quic" if c["is_quic"] else "tls"],
        start=iso(c["ts"]), allow_custom=True, **custom)
    objs = [json.loads(o.serialize()) for o in (src, dst, nt)]
    if c.get("sni"):
        objs.append(json.loads(stix2.DomainName(value=c["sni"]).serialize()))
    return objs


def run_detectors(conns: list, watchlist: list) -> list:
    """Hasil: daftar grup {detector, params, ja4, uids}. Sengaja sederhana dan deterministik."""
    groups = []
    wl = {w["ja4"]: w.get("label", "") for w in watchlist if w.get("ja4")}
    by_ja4 = defaultdict(list)
    for c in conns:
        if c.get("ja4"):
            by_ja4[c["ja4"]].append(c["uid"])
    for ja4, uids in sorted(by_ja4.items()):
        if ja4 in wl:
            groups.append({"detector": "ja4_watchlist", "params": {"label": wl[ja4]}, "ja4": ja4, "uids": uids})
    no_sni = defaultdict(list)
    for c in conns:
        if c.get("ja4") and not c.get("sni"):
            no_sni[c["ja4"]].append(c["uid"])
    for ja4, uids in sorted(no_sni.items()):
        groups.append({"detector": "tls_missing_sni", "params": {"min_conns": 1}, "ja4": ja4, "uids": uids})
    return groups


def evidence(pcap, pcap_sha, conns_by_uid, uids, flows, detector, extra_observed=None):
    cs = [conns_by_uid[u] for u in sorted(uids)]
    frames = set()
    for c in cs:
        f = flows.get(flow_key(c["src"], c["sport"], c["dst"], c["dport"], c["proto"]), {})
        frames.update(f.get("hello") or f.get("all", [])[:1])
    frames = sorted(frames)
    observed = {
        "ja4": sorted({c["ja4"] for c in cs if c.get("ja4")}),
        "sni": sorted({c["sni"] for c in cs if c.get("sni")}),
    }
    qv = sorted({c["quic_version"] for c in cs if c.get("quic_version")})
    if qv:
        observed["quic_version"] = qv
    if extra_observed:
        observed.update(extra_observed)
    ev = {
        "pcap_sha256": pcap_sha,
        "frames": frames,
        "zeek_uids": [c["uid"] for c in cs],
        "detector": detector,
        "observed": observed,
        "digest": sha256_bytes(canon({"observed": observed, "frames": frames})),
    }
    try:
        ev["frame_sha256"] = frame_hashes(pcap, frames)
    except Exception as exc:  # opsional di spec, jangan gagalkan run
        log.warning("frame_sha256 dilewati: %s", exc)
    return ev, cs


def analyse(pcap: Path, case_id: str, workdir: Path, watchlist=None, hunt_library=None, use_tsa=True):
    """Jalankan seluruh pipeline untuk satu pcap. Return dict nama_file -> bytes."""
    from stix2matcher.matcher import match
    import stix2

    watchlist = watchlist or []
    hunt_library = hunt_library or []
    run_ts = now_iso()
    pcap_sha = sha256_file(pcap)
    log.info("case=%s pcap_sha256=%s", case_id, pcap_sha)

    logs = run_zeek(pcap, workdir / "zeek")
    flows = run_tshark(pcap)
    conns = build_connections(logs)
    by_uid = {c["uid"]: c for c in conns}
    log.info("koneksi TLS/QUIC: %d (quic: %d, dengan JA4: %d)", len(conns),
             sum(c["is_quic"] for c in conns), sum(bool(c.get("ja4")) for c in conns))

    ident = {"type": "identity", "spec_version": "2.1", "id": sid("identity", IDENTITY_NAME),
             "created": IDENTITY_CREATED, "modified": IDENTITY_CREATED,
             "name": IDENTITY_NAME, "identity_class": "organization"}
    base = {"spec_version": "2.1", "created_by_ref": ident["id"], "created": run_ts, "modified": run_ts}

    objects, scos, od_by_uid, obs_bundles = [ident], {}, {}, []
    for c in conns:
        refs = []
        for o in sco_objects(c):
            scos[o["id"]] = o
            refs.append(o["id"])
        od = dict(base, type="observed-data", id=sid("observed-data", pcap_sha, c["uid"]),
                  first_observed=iso(c["ts"]), last_observed=iso(max(c["end"], c["ts"])),
                  number_observed=1, object_refs=refs)
        od_by_uid[c["uid"]] = od
        obs_bundles.append({"type": "bundle", "id": sid("bundle", pcap_sha, "obs", c["uid"]),
                            "objects": [od] + [scos[r] for r in refs]})

    indicators, sightings = [], []
    for g in run_detectors(conns, watchlist):
        det = {"name": g["detector"], "version": DETECTOR_VERSION, "params": g["params"]}
        ev, cs = evidence(pcap, pcap_sha, by_uid, g["uids"], flows, det)
        ind = dict(base, type="indicator", id=sid("indicator", pcap_sha, g["detector"], g["ja4"]),
                   name=f"{g['detector']}: {g['ja4']}", pattern_type="stix",
                   pattern=f"[network-traffic:x_nfp_ja4 = '{g['ja4']}']",
                   valid_from=iso(min(c["ts"] for c in cs)))
        indicators.append(ind)
        sightings.append(dict(base, type="sighting", id=sid("sighting", pcap_sha, g["detector"], g["ja4"]),
                              sighting_of_ref=ind["id"],
                              observed_data_refs=[od_by_uid[c["uid"]]["id"] for c in cs],
                              first_seen=iso(min(c["ts"] for c in cs)),
                              last_seen=iso(max(c["end"] for c in cs)),
                              count=len(cs), x_nfp_evidence=ev))

    # Retro-hunt: indicator kasus lama dicocokkan ke observed-data kasus ini.
    hunt_hits, lib_objs = [], {}
    for entry in hunt_library:
        if entry.get("pcap_sha256") == pcap_sha:
            continue
        for ind in entry.get("indicators", []):
            matched = []
            for b in obs_bundles:
                try:
                    if match(ind["pattern"], [b], stix_version="2.1"):
                        matched.append(b["objects"][0])
                except Exception as exc:
                    log.warning("pattern %s gagal dicek: %s", ind["id"], exc)
                    break
            if not matched:
                continue
            uids = [next(o["x_nfp_zeek_uid"] for o in scos.values()
                         if o["id"] in od["object_refs"] and o["type"] == "network-traffic") for od in matched]
            det = {"name": "retro_hunt", "version": DETECTOR_VERSION,
                   "params": {"source_case": entry["case_id"], "source_indicator": ind["id"]}}
            ev, cs = evidence(pcap, pcap_sha, by_uid, uids, flows, det)
            lib_objs[ind["id"]] = ind
            sightings.append(dict(base, type="sighting",
                                  id=sid("sighting", pcap_sha, "retro_hunt", ind["id"]),
                                  sighting_of_ref=ind["id"],
                                  observed_data_refs=[od["id"] for od in matched],
                                  first_seen=iso(min(c["ts"] for c in cs)),
                                  last_seen=iso(max(c["end"] for c in cs)),
                                  count=len(cs), x_nfp_evidence=ev,
                                  x_nfp_hunt={"source_case": entry["case_id"],
                                              "source_pcap_sha256": entry.get("pcap_sha256")}))
            hunt_hits.append({"source_case": entry["case_id"], "indicator": ind["id"],
                              "pattern": ind["pattern"], "zeek_uids": sorted(uids)})

    content = (list(od_by_uid.values()) + sorted(scos.values(), key=lambda o: o["id"])
               + indicators + list(lib_objs.values()) + sightings)
    report = dict(base, type="report", id=sid("report", pcap_sha), name=f"nfp case {case_id}",
                  report_types=["observed-data"], published=run_ts,
                  object_refs=[o["id"] for o in content] or [ident["id"]],
                  x_nfp_case={"case_id": case_id, "pcap_sha256": pcap_sha,
                              "tool_versions": tool_versions(),
                              "ai_mode": os.environ.get("NFP_AI_MODE", "off")})
    bundle = {"type": "bundle", "id": sid("bundle", pcap_sha), "objects": objects + [report] + content}
    stix2.parse(bundle, allow_custom=True)  # validasi skema; error berarti bundle tidak valid
    bundle_bytes = canon(bundle)

    name = case_id if case_id.startswith("case-") else f"case-{case_id}"
    files = {
        f"{name}.stix.json": bundle_bytes,
        "retrohunt.json": json.dumps({"case_id": case_id, "pcap_sha256": pcap_sha,
                                      "library_entries": len(hunt_library), "hits": hunt_hits},
                                     indent=2).encode(),
        "observations.json": json.dumps(obs_bundles, indent=1).encode(),
    }
    if use_tsa:
        files[f"{name}.tsr"] = timestamp(bundle_bytes, workdir)
    index_entry = {"case_id": case_id, "pcap_sha256": pcap_sha, "indicators": indicators}
    summary = {"connections": len(conns), "indicators": len(indicators),
               "sightings": len(sightings), "hunt_hits": len(hunt_hits),
               "bundle_sha256": sha256_bytes(bundle_bytes)}
    log.info("selesai: %s", summary)
    return files, index_entry, summary


def timestamp(data: bytes, workdir: Path) -> bytes:
    """Minta token RFC 3161 ke TSA untuk SHA-256 data (isi bundle)."""
    d = workdir / "tsa"
    d.mkdir(parents=True, exist_ok=True)
    (d / "bundle").write_bytes(data)
    subprocess.run(["openssl", "ts", "-query", "-data", str(d / "bundle"), "-sha256", "-cert",
                    "-out", str(d / "req.tsq")], check=True, capture_output=True)
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(TSA_URL, data=(d / "req.tsq").read_bytes(),
                                         headers={"Content-Type": "application/timestamp-query"})
            with urllib.request.urlopen(req, timeout=30) as r:
                tsr = r.read()
            (d / "resp.tsr").write_bytes(tsr)
            txt = subprocess.run(["openssl", "ts", "-reply", "-in", str(d / "resp.tsr"), "-text"],
                                 capture_output=True, text=True).stdout
            if "Granted" not in txt:
                raise RuntimeError("TSA tidak memberi status Granted")
            log.info("token RFC 3161 diterima dari %s", TSA_URL)
            return tsr
        except Exception as exc:
            last = exc
            log.warning("TSA percobaan %d gagal: %s", attempt + 1, exc)
    raise RuntimeError(f"timestamp RFC 3161 gagal: {last}")


# ---------- Azure ----------

def parse_event(content: str) -> dict:
    """Pesan Event Grid di queue bisa JSON polos atau base64. Terima keduanya."""
    text = content.strip()
    if not text.startswith(("{", "[")):
        text = base64.b64decode(text).decode()
    ev = json.loads(text)
    if isinstance(ev, list):
        ev = ev[0]
    return ev


def blob_from_event(ev: dict):
    etype = ev.get("eventType") or ev.get("type")
    if etype != "Microsoft.Storage.BlobCreated":
        raise ValueError(f"event bukan BlobCreated: {etype}")
    m = re.search(r"/containers/([^/]+)/blobs/(.+)$", ev.get("subject", ""))
    if not m:
        raise ValueError(f"subject tidak dikenali: {ev.get('subject')}")
    return m.group(1), m.group(2)


def queue_mode():
    from azure.identity import DefaultAzureCredential, ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient
    from azure.storage.queue import QueueClient

    acct = os.environ["NFP_STORAGE_ACCOUNT"]
    qname = os.environ.get("NFP_QUEUE", "nfp-jobs")
    mi = os.environ.get("NFP_MI_CLIENT_ID")
    cred = ManagedIdentityCredential(client_id=mi) if mi else DefaultAzureCredential()
    qc = QueueClient(f"https://{acct}.queue.core.windows.net", qname, credential=cred)
    bsc = BlobServiceClient(f"https://{acct}.blob.core.windows.net", credential=cred)
    cases = bsc.get_container_client("cases")

    msg = qc.receive_message(visibility_timeout=2100)
    if msg is None:
        log.info("queue %s kosong, tidak ada yang diproses", qname)
        return 0
    log.info("pesan %s, dequeue_count=%s", msg.id, msg.dequeue_count)
    if msg.dequeue_count and msg.dequeue_count > 3:
        cases.upload_blob(f"_failed/{msg.id}.txt", msg.content, overwrite=True)
        qc.delete_message(msg)
        log.error("pesan sudah gagal 3 kali, disimpan di cases/_failed/ lalu dihapus")
        return 1

    container, blob_name = blob_from_event(parse_event(msg.content))
    if container != "evidence":
        log.info("blob di container %s, bukan evidence; pesan dihapus", container)
        qc.delete_message(msg)
        return 0
    case_id = safe_case_id(blob_name.split("/")[0] if "/" in blob_name else Path(blob_name).stem)

    with tempfile.TemporaryDirectory(dir=os.environ.get("NFP_WORKDIR", "/work")) as tmp:
        tmp = Path(tmp)
        pcap = tmp / "input.pcap"
        with open(pcap, "wb") as f:
            bsc.get_blob_client("evidence", blob_name).download_blob().readinto(f)
        pcap_sha = sha256_file(pcap)
        prefix = f"{case_id}/{pcap_sha}/"
        bundle_name = case_id if case_id.startswith("case-") else f"case-{case_id}"
        if cases.get_blob_client(f"{prefix}{bundle_name}.stix.json").exists():
            log.info("bundle %s sudah ada, event duplikat; pesan dihapus", prefix)
            qc.delete_message(msg)
            return 0

        library = [json.loads(cases.download_blob(b.name).readall())
                   for b in cases.list_blobs(name_starts_with="_index/indicators/")]
        watchlist = []
        wl = cases.get_blob_client("_config/ja4_watchlist.json")
        if wl.exists():
            watchlist = json.loads(wl.download_blob().readall())

        files, index_entry, summary = analyse(pcap, case_id, tmp, watchlist, library)
        files["run.json"] = json.dumps({"blob": f"evidence/{blob_name}", "summary": summary,
                                        "finished": now_iso()}, indent=2).encode()
        files["run.log"] = Path(LOGFILE).read_bytes() if Path(LOGFILE).exists() else b""
        for fname, data in files.items():
            cases.upload_blob(prefix + fname, data, overwrite=True)
        cases.upload_blob(f"_index/indicators/{case_id}__{pcap_sha[:12]}.json",
                          json.dumps(index_entry).encode(), overwrite=True)
        log.info("hasil di cases/%s", prefix)
    qc.delete_message(msg)
    return 0


def local_mode(a):
    pcap = Path(a.pcap)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    library = []
    if a.hunt_dir:
        hd = Path(a.hunt_dir)
        hd.mkdir(parents=True, exist_ok=True)
        library = [json.loads(p.read_text()) for p in sorted(hd.glob("*.json"))]
    watchlist = json.loads(Path(a.watchlist).read_text()) if a.watchlist else []
    with tempfile.TemporaryDirectory() as tmp:
        files, index_entry, summary = analyse(pcap, safe_case_id(a.case), Path(tmp), watchlist,
                                              library, use_tsa=not a.no_tsa)
    for fname, data in files.items():
        (out / fname).write_bytes(data)
    if a.hunt_dir:
        p = Path(a.hunt_dir) / f"{index_entry['case_id']}__{index_entry['pcap_sha256'][:12]}.json"
        p.write_text(json.dumps(index_entry))
    print(json.dumps(summary, indent=2))
    return 0


LOGFILE = os.environ.get("NFP_LOGFILE", "/tmp/nfp-run.log")


def main(argv=None):
    p = argparse.ArgumentParser(prog="nfp")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("queue")
    r = sub.add_parser("run")
    r.add_argument("pcap")
    r.add_argument("--case", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--hunt-dir")
    r.add_argument("--watchlist")
    r.add_argument("--no-tsa", action="store_true")
    a = p.parse_args(argv)
    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        handlers.append(logging.FileHandler(LOGFILE, mode="w"))
    except OSError:
        pass
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        return queue_mode() if a.cmd == "queue" else local_mode(a)
    except subprocess.CalledProcessError as exc:
        log.error("perintah gagal: %s\n%s", exc.cmd, exc.stderr)
        return 2
    except Exception:
        log.exception("run gagal")
        return 1


if __name__ == "__main__":
    sys.exit(main())
