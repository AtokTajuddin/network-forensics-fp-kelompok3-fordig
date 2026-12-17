"""Modul 3 (Extract): orkestrator ekstraksi multi-engine (native, Docker, WSL, Python fallback)."""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
from collections import defaultdict
from contextlib import closing
from pathlib import Path

from nfp.extract.py_pcap import extract_python

DOCKER_IMAGE = os.environ.get("NFP_DOCKER_IMAGE", "ghcr.io/atoktajuddin/nfp:main")
ZEEK_KEEP_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "files.log")
TSHARK_FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.stream",
    "eth.src",
    "nbns.name",
    "kerberos.CNameString",
    "arp.src.proto_ipv4",
    "arp.src.hw_mac",
    "dhcp.option.hostname",
)
LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


class ExtractError(Exception):
    """Kegagalan ekstraksi artefak dari berkas capture."""


def _is_lan(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in LAN_NETS)


def _utc_iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _probe_docker() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        info = subprocess.run(
            ["docker", "image", "inspect", DOCKER_IMAGE],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return info.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_wsl() -> bool:
    if os.name != "nt" or not shutil.which("wsl"):
        return False
    try:
        proc = subprocess.run(
            ["wsl", "--", "sh", "-c", "command -v zeek >/dev/null 2>&1 && command -v tshark >/dev/null 2>&1"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def detect_extractors() -> dict:
    """Deteksi runtime ekstraksi yang benar-benar tersedia di host saat ini."""
    return {
        "native_zeek": bool(shutil.which("zeek")),
        "native_tshark": bool(shutil.which("tshark")),
        "docker": _probe_docker(),
        "wsl": _probe_wsl(),
        "python_fallback": True,
    }


def _read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            try:
                rows.append(json.loads(s))
            except json.JSONDecodeError:
                continue
    return rows


def _to_wsl_path(path: Path) -> str:
    proc = subprocess.run(
        ["wsl", "wslpath", "-a", str(path.resolve())],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    return proc.stdout.strip()


def _index_conns_for_correlation(conn_rows: list[dict]) -> dict[tuple, list[dict]]:
    """Indeks conn.log berdasarkan pasangan 5-tuple tak berarah untuk korelasi UID."""
    idx: dict[tuple, list[dict]] = defaultdict(list)
    for row in conn_rows:
        uid = row.get("uid")
        oh, op = row.get("id.orig_h"), row.get("id.orig_p")
        rh, rp = row.get("id.resp_h"), row.get("id.resp_p")
        proto = str(row.get("proto", "")).lower()
        ts = row.get("ts")
        if not (uid and oh and rh and op is not None and rp is not None and isinstance(ts, (int, float))):
            continue
        dur = float(row.get("duration") or 0.0)
        ep1 = (str(oh), int(op))
        ep2 = (str(rh), int(rp))
        key = (proto, min(ep1, ep2), max(ep1, ep2))
        idx[key].append({"uid": str(uid), "start": float(ts) - 1e-6, "end": float(ts) + dur + 1e-6})
    for rows in idx.values():
        rows.sort(key=lambda r: r["start"])
    return idx


def _match_uid(conn_idx: dict[tuple, list[dict]], proto: str, src_ip: str, sp: int, dst_ip: str, dp: int, ts: float) -> str | None:
    ep1, ep2 = (src_ip, sp), (dst_ip, dp)
    cands = conn_idx.get((proto, min(ep1, ep2), max(ep1, ep2)))
    if not cands:
        return None
    for c in cands:
        if c["start"] <= ts <= c["end"]:
            return c["uid"]
    # Fallback bila paket ACK penutup berada sedikit di luar duration Zeek.
    best = min(cands, key=lambda c: abs(ts - c["start"]))
    if abs(ts - best["start"]) <= 5.0:
        return best["uid"]
    return None


def _build_from_tshark_outputs(
    tshark_tsv: str,
    exported_dir: Path,
    case_root: Path,
    *,
    has_keylog: bool,
) -> dict:
    """Bangun packets.sqlite, hosts.json, dan http_objects/index.json dari keluaran Zeek + tshark."""
    zeek_dir = case_root / "zeek"
    obj_dir = case_root / "http_objects"
    obj_dir.mkdir(parents=True, exist_ok=True)

    conn_rows = _read_jsonl(zeek_dir / "conn.log")
    http_rows = _read_jsonl(zeek_dir / "http.log")
    files_rows = _read_jsonl(zeek_dir / "files.log")
    conn_idx = _index_conns_for_correlation(conn_rows)

    db_path = case_root / "packets.sqlite"
    if db_path.exists():
        db_path.unlink()
    for suffix in ("-wal", "-shm", "-journal"):
        extra = Path(str(db_path) + suffix)
        if extra.exists():
            extra.unlink()

    hosts_map: dict[str, dict] = {}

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

    packet_count = 0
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

        rows_buf: list[tuple] = []
        for line in tshark_tsv.splitlines():
            cols = line.split("\t")
            if len(cols) < 17 or not cols[0]:
                continue
            try:
                frame_no = int(cols[0])
                ts = float(cols[1])
            except ValueError:
                continue
            src_ip = (cols[2] or cols[4]).split(",")[-1].strip()
            dst_ip = (cols[3] or cols[5]).split(",")[-1].strip()
            arp_ip = cols[14].split(",")[0].strip()
            arp_mac = cols[15].split(",")[0].strip().lower()
            if arp_ip and arp_mac:
                h_arp = ensure_host(arp_ip)
                if not h_arp["mac"]:
                    h_arp["mac"] = arp_mac
            if not src_ip or not dst_ip:
                continue

            if cols[6] and cols[7]:
                proto = "tcp"
                sp, dp = int(cols[6].split(",")[0]), int(cols[7].split(",")[0])
            elif cols[8] and cols[9]:
                proto = "udp"
                sp, dp = int(cols[8].split(",")[0]), int(cols[9].split(",")[0])
            else:
                proto, sp, dp = "other", 0, 0

            stream = int(cols[10].split(",")[0]) if cols[10] else None
            src_mac = cols[11].split(",")[0].strip().lower() or None
            nbns_raw = cols[12].split(",")[0].strip()
            nbns = nbns_raw.split("<", 1)[0].strip() if nbns_raw else None
            krb = cols[13].split(",")[0].strip() or None
            dhcp_host = cols[16].split(",")[0].strip() if len(cols) > 16 else ""

            uid = _match_uid(conn_idx, proto, src_ip, sp, dst_ip, dp, ts) if proto in ("tcp", "udp") else None

            h_src = ensure_host(src_ip)
            ensure_host(dst_ip)
            if src_mac and not h_src["mac"]:
                h_src["mac"] = src_mac
                h_src["profile_frames"]["mac"] = frame_no
            if nbns and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", nbns):
                if not h_src["hostname"]:
                    h_src["hostname"] = nbns
                    h_src["profile_frames"]["hostname"] = frame_no
            elif dhcp_host and not h_src["hostname"]:
                h_src["hostname"] = dhcp_host
            if krb and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", krb):
                if "username" not in h_src:
                    h_src["username"] = krb
                    h_src["profile_frames"]["username"] = frame_no

            rows_buf.append(
                (frame_no, _utc_iso(ts), src_ip, dst_ip, sp, dp, proto, stream, uid, src_mac, nbns, krb)
            )
            packet_count += 1
            if len(rows_buf) >= 2000:
                db.executemany("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows_buf)
                rows_buf.clear()

        if rows_buf:
            db.executemany("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows_buf)
        db.execute("CREATE INDEX idx_packets_uid ON packets(zeek_uid)")
        db.execute("CREATE INDEX idx_packets_src ON packets(src_ip, src_port)")
        db.execute("CREATE INDEX idx_packets_dst ON packets(dst_ip, dst_port)")
        db.execute("CREATE INDEX idx_packets_stream ON packets(tcp_stream)")
        db.commit()

    # Perkaya User-Agent dari http.log
    for hrec in http_rows:
        ip = hrec.get("id.orig_h")
        ua = str(hrec.get("user_agent", "") or "").strip()
        if ip and ua:
            h = ensure_host(str(ip))
            if ua not in h["_ua_set"]:
                h["_ua_set"].add(ua)
                h["user_agents"].append(ua)

    # Karantina objek HTTP terekspor (*.bin.quarantine) dan bangun http_objects/index.json
    uid_by_sha = {}
    for frec in files_rows:
        sha = str(frec.get("sha256", "") or "").lower()
        cuids = frec.get("conn_uids") or ([frec["uid"]] if frec.get("uid") else [])
        if sha and cuids:
            uid_by_sha[sha] = str(cuids[0])
    uid_by_fname = {}
    for hrec in http_rows:
        uri = str(hrec.get("uri", "") or "")
        base = Path(uri.split("?", 1)[0]).name
        if base and hrec.get("uid"):
            uid_by_fname.setdefault(base, str(hrec["uid"]))

    http_objects: list[dict] = []
    if exported_dir.is_dir():
        for idx, src_obj in enumerate(sorted(p for p in exported_dir.iterdir() if p.is_file())):
            raw = src_obj.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            qname = f"obj_{idx:04d}_{sha[:16]}.bin.quarantine"
            (obj_dir / qname).write_bytes(raw)
            guessed_mime, _ = mimetypes.guess_type(src_obj.name)
            uid = uid_by_sha.get(sha) or uid_by_fname.get(src_obj.name, "")
            http_objects.append(
                {
                    "zeek_uid": uid,
                    "sha256": sha,
                    "filename": src_obj.name,
                    "quarantine_file": qname,
                    "mime_type": guessed_mime or "application/octet-stream",
                    "size_bytes": len(raw),
                    "decrypted_tls": has_keylog,
                }
            )

    (obj_dir / "index.json").write_text(
        json.dumps(http_objects, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    hosts_out = []
    for ip in sorted(hosts_map):
        h = hosts_map[ip]
        entry = {
            "ip": h["ip"],
            "hostname": h["hostname"],
            "mac": h["mac"],
            "role": h["role"],
            "user_agents": h["user_agents"],
        }
        if h.get("username"):
            entry["username"] = h["username"]
        if h["profile_frames"]:
            entry["profile_frames"] = h["profile_frames"]
        hosts_out.append(entry)

    (case_root / "hosts.json").write_text(
        json.dumps(hosts_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    zeek_counts = {
        name[:-4]: len(_read_jsonl(zeek_dir / name))
        for name in ZEEK_KEEP_LOGS
    }
    return {
        "zeek_counts": zeek_counts,
        "hosts_count": len(hosts_out),
        "http_objects_count": len(http_objects),
        "packet_count": packet_count,
    }


def _tshark_field_args() -> list[str]:
    args = ["-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    for f in TSHARK_FIELDS:
        args += ["-e", f]
    return args


def _tshark_fields_shell() -> str:
    return " ".join(f"-e {shlex.quote(f)}" for f in TSHARK_FIELDS)


def _finalize_zeek_dir(raw_zeek_dir: Path, dest_zeek_dir: Path) -> None:
    dest_zeek_dir.mkdir(parents=True, exist_ok=True)
    for name in ZEEK_KEEP_LOGS:
        src = raw_zeek_dir / name
        dst = dest_zeek_dir / name
        if src.is_file():
            shutil.copyfile(src, dst)
        else:
            dst.write_text("", encoding="utf-8")


def _extract_native(pcap_path: Path, case_root: Path, *, keylog_path: Path | None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        z_tmp = tmp_dir / "zeek"
        exp_tmp = tmp_dir / "export"
        z_tmp.mkdir()
        exp_tmp.mkdir()

        z_cmd = ["zeek", "-D", "-C", "-r", str(pcap_path), "LogAscii::use_json=T"]
        res_z = subprocess.run(z_cmd, cwd=z_tmp, capture_output=True, text=True, check=False)
        if res_z.returncode != 0:
            raise ExtractError(f"Zeek native gagal: {res_z.stderr.strip()[:400]}")
        _finalize_zeek_dir(z_tmp, case_root / "zeek")

        t_common = ["tshark", "-n", "-r", str(pcap_path)]
        if keylog_path is not None:
            t_common += ["-o", f"tls.keylog_file:{keylog_path}"]

        res_t = subprocess.run(
            [*t_common, *_tshark_field_args()],
            capture_output=True,
            text=True,
            check=False,
        )
        if res_t.returncode != 0:
            raise ExtractError(f"tshark native gagal: {res_t.stderr.strip()[:400]}")

        subprocess.run(
            [*t_common, "-q", "--export-objects", f"http,{exp_tmp}"],
            capture_output=True,
            text=True,
            check=False,
        )
        summary = _build_from_tshark_outputs(
            res_t.stdout, exp_tmp, case_root, has_keylog=keylog_path is not None
        )
        summary["engine"] = "native"
        return summary


def _extract_docker(pcap_path: Path, case_root: Path, *, keylog_path: Path | None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        shutil.copyfile(pcap_path, tmp_dir / "input.pcap")
        if keylog_path is not None:
            shutil.copyfile(keylog_path, tmp_dir / "sslkeys.log")
        (tmp_dir / "zeek").mkdir()
        (tmp_dir / "export").mkdir()

        keylog_opt = "-o tls.keylog_file:/work/sslkeys.log" if keylog_path is not None else ""
        fields_str = _tshark_fields_shell()
        script = (
            "set -e; "
            "cd /work/zeek && zeek -D -C -r /work/input.pcap LogAscii::use_json=T; "
            f"tshark -n -r /work/input.pcap {keylog_opt} -T fields -E separator=$'\\t' -E occurrence=a {fields_str} > /work/packets.tsv; "
            f"tshark -n -r /work/input.pcap {keylog_opt} -q --export-objects http,/work/export || true"
        )
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "-v",
            f"{tmp_dir.resolve()}:/work",
            "--entrypoint",
            "bash",
            DOCKER_IMAGE,
            "-c",
            script,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise ExtractError(f"Ekstraksi Docker gagal: {res.stderr.strip()[:400]}")

        _finalize_zeek_dir(tmp_dir / "zeek", case_root / "zeek")
        tsv = (tmp_dir / "packets.tsv").read_text(encoding="utf-8", errors="replace")
        summary = _build_from_tshark_outputs(
            tsv, tmp_dir / "export", case_root, has_keylog=keylog_path is not None
        )
        summary["engine"] = "docker"
        return summary


def _extract_wsl(pcap_path: Path, case_root: Path, *, keylog_path: Path | None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        z_tmp = tmp_dir / "zeek"
        exp_tmp = tmp_dir / "export"
        z_tmp.mkdir()
        exp_tmp.mkdir()

        q_pcap = shlex.quote(_to_wsl_path(pcap_path))
        q_z = shlex.quote(_to_wsl_path(z_tmp))
        q_exp = shlex.quote(f"http,{_to_wsl_path(exp_tmp)}")
        q_tsv = shlex.quote(_to_wsl_path(tmp_dir / "packets.tsv"))
        keylog_opt = (
            f"-o {shlex.quote('tls.keylog_file:' + _to_wsl_path(keylog_path))}"
            if keylog_path is not None
            else ""
        )
        fields_str = _tshark_fields_shell()
        script = (
            f"set -e; cd {q_z} && zeek -D -C -r {q_pcap} LogAscii::use_json=T; "
            f"tshark -n -r {q_pcap} {keylog_opt} -T fields -E separator=$'\\t' -E occurrence=a {fields_str} > {q_tsv}; "
            f"tshark -n -r {q_pcap} {keylog_opt} -q --export-objects {q_exp} || true"
        )
        res = subprocess.run(["wsl", "--", "bash", "-c", script], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise ExtractError(f"Ekstraksi WSL gagal: {res.stderr.strip()[:400]}")

        _finalize_zeek_dir(z_tmp, case_root / "zeek")
        tsv = (tmp_dir / "packets.tsv").read_text(encoding="utf-8", errors="replace")
        summary = _build_from_tshark_outputs(
            tsv, exp_tmp, case_root, has_keylog=keylog_path is not None
        )
        summary["engine"] = "wsl"
        return summary


def _update_manifest_engine(case_root: Path, engine_name: str) -> Path | None:
    manifest_path = case_root / "manifest.json"
    if not manifest_path.is_file():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data["extractor_engine"] = engine_name
            manifest_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return manifest_path
    except (OSError, ValueError):
        return None
    return None


def extract_case(
    pcap_path: Path,
    case_dir: Path,
    *,
    keylog_path: Path | None = None,
    engine: str = "auto",
    custody=None,
) -> dict:
    """Jalankan Modul 3 (Extract) dengan auto-deteksi engine dan pencatatan custody opsional."""
    if engine not in ("auto", "native", "docker", "wsl", "python"):
        raise ExtractError(f"Engine ekstraksi tidak dikenal: {engine!r}")

    src_pcap = Path(pcap_path).resolve()
    case_root = Path(case_dir).resolve()
    case_root.mkdir(parents=True, exist_ok=True)

    chosen = engine
    if engine == "auto":
        caps = detect_extractors()
        if caps["native_zeek"] and caps["native_tshark"]:
            chosen = "native"
        elif caps["docker"]:
            chosen = "docker"
        elif caps["wsl"]:
            chosen = "wsl"
        else:
            chosen = "python"

    if chosen == "native":
        summary = _extract_native(src_pcap, case_root, keylog_path=keylog_path)
    elif chosen == "docker":
        summary = _extract_docker(src_pcap, case_root, keylog_path=keylog_path)
    elif chosen == "wsl":
        summary = _extract_wsl(src_pcap, case_root, keylog_path=keylog_path)
    else:
        summary = extract_python(src_pcap, case_root, keylog_path=keylog_path)

    manifest_path = _update_manifest_engine(case_root, summary["engine"])

    if custody is not None:
        tool_label = summary["engine"]
        custody.register_artifact(case_root / "zeek", module="extract", tool=tool_label)
        custody.register_artifact(case_root / "hosts.json", module="extract", tool=tool_label)
        custody.register_artifact(case_root / "http_objects", module="extract", tool=tool_label)
        custody.register_artifact(case_root / "packets.sqlite", module="extract", tool=tool_label)
        if manifest_path is not None:
            custody.register_artifact(manifest_path, module="extract", tool=tool_label)

    return summary
