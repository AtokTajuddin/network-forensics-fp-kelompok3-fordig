#!/usr/bin/env python3
"""wb: helper workbench Network Forensics Pipeline (ADR-0004).

Penghubung ke pipeline; logika forensik tetap milik modul tim (nfp.py / src/nfp).
Jalan di workbench (managed identity) maupun di laptop (login `az`).
"""
import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wbcommon as c  # noqa: E402

NFP = os.environ.get("WB_NFP", "/opt/nfp/nfp.py")
NFP_PY = os.environ.get("WB_NFP_PYTHON", "/opt/venv/bin/python3")
CA_FILE = os.environ.get("WB_CA_FILE", "/etc/ssl/certs/ca-certificates.crt")
# Field yang berubah tiap run (waktu & versi alat), diabaikan saat membandingkan replay.
VOLATILE = {"created", "modified", "published", "tool_versions", "finished"}


def ok(msg):
    print(f"  \033[32mOK  \033[0m {msg}")


def bad(msg):
    print(f"  \033[31mGAGAL\033[0m {msg}")


def info(msg):
    print(f"  \033[33mINFO\033[0m {msg}")


# ---------- lokasi hasil kasus ----------

def case_files(case: str, sha: str | None) -> tuple:
    """Return (prefix, daftar blob) untuk cases/<case>/<sha>/. Pilih sha terbaru kalau tidak diberi."""
    cases = c.store("cases")
    case = c.safe_case_id(case)
    names = cases.list(f"{case}/")
    shas = sorted({n.split("/")[1] for n in names if n.count("/") >= 2})
    if not shas:
        raise SystemExit(f"belum ada hasil untuk kasus '{case}' di cases/{case}/")
    if sha is None:
        if len(shas) > 1:
            info(f"kasus punya {len(shas)} PCAP, memakai {shas[-1][:12]}…; pilih lain dengan --sha")
        sha = shas[-1]
    prefix = f"{case}/{sha}/"
    return prefix, [n for n in names if n.startswith(prefix)]


def fetch_case(case, sha, dest: Path) -> tuple:
    """Unduh hasil resmi + PCAP bukti ke dest. Return (dir_hasil, path_pcap)."""
    prefix, names = case_files(case, sha)
    cases, out = c.store("cases"), dest / "official"
    out.mkdir(parents=True)
    for n in names:
        cases.get_to(n, out / n[len(prefix):])
    run = json.loads((out / "run.json").read_text()) if (out / "run.json").exists() else {}
    blob = run.get("blob", "")
    pcap = dest / "evidence.pcap"
    if not blob.startswith("evidence/") or not c.store("evidence").get_to(blob[len("evidence/"):], pcap):
        raise SystemExit(f"PCAP bukti tidak ditemukan (run.json blob={blob!r})")
    return out, pcap


# ---------- perintah ----------

def cmd_whoami(a):
    print(json.dumps({"member": c.MEMBER, "storage": c.ACCOUNT or None,
                      "identity_client_id": os.environ.get("AZURE_CLIENT_ID"),
                      "idle_min": os.environ.get("WB_IDLE_MIN"), "ttl_hours": os.environ.get("WB_TTL_HOURS"),
                      "offline_dir": c.OFFLINE_DIR or None, **c.image_info()}, indent=2))


def cmd_submit(a):
    pcap = Path(a.pcap)
    if not pcap.is_file():
        raise SystemExit(f"file tidak ada: {pcap}")
    case = c.safe_case_id(a.case)
    name = f"{case}/{pcap.name}"
    sha = c.sha256_file(pcap)
    print(f"bukti  : {pcap} ({pcap.stat().st_size} byte)\nsha256 : {sha}\ntujuan : evidence/{name}")
    print("PERHATIAN: evidence immutable 20 hari, tidak bisa dihapus/ditimpa.")
    if not a.yes and input("lanjut upload? [y/N] ").strip().lower() != "y":
        raise SystemExit("dibatalkan")
    try:
        c.store("evidence").put(name, pcap.read_bytes(), overwrite=False,
                                metadata={"sha256": sha, "submitted_by": c.MEMBER, "via": "wb"})
    except Exception as exc:
        if type(exc).__name__ in ("FileExistsError", "ResourceExistsError"):
            raise SystemExit(f"evidence/{name} sudah ada (bukti tidak bisa ditimpa); "
                             "ganti nama file atau --case") from None
        raise
    print(f"terunggah. Pipeline terpicu dalam ±1-2 menit; pantau: wb status  |  hasil: wb cases {case}")


def cmd_status(a):
    from azure.mgmt.appcontainers import ContainerAppsAPIClient
    from azure.storage.queue import QueueClient
    sub, rg, job = os.environ["WB_SUBSCRIPTION_ID"], os.environ.get("WB_RESOURCE_GROUP", "rg-nfp-app"), \
        os.environ.get("WB_JOB_NAME", "job-nfp")
    q = QueueClient(f"https://{c.ACCOUNT}.queue.core.windows.net", os.environ.get("NFP_QUEUE", "nfp-jobs"),
                    credential=c.credential())
    print(f"antrean {q.queue_name}: ±{q.get_queue_properties().approximate_message_count} pesan menunggu")
    client = ContainerAppsAPIClient(c.credential(), sub)
    rows = []
    for e in client.jobs_executions.list(rg, job):
        p = getattr(e, "properties", None) or e  # SDK 5.x: nested; versi lama: flattened
        start, end = getattr(p, "start_time", None), getattr(p, "end_time", None)
        status = getattr(p, "status", None) or "?"
        rows.append((start.isoformat() if start else "", e.name, str(getattr(status, "value", status)),
                     end.isoformat() if end else ""))
    rows.sort(reverse=True)
    print(f"\neksekusi {job} (terbaru {a.n}):")
    print(f"  {'mulai':<28} {'status':<11} {'selesai':<28} nama")
    for start, name, status, end in rows[:a.n]:
        print(f"  {start[:26]:<28} {status:<11} {end[:26]:<28} {name}")
    if not rows:
        print("  (belum ada eksekusi)")


def cmd_logs(a):
    from azure.monitor.query import LogsQueryClient, LogsQueryStatus
    ws = os.environ["WB_LOG_WORKSPACE_ID"]
    # Tidak bergantung pada nama kolom tertentu: cari nama eksekusi di semua kolom.
    q = f"""
    ContainerAppConsoleLogs_CL
    | where * has '{a.execution.replace("'", "")}'
    | extend line = tostring(column_ifexists('Log_s', column_ifexists('Log', '')))
    | project TimeGenerated, line
    | order by TimeGenerated asc
    """
    try:
        r = LogsQueryClient(c.credential()).query_workspace(ws, q, timespan=timedelta(hours=a.hours))
    except Exception as exc:
        if "Failed to resolve table" in str(exc):
            raise SystemExit("belum ada log job di Log Analytics: tabel ContainerAppConsoleLogs_CL baru "
                             "terbentuk setelah eksekusi pertama (jeda masuk ±5 menit).") from None
        raise SystemExit(f"query log gagal: {type(exc).__name__}: {str(exc).splitlines()[0]}") from None
    if r.status != LogsQueryStatus.SUCCESS:
        raise SystemExit(f"query sebagian gagal: {r.partial_error}")
    rows = r.tables[0].rows if r.tables else []
    for t, line in rows:
        print(f"{str(t)[:19]}  {line}")
    if not rows:
        print(f"(tidak ada log untuk '{a.execution}' dalam {a.hours} jam terakhir)")


def cmd_cases(a):
    cases = c.store("cases")
    if not a.case:
        seen = sorted({n.split("/")[0] for n in cases.list() if not n.startswith("_")})
        print("\n".join(seen) or "(belum ada kasus)")
        return
    prefix, names = case_files(a.case, a.sha)
    print(f"cases/{prefix}")
    for n in names:
        print(f"  {n[len(prefix):]}")


def verify_dir(out: Path, pcap: Path) -> bool:
    """Pemeriksaan bawaan; diganti/dilengkapi `python -m nfp verify` (Modul 2) bila tersedia."""
    good = True
    sha_pcap = c.sha256_file(pcap)
    bundles = sorted(out.glob("*.stix.json"))
    if not bundles:
        bad("bundle *.stix.json tidak ada")
        return False
    bundle = bundles[0]
    bdata = bundle.read_bytes()
    bjson = json.loads(bdata)
    report = next((o for o in bjson.get("objects", []) if o.get("type") == "report"), {})
    claimed = report.get("x_nfp_case", {}).get("pcap_sha256")
    if claimed == sha_pcap:
        ok(f"SHA-256 bukti cocok dengan bundle: {sha_pcap[:16]}…")
    else:
        bad(f"SHA-256 bukti {sha_pcap[:16]}… ≠ bundle {str(claimed)[:16]}…")
        good = False
    if (out / "run.json").exists():
        want = json.loads((out / "run.json").read_text()).get("summary", {}).get("bundle_sha256")
        if want:
            if want == c.sha256_bytes(bdata):
                ok("SHA-256 bundle cocok dengan run.json")
            else:
                bad("SHA-256 bundle berbeda dari run.json (bundle diubah setelah pipeline)")
                good = False
    tsrs = sorted(out.glob("*.tsr"))
    if not tsrs:
        info("tidak ada token RFC 3161 (.tsr); dilewati")
    else:
        r = subprocess.run(["openssl", "ts", "-verify", "-data", str(bundle), "-in", str(tsrs[0]),
                            "-CAfile", CA_FILE], capture_output=True, text=True)
        if "Verification: OK" in r.stdout:
            t = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsrs[0]), "-text"],
                               capture_output=True, text=True).stdout
            when = next((ln.split(":", 1)[1].strip() for ln in t.splitlines() if ln.startswith("Time stamp:")), "?")
            ok(f"token RFC 3161 valid untuk bundle ini (waktu TSA: {when})")
        else:
            bad(f"token RFC 3161 tidak valid: {(r.stdout + r.stderr).strip()[-200:]}")
            good = False
    if importlib.util.find_spec("nfp") is not None:
        r = subprocess.run([sys.executable, "-m", "nfp", "verify", "--case", str(out)])
        (ok if r.returncode == 0 else bad)("python -m nfp verify (Modul 2)")
        good &= r.returncode == 0
    else:
        info("Modul 2 (python -m nfp verify) belum tersedia; memakai pemeriksaan bawaan wb")
    return good


def cmd_verify(a):
    with tempfile.TemporaryDirectory() as tmp:
        if a.dir:
            out, pcap = Path(a.dir), Path(a.pcap)
        else:
            out, pcap = fetch_case(a.case, a.sha, Path(tmp))
        print(f"verifikasi {a.dir or a.case}:")
        good = verify_dir(out, pcap)
    print("HASIL:", "LULUS" if good else "GAGAL")
    sys.exit(0 if good else 1)


def normalize(o):
    if isinstance(o, dict):
        return {k: normalize(v) for k, v in o.items() if k not in VOLATILE}
    if isinstance(o, list):
        return [normalize(v) for v in o]
    return o


def by_type(bundle: dict) -> dict:
    out = {}
    for o in bundle.get("objects", []):
        out.setdefault(o.get("type"), {})[o.get("id")] = normalize(o)
    return out


def cmd_replay(a):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        if a.dir:
            out, pcap = Path(a.dir), Path(a.pcap)
            case = a.case or "replay"
        else:
            out, pcap = fetch_case(a.case, a.sha, tmp)
            case = a.case
        cmd = [NFP_PY, NFP, "run", str(pcap), "--case", case, "--out", str(tmp / "replay"), "--no-tsa"]
        wl = None if a.dir else c.store("cases").get("_config/ja4_watchlist.json")
        if a.watchlist or wl:
            wpath = Path(a.watchlist) if a.watchlist else tmp / "watchlist.json"
            if wl and not a.watchlist:
                wpath.write_bytes(wl)
            cmd += ["--watchlist", str(wpath)]
        print("menjalankan ulang:", " ".join(cmd[1:]))
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"nfp.py gagal:\n{r.stderr[-2000:]}")
        rep = tmp / "replay"
        same = True
        print("\nperbandingan (field waktu & versi alat diabaikan):")
        a_obs, b_obs = (json.loads((d / "observations.json").read_text()) for d in (out, rep))
        if normalize(a_obs) == normalize(b_obs):
            ok(f"observations.json identik ({len(a_obs)} koneksi)")
        else:
            bad("observations.json berbeda")
            same = False
        a_b = by_type(json.loads(next(out.glob("*.stix.json")).read_text()))
        b_b = by_type(json.loads(next(rep.glob("*.stix.json")).read_text()))
        for t in sorted(set(a_b) | set(b_b)):
            x, y = a_b.get(t, {}), b_b.get(t, {})
            if x == y:
                ok(f"{t:<16} {len(x)} objek identik")
            else:
                diff_ids = len(set(x) ^ set(y)) + sum(1 for i in set(x) & set(y) if x[i] != y[i])
                bad(f"{t:<16} resmi {len(x)} / replay {len(y)}, {diff_ids} objek berbeda")
                if t in ("indicator", "sighting"):
                    info("  bisa karena watchlist (_config) atau pustaka retro-hunt berubah sejak run resmi")
                same = False
    print("HASIL:", "DETERMINISTIK (identik)" if same else "ADA PERBEDAAN")
    sys.exit(0 if same else 1)


def cmd_state(a):
    import watchdog
    st = c.store("cases")
    if a.action == "list":
        names = [n for n in st.list(f"{c.WB_PREFIX}/state/") if n.endswith(".tar.gz")]
        print("\n".join(names) or "(belum ada snapshot)")
    elif a.action == "save":
        print(watchdog.snapshot_state(st) or "(tidak ada yang disimpan)")
    else:
        name = watchdog.restore_state(st, a.name)
        print(f"dipulihkan ke {c.WORK}: {name}" if name else "(belum ada snapshot)")


def cmd_audit(a):
    st = c.store("cases")
    member = c.safe_member(a.member) if a.member else c.MEMBER
    raw = st.get(f"_workbench/{member}/audit/chain.jsonl")
    lines = raw.decode().splitlines() if raw else []
    if a.action == "list":
        for line in lines:
            e = json.loads(line)
            print(f"#{e['seq']:<4} {e['ended']}  {e['session_id']}  {e['entry_hash'][:12]}…")
        if not lines:
            print("(belum ada sesi terekam)")
        return
    problems = c.verify_chain(lines)
    for line in lines:
        e = json.loads(line)
        m = st.get(e["manifest"])
        if m is None or c.sha256_bytes(m) != e["manifest_sha256"]:
            problems.append(f"#{e['seq']}: manifest hilang/diubah ({e['manifest']})")
            continue
        for fname, h in json.loads(m)["files"].items():
            data = st.get(e["manifest"].rsplit("/", 1)[0] + "/" + fname)
            if data is None or c.sha256_bytes(data) != h:
                problems.append(f"#{e['seq']}: {fname} hilang/diubah")
    print(f"rantai audit {member}: {len(lines)} sesi")
    for p in problems:
        bad(p)
    print("HASIL:", "UTUH" if not problems else "TIDAK UTUH")
    sys.exit(0 if not problems else 1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="wb", description="Helper workbench Network Forensics Pipeline")
    sp = p.add_subparsers(dest="cmd")
    sp.add_parser("whoami", help="identitas, image, batas idle/TTL")
    s = sp.add_parser("submit", help="upload PCAP ke evidence/<case>/ (memicu pipeline)")
    s.add_argument("pcap")
    s.add_argument("--case", required=True)
    s.add_argument("-y", "--yes", action="store_true", help="tanpa konfirmasi")
    s = sp.add_parser("status", help="eksekusi job-nfp + isi antrean")
    s.add_argument("-n", type=int, default=10)
    s = sp.add_parser("logs", help="log satu eksekusi dari Log Analytics")
    s.add_argument("execution")
    s.add_argument("--hours", type=int, default=24)
    s = sp.add_parser("cases", help="daftar kasus / isi satu kasus")
    s.add_argument("case", nargs="?")
    s.add_argument("--sha")
    for name, hlp in (("verify", "verifikasi independen hasil kasus"),
                      ("replay", "jalankan ulang analisis & bandingkan (uji determinisme)")):
        s = sp.add_parser(name, help=hlp)
        s.add_argument("case", nargs="?")
        s.add_argument("--sha", help="SHA-256 PCAP kalau kasus punya lebih dari satu")
        s.add_argument("--dir", help="mode lokal: folder hasil kasus")
        s.add_argument("--pcap", help="mode lokal: file PCAP bukti")
        if name == "replay":
            s.add_argument("--watchlist", help="watchlist JA4 (default: cases/_config)")
    s = sp.add_parser("state", help="snapshot folder /work")
    s.add_argument("action", choices=["list", "save", "restore"])
    s.add_argument("name", nargs="?")
    s = sp.add_parser("audit", help="rekaman sesi & hash chain")
    s.add_argument("action", choices=["list", "verify"])
    s.add_argument("--member")
    a = p.parse_args(argv)
    if a.cmd in ("verify", "replay") and not a.case and not (a.dir and a.pcap):
        p.error(f"{a.cmd}: beri CASE, atau --dir DIR --pcap PCAP")
    handlers = {"whoami": cmd_whoami, "submit": cmd_submit, "status": cmd_status, "logs": cmd_logs,
                "cases": cmd_cases, "verify": cmd_verify, "replay": cmd_replay,
                "state": cmd_state, "audit": cmd_audit}
    if not a.cmd:
        p.print_help()
        return 0
    handlers[a.cmd](a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
