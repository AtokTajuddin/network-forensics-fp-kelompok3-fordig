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
RULES_DIR = os.environ.get("WB_RULES_DIR", "/work/rules")
# Validator yang SAMA dengan CI (.github/scripts/validate_rules.py), disalin ke image saat build.
VALIDATOR = Path(os.environ.get("WB_RULES_VALIDATOR", str(Path(__file__).resolve().parent / "validate_rules.py")))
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


def fetch_pcap(case, sha, dest: Path) -> Path:
    """Unduh hanya PCAP bukti milik kasus (lokasinya dari run.json)."""
    prefix, _ = case_files(case, sha)
    raw = c.store("cases").get(prefix + "run.json")
    blob = json.loads(raw).get("blob", "") if raw else ""
    pcap = dest / "evidence.pcap"
    if not blob.startswith("evidence/") or not c.store("evidence").get_to(blob[len("evidence/"):], pcap):
        raise SystemExit(f"PCAP bukti tidak ditemukan (run.json blob={blob!r})")
    return pcap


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


# ---------- rules ----------

def load_validator():
    if not VALIDATOR.is_file():
        raise SystemExit(f"validator tidak ada: {VALIDATOR}")
    spec = importlib.util.spec_from_file_location("validate_rules", VALIDATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def active_rules() -> dict:
    """Rule yang sedang dipakai pipeline: cases/_config/*.json (tanpa _history/)."""
    cases, out = c.store("cases"), {}
    for n in cases.list("_config/"):
        rel = n[len("_config/"):]
        if "/" not in rel and rel.endswith(".json"):
            out[rel] = n
    return out


def rules_check(d: Path) -> int:
    print(f"validasi {d} (aturan sama dengan CI):")
    return load_validator().main(str(d))


def load_watchlist(data) -> dict:
    try:
        items = json.loads(data) if isinstance(data, (bytes, str)) else data
    except json.JSONDecodeError:
        return {}
    return {w["ja4"]: w.get("label", "") for w in items or [] if isinstance(w, dict) and w.get("ja4")}


def rules_diff(d: Path) -> int:
    cases, act = c.store("cases"), active_rules()
    names = sorted(set(act) | {p.name for p in d.glob("*.json")})
    changed = 0
    for name in names:
        draft = (d / name).read_bytes() if (d / name).is_file() else None
        live = cases.get(act[name]) if name in act else None
        if draft == live:
            print(f"= {name}: sama dengan versi aktif")
            continue
        changed += 1
        if live is None:
            print(f"+ {name}: file BARU (belum ada di _config/)")
        elif draft is None:
            print(f"- {name}: ada di _config/ tapi tidak ada di {d} (PR yang menghapus file ini akan menghapusnya)")
        else:
            print(f"~ {name}: BERUBAH")
        if name == "ja4_watchlist.json":
            old, new = load_watchlist(live or b"[]"), load_watchlist(draft or b"[]")
            for ja4 in sorted(set(new) - set(old)):
                print(f"    + {ja4}  {new[ja4]}")
            for ja4 in sorted(set(old) - set(new)):
                print(f"    - {ja4}  {old[ja4]}")
            for ja4 in sorted(j for j in set(old) & set(new) if old[j] != new[j]):
                print(f"    ~ {ja4}  label: {old[ja4]!r} -> {new[ja4]!r}")
    print(f"\n{changed} file berbeda dari versi aktif" if changed else "\ntidak ada perubahan")
    return changed


def detections(outdir: Path) -> dict:
    """{(detector, ja4): {count, label, sni}} dari bundle hasil nfp.py."""
    bundle = json.loads(next(outdir.glob("*.stix.json")).read_text())
    inds = {o["id"]: o for o in bundle["objects"] if o["type"] == "indicator"}
    out = {}
    for s in (o for o in bundle["objects"] if o["type"] == "sighting"):
        ind = inds.get(s["sighting_of_ref"])
        if not ind or ": " not in ind.get("name", ""):
            continue
        det, ja4 = ind["name"].split(": ", 1)
        ev = s.get("x_nfp_evidence", {})
        out[(det, ja4)] = {"count": s.get("count", 0),
                           "label": ev.get("detector", {}).get("params", {}).get("label", ""),
                           "sni": ev.get("observed", {}).get("sni", [])}
    return out


def observed_ja4(outdir: Path) -> dict:
    """{ja4: {count, sni}} dari observations.json."""
    seen = {}
    for b in json.loads((outdir / "observations.json").read_text()):
        objs = b.get("objects", [])
        nt = next((o for o in objs if o.get("type") == "network-traffic"), {})
        ja4 = nt.get("x_nfp_ja4")
        if not ja4:
            continue
        e = seen.setdefault(ja4, {"count": 0, "sni": set()})
        e["count"] += 1
        e["sni"].update(o["value"] for o in objs if o.get("type") == "domain-name")
    return seen


def rules_test(d: Path, a):
    if rules_check(d) != 0:
        raise SystemExit("perbaiki dulu rule yang GAGAL validasi")
    draft_wl = d / "ja4_watchlist.json"
    if not draft_wl.is_file():
        info(f"{draft_wl} tidak ada; diuji sebagai watchlist kosong")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        pcap = Path(a.pcap) if a.pcap else fetch_pcap(a.case, a.sha, tmp)
        act = active_rules()
        live = c.store("cases").get(act["ja4_watchlist.json"]) if "ja4_watchlist.json" in act else b"[]"
        (tmp / "live.json").write_bytes(live)
        if not draft_wl.is_file():
            draft_wl = tmp / "empty.json"
            draft_wl.write_text("[]")
        case = c.safe_case_id(a.case or "rules-test")
        print(f"\nmenjalankan nfp.py pada {pcap.name} ({c.sha256_file(pcap)[:12]}…) "
              f"dengan rule AKTIF dan DRAFT (paralel, tanpa TSA)…")
        procs = {}
        for tag, wl in (("aktif", tmp / "live.json"), ("draft", draft_wl)):
            procs[tag] = subprocess.Popen([NFP_PY, NFP, "run", str(pcap), "--case", case, "--out",
                                           str(tmp / tag), "--no-tsa", "--watchlist", str(wl)],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for tag, pr in procs.items():
            _, err = pr.communicate()
            if pr.returncode != 0:
                raise SystemExit(f"nfp.py ({tag}) gagal:\n{err[-2000:]}")
        old, new = detections(tmp / "aktif"), detections(tmp / "draft")
        seen = observed_ja4(tmp / "draft")
        draft_set = load_watchlist(draft_wl.read_bytes())

    print("\nDETEKSI dengan rule DRAFT (dibandingkan rule aktif):")
    print(f"  {'status':<7} {'detector':<16} {'ja4':<38} {'koneksi':>7}  label / SNI")
    for key in sorted(set(old) | set(new)):
        det, ja4 = key
        status = "BARU" if key not in old else ("HILANG" if key not in new else "SAMA")
        e = new.get(key) or old[key]
        extra = e["label"] or ", ".join(e["sni"][:2]) or "-"
        print(f"  {status:<7} {det:<16} {ja4:<38} {e['count']:>7}  {extra}")
    if not old and not new:
        print("  (tidak ada deteksi)")
    print(f"\nJA4 yang terlihat di PCAP ({len(seen)} unik, maks 20 teratas):")
    print(f"  {'di draft':<8} {'ja4':<38} {'koneksi':>7}  SNI")
    for ja4, e in sorted(seen.items(), key=lambda kv: -kv[1]["count"])[:20]:
        mark = "ya" if ja4 in draft_set else ""
        print(f"  {mark:<8} {ja4:<38} {e['count']:>7}  {', '.join(sorted(e['sni'])[:3]) or '(tanpa SNI)'}")
    unused = sorted(set(draft_set) - set(seen))
    if unused:
        info(f"{len(unused)} JA4 di draft tidak muncul di PCAP ini (bukan error, hanya tidak teruji di sini)")
    added = sum(1 for k in new if k not in old)
    removed = sum(1 for k in old if k not in new)
    print(f"\nRINGKASAN: {added} deteksi baru, {removed} hilang, "
          f"{sum(1 for k in new if k in old)} sama.")
    print("Kalau sudah sesuai: wb rules push (langsung aktif), atau ajukan lewat PR ke rules/.")


def describe_origin(m: dict) -> str:
    """Asal versi rule aktif, dari metadata blob (workflow GitHub atau wb rules push)."""
    if m.get("source") == "workbench":
        return f"dari workbench {m.get('wb_member', '?')}, {m.get('pushed_at', '?')}"
    if m.get("git_commit"):
        return f"dari GitHub: commit {m['git_commit'][:7]}, oleh {m.get('git_actor', '?')}"
    return "asal tidak tercatat"


def rules_push(d: Path, yes: bool):
    """Pasang draft sebagai rule aktif (ADR-0006). Terakhir menang: merge PR rules berikutnya menimpanya."""
    if rules_check(d) != 0:
        raise SystemExit("push dibatalkan: perbaiki dulu rule yang GAGAL validasi")
    print()
    if rules_diff(d) == 0:
        print("tidak ada yang perlu di-push")
        return
    cases, act = c.store("cases"), active_rules()
    changed = []
    for f in sorted(d.glob("*.json")):
        old = cases.get(act[f.name]) if f.name in act else None
        if f.read_bytes() != old:
            changed.append((f, old))
    print(f"\nAKAN MENGUBAH RULE AKTIF pipeline: {', '.join(f.name for f, _ in changed)}")
    print("  - kasus yang diproses setelah ini langsung memakai rule baru;")
    print("  - file yang tidak ada di draft TIDAK dihapus dari _config/;")
    print("  - merge PR rules/ berikutnya di GitHub akan MENIMPA perubahan ini (terakhir menang).")
    if not yes and input("lanjut push? [y/N] ").strip().lower() != "y":
        raise SystemExit("dibatalkan")
    ts = c.stamp()
    hist = f"_config/_history/wb-{ts}-{c.MEMBER}"
    session = Path(os.environ.get("WB_SDIR", "")).name or "tanpa-rekaman"
    for f, old in changed:
        data = f.read_bytes()
        meta = {"source": "workbench", "wb_member": c.MEMBER, "wb_session": session,
                "wb_commit": os.environ.get("WB_GIT_COMMIT", "unknown"), "pushed_at": c.now_iso(),
                "sha256": c.sha256_bytes(data),
                "previous_sha256": c.sha256_bytes(old) if old is not None else "none"}
        cases.put(f"{hist}/{f.name}", data, metadata=meta)   # arsip dulu, baru versi aktif
        cases.put(f"_config/{f.name}", data, metadata=meta)
        ok(f"_config/{f.name}  (sha256 {meta['sha256'][:12]}…, arsip {hist}/)")
    print("\nselesai. Sesi terminal ini ikut terekam sebagai jejak audit perubahan.")
    print("Disarankan: samakan rules/ di repo GitHub lewat PR agar merge berikutnya tidak menimpa.")


def cmd_rules(a):
    d = Path(a.dir)
    if a.action == "pull":
        cases, act = c.store("cases"), active_rules()
        if not act:
            print("belum ada rule aktif di cases/_config/")
            return
        d.mkdir(parents=True, exist_ok=True)
        for name, blob in sorted(act.items()):
            dest, data = d / name, cases.get(blob)
            if dest.exists() and dest.read_bytes() != data and not a.force:
                info(f"{dest} berisi draft yang berbeda; tidak ditimpa (pakai --force untuk menimpa)")
                continue
            dest.write_bytes(data)
            print(f"  {dest}  <- _config/{name}  ({describe_origin(cases.meta(blob))})")
        print("edit dengan nano/vim, lalu: wb rules check  |  wb rules test --case <kasus>")
    elif a.action == "check":
        sys.exit(rules_check(d))
    elif a.action == "push":
        rules_push(d, a.yes)
    elif a.action == "diff":
        rules_diff(d)
    else:
        if not a.case and not a.pcap:
            raise SystemExit("rules test: beri --case <kasus> atau --pcap <file>")
        rules_test(d, a)


def _find_watchdog_pid() -> int | None:
    """Cari PID proses watchdog.py secara dinamis di /proc (aman bila PID 1 adalah /pause di ACI)."""
    me = os.getpid()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return None
    for entry in sorted(proc_root.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else 10**9):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == me:
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if b"watchdog.py" in cmdline:
            return pid
    return None


def cmd_stop(a):
    """Berhenti sekarang dengan rapi: watchdog menyimpan audit + /work, lalu container Stopped."""
    import signal
    if not a.yes and input("hentikan workbench sekarang? rekaman & /work disimpan dulu [y/N] ").strip().lower() != "y":
        raise SystemExit("dibatalkan")
    pid = _find_watchdog_pid()
    if pid is None:
        raise SystemExit("proses watchdog workbench tidak ditemukan (bukan di dalam workbench?)")
    os.kill(pid, signal.SIGTERM)
    print(f"watchdog (PID {pid}) diminta berhenti; sesi ini akan ditutup dalam beberapa detik.")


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
    lines = raw.decode(errors="replace").splitlines() if raw else []
    if a.action == "list":
        for i, line in enumerate(lines, 1):
            try:
                e = json.loads(line)
                print(f"#{e['seq']:<4} {e['ended']}  {e['session_id']}  {e['entry_hash'][:12]}…")
            except (json.JSONDecodeError, KeyError, TypeError):
                bad(f"baris {i}: entri chain.jsonl rusak (bukan JSON valid)")
        if not lines:
            print("(belum ada sesi terekam)")
        return
    problems = c.verify_chain(lines)
    for i, line in enumerate(lines, 1):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue  # sudah dilaporkan oleh verify_chain
        if not isinstance(e, dict) or not {"seq", "manifest", "manifest_sha256"} <= e.keys():
            problems.append(f"baris {i}: field entri audit tidak lengkap")
            continue
        m = st.get(e["manifest"])
        if m is None or c.sha256_bytes(m) != e["manifest_sha256"]:
            problems.append(f"#{e['seq']}: manifest hilang/diubah ({e['manifest']})")
            continue
        try:
            manifest_files = json.loads(m).get("files", {})
        except (json.JSONDecodeError, AttributeError):
            problems.append(f"#{e['seq']}: manifest bukan JSON valid ({e['manifest']})")
            continue
        for fname, h in manifest_files.items():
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
    s = sp.add_parser("rules", help="ambil, validasi, bandingkan, tes, dan pasang rule deteksi")
    s.add_argument("action", choices=["pull", "check", "diff", "test", "push"])
    s.add_argument("--dir", default=RULES_DIR, help=f"folder draft rule (default {RULES_DIR})")
    s.add_argument("--case", help="test: pakai PCAP bukti kasus ini")
    s.add_argument("--sha", help="test: SHA-256 PCAP kalau kasus punya lebih dari satu")
    s.add_argument("--pcap", help="test: pakai file PCAP lokal")
    s.add_argument("--force", action="store_true", help="pull: timpa draft yang berbeda")
    s.add_argument("-y", "--yes", action="store_true", help="push: tanpa konfirmasi")
    s = sp.add_parser("stop", help="hentikan workbench sekarang (audit + /work disimpan dulu)")
    s.add_argument("-y", "--yes", action="store_true", help="tanpa konfirmasi")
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
                "rules": cmd_rules, "stop": cmd_stop, "state": cmd_state, "audit": cmd_audit}
    if not a.cmd:
        p.print_help()
        return 0
    handlers[a.cmd](a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
