#!/usr/bin/env python3
"""Watchdog workbench (PID 1 di container ACI). Lihat docs/adr/0004.

Siklus hidup:
  start  : restore snapshot /work terakhir milik anggota (kalau ada).
  jalan  : tiap WB_POLL_SEC detik hitung sesi shell aktif.
  stop   : idle >= WB_IDLE_MIN menit, umur >= WB_TTL_HOURS jam, atau SIGTERM
           -> upload rekaman sesi + manifest + hash chain -> snapshot /work -> exit 0.
Restart policy ACI = Never, jadi exit 0 membuat container group Stopped (compute tidak ditagih).
"""
import fnmatch
import io
import json
import os
import signal
import sys
import tarfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wbcommon as c  # noqa: E402

IDLE_SEC = float(os.environ.get("WB_IDLE_MIN", "20")) * 60
TTL_SEC = float(os.environ.get("WB_TTL_HOURS", "4")) * 3600
POLL_SEC = float(os.environ.get("WB_POLL_SEC", "30"))
WARN_BEFORE_TTL = 10 * 60
SHELLS = {"bash", "sh", "dash", "script", "zsh"}

_stop_reason = None


def log(msg: str):
    print(f"[watchdog {c.now_iso()}] {msg}", flush=True)


def shell_pids() -> list:
    me = os.getpid()
    pids = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit() or int(d.name) in (1, me):
            continue
        try:
            if (d / "comm").read_text().strip() in SHELLS:
                pids.append(int(d.name))
        except OSError:
            continue
    return pids


def broadcast(text: str):
    """Kirim pesan ke semua terminal sesi (seperti `wall`)."""
    for tty in Path("/dev/pts").glob("[0-9]*"):
        try:
            with open(tty, "w") as f:
                f.write(f"\r\n*** workbench: {text} ***\r\n")
        except OSError:
            pass


def on_sigterm(signum, frame):
    global _stop_reason
    _stop_reason = "sigterm"


# ---------- state /work ----------

def is_secret(rel: str) -> bool:
    parts = rel.split("/")
    for pat in c.SECRET_PATTERNS:
        if "/" in pat:
            if rel == pat or rel.startswith(pat + "/"):
                return True
        elif any(fnmatch.fnmatch(p, pat) for p in parts):
            return True
    return False


def snapshot_state(st) -> str | None:
    files = [p for p in c.WORK.rglob("*")
             if p.is_file() and not p.is_symlink() and not is_secret(p.relative_to(c.WORK).as_posix())]
    if not files:
        log("state: /work kosong, snapshot dilewati")
        return None
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for p in files:
            tar.add(p, arcname=p.relative_to(c.WORK).as_posix(), recursive=False)
    data = buf.getvalue()
    name = f"{c.WB_PREFIX}/state/{c.stamp()}.tar.gz"
    st.put(name, data, metadata={"sha256": c.sha256_bytes(data), "files": str(len(files))})
    log(f"state: {len(files)} file -> {name}")
    return name


def restore_state(st, name: str | None = None) -> str | None:
    names = [n for n in st.list(f"{c.WB_PREFIX}/state/") if n.endswith(".tar.gz")]
    if not names:
        return None
    name = name or names[-1]
    data = st.get(name)
    if data is None:
        raise FileNotFoundError(name)
    c.WORK.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(c.WORK, filter="data")  # filter "data": tolak path absolut, ../, device
    return name


# ---------- audit ----------

def upload_sessions(st) -> int:
    if not c.SESS_DIR.exists():
        return 0
    chain_name = f"{c.WB_PREFIX}/audit/chain.jsonl"
    raw = st.get(chain_name)
    lines = raw.decode().splitlines() if raw else []
    prev = json.loads(lines[-1])["entry_hash"] if lines else c.GENESIS
    done = 0
    for sdir in sorted(p for p in c.SESS_DIR.iterdir() if p.is_dir()):
        if (sdir / ".uploaded").exists():
            continue
        files = sorted(f for f in sdir.iterdir() if f.is_file() and not f.name.startswith("."))
        if not files:
            continue
        base = f"{c.WB_PREFIX}/audit/{sdir.name}"
        hashes = {}
        for f in files:
            data = f.read_bytes()
            hashes[f.name] = c.sha256_bytes(data)
            st.put(f"{base}/{f.name}", data, metadata={"sha256": hashes[f.name]})
        meta = {}
        if (sdir / "meta.json").exists():
            try:
                meta = json.loads((sdir / "meta.json").read_text())
            except json.JSONDecodeError:
                pass
        manifest = {
            "member": c.MEMBER, "session_id": sdir.name,
            "started": meta.get("started"), "ended": c.now_iso(),
            **c.image_info(), "files": hashes,
        }
        mbytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
        st.put(f"{base}/manifest.json", mbytes)
        entry = c.chain_entry(prev, len(lines) + 1, {
            "member": c.MEMBER, "session_id": sdir.name, "ended": manifest["ended"],
            "manifest": f"{base}/manifest.json", "manifest_sha256": c.sha256_bytes(mbytes),
        })
        lines.append(json.dumps(entry, sort_keys=True))
        prev = entry["entry_hash"]
        (sdir / ".uploaded").write_text(entry["entry_hash"])
        done += 1
        log(f"audit: sesi {sdir.name} -> {base}/ (entry #{entry['seq']})")
    if done:
        st.put(chain_name, ("\n".join(lines) + "\n").encode())
    return done


def finalize(reason: str):
    log(f"berhenti: {reason}")
    pids = shell_pids()
    if pids:
        broadcast("sesi ditutup otomatis, rekaman & state sedang disimpan")
        for pid in pids:
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
        time.sleep(3)
    st = c.store("cases")
    for step, fn in (("audit", upload_sessions), ("state", snapshot_state)):
        try:
            fn(st)
        except Exception as exc:  # jangan sampai gagal upload membuat container tidak berhenti
            log(f"{step}: GAGAL {type(exc).__name__}: {exc}")


def main() -> int:
    signal.signal(signal.SIGTERM, on_sigterm)
    signal.signal(signal.SIGINT, on_sigterm)
    c.SESS_DIR.mkdir(parents=True, exist_ok=True)
    c.WORK.mkdir(parents=True, exist_ok=True)
    log(f"mulai: member={c.MEMBER} idle={IDLE_SEC / 60:g}m ttl={TTL_SEC / 3600:g}j "
        f"store={c.store('cases').label} {c.image_info()}")
    try:
        restored = restore_state(c.store("cases"))
        log(f"state: restore {restored}" if restored else "state: belum ada snapshot")
    except Exception as exc:
        log(f"state: restore GAGAL {type(exc).__name__}: {exc}")

    start = last_active = time.monotonic()
    warned = False
    while _stop_reason is None:
        now = time.monotonic()
        if shell_pids():
            last_active = now
        if now - start >= TTL_SEC:
            finalize(f"batas waktu {TTL_SEC / 3600:.1f} jam")
            return 0
        if not warned and now - start >= TTL_SEC - WARN_BEFORE_TTL:
            broadcast(f"workbench berhenti otomatis dalam {WARN_BEFORE_TTL // 60} menit (batas waktu)")
            warned = True
        if now - last_active >= IDLE_SEC:
            finalize(f"idle {IDLE_SEC / 60:.0f} menit")
            return 0
        # Tidur per detik: SIGTERM (Stop dari Portal) langsung ditangani, bukan setelah POLL_SEC.
        for _ in range(int(POLL_SEC)):
            if _stop_reason:
                break
            time.sleep(1)
    finalize(_stop_reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
