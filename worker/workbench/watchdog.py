#!/usr/bin/env python3
"""Watchdog workbench (PID 1 di container ACI). Lihat docs/adr/0004.

Siklus hidup:
  start  : restore snapshot /work terakhir milik anggota (kalau ada).
  jalan  : tiap WB_POLL_SEC detik cek aktivitas. AKTIF = ada input/output terminal
           (rekaman sesi bertambah) ATAU ada proses yang memakai CPU (perintah panjang
           tanpa output, mis. zeek). Terminal yang terbuka tapi diam TIDAK dihitung aktif.
  stop   : idle >= WB_IDLE_MIN menit (peringatan di terminal sebelumnya),
           umur >= WB_TTL_HOURS jam, atau SIGTERM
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
WARN_BEFORE_IDLE = min(5 * 60, IDLE_SEC / 4)
# CPU minimal (detik) dalam satu interval poll agar proses dianggap sedang bekerja.
CPU_BUSY_SEC = float(os.environ.get("WB_CPU_BUSY_SEC", "0.5"))
SHELLS = {"bash", "sh", "dash", "script", "zsh"}
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100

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


def session_ttys() -> set:
    """Terminal milik bash di dalam rekaman `script` (pesan ikut terekam, tampil sekali)."""
    ttys = set()
    for pid in shell_pids():
        try:
            if Path(f"/proc/{pid}/comm").read_text().strip() == "bash":
                t = os.readlink(f"/proc/{pid}/fd/0")
                if t.startswith("/dev/pts/"):
                    ttys.add(t)
        except OSError:
            continue
    return ttys


def broadcast(text: str):
    """Kirim pesan ke semua sesi terminal (seperti `wall`)."""
    for tty in session_ttys():
        try:
            with open(tty, "w") as f:
                f.write(f"\r\n*** workbench: {text} ***\r\n")
        except OSError:
            pass


def last_terminal_io() -> float:
    """Waktu (epoch) input/output terminal terakhir: mtime rekaman sesi yang masih berjalan."""
    latest = 0.0
    if not c.SESS_DIR.exists():
        return latest
    for sdir in c.SESS_DIR.iterdir():
        if not sdir.is_dir() or (sdir / ".uploaded").exists():
            continue
        for name in ("timing.log", "session.log", "bash_history"):
            try:
                latest = max(latest, (sdir / name).stat().st_mtime)
            except OSError:
                pass
    return latest


def cpu_ticks() -> dict:
    """Waktu CPU (utime+stime, tick) per proses, kecuali watchdog sendiri."""
    me, out = os.getpid(), {}
    for d in Path("/proc").iterdir():
        if not d.name.isdigit() or int(d.name) in (1, me):
            continue
        try:
            f = (d / "stat").read_text().rsplit(")", 1)[1].split()
            out[int(d.name)] = int(f[11]) + int(f[12])
        except (OSError, IndexError, ValueError):
            continue
    return out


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

def _session_still_running(sdir: Path) -> bool:
    """True bila PID perekam sesi (meta.json) masih hidup di /proc."""
    meta_file = sdir / "meta.json"
    if not meta_file.is_file():
        return False
    try:
        pid = json.loads(meta_file.read_text()).get("pid")
    except (OSError, json.JSONDecodeError, AttributeError):
        return False
    if type(pid) is not int or pid <= 0:
        return False
    return Path(f"/proc/{pid}").exists()


def upload_sessions(st, *, only_completed: bool = False) -> int:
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
        if only_completed and _session_still_running(sdir):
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


def finalize(reason: str, st=None):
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
    st = st or c.store("cases")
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
    st = c.store("cases")
    log(f"mulai: member={c.MEMBER} idle={IDLE_SEC / 60:g}m ttl={TTL_SEC / 3600:g}j "
        f"store={st.label} {c.image_info()}")
    try:
        restored = restore_state(st)
        log(f"state: restore {restored}" if restored else "state: belum ada snapshot")
    except Exception as exc:
        log(f"state: restore GAGAL {type(exc).__name__}: {exc}")

    # Waktu dinding (epoch) karena dibandingkan dengan mtime file rekaman.
    start = last_active = time.time()
    ignore_io_until = 0.0  # pesan watchdog sendiri ikut terekam; jangan dihitung aktivitas
    prev_cpu = cpu_ticks()
    warned_ttl = warned_idle = False
    while _stop_reason is None:
        now = time.time()
        try:
            upload_sessions(st, only_completed=True)
        except Exception as exc:
            log(f"audit berkala: GAGAL {type(exc).__name__}: {exc}")
        io_t = last_terminal_io()
        if io_t > ignore_io_until and io_t > last_active:
            last_active = io_t
        cur_cpu = cpu_ticks()
        busy = sum(max(0, t - prev_cpu.get(pid, 0)) for pid, t in cur_cpu.items()) / CLK_TCK
        prev_cpu = cur_cpu
        if busy >= CPU_BUSY_SEC:
            last_active = now
        if now - last_active < IDLE_SEC - WARN_BEFORE_IDLE:
            warned_idle = False
        if now - start >= TTL_SEC:
            finalize(f"batas waktu {TTL_SEC / 3600:g} jam", st=st)
            return 0
        if not warned_ttl and now - start >= TTL_SEC - WARN_BEFORE_TTL:
            broadcast(f"berhenti otomatis dalam {WARN_BEFORE_TTL / 60:g} menit (batas waktu "
                      f"{TTL_SEC / 3600:g} jam). Simpan pekerjaan di /work.")
            ignore_io_until = time.time() + 3
            warned_ttl = True
        if now - last_active >= IDLE_SEC:
            finalize(f"idle {IDLE_SEC / 60:g} menit tanpa aktivitas terminal/CPU", st=st)
            return 0
        if not warned_idle and now - last_active >= IDLE_SEC - WARN_BEFORE_IDLE:
            broadcast(f"tidak ada aktivitas; berhenti otomatis dalam {WARN_BEFORE_IDLE / 60:g} menit. "
                      f"Tekan Enter kalau masih dipakai.")
            ignore_io_until = time.time() + 3
            warned_idle = True
        # Tidur per detik: SIGTERM (Stop dari Portal) langsung ditangani, bukan setelah POLL_SEC.
        for _ in range(int(POLL_SEC)):
            if _stop_reason:
                break
            time.sleep(1)
    finalize(_stop_reason, st=st)
    return 0


if __name__ == "__main__":
    sys.exit(main())
