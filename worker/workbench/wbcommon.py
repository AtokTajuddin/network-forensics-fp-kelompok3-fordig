"""Utilitas bersama untuk helper `wb` dan watchdog workbench (ADR-0004).

Penyimpanan diabstraksikan lewat Store supaya semua alur (audit, state, verify)
bisa diuji tanpa Azure: set WB_OFFLINE_DIR=/path untuk memakai folder lokal.
"""
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

ACCOUNT = os.environ.get("NFP_STORAGE_ACCOUNT", "")
def safe_member(s: str) -> str:
    return re.sub(r"[^a-z0-9-]", "-", s.lower()).strip("-") or "local"


MEMBER = safe_member(os.environ.get("WB_MEMBER", "local"))
SESS_DIR = Path(os.environ.get("WB_SESSIONS_DIR", "/var/lib/wb/sessions"))
WORK = Path(os.environ.get("WB_WORK_DIR", "/work"))
OFFLINE_DIR = os.environ.get("WB_OFFLINE_DIR", "")
WB_PREFIX = f"_workbench/{MEMBER}"
GENESIS = "0" * 64

# Tidak pernah ikut snapshot state: kredensial dan rahasia pribadi anggota.
SECRET_PATTERNS = [
    ".git-credentials", ".ssh", ".gnupg", ".config/gh", ".azure", ".docker",
    ".netrc", ".env", ".env.*", "*.pem", "*.key", ".bash_history",
]


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def canon(obj) -> bytes:
    """Serialisasi stabil (sama dengan nfp.py) untuk hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_case_id(s: str) -> str:
    """Aturan yang sama dengan nfp.py, agar ID kasus dari wb dan pipeline identik."""
    s = re.sub(r"[^A-Za-z0-9_-]", "-", s).strip("-")
    return s[:64] or "nocase"


def image_info() -> dict:
    return {
        "image": os.environ.get("WB_IMAGE", "unknown"),
        "workbench_commit": os.environ.get("WB_GIT_COMMIT", "unknown"),
        "nfp_commit": os.environ.get("NFP_GIT_COMMIT", "unknown"),
    }


def credential():
    from azure.identity import DefaultAzureCredential, ManagedIdentityCredential
    cid = os.environ.get("AZURE_CLIENT_ID")
    # Di ACI: langsung pakai ManagedIdentityCredential dengan client_id eksplisit. Di laptop: login `az`.
    return ManagedIdentityCredential(client_id=cid) if cid else DefaultAzureCredential()


# ---------- penyimpanan ----------

class DirStore:
    """Pengganti blob untuk uji lokal: <root>/<container>/<nama>."""

    def __init__(self, root: str, container: str):
        self.root = Path(root) / container
        self.label = f"dir:{self.root}"

    def put(self, name: str, data: bytes, metadata=None, overwrite=True):
        p = self.root / name
        if p.exists() and not overwrite:
            raise FileExistsError(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        if metadata:
            p.with_name(p.name + ".meta.json").write_text(json.dumps(metadata, indent=1))

    def get(self, name: str):
        p = self.root / name
        return p.read_bytes() if p.is_file() else None

    def get_to(self, name: str, dest: Path) -> bool:
        data = self.get(name)
        if data is None:
            return False
        dest.write_bytes(data)
        return True

    def meta(self, name: str) -> dict:
        m = (self.root / name).with_name(Path(name).name + ".meta.json")
        return json.loads(m.read_text()) if m.is_file() else {}

    def list(self, prefix: str = ""):
        if not self.root.exists():
            return []
        out = []
        for p in self.root.rglob("*"):
            if p.is_file() and not p.name.endswith(".meta.json"):
                rel = p.relative_to(self.root).as_posix()
                if rel.startswith(prefix):
                    out.append(rel)
        return sorted(out)


class BlobStore:
    def __init__(self, container: str):
        from azure.storage.blob import BlobServiceClient
        if not ACCOUNT:
            raise SystemExit("NFP_STORAGE_ACCOUNT belum diset")
        self.svc = BlobServiceClient(f"https://{ACCOUNT}.blob.core.windows.net", credential=credential())
        self.cc = self.svc.get_container_client(container)
        self.label = f"blob:{ACCOUNT}/{container}"

    def put(self, name, data, metadata=None, overwrite=True):
        self.cc.upload_blob(name, data, overwrite=overwrite, metadata=metadata)

    def get(self, name):
        from azure.core.exceptions import ResourceNotFoundError
        try:
            return self.cc.download_blob(name).readall()
        except ResourceNotFoundError:
            return None

    def get_to(self, name, dest: Path) -> bool:
        from azure.core.exceptions import ResourceNotFoundError
        try:
            with open(dest, "wb") as f:
                self.cc.download_blob(name).readinto(f)
            return True
        except ResourceNotFoundError:
            return False

    def meta(self, name) -> dict:
        from azure.core.exceptions import ResourceNotFoundError
        try:
            return dict(self.cc.get_blob_client(name).get_blob_properties().metadata or {})
        except ResourceNotFoundError:
            return {}

    def list(self, prefix=""):
        return sorted(b.name for b in self.cc.list_blobs(name_starts_with=prefix))


def store(container: str):
    return DirStore(OFFLINE_DIR, container) if OFFLINE_DIR else BlobStore(container)


# ---------- jejak audit (hash chain, pola sama dengan custody.jsonl) ----------

def chain_entry(prev_hash: str, seq: int, body: dict) -> dict:
    entry = {"seq": seq, "prev_hash": prev_hash, **body}
    entry["entry_hash"] = sha256_bytes(canon(entry))
    return entry


def verify_chain(lines: list) -> list:
    """Return daftar masalah. Kosong berarti rantai utuh."""
    problems, prev = [], GENESIS
    for i, line in enumerate(lines):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"baris {i + 1}: bukan JSON")
            break
        claimed = e.pop("entry_hash", None)
        if e.get("prev_hash") != prev:
            problems.append(f"baris {i + 1}: prev_hash tidak cocok (rantai terputus)")
        if sha256_bytes(canon(e)) != claimed:
            problems.append(f"baris {i + 1}: entry_hash tidak cocok (isi diubah)")
        if e.get("seq") != i + 1:
            problems.append(f"baris {i + 1}: nomor urut {e.get('seq')} tidak berurutan")
        prev = claimed
    return problems
