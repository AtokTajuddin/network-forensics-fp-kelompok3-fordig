"""Konektor opsional Azure Blob Storage (stnfpkel3ev1212), auto-connect Entra ID, WORM upload, dan verifikator Proof-Carrying STIX 2.1.

Menggunakan azure-storage-blob dan azure-identity bila tersedia; selalu mengembalikan status
jujur tanpa data palsu ketika SDK belum terpasang, kredensial belum login, atau host luring.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath

from nfp.collect.collector import iter_capture_packets
from nfp.protect.chain import sha256_bytes, sha256_file

DEFAULT_STORAGE_ACCOUNT = os.environ.get("NFP_STORAGE_ACCOUNT", "stnfpkel3ev1212")
DEFAULT_SUBSCRIPTION_ID = os.environ.get("NFP_SUBSCRIPTION_ID", "efcd4c84-c375-46a9-8f97-83aaa0376f84")
DEFAULT_RESOURCE_GROUP_APP = os.environ.get("NFP_RG_APP", "rg-nfp-app")
DEFAULT_RESOURCE_GROUP_EVIDENCE = os.environ.get("NFP_RG_EVIDENCE", "rg-nfp-evidence")
TOKEN_CACHE_NAME = "nfp-kelompok3-azure"
AUTH_RECORD_PATH = Path.home() / ".nfp" / "azure_auth_record.json"
STORAGE_SCOPE = "https://storage.azure.com/.default"
ARM_SCOPE = "https://management.azure.com/.default"
ARM_BASE_URL = "https://management.azure.com"
WORKBENCH_NAMES = ("wb-arya", "wb-atha", "wb-nisrina", "wb-oscar")
ALLOWED_WORKBENCHES = WORKBENCH_NAMES
ALLOWED_EXEC_COMMANDS = ("/bin/bash", "/bin/sh")
MAX_UPLOAD_BYTES = 512 * 1024 * 1024

SAFE_BLOB_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
STRICT_CASE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
RESERVED_CASE_METADATA = {"run.json", "run.log", "retrohunt.json", "observations.json"}
_LOG_SECRET_RE = re.compile(
    r"(?:Bearer\s+[A-Za-z0-9._~+/-]+=*|"
    r"(?:AccountKey|SharedAccessKey|sig|sv|password|token|secret)\s*=\s*[^\s&;\"']+|"
    r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,})",
    re.IGNORECASE,
)

try:
    from azure.core.exceptions import AzureError, ResourceExistsError, ResourceNotFoundError
    from azure.identity import (
        AuthenticationRecord,
        ChainedTokenCredential,
        DefaultAzureCredential,
        InteractiveBrowserCredential,
        ManagedIdentityCredential,
        TokenCachePersistenceOptions,
    )
    from azure.storage.blob import BlobServiceClient

    AZURE_SDK_INSTALLED = True
except ImportError:  # pragma: no cover - fallback ketika SDK opsional tidak terpasang
    AzureError = Exception
    ResourceExistsError = Exception
    ResourceNotFoundError = Exception
    AuthenticationRecord = None
    ChainedTokenCredential = None
    DefaultAzureCredential = None
    InteractiveBrowserCredential = None
    ManagedIdentityCredential = None
    TokenCachePersistenceOptions = None
    BlobServiceClient = None
    AZURE_SDK_INSTALLED = False


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _safe_case_id(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_-]", "-", str(name)).strip("-")
    return clean[:64] or "nocase"


def _is_safe_blob_filename(rel: str) -> bool:
    """Tolak slash, backslash, traversal '..', atau karakter tidak aman pada nama berkas blob."""
    if not rel or "/" in rel or "\\" in rel or ".." in rel:
        return False
    return bool(SAFE_BLOB_FILENAME_RE.fullmatch(rel))


def _safe_evidence_filename(ev_blob: str) -> str:
    """Hasilkan nama berkas capture aman yang tidak bisa traversal atau menimpa metadata kasus."""
    raw_name = PurePosixPath(ev_blob.replace("\\", "/")).name
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name).lstrip(".")
    lower = clean.lower()
    if (
        not clean
        or ".." in clean
        or lower in RESERVED_CASE_METADATA
        or lower.endswith((".stix.json", ".tsr"))
        or not lower.endswith((".pcap", ".pcapng"))
    ):
        return "evidence.pcapng" if lower.endswith(".pcapng") else "evidence.pcap"
    return clean[:128]


def _default_resource_groups() -> dict[str, str]:
    return {"app": DEFAULT_RESOURCE_GROUP_APP, "evidence": DEFAULT_RESOURCE_GROUP_EVIDENCE}


def _cache_options():
    if TokenCachePersistenceOptions is None:
        return None
    try:
        return TokenCachePersistenceOptions(name=TOKEN_CACHE_NAME)
    except Exception:
        return None


def _load_cached_auth_record() -> tuple[object | None, str | None]:
    """Muat AuthenticationRecord tersimpan di ~/.nfp/azure_auth_record.json bila ada."""
    if not AZURE_SDK_INSTALLED or AuthenticationRecord is None or not AUTH_RECORD_PATH.is_file():
        return None, None
    try:
        raw = AUTH_RECORD_PATH.read_text(encoding="utf-8")
        record = AuthenticationRecord.deserialize(raw)
        username = getattr(record, "username", None)
        if not username:
            try:
                username = json.loads(raw).get("username")
            except ValueError:
                username = None
        return record, username
    except Exception:
        return None, None


def _build_credential() -> tuple[object, str, str | None, bool]:
    """Bangun kredensial senyap (cached browser -> DefaultAzureCredential) tanpa popup tak diminta."""
    if not AZURE_SDK_INSTALLED:
        raise RuntimeError("Paket azure-storage-blob / azure-identity belum terpasang.")
    cid = os.environ.get("AZURE_CLIENT_ID")
    if cid:
        return ManagedIdentityCredential(client_id=cid), "managed_identity", None, False

    default_cred = DefaultAzureCredential(
        exclude_interactive_browser_credential=True,
        exclude_visual_studio_code_credential=True,
    )
    record, username = _load_cached_auth_record()
    if record is not None and InteractiveBrowserCredential is not None and ChainedTokenCredential is not None:
        try:
            cached_cred = InteractiveBrowserCredential(
                authentication_record=record,
                cache_persistence_options=_cache_options(),
                disable_automatic_authentication=True,
            )
            return ChainedTokenCredential(cached_cred, default_cred), "cached_browser", username, True
        except Exception:
            pass
    return default_cred, "default_credential", username, record is not None


def _credential():
    cred, _, _, _ = _build_credential()
    return cred


def _blob_service(account: str, *, timeout: int = 4):
    acct = (account or DEFAULT_STORAGE_ACCOUNT).strip()
    if not acct:
        raise ValueError("Nama Azure Storage account belum ditentukan.")
    return BlobServiceClient(
        f"https://{acct}.blob.core.windows.net",
        credential=_credential(),
        connection_timeout=timeout,
        read_timeout=timeout,
        retry_total=0,
    )


def azure_status(account: str | None = None, *, timeout: int = 4) -> dict:
    """Periksa status koneksi Azure Blob Storage dengan timeout singkat (tidak memblokir UI)."""
    acct = (account or DEFAULT_STORAGE_ACCOUNT).strip()
    record, cached_user = _load_cached_auth_record()
    has_cached = record is not None
    base = {
        "sdk_installed": AZURE_SDK_INSTALLED,
        "storage_account": acct,
        "subscription_id": DEFAULT_SUBSCRIPTION_ID,
        "resource_groups": _default_resource_groups(),
        "connected": False,
        "auth_source": "none",
        "username": cached_user,
        "has_cached_login": has_cached,
        "error": None,
    }
    if not AZURE_SDK_INSTALLED:
        base["error"] = "azure-storage-blob atau azure-identity belum terpasang"
        return base
    if not acct:
        base["error"] = "NFP_STORAGE_ACCOUNT belum diset"
        return base

    auth_source = "managed_identity" if os.environ.get("AZURE_CLIENT_ID") else (
        "cached_browser" if has_cached else "default_credential"
    )
    base["auth_source"] = auth_source
    try:
        svc = _blob_service(acct, timeout=timeout)
        cc = svc.get_container_client("cases")
        next(iter(cc.list_blobs(results_per_page=1)), None)
        base["connected"] = True
        return base
    except Exception as exc:
        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        base["error"] = f"{type(exc).__name__}: {msg[:240]}"
        return base


def login_azure_interactive(
    account: str | None = None,
    *,
    tenant_id: str | None = None,
    timeout: int = 120,
) -> dict:
    """Login interaktif Entra ID satu kali melalui browser, simpan cache DPAPI & auth record, lalu cek koneksi."""
    if not AZURE_SDK_INSTALLED or InteractiveBrowserCredential is None:
        raise RuntimeError("Paket azure-storage-blob dan azure-identity belum terpasang.")

    kwargs: dict = {"cache_persistence_options": _cache_options(), "timeout": timeout}
    tid = (tenant_id or os.environ.get("AZURE_TENANT_ID") or "").strip()
    if tid:
        kwargs["tenant_id"] = tid

    cred = InteractiveBrowserCredential(**kwargs)
    record = cred.authenticate(scopes=[STORAGE_SCOPE])

    AUTH_RECORD_PATH.parent.mkdir(parents=True, exist_ok=True)
    AUTH_RECORD_PATH.write_text(record.serialize(), encoding="utf-8")
    try:
        os.chmod(AUTH_RECORD_PATH, 0o600)
    except OSError:
        pass

    return azure_status(account, timeout=min(max(timeout, 4), 10))


def logout_azure(account: str | None = None) -> dict:
    """Hapus cache catatan autentikasi Azure lokal (~/.nfp/azure_auth_record.json)."""
    try:
        if AUTH_RECORD_PATH.is_file():
            AUTH_RECORD_PATH.unlink()
    except OSError:
        pass
    return azure_status(account, timeout=4)


def upload_evidence_to_azure(
    pcap_path: Path | str,
    case_slug: str,
    *,
    account: str | None = None,
    confirm_worm: bool = False,
    timeout: int = 120,
) -> dict:
    """Unggah PCAP bukti ke container WORM `evidence/<case_slug>/<filename>` (immutable 20 hari).

    Wajib menyertakan `confirm_worm=True` untuk mencegah unggahan tidak sengaja.
    """
    if confirm_worm is not True:
        raise ValueError(
            "Konfirmasi WORM wajib (confirm_worm=True): container evidence terkunci immutable "
            "selama 20 hari dan berkas tidak dapat dihapus atau ditimpa."
        )
    if not AZURE_SDK_INSTALLED:
        raise RuntimeError("Paket azure-storage-blob dan azure-identity belum terpasang.")

    if not isinstance(case_slug, str):
        raise ValueError("case_slug wajib berupa string non-kosong.")
    raw_slug = case_slug.strip()
    if (
        not raw_slug
        or "/" in raw_slug
        or "\\" in raw_slug
        or ".." in raw_slug
        or not STRICT_CASE_SLUG_RE.fullmatch(raw_slug)
    ):
        raise ValueError(
            f"case_slug tidak valid ({case_slug!r}): hanya huruf, angka, '-', '_' "
            "(1..64 karakter, diawali alfanumerik, tanpa '/' atau '..')."
        )

    src = Path(pcap_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Berkas capture tidak ditemukan: {src}")
    size_bytes = src.stat().st_size
    if size_bytes <= 0 or size_bytes > MAX_UPLOAD_BYTES:
        raise ValueError(f"Ukuran berkas tidak valid ({size_bytes} byte; batas 1..{MAX_UPLOAD_BYTES} byte).")
    raw_name = src.name
    lower_name = raw_name.lower()
    if (
        not _is_safe_blob_filename(raw_name)
        or lower_name in RESERVED_CASE_METADATA
        or lower_name.endswith((".stix.json", ".tsr"))
        or not lower_name.endswith((".pcap", ".pcapng"))
    ):
        raise ValueError(
            f"Nama berkas bukti tidak aman untuk container WORM ({raw_name!r}): "
            "gunakan nama [A-Za-z0-9._-] tanpa spasi/traversal dan berekstensi .pcap atau .pcapng."
        )

    acct = (account or DEFAULT_STORAGE_ACCOUNT).strip()
    blob_name = f"{raw_slug}/{raw_name}"
    sha = sha256_file(src)

    svc = _blob_service(acct, timeout=timeout)
    ev_cc = svc.get_container_client("evidence")
    try:
        with src.open("rb") as fh:
            ev_cc.upload_blob(
                blob_name,
                fh,
                overwrite=False,
                metadata={"sha256": sha, "case_id": raw_slug, "via": "nfp"},
            )
    except Exception as exc:
        if isinstance(exc, ResourceExistsError) or type(exc).__name__ in ("FileExistsError", "ResourceExistsError"):
            raise FileExistsError(
                f"evidence/{blob_name} sudah ada dan terkunci WORM (tidak bisa ditimpa); gunakan nama berkas atau case_slug lain."
            ) from None
        raise

    return {
        "blob": f"evidence/{blob_name}",
        "blob_name": blob_name,
        "case_id": raw_slug,
        "sha256": sha,
        "size_bytes": size_bytes,
        "storage_account": acct,
        "worm_locked_days": 20,
    }


def list_azure_cases(account: str | None = None, *, timeout: int = 8) -> dict:
    """Daftar kasus nyata pada container `cases` dan blob pada container `evidence`."""
    acct = (account or DEFAULT_STORAGE_ACCOUNT).strip()
    if not AZURE_SDK_INSTALLED:
        return {
            "connected": False,
            "storage_account": acct,
            "cases": [],
            "evidence": [],
            "error": "azure-storage-blob atau azure-identity belum terpasang",
        }
    try:
        svc = _blob_service(acct, timeout=timeout)
        cases_cc = svc.get_container_client("cases")
        ev_cc = svc.get_container_client("evidence")

        grouped: dict[tuple[str, str], dict] = {}
        for blob in cases_cc.list_blobs():
            name = blob.name
            if name.startswith("_") or name.count("/") < 2:
                continue
            parts = name.split("/", 2)
            case_id, sha, fname = parts[0], parts[1], parts[2]
            entry = grouped.setdefault(
                (case_id, sha),
                {
                    "case_id": case_id,
                    "sha256": sha,
                    "files": [],
                    "has_stix": False,
                    "has_tsr": False,
                    "has_run": False,
                    "has_retrohunt": False,
                    "last_modified": None,
                },
            )
            entry["files"].append(fname)
            if fname.endswith(".stix.json"):
                entry["has_stix"] = True
            elif fname.endswith(".tsr"):
                entry["has_tsr"] = True
            elif fname == "run.json":
                entry["has_run"] = True
            elif fname == "retrohunt.json":
                entry["has_retrohunt"] = True
            lm = getattr(blob, "last_modified", None)
            if lm is not None:
                lm_iso = lm.isoformat()
                if entry["last_modified"] is None or lm_iso > entry["last_modified"]:
                    entry["last_modified"] = lm_iso

        evidence_list = []
        try:
            for blob in ev_cc.list_blobs():
                evidence_list.append(
                    {
                        "name": blob.name,
                        "size_bytes": getattr(blob, "size", None),
                        "last_modified": blob.last_modified.isoformat() if getattr(blob, "last_modified", None) else None,
                    }
                )
        except Exception:
            evidence_list = []

        cases_list = sorted(grouped.values(), key=lambda x: (x["case_id"], x["sha256"]))
        return {
            "connected": True,
            "storage_account": acct,
            "cases": cases_list,
            "evidence": evidence_list,
            "error": None,
        }
    except Exception as exc:
        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        return {
            "connected": False,
            "storage_account": acct,
            "cases": [],
            "evidence": [],
            "error": f"{type(exc).__name__}: {msg[:240]}",
        }


def _streaming_frame_hashes(pcap_path: Path, wanted_frames: set[int]) -> dict[str, str]:
    """Hitung SHA-256 raw bytes per nomor frame secara streaming (tanpa muat PCAP penuh ke RAM)."""
    if not wanted_frames:
        return {}
    max_wanted = max(wanted_frames)
    out: dict[str, str] = {}
    for frame_no, _, _, raw in iter_capture_packets(pcap_path):
        if frame_no in wanted_frames:
            out[str(frame_no)] = sha256_bytes(raw)
        if frame_no >= max_wanted and len(out) == len(wanted_frames):
            break
    return out


def verify_stix_bundle(bundle_path: Path | str, pcap_path: Path | str | None = None) -> dict:
    """Verifikasi Proof-Carrying STIX 2.1 bundle (SHA-256 PCAP, digest sighting, frame_sha256, run.json, TSR)."""
    bpath = Path(bundle_path).resolve()
    problems: list[str] = []
    if not bpath.is_file():
        return {
            "valid": False,
            "bundle_sha256": None,
            "pcap_sha256": None,
            "pcap_match": None,
            "sightings_checked": 0,
            "sightings_valid": 0,
            "frames_checked": 0,
            "frames_valid": 0,
            "tsa_status": "missing",
            "problems": [f"Bundle STIX tidak ditemukan: {bpath}"],
            "summary": {},
        }

    bundle_bytes = bpath.read_bytes()
    bundle_sha = sha256_bytes(bundle_bytes)
    try:
        bundle = json.loads(bundle_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return {
            "valid": False,
            "bundle_sha256": bundle_sha,
            "pcap_sha256": None,
            "pcap_match": None,
            "sightings_checked": 0,
            "sightings_valid": 0,
            "frames_checked": 0,
            "frames_valid": 0,
            "tsa_status": "skipped",
            "problems": [f"Bundle STIX bukan JSON valid: {exc}"],
            "summary": {},
        }

    objects = bundle.get("objects")
    if not isinstance(objects, list):
        problems.append("Bundle STIX tidak memiliki daftar 'objects'")
        objects = []

    report_obj = next((o for o in objects if isinstance(o, dict) and o.get("type") == "report"), {})
    claimed_pcap_sha = (report_obj.get("x_nfp_case") or {}).get("pcap_sha256")
    actual_pcap_sha: str | None = None
    pcap_match: bool | None = None

    pcap_file = Path(pcap_path).resolve() if pcap_path is not None else None
    if pcap_file is not None:
        if not pcap_file.is_file():
            problems.append(f"Berkas PCAP tidak ditemukan: {pcap_file}")
            pcap_match = False
        else:
            actual_pcap_sha = sha256_file(pcap_file)
            if claimed_pcap_sha:
                pcap_match = actual_pcap_sha == claimed_pcap_sha
                if not pcap_match:
                    problems.append(
                        f"SHA-256 PCAP tidak cocok: disk={actual_pcap_sha[:16]} vs bundle={str(claimed_pcap_sha)[:16]}"
                    )
            else:
                problems.append("Report STIX tidak mencantumkan x_nfp_case.pcap_sha256")
                pcap_match = False

    # Periksa run.json di sebelah bundle bila ada
    run_path = bpath.parent / "run.json"
    if run_path.is_file():
        try:
            run_data = json.loads(run_path.read_text(encoding="utf-8"))
            want_sha = (run_data.get("summary") or {}).get("bundle_sha256")
            if want_sha and want_sha != bundle_sha:
                problems.append("SHA-256 bundle tidak cocok dengan run.json")
        except (OSError, ValueError):
            problems.append("run.json tidak dapat dibaca sebagai JSON valid")

    sightings = [o for o in objects if isinstance(o, dict) and o.get("type") == "sighting"]
    sightings_checked = 0
    sightings_valid = 0
    wanted_frames: set[int] = set()
    claimed_frame_hashes: list[tuple[str, dict]] = []

    for s in sightings:
        ev = s.get("x_nfp_evidence")
        if not isinstance(ev, dict):
            problems.append(f"Sighting {s.get('id', '?')} tidak memiliki x_nfp_evidence")
            continue
        sightings_checked += 1
        sid = str(s.get("id", "?"))
        ok_s = True
        if claimed_pcap_sha and ev.get("pcap_sha256") != claimed_pcap_sha:
            problems.append(f"Sighting {sid}: pcap_sha256 tidak cocok dengan report")
            ok_s = False
        expected_digest = sha256_bytes(_canon({"observed": ev.get("observed"), "frames": ev.get("frames")}))
        if ev.get("digest") != expected_digest:
            problems.append(f"Sighting {sid}: x_nfp_evidence.digest tidak cocok")
            ok_s = False
        if ok_s:
            sightings_valid += 1

        fmap = ev.get("frame_sha256")
        if isinstance(fmap, dict) and fmap:
            claimed_frame_hashes.append((sid, fmap))
            for k in fmap:
                try:
                    n = int(k)
                    if n >= 1:
                        wanted_frames.add(n)
                except ValueError:
                    problems.append(f"Sighting {sid}: nomor frame tidak valid {k!r}")

    frames_checked = 0
    frames_valid = 0
    if pcap_file is not None and pcap_file.is_file() and wanted_frames:
        try:
            actual_frames = _streaming_frame_hashes(pcap_file, wanted_frames)
        except Exception as exc:
            problems.append(f"Gagal membaca frame PCAP untuk verifikasi frame_sha256: {exc}")
            actual_frames = {}
        for sid, fmap in claimed_frame_hashes:
            for k, expected_h in fmap.items():
                frames_checked += 1
                actual_h = actual_frames.get(str(k))
                if actual_h is None:
                    problems.append(f"Sighting {sid}: frame {k} tidak ditemukan pada PCAP")
                elif actual_h != expected_h:
                    problems.append(f"Sighting {sid}: SHA-256 frame {k} tidak cocok")
                else:
                    frames_valid += 1

    # Cek token RFC 3161 (.tsr) bila ada
    tsrs = sorted(bpath.parent.glob("*.tsr"))
    if not tsrs:
        tsa_status = "absent"
    elif not shutil.which("openssl"):
        tsa_status = "present_unverified_no_openssl"
    else:
        proc = subprocess.run(
            ["openssl", "ts", "-reply", "-in", str(tsrs[0]), "-text"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        tsa_status = "present_granted" if (proc.returncode == 0 and "Granted" in proc.stdout) else "present_invalid"
        if tsa_status == "present_invalid":
            problems.append("Token RFC 3161 (.tsr) tidak berstatus Granted atau rusak")

    indicators = [o for o in objects if isinstance(o, dict) and o.get("type") == "indicator"]
    observed = [o for o in objects if isinstance(o, dict) and o.get("type") == "observed-data"]

    return {
        "valid": len(problems) == 0,
        "bundle_sha256": bundle_sha,
        "pcap_sha256": actual_pcap_sha or claimed_pcap_sha,
        "pcap_match": pcap_match,
        "sightings_checked": sightings_checked,
        "sightings_valid": sightings_valid,
        "frames_checked": frames_checked,
        "frames_valid": frames_valid,
        "tsa_status": tsa_status,
        "problems": problems,
        "summary": {
            "case_id": (report_obj.get("x_nfp_case") or {}).get("case_id"),
            "indicators": len(indicators),
            "sightings": len(sightings),
            "observed_data": len(observed),
        },
    }


def import_azure_case(
    account: str | None,
    case_id: str,
    sha256: str | None,
    dest_root: Path | str,
    *,
    timeout: int = 30,
) -> dict:
    """Unduh artefak kasus Azure (STIX, TSR, run.json, retrohunt.json, dan PCAP bukti) dan verifikasi."""
    if not AZURE_SDK_INSTALLED:
        raise RuntimeError("Paket azure-storage-blob dan azure-identity belum terpasang.")
    acct = (account or DEFAULT_STORAGE_ACCOUNT).strip()
    safe_id = _safe_case_id(case_id)
    svc = _blob_service(acct, timeout=timeout)
    cases_cc = svc.get_container_client("cases")
    ev_cc = svc.get_container_client("evidence")

    names = sorted(b.name for b in cases_cc.list_blobs(name_starts_with=f"{safe_id}/"))
    shas = sorted({n.split("/")[1] for n in names if n.count("/") >= 2})
    if not shas:
        raise FileNotFoundError(f"Tidak ada kasus '{safe_id}' di container cases ({acct}).")
    chosen_sha = sha256 or shas[-1]
    prefix = f"{safe_id}/{chosen_sha}/"
    case_blobs = [n for n in names if n.startswith(prefix)]
    if not case_blobs:
        raise FileNotFoundError(f"Prefix cases/{prefix} tidak ditemukan di {acct}.")

    dest_dir = Path(dest_root).resolve() / f"azure-{safe_id}"
    azure_dir = dest_dir / "azure"
    azure_dir.mkdir(parents=True, exist_ok=True)
    azure_root = azure_dir.resolve()

    downloaded: dict[str, str] = {}
    for blob_name in case_blobs:
        rel = blob_name[len(prefix) :]
        if not _is_safe_blob_filename(rel):
            continue
        if not (
            rel.endswith((".stix.json", ".tsr"))
            or rel in RESERVED_CASE_METADATA
        ):
            continue
        target = (azure_root / rel).resolve()
        if not target.is_relative_to(azure_root):
            continue
        with target.open("wb") as fh:
            cases_cc.download_blob(blob_name).readinto(fh)
        downloaded[rel] = str(target)

    # Unduh PCAP bukti asli dari container `evidence` secara streaming
    pcap_dest: Path | None = None
    run_file = azure_root / "run.json"
    if run_file.is_file():
        run_data = json.loads(run_file.read_text(encoding="utf-8"))
        blob_ref = str(run_data.get("blob") or "")
        if blob_ref.startswith("evidence/"):
            ev_blob = blob_ref[len("evidence/") :]
            ev_name = _safe_evidence_filename(ev_blob)
            candidate_pcap = (azure_root / ev_name).resolve()
            if not candidate_pcap.is_relative_to(azure_root):
                raise ValueError(f"Nama berkas bukti tidak aman: {ev_name!r}")
            pcap_dest = candidate_pcap
            with pcap_dest.open("wb") as fh:
                ev_cc.download_blob(ev_blob).readinto(fh)
            downloaded["evidence_pcap"] = str(pcap_dest)

    stix_files = sorted(azure_dir.glob("*.stix.json"))
    verification = (
        verify_stix_bundle(stix_files[0], pcap_dest)
        if stix_files
        else {"valid": False, "problems": ["File *.stix.json tidak ditemukan pada hasil kasus Azure"]}
    )

    return {
        "storage_account": acct,
        "case_id": safe_id,
        "sha256": chosen_sha,
        "dest_dir": str(dest_dir),
        "azure_dir": str(azure_dir),
        "pcap_path": str(pcap_dest) if pcap_dest else None,
        "downloaded": downloaded,
        "verification": verification,
    }


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sanitize_log_lines(raw_text: str, max_lines: int = 60) -> list[str]:
    """Potong tail log container dan redaksi pola token/kunci sensitif bila muncul."""
    if not raw_text:
        return []
    out: list[str] = []
    for line in raw_text.splitlines()[-max_lines:]:
        cleaned = _LOG_SECRET_RE.sub("[REDACTED]", line.rstrip("\r\n"))
        out.append(cleaned[:500])
    return out


def _arm_get_json(url: str, token: str, *, timeout: int = 10) -> dict:
    """Panggil Azure ARM REST API menggunakan stdlib urllib.request dengan timeout ketat."""
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "nfp-forensics-client/1.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024)
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    return parsed if isinstance(parsed, dict) else {}


def _arm_post_json(
    url: str,
    token: str,
    payload: dict | None = None,
    *,
    timeout: int = 25,
) -> tuple[int, dict]:
    """Kirim POST ke Azure ARM REST API menggunakan stdlib urllib.request."""
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "nfp-forensics-client/1.0",
        "Content-Length": str(len(body)),
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        raw = resp.read(1024 * 1024)
    if not raw.strip():
        return int(status), {}
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return int(status), {}
    return int(status), parsed if isinstance(parsed, dict) else {}


def _validate_workbench_name(workbench: str) -> str:
    if not isinstance(workbench, str):
        raise ValueError("Nama workbench wajib berupa string.")
    wb = workbench.strip()
    if wb not in ALLOWED_WORKBENCHES:
        raise ValueError(
            f"Workbench tidak diizinkan: {workbench!r}. "
            f"Hanya diizinkan: {', '.join(ALLOWED_WORKBENCHES)}."
        )
    return wb


def _arm_access_token() -> str:
    if not AZURE_SDK_INSTALLED:
        raise RuntimeError("Paket azure-storage-blob dan azure-identity belum terpasang.")
    cred, _, _, _ = _build_credential()
    return str(cred.get_token(ARM_SCOPE).token)


def _workbench_base_url(workbench: str) -> str:
    return (
        f"{ARM_BASE_URL}/subscriptions/{DEFAULT_SUBSCRIPTION_ID}"
        f"/resourceGroups/{DEFAULT_RESOURCE_GROUP_APP}"
        f"/providers/Microsoft.ContainerInstance/containerGroups/{workbench}"
    )


def get_workbench_state(workbench: str = "wb-arya", *, timeout: int = 12) -> dict:
    """Ambil status ringkas satu Container Group workbench ACI untuk polling Running/Stopped."""
    wb = _validate_workbench_name(workbench)
    token = _arm_access_token()
    cg = _arm_get_json(f"{_workbench_base_url(wb)}?api-version=2023-05-01", token, timeout=timeout)
    props = cg.get("properties") if isinstance(cg.get("properties"), dict) else {}
    inst = props.get("instanceView") if isinstance(props.get("instanceView"), dict) else {}
    containers = props.get("containers") if isinstance(props.get("containers"), list) else []
    c0 = containers[0] if containers and isinstance(containers[0], dict) else {}
    c0_props = c0.get("properties") if isinstance(c0.get("properties"), dict) else {}
    c0_iv = c0_props.get("instanceView") if isinstance(c0_props.get("instanceView"), dict) else {}
    cur_state = c0_iv.get("currentState") if isinstance(c0_iv.get("currentState"), dict) else {}
    prev_state = c0_iv.get("previousState") if isinstance(c0_iv.get("previousState"), dict) else {}
    state_src = cur_state if cur_state else prev_state
    container_state = str(state_src.get("state") or "Unknown")
    group_state = str(inst.get("state") or container_state)
    return {
        "ok": True,
        "workbench": wb,
        "provisioning_state": str(props.get("provisioningState") or "Unknown"),
        "group_state": group_state,
        "container_name": str(c0.get("name") or "workbench"),
        "container_state": container_state,
        "running": container_state.lower() == "running",
        "exit_code": state_src.get("exitCode"),
        "start_time": state_src.get("startTime"),
        "finish_time": state_src.get("finishTime"),
    }


def start_azure_workbench(workbench: str = "wb-arya", *, timeout: int = 30) -> dict:
    """Mulai Container Group workbench ACI melalui Azure ARM POST /start."""
    wb = _validate_workbench_name(workbench)
    token = _arm_access_token()
    url = f"{_workbench_base_url(wb)}/start?api-version=2023-05-01"
    status_code, _ = _arm_post_json(url, token, None, timeout=timeout)
    return {
        "ok": True,
        "workbench": wb,
        "status": "starting",
        "http_status": status_code,
    }


def stop_azure_workbench(workbench: str = "wb-arya", *, timeout: int = 30) -> dict:
    """Hentikan Container Group workbench ACI (biaya $0) melalui Azure ARM POST /stop."""
    wb = _validate_workbench_name(workbench)
    token = _arm_access_token()
    url = f"{_workbench_base_url(wb)}/stop?api-version=2023-05-01"
    status_code, _ = _arm_post_json(url, token, None, timeout=timeout)
    return {
        "ok": True,
        "workbench": wb,
        "status": "stopping",
        "http_status": status_code,
    }


def request_azure_workbench_exec(
    workbench: str = "wb-arya",
    *,
    command: str = "/bin/bash",
    rows: int = 24,
    cols: int = 120,
    timeout: int = 20,
) -> dict:
    """Minta kredensial WebSocket PTY sementara ACI exec (server-side only; jangan log password/URI)."""
    wb = _validate_workbench_name(workbench)
    if not isinstance(command, str) or command.strip() not in ALLOWED_EXEC_COMMANDS:
        raise ValueError(
            f"Perintah exec tidak diizinkan: {command!r}. "
            f"Hanya diizinkan: {', '.join(ALLOWED_EXEC_COMMANDS)}."
        )
    cmd = command.strip()
    safe_rows = max(8, min(int(rows), 200))
    safe_cols = max(40, min(int(cols), 400))
    token = _arm_access_token()
    url = f"{_workbench_base_url(wb)}/containers/workbench/exec?api-version=2023-05-01"
    _, data = _arm_post_json(
        url,
        token,
        {"command": cmd, "terminalSize": {"rows": safe_rows, "cols": safe_cols}},
        timeout=timeout,
    )
    ws_uri = str(data.get("webSocketUri") or "")
    pw = str(data.get("password") or "")
    if not ws_uri or not pw:
        raise RuntimeError(
            f"Azure ARM exec untuk {wb} tidak mengembalikan webSocketUri/password "
            "(pastikan container berstatus Running)."
        )
    return {
        "ok": True,
        "workbench": wb,
        "webSocketUri": ws_uri,
        "password": pw,
    }


def _fetch_active_blob_rules(acct: str, *, timeout: int = 8) -> dict:
    """Ambil ringkasan konfigurasi detektor aktif di Blob cases/_config/."""
    summary: dict = {
        "detectors_loaded": False,
        "detectors": None,
        "ja4_loaded": False,
        "ja4_count": 0,
        "ja4_entries": [],
        "error": None,
    }
    try:
        svc = _blob_service(acct, timeout=timeout)
        cases_cc = svc.get_container_client("cases")
        try:
            raw_det = cases_cc.download_blob("_config/detectors.json").readall()
            det = json.loads(raw_det.decode("utf-8-sig"))
            if isinstance(det, dict):
                summary["detectors_loaded"] = True
                summary["detectors"] = det
        except Exception:
            pass
        try:
            raw_ja4 = cases_cc.download_blob("_config/ja4_watchlist.json").readall()
            wl = json.loads(raw_ja4.decode("utf-8-sig"))
            if isinstance(wl, list):
                summary["ja4_loaded"] = True
                summary["ja4_count"] = len(wl)
                summary["ja4_entries"] = [
                    {
                        "ja4": str(item.get("ja4") or ""),
                        "label": str(item.get("label") or item.get("name") or item.get("family") or ""),
                    }
                    for item in wl[:12]
                    if isinstance(item, dict) and item.get("ja4")
                ]
            elif isinstance(wl, dict):
                summary["ja4_loaded"] = True
                summary["ja4_count"] = len(wl)
                summary["ja4_entries"] = [
                    {"ja4": str(k), "label": str(v)} for k, v in list(wl.items())[:12]
                ]
        except Exception:
            pass
    except Exception as exc:
        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        summary["error"] = f"{type(exc).__name__}: {msg[:200]}"
    return summary


def get_azure_workbench_telemetry(account: str | None = None, *, timeout: int = 10) -> dict:
    """Ambil telemetri nyata Azure ARM (rg-nfp-app, job-nfp, wb-*, log wb-arya) dan rule aktif Blob."""
    acct = (account or DEFAULT_STORAGE_ACCOUNT).strip()
    sub = DEFAULT_SUBSCRIPTION_ID
    rg_app = DEFAULT_RESOURCE_GROUP_APP
    rgs = _default_resource_groups()
    _, cached_user = _load_cached_auth_record()

    result: dict = {
        "connected": False,
        "storage_account": acct,
        "subscription_id": sub,
        "resource_groups": rgs,
        "username": cached_user,
        "auth_source": "none",
        "resources": [],
        "job_executions": [],
        "workbenches": [],
        "workbench_logs": {
            "container_group": "wb-arya",
            "container": "workbench",
            "lines": [],
            "line_count": 0,
            "error": None,
        },
        "active_rules": {
            "detectors_loaded": False,
            "detectors": None,
            "ja4_loaded": False,
            "ja4_count": 0,
            "ja4_entries": [],
            "error": None,
        },
        "checked_utc": _utc_now_iso(),
        "error": None,
    }

    if not AZURE_SDK_INSTALLED:
        result["error"] = "azure-storage-blob atau azure-identity belum terpasang"
        return result

    try:
        cred, auth_source, user, _ = _build_credential()
        result["auth_source"] = auth_source
        if user:
            result["username"] = user
        tok = cred.get_token(ARM_SCOPE)
        access_token = tok.token
    except Exception as exc:
        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        result["error"] = f"{type(exc).__name__}: {msg[:240]}"
        return result

    errors: list[str] = []
    arm_ok = False
    base_rg = f"{ARM_BASE_URL}/subscriptions/{sub}/resourceGroups/{rg_app}"

    # 1. Daftar resource di rg-nfp-app
    try:
        data = _arm_get_json(f"{base_rg}/resources?api-version=2021-04-01", access_token, timeout=timeout)
        arm_ok = True
        for item in data.get("value") or []:
            if not isinstance(item, dict):
                continue
            result["resources"].append(
                {
                    "name": str(item.get("name") or ""),
                    "type": str(item.get("type") or ""),
                    "location": str(item.get("location") or ""),
                }
            )
        result["resources"].sort(key=lambda x: (x["type"], x["name"]))
    except Exception as exc:
        errors.append(f"resources: {type(exc).__name__}: {str(exc)[:160]}")

    # 2. Riwayat eksekusi Container Apps Job `job-nfp`
    try:
        data = _arm_get_json(
            f"{base_rg}/providers/Microsoft.App/jobs/job-nfp/executions?api-version=2024-03-01",
            access_token,
            timeout=timeout,
        )
        arm_ok = True
        execs = []
        for item in data.get("value") or []:
            if not isinstance(item, dict):
                continue
            props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
            tpl = props.get("template") if isinstance(props.get("template"), dict) else {}
            containers = tpl.get("containers") if isinstance(tpl.get("containers"), list) else []
            image = str(containers[0].get("image") or "") if containers and isinstance(containers[0], dict) else ""
            execs.append(
                {
                    "name": str(item.get("name") or ""),
                    "status": str(props.get("status") or "Unknown"),
                    "start_time": props.get("startTime"),
                    "end_time": props.get("endTime"),
                    "image": image,
                }
            )
        execs.sort(key=lambda x: str(x.get("start_time") or ""), reverse=True)
        result["job_executions"] = execs[:15]
    except Exception as exc:
        errors.append(f"job-nfp: {type(exc).__name__}: {str(exc)[:160]}")

    # 3. Status 4 workbench ACI (wb-arya, wb-atha, wb-nisrina, wb-oscar)
    wb_names: list[str] = list(WORKBENCH_NAMES)
    try:
        cg_list = _arm_get_json(
            f"{base_rg}/providers/Microsoft.ContainerInstance/containerGroups?api-version=2023-05-01",
            access_token,
            timeout=timeout,
        )
        arm_ok = True
        for item in cg_list.get("value") or []:
            if isinstance(item, dict):
                nm = str(item.get("name") or "")
                if nm.startswith("wb-") and nm not in wb_names:
                    wb_names.append(nm)
    except Exception as exc:
        errors.append(f"containerGroups: {type(exc).__name__}: {str(exc)[:160]}")

    workbenches = []
    for wb_name in wb_names:
        try:
            cg = _arm_get_json(
                f"{base_rg}/providers/Microsoft.ContainerInstance/containerGroups/{wb_name}?api-version=2023-05-01",
                access_token,
                timeout=timeout,
            )
            arm_ok = True
            props = cg.get("properties") if isinstance(cg.get("properties"), dict) else {}
            inst = props.get("instanceView") if isinstance(props.get("instanceView"), dict) else {}
            containers = props.get("containers") if isinstance(props.get("containers"), list) else []
            c0 = containers[0] if containers and isinstance(containers[0], dict) else {}
            c0_props = c0.get("properties") if isinstance(c0.get("properties"), dict) else {}
            c0_iv = c0_props.get("instanceView") if isinstance(c0_props.get("instanceView"), dict) else {}
            cur_state = c0_iv.get("currentState") if isinstance(c0_iv.get("currentState"), dict) else {}
            prev_state = c0_iv.get("previousState") if isinstance(c0_iv.get("previousState"), dict) else {}
            state_src = cur_state if cur_state else prev_state
            res_req = (c0_props.get("resources") or {}).get("requests") or {}
            workbenches.append(
                {
                    "name": wb_name,
                    "member": wb_name.removeprefix("wb-"),
                    "location": str(cg.get("location") or ""),
                    "provisioning_state": str(props.get("provisioningState") or "Unknown"),
                    "group_state": str(inst.get("state") or state_src.get("state") or "Unknown"),
                    "container_name": str(c0.get("name") or "workbench"),
                    "container_state": str(state_src.get("state") or "Unknown"),
                    "exit_code": state_src.get("exitCode"),
                    "start_time": state_src.get("startTime"),
                    "finish_time": state_src.get("finishTime"),
                    "restart_count": c0_iv.get("restartCount", 0),
                    "image": str(c0_props.get("image") or ""),
                    "cpu": res_req.get("cpu"),
                    "memory_gb": res_req.get("memoryInGB"),
                }
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            errors.append(f"{wb_name}: HTTP {exc.code}")
        except Exception as exc:
            errors.append(f"{wb_name}: {type(exc).__name__}: {str(exc)[:120]}")
    result["workbenches"] = workbenches

    # 4. Tail log container wb-arya (maks 60 baris)
    arya_wb = next((w for w in workbenches if w["name"] == "wb-arya"), None)
    cname = (arya_wb or {}).get("container_name") or "workbench"
    result["workbench_logs"]["container"] = cname
    try:
        log_data = _arm_get_json(
            f"{base_rg}/providers/Microsoft.ContainerInstance/containerGroups/wb-arya/containers/{cname}/logs"
            f"?api-version=2023-05-01&tail=60",
            access_token,
            timeout=timeout,
        )
        lines = _sanitize_log_lines(str(log_data.get("content") or ""), max_lines=60)
        result["workbench_logs"]["lines"] = lines
        result["workbench_logs"]["line_count"] = len(lines)
    except urllib.error.HTTPError as exc:
        result["workbench_logs"]["error"] = f"HTTP {exc.code} (container mungkin sedang berhenti/idle)"
    except Exception as exc:
        result["workbench_logs"]["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"

    # 5. Konfigurasi rule aktif pada Blob cases/_config/
    result["active_rules"] = _fetch_active_blob_rules(acct, timeout=min(timeout, 8))

    result["connected"] = arm_ok
    if errors and not arm_ok:
        result["error"] = "; ".join(errors[:3])
    elif errors:
        result["error"] = "; ".join(errors[:3])
    return result
