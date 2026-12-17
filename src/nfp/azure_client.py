"""Konektor opsional Azure Blob Storage (stnfpkel3ev1212) dan verifikator Proof-Carrying STIX 2.1.

Menggunakan azure-storage-blob dan azure-identity bila tersedia; selalu mengembalikan status
jujur tanpa data palsu ketika SDK belum terpasang, kredensial belum login, atau host luring.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

from nfp.collect.collector import iter_capture_packets
from nfp.protect.chain import sha256_bytes, sha256_file

DEFAULT_STORAGE_ACCOUNT = os.environ.get("NFP_STORAGE_ACCOUNT", "stnfpkel3ev1212")
SAFE_BLOB_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
RESERVED_CASE_METADATA = {"run.json", "retrohunt.json", "observations.json"}

try:
    from azure.core.exceptions import AzureError, ResourceNotFoundError
    from azure.identity import DefaultAzureCredential, ManagedIdentityCredential
    from azure.storage.blob import BlobServiceClient

    AZURE_SDK_INSTALLED = True
except ImportError:  # pragma: no cover - fallback ketika SDK opsional tidak terpasang
    AzureError = Exception
    ResourceNotFoundError = Exception
    DefaultAzureCredential = None
    ManagedIdentityCredential = None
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


def _credential():
    if not AZURE_SDK_INSTALLED:
        raise RuntimeError("Paket azure-storage-blob / azure-identity belum terpasang.")
    cid = os.environ.get("AZURE_CLIENT_ID")
    if cid:
        return ManagedIdentityCredential(client_id=cid)
    return DefaultAzureCredential(
        exclude_interactive_browser_credential=True,
        exclude_visual_studio_code_credential=True,
    )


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
    if not AZURE_SDK_INSTALLED:
        return {
            "sdk_installed": False,
            "storage_account": acct,
            "connected": False,
            "error": "azure-storage-blob atau azure-identity belum terpasang",
        }
    if not acct:
        return {
            "sdk_installed": True,
            "storage_account": "",
            "connected": False,
            "error": "NFP_STORAGE_ACCOUNT belum diset",
        }
    try:
        svc = _blob_service(acct, timeout=timeout)
        cc = svc.get_container_client("cases")
        next(iter(cc.list_blobs(results_per_page=1)), None)
        return {
            "sdk_installed": True,
            "storage_account": acct,
            "connected": True,
            "error": None,
        }
    except Exception as exc:
        msg = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        return {
            "sdk_installed": True,
            "storage_account": acct,
            "connected": False,
            "error": f"{type(exc).__name__}: {msg[:240]}",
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
