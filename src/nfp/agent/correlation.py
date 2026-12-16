"""Korelasi memakai sitasi yang telah diverifikasi. Selisih waktu dalam detik UTC."""

from ipaddress import ip_address

from .evidence import domain_key, epoch

WINDOW = 1800


def _resolutions(data, f):
    """Pakai jawaban A/AAAA untuk pertanyaan yang sama, bukan semua nama pada UID."""
    if not data or not f.get("domain"):
        return
    for row in data.by_uid[f["zeek_uid"]]["dns"]:
        if not isinstance(row.get("query"), str) or row.get("id.orig_h") != f["src"]:
            continue
        if domain_key(row["query"]) != f["domain"]:
            continue
        if "ts" not in row or abs(epoch(row["ts"]) - epoch(f["start_utc"])) > 1e-6:
            continue
        answers = row.get("answers")
        if not isinstance(answers, list):
            continue
        for value in answers:
            try:
                if isinstance(value, str):
                    yield str(ip_address(value))
            except ValueError:
                continue


def chronological(findings, data=None):
    """Satu tautan terkuat per temuan. Kesamaan host saja hanya menyatakan urutan."""
    latest = {}
    seen = set()
    result = []
    for f in sorted(
        (v for v in findings if v["verified"]), key=lambda v: (epoch(v["start_utc"]), v["alert_id"])
    ):
        if f["alert_id"] in seen:
            continue
        seen.add(f["alert_id"])
        source = f["src"]
        instant = epoch(f["start_utc"])
        keys = [
            ("connection", f["zeek_uid"], "Koneksi Zeek sama"),
            ("sha256", f.get("sha256"), "Hash berkas sama"),
            (
                "dns_resolution",
                (f.get("domain"), f["dst"]) if f.get("domain") else None,
                "Nama dan IP tujuan sesuai jawaban DNS",
            ),
            ("domain", f.get("domain"), "Domain sama"),
            ("destination", f["dst"], "IP tujuan sama"),
            ("sequence", source, "Urutan waktu pada IP sumber yang sama"),
        ]
        for basis, value, description in keys:
            if not value:
                continue
            previous = latest.get((source, basis, value))
            if previous is None:
                continue
            delta = instant - epoch(previous["start_utc"])
            if not 0 < delta <= WINDOW:
                continue
            f["previous_alert_id"] = previous["alert_id"]
            f["relation"] = {"basis": basis, "elapsed_seconds": round(delta, 6)}
            f["claim"] += f" {description} dengan {previous['alert_id']} ({delta:.6f} detik sebelumnya)."
            f["citations"].extend(
                [previous["alert_id"], previous["zeek_uid"], f"frame {previous['frame_number']}"]
            )
            break
        for basis, value, _ in keys:
            if value and basis != "dns_resolution":
                latest[(source, basis, value)] = f
        for ip in _resolutions(data, f):
            latest[(source, "dns_resolution", (f["domain"], ip))] = f
        result.append(f)
    return result + [v for v in findings if not v["verified"]]
