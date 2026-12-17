"""Konfigurasi ambang dan allowlist eksternal untuk Modul 4 (Detect)."""
from dataclasses import dataclass, field
import json
from pathlib import Path


@dataclass
class AllowlistConfig:
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)


@dataclass
class C2BeaconConfig:
    min_connections: int = 8
    max_cv: float = 0.20
    max_payload_cv: float = 0.35


@dataclass
class DnsTunnelingConfig:
    min_avg_query_len: int = 40
    min_entropy: float = 3.5
    min_unique_subdomains: int = 100
    min_txt_null_ratio: float = 0.30


@dataclass
class DataExfiltrationConfig:
    min_out_in_ratio: float = 10.0
    min_out_bytes: int = 1_048_576
    min_post_bytes: int = 524_288


@dataclass
class ExecutableDownloadConfig:
    suspicious_extensions: list[str] = field(
        default_factory=lambda: [".exe", ".dll", ".bat", ".ps1", ".vbs", ".scr", ".msi"]
    )
    suspicious_mimes: list[str] = field(
        default_factory=lambda: [
            "application/x-dosexec",
            "application/x-msdownload",
            "application/x-executable",
        ]
    )


@dataclass
class TlsAnomalyConfig:
    flag_self_signed: bool = True
    flag_missing_sni: bool = True
    flag_sni_mismatch: bool = True


@dataclass
class DetectConfig:
    allowlist: AllowlistConfig = field(default_factory=AllowlistConfig)
    c2_beacon: C2BeaconConfig = field(default_factory=C2BeaconConfig)
    dns_tunneling: DnsTunnelingConfig = field(default_factory=DnsTunnelingConfig)
    data_exfiltration: DataExfiltrationConfig = field(default_factory=DataExfiltrationConfig)
    executable_download: ExecutableDownloadConfig = field(default_factory=ExecutableDownloadConfig)
    tls_anomaly: TlsAnomalyConfig = field(default_factory=TlsAnomalyConfig)


def load_config(path: Path | None = None) -> DetectConfig:
    """Muat konfigurasi detektor dari berkas JSON; gunakan nilai default bila None."""
    if path is None:
        return DetectConfig()
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return DetectConfig(
        allowlist=AllowlistConfig(**raw.get("allowlist", {})),
        c2_beacon=C2BeaconConfig(**raw.get("c2_beacon", {})),
        dns_tunneling=DnsTunnelingConfig(**raw.get("dns_tunneling", {})),
        data_exfiltration=DataExfiltrationConfig(**raw.get("data_exfiltration", {})),
        executable_download=ExecutableDownloadConfig(**raw.get("executable_download", {})),
        tls_anomaly=TlsAnomalyConfig(**raw.get("tls_anomaly", {})),
    )


def load_ja4_watchlist(path: Path | None = None) -> dict[str, str]:
    """Muat watchlist JA4 {ja4: label} dari rules/ja4_watchlist.json."""
    if path is None or not Path(path).is_file():
        return {}
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    return {item["ja4"]: item.get("label", "") for item in entries if item.get("ja4")}

