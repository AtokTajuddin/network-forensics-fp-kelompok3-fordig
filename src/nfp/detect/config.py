"""Konfigurasi ambang dan allowlist eksternal untuk Modul 4 (Detect)."""
from dataclasses import dataclass, field, fields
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
    min_interval_sec: float = 1.0
    min_span_sec: float = 10.0
    exclude_private_dst: bool = True
    excluded_ports: list[int] = field(default_factory=lambda: [53, 123, 137, 138, 1900, 5353])


@dataclass
class DnsTunnelingConfig:
    min_queries: int = 10
    min_avg_query_len: int = 40
    min_entropy: float = 3.5
    min_unique_subdomains: int = 100
    min_txt_null_ratio: float = 0.30


@dataclass
class DataExfiltrationConfig:
    min_out_in_ratio: float = 10.0
    min_out_bytes: int = 1_048_576
    min_post_bytes: int = 524_288
    only_external: bool = True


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


def _filtered_section(cls, raw_section):
    if raw_section is None:
        return cls()
    if not isinstance(raw_section, dict):
        raise ValueError(f"Konfigurasi {cls.__name__} harus berupa objek JSON.")
    allowed = {f.name for f in fields(cls)}
    clean = {k: v for k, v in raw_section.items() if k in allowed}
    return cls(**clean)


def validate_config(cfg: DetectConfig) -> DetectConfig:
    """Validasi rentang nilai numerik konfigurasi detektor."""
    if cfg.c2_beacon.min_connections < 2:
        raise ValueError("c2_beacon.min_connections harus >= 2")
    if not (0 < cfg.c2_beacon.max_cv <= 1.0):
        raise ValueError("c2_beacon.max_cv harus dalam rentang (0, 1]")
    if cfg.c2_beacon.max_payload_cv < 0:
        raise ValueError("c2_beacon.max_payload_cv harus >= 0")
    if cfg.c2_beacon.min_interval_sec < 0:
        raise ValueError("c2_beacon.min_interval_sec harus >= 0")
    if cfg.c2_beacon.min_span_sec < 0:
        raise ValueError("c2_beacon.min_span_sec harus >= 0")

    if cfg.dns_tunneling.min_queries < 1:
        raise ValueError("dns_tunneling.min_queries harus >= 1")
    if cfg.dns_tunneling.min_avg_query_len < 1:
        raise ValueError("dns_tunneling.min_avg_query_len harus >= 1")
    if cfg.dns_tunneling.min_entropy < 0:
        raise ValueError("dns_tunneling.min_entropy harus >= 0")
    if cfg.dns_tunneling.min_unique_subdomains < 1:
        raise ValueError("dns_tunneling.min_unique_subdomains harus >= 1")
    if not (0 <= cfg.dns_tunneling.min_txt_null_ratio <= 1.0):
        raise ValueError("dns_tunneling.min_txt_null_ratio harus dalam rentang [0, 1]")

    if cfg.data_exfiltration.min_out_in_ratio <= 0:
        raise ValueError("data_exfiltration.min_out_in_ratio harus > 0")
    if cfg.data_exfiltration.min_out_bytes < 0:
        raise ValueError("data_exfiltration.min_out_bytes harus >= 0")
    if cfg.data_exfiltration.min_post_bytes < 0:
        raise ValueError("data_exfiltration.min_post_bytes harus >= 0")
    return cfg


def load_config(path: Path | None = None) -> DetectConfig:
    """Muat konfigurasi detektor dari berkas JSON; gunakan nilai default bila None."""
    if path is None:
        return DetectConfig()
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError("Konfigurasi detektor harus berupa objek JSON.")
    cfg = DetectConfig(
        allowlist=_filtered_section(AllowlistConfig, raw.get("allowlist")),
        c2_beacon=_filtered_section(C2BeaconConfig, raw.get("c2_beacon")),
        dns_tunneling=_filtered_section(DnsTunnelingConfig, raw.get("dns_tunneling")),
        data_exfiltration=_filtered_section(DataExfiltrationConfig, raw.get("data_exfiltration")),
        executable_download=_filtered_section(ExecutableDownloadConfig, raw.get("executable_download")),
        tls_anomaly=_filtered_section(TlsAnomalyConfig, raw.get("tls_anomaly")),
    )
    return validate_config(cfg)


def load_ja4_watchlist(path: Path | None = None) -> dict[str, str]:
    """Muat watchlist JA4 {ja4: label} dari rules/ja4_watchlist.json."""
    if path is None or not Path(path).is_file():
        return {}
    entries = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    return {item["ja4"]: item.get("label", "") for item in entries if isinstance(item, dict) and item.get("ja4")}
