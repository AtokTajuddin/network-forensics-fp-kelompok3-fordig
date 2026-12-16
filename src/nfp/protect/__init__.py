"""Modul 2 (Protect): hash SHA-256, custody.jsonl berantai, dan verifikasi integritas."""
from nfp.protect.chain import sha256_file
from nfp.protect.custody import CustodyError, CustodyLog
from nfp.protect.verify import VerifyResult, verify_case

__all__ = ["CustodyError", "CustodyLog", "VerifyResult", "sha256_file", "verify_case"]
