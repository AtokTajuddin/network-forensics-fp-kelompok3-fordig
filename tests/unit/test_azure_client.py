"""Uji unit konektor Azure (src/nfp/azure_client.py), STIX verifier, dan perbaikan workbench."""
import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nfp.azure_client import azure_status, import_azure_case, list_azure_cases, verify_stix_bundle
from nfp.protect.chain import sha256_bytes, sha256_file


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _make_tiny_pcap(path: Path) -> tuple[Path, bytes]:
    raw_frame = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + b"\x45" + b"\x00" * 39
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    phdr = struct.pack("<IIII", 1700000000, 123456, len(raw_frame), len(raw_frame))
    path.write_bytes(ghdr + phdr + raw_frame)
    return path, raw_frame


class AzureClientAndWorkbenchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_verify_stix_bundle_valid_and_tamper_detection(self):
        pcap, raw_frame = _make_tiny_pcap(self.root / "sample.pcap")
        pcap_sha = sha256_file(pcap)
        observed = {"ja4": ["t12d070700_4776054a6845_027b5f3961a7"], "sni": ["c2.example"]}
        frames = [1]
        digest = sha256_bytes(_canon({"observed": observed, "frames": frames}))
        bundle = {
            "type": "bundle",
            "id": "bundle--11111111-1111-5111-8111-111111111111",
            "objects": [
                {
                    "type": "report",
                    "id": "report--11111111-1111-5111-8111-111111111111",
                    "x_nfp_case": {"case_id": "demo", "pcap_sha256": pcap_sha},
                },
                {
                    "type": "sighting",
                    "id": "sighting--11111111-1111-5111-8111-111111111111",
                    "x_nfp_evidence": {
                        "pcap_sha256": pcap_sha,
                        "frames": frames,
                        "observed": observed,
                        "digest": digest,
                        "frame_sha256": {"1": sha256_bytes(raw_frame)},
                    },
                },
            ],
        }
        bpath = self.root / "case-demo.stix.json"
        bbytes = _canon(bundle)
        bpath.write_bytes(bbytes)
        (self.root / "run.json").write_text(
            json.dumps({"summary": {"bundle_sha256": sha256_bytes(bbytes)}}), encoding="utf-8"
        )

        ok = verify_stix_bundle(bpath, pcap)
        self.assertTrue(ok["valid"], ok["problems"])
        self.assertTrue(ok["pcap_match"])
        self.assertEqual((ok["sightings_valid"], ok["frames_valid"]), (1, 1))

        # Ubah 1 byte di frame PCAP -> pcap_match & frame_sha256 harus gagal
        tampered = bytearray(pcap.read_bytes())
        tampered[-1] ^= 0xFF
        pcap.write_bytes(bytes(tampered))
        bad = verify_stix_bundle(bpath, pcap)
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["pcap_match"])
        self.assertEqual(bad["frames_valid"], 0)

        # Ubah digest sighting -> harus gagal
        bundle["objects"][1]["x_nfp_evidence"]["digest"] = "0" * 64
        bpath.write_bytes(_canon(bundle))
        bad2 = verify_stix_bundle(bpath)
        self.assertFalse(bad2["valid"])
        self.assertTrue(any("digest" in p for p in bad2["problems"]))

    def test_azure_status_and_list_offline_honest_error(self):
        with mock.patch("nfp.azure_client._blob_service", side_effect=RuntimeError("No Azure CLI login")):
            st = azure_status("stnfpkel3ev1212")
            self.assertFalse(st["connected"])
            self.assertIn("No Azure CLI login", st["error"])

            ls = list_azure_cases("stnfpkel3ev1212")
            self.assertFalse(ls["connected"])
            self.assertEqual(ls["cases"], [])
            self.assertEqual(ls["evidence"], [])
            self.assertIn("No Azure CLI login", ls["error"])

    def test_azure_list_parses_real_blob_structure(self):
        fake_case_blobs = [
            mock.Mock(name="_config/detectors.json", last_modified=None),
            mock.Mock(name="kasus-1/aaaa1111/case-kasus-1.stix.json", last_modified=None),
            mock.Mock(name="kasus-1/aaaa1111/case-kasus-1.tsr", last_modified=None),
            mock.Mock(name="kasus-1/aaaa1111/run.json", last_modified=None),
        ]
        # Mock.name adalah argumen khusus unittest.mock; set atribut .name secara eksplisit.
        for b, nm in zip(
            fake_case_blobs,
            [
                "_config/detectors.json",
                "kasus-1/aaaa1111/case-kasus-1.stix.json",
                "kasus-1/aaaa1111/case-kasus-1.tsr",
                "kasus-1/aaaa1111/run.json",
            ],
        ):
            b.name = nm
        ev_blob = mock.Mock(size=4096, last_modified=None)
        ev_blob.name = "kasus-1/sample.pcap"

        fake_svc = mock.Mock()
        cases_cc = mock.Mock()
        cases_cc.list_blobs.return_value = fake_case_blobs
        ev_cc = mock.Mock()
        ev_cc.list_blobs.return_value = [ev_blob]
        fake_svc.get_container_client.side_effect = lambda c: cases_cc if c == "cases" else ev_cc

        with mock.patch("nfp.azure_client._blob_service", return_value=fake_svc):
            res = list_azure_cases("stnfpkel3ev1212")
            self.assertTrue(res["connected"])
            self.assertEqual(len(res["cases"]), 1)
            self.assertEqual(res["cases"][0]["case_id"], "kasus-1")
            self.assertTrue(res["cases"][0]["has_stix"])
            self.assertTrue(res["cases"][0]["has_tsr"])
            self.assertEqual(res["evidence"][0]["name"], "kasus-1/sample.pcap")

    def test_workbench_audit_resilient_to_corrupt_chain_and_managed_identity_cred(self):
        wb_dir = Path(__file__).resolve().parents[2] / "worker" / "workbench"
        sys.path.insert(0, str(wb_dir))
        try:
            import wbcommon
            import wb

            # Test ManagedIdentityCredential ketika AZURE_CLIENT_ID diset
            with mock.patch.dict(os.environ, {"AZURE_CLIENT_ID": "1234-client-id"}):
                with mock.patch("azure.identity.ManagedIdentityCredential") as mic:
                    wbcommon.credential()
                    mic.assert_called_once_with(client_id="1234-client-id")

            # Test cmd_audit tidak crash pada baris JSON rusak
            offline_dir = self.root / "wb_offline"
            chain_path = offline_dir / "cases" / "_workbench" / "local" / "audit" / "chain.jsonl"
            chain_path.parent.mkdir(parents=True)
            chain_path.write_text("{corrupt-json\n", encoding="utf-8")

            with mock.patch.object(wbcommon, "OFFLINE_DIR", str(offline_dir)), mock.patch.object(
                wbcommon, "MEMBER", "local"
            ):
                args = mock.Mock(action="verify", member=None)
                with self.assertRaises(SystemExit) as ctx:
                    wb.cmd_audit(args)
                self.assertEqual(ctx.exception.code, 1)
        finally:
            if str(wb_dir) in sys.path:
                sys.path.remove(str(wb_dir))

    def test_import_azure_case_blocks_backslash_traversal_and_metadata_overwrite(self):
        pcap_src, _ = _make_tiny_pcap(self.root / "src.pcap")
        pcap_bytes = pcap_src.read_bytes()
        pcap_sha = sha256_file(pcap_src)
        stix_bytes = _canon(
            {
                "type": "bundle",
                "id": "bundle--11111111-1111-5111-8111-111111111111",
                "objects": [
                    {
                        "type": "report",
                        "id": "report--11111111-1111-5111-8111-111111111111",
                        "x_nfp_case": {"case_id": "kasus-1", "pcap_sha256": pcap_sha},
                    }
                ],
            }
        )
        # run.json sengaja menunjuk blob bukti bernama "run.json" untuk menguji pencegahan overwrite metadata!
        run_bytes = json.dumps(
            {"blob": "evidence/kasus-1/run.json", "summary": {"bundle_sha256": sha256_bytes(stix_bytes)}}
        ).encode("utf-8")

        blob_payloads = {
            f"kasus-1/{pcap_sha}/..\\..\\evil.stix.json": b"EVIL",
            f"kasus-1/{pcap_sha}/../escape.tsr": b"EVIL",
            f"kasus-1/{pcap_sha}/case-kasus-1.stix.json": stix_bytes,
            f"kasus-1/{pcap_sha}/run.json": run_bytes,
        }

        def make_blob(name):
            b = mock.Mock()
            b.name = name
            return b

        def make_downloader(data: bytes):
            dl = mock.Mock()
            dl.readinto.side_effect = lambda fh: fh.write(data)
            return dl

        cases_cc = mock.Mock()
        cases_cc.list_blobs.return_value = [make_blob(n) for n in blob_payloads]
        cases_cc.download_blob.side_effect = lambda name: make_downloader(blob_payloads[name])

        ev_cc = mock.Mock()
        ev_cc.download_blob.side_effect = lambda name: make_downloader(pcap_bytes)

        fake_svc = mock.Mock()
        fake_svc.get_container_client.side_effect = lambda c: cases_cc if c == "cases" else ev_cc

        dest_root = self.root / "imports"
        with mock.patch("nfp.azure_client._blob_service", return_value=fake_svc):
            res = import_azure_case("stnfpkel3ev1212", "kasus-1", pcap_sha, dest_root)

        azure_dir = Path(res["azure_dir"])
        # File traversal tidak boleh ada di mana pun
        self.assertFalse((self.root / "evil.stix.json").exists())
        self.assertFalse((dest_root / "evil.stix.json").exists())
        self.assertFalse((azure_dir.parent / "escape.tsr").exists())
        self.assertNotIn("..\\..\\evil.stix.json", res["downloaded"])
        # run.json tidak boleh tertimpa oleh unduhan PCAP; PCAP dialihkan ke evidence.pcap
        self.assertEqual((azure_dir / "run.json").read_bytes(), run_bytes)
        self.assertEqual(Path(res["pcap_path"]).name, "evidence.pcap")
        self.assertTrue(res["verification"]["valid"], res["verification"]["problems"])


if __name__ == "__main__":
    unittest.main()
