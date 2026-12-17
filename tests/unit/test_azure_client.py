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

from nfp.azure_client import (
    DEFAULT_SUBSCRIPTION_ID,
    azure_status,
    get_azure_workbench_telemetry,
    get_workbench_state,
    import_azure_case,
    list_azure_cases,
    login_azure_interactive,
    logout_azure,
    request_azure_workbench_exec,
    start_azure_workbench,
    stop_azure_workbench,
    upload_evidence_to_azure,
    verify_stix_bundle,
)
from nfp.cli import main as cli_main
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
            f"kasus-1/{pcap_sha}/run.log": b"[job-nfp] zeek+tshark completed ok\n",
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
        self.assertIn("run.log", res["downloaded"])
        self.assertIn("job-nfp", (azure_dir / "run.log").read_text(encoding="utf-8"))
        self.assertEqual(Path(res["pcap_path"]).name, "evidence.pcap")
        self.assertTrue(res["verification"]["valid"], res["verification"]["problems"])

    def test_azure_cached_auth_record_login_logout_and_cli(self):
        import contextlib
        import io
        from nfp import azure_client

        auth_file = self.root / ".nfp" / "azure_auth_record.json"
        fake_record = mock.Mock()
        fake_record.username = "5027241036@student.its.ac.id"
        fake_record.serialize.return_value = json.dumps({"username": "5027241036@student.its.ac.id"})

        fake_svc = mock.Mock()
        fake_svc.get_container_client.return_value.list_blobs.return_value = []

        with mock.patch.object(azure_client, "AUTH_RECORD_PATH", auth_file), mock.patch.object(
            azure_client, "InteractiveBrowserCredential"
        ) as ibc, mock.patch.object(azure_client, "AuthenticationRecord") as ar_cls, mock.patch(
            "nfp.azure_client._blob_service", return_value=fake_svc
        ):
            ibc.return_value.authenticate.return_value = fake_record
            ar_cls.deserialize.return_value = fake_record

            # Login menulis auth record & melaporkan status terhubung + username + subscription_id
            st = login_azure_interactive("stnfpkel3ev1212")
            self.assertTrue(auth_file.is_file())
            self.assertTrue(st["connected"])
            self.assertTrue(st["has_cached_login"])
            self.assertEqual(st["auth_source"], "cached_browser")
            self.assertEqual(st["username"], "5027241036@student.its.ac.id")
            self.assertEqual(st["subscription_id"], DEFAULT_SUBSCRIPTION_ID)
            self.assertEqual(st["resource_groups"], {"app": "rg-nfp-app", "evidence": "rg-nfp-evidence"})

            # CLI `nfp azure status` mencetak JSON status valid
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli_main(["azure", "status", "--account", "stnfpkel3ev1212"])
            self.assertEqual(code, 0)
            parsed = json.loads(out.getvalue())
            self.assertEqual(parsed["storage_account"], "stnfpkel3ev1212")

            # Logout menghapus cache auth record
            st_after = logout_azure("stnfpkel3ev1212")
            self.assertFalse(auth_file.exists())
            self.assertFalse(st_after["has_cached_login"])

    def test_upload_evidence_to_azure_enforces_worm_confirm_and_no_overwrite(self):
        pcap, _ = _make_tiny_pcap(self.root / "bukti_uji.pcap")

        # Wajib menolak bila confirm_worm tidak True
        with self.assertRaisesRegex(ValueError, "WORM"):
            upload_evidence_to_azure(pcap, "kasus-worm", confirm_worm=False)

        # Menolak ekstensi bukan .pcap/.pcapng
        txt = self.root / "catatan.txt"
        txt.write_text("bukan pcap", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "pcap"):
            upload_evidence_to_azure(txt, "kasus-worm", confirm_worm=True)

        fake_svc = mock.Mock()
        ev_cc = mock.Mock()
        fake_svc.get_container_client.return_value = ev_cc

        # Tolak tegas case_slug traversal/kosong/berkarakter tidak aman (tanpa mutasi diam-diam!)
        with mock.patch("nfp.azure_client._blob_service", return_value=fake_svc):
            for bad_slug in ("../escape", "a/b", "a\\b", "..", "", "   ", "-leading", "Kasus Uji 01!"):
                with self.subTest(bad_slug=bad_slug):
                    with self.assertRaises(ValueError):
                        upload_evidence_to_azure(pcap, bad_slug, account="stnfpkel3ev1212", confirm_worm=True)

            # Tolak tegas nama berkas bukti yang tidak aman (spasi/simbol/traversal '..')
            bad_space, _ = _make_tiny_pcap(self.root / "bad name!.pcap")
            bad_dots, _ = _make_tiny_pcap(self.root / "ev..cap.pcap")
            for bad_file in (bad_space, bad_dots):
                with self.subTest(bad_file=bad_file.name):
                    with self.assertRaises(ValueError):
                        upload_evidence_to_azure(bad_file, "kasus-worm", account="stnfpkel3ev1212", confirm_worm=True)

            # Simulasikan nama berkas dengan '?' (tidak bisa dibuat di NTFS tapi tetap harus ditolak bila lewat Path mock)
            fake_qpath = mock.Mock()
            fake_qpath.resolve.return_value = fake_qpath
            fake_qpath.is_file.return_value = True
            fake_qpath.stat.return_value = mock.Mock(st_size=64)
            fake_qpath.name = "bad name?.pcap"
            with mock.patch("nfp.azure_client.Path", return_value=fake_qpath):
                with self.assertRaises(ValueError):
                    upload_evidence_to_azure("bad name?.pcap", "kasus-worm", account="stnfpkel3ev1212", confirm_worm=True)

            # Pastikan SDK upload belum pernah dipanggil oleh satu pun input buruk di atas
            ev_cc.upload_blob.assert_not_called()

            res = upload_evidence_to_azure(pcap, "Kasus-Uji-01", account="stnfpkel3ev1212", confirm_worm=True)

        self.assertEqual(res["blob"], "evidence/Kasus-Uji-01/bukti_uji.pcap")
        self.assertEqual(res["sha256"], sha256_file(pcap))
        self.assertEqual(res["worm_locked_days"], 20)
        ev_cc.upload_blob.assert_called_once()
        _, kwargs = ev_cc.upload_blob.call_args
        self.assertIs(kwargs["overwrite"], False)
        self.assertEqual(kwargs["metadata"]["sha256"], sha256_file(pcap))

    def test_get_azure_workbench_telemetry_parses_arm_and_redacts_logs(self):
        fake_cred = mock.Mock()
        fake_cred.get_token.return_value = mock.Mock(token="fake-arm-token")

        def fake_arm_get(url: str, token: str, *, timeout: int = 10) -> dict:
            self.assertEqual(token, "fake-arm-token")
            if "/resources?" in url:
                return {
                    "value": [
                        {"name": "job-nfp", "type": "Microsoft.App/jobs", "location": "southeastasia"},
                        {"name": "wb-arya", "type": "Microsoft.ContainerInstance/containerGroups", "location": "southeastasia"},
                    ]
                }
            if "/jobs/job-nfp/executions" in url:
                return {
                    "value": [
                        {
                            "name": "job-nfp-dcq2v",
                            "properties": {
                                "status": "Succeeded",
                                "startTime": "2026-12-16T11:40:16+00:00",
                                "endTime": "2026-12-16T11:40:52+00:00",
                                "template": {"containers": [{"image": "ghcr.io/atoktajuddin/nfp:sha-4e646c9"}]},
                            },
                        }
                    ]
                }
            if "/containerGroups?" in url:
                return {"value": [{"name": "wb-arya"}, {"name": "wb-atha"}]}
            if "/containers/workbench/logs" in url:
                dummy_token = "tok_" + "0" * 12
                dummy_acct_key = "A" * 12 + "=="
                return {
                    "content": (
                        "watchdog started\n"
                        f"Authorization: Bearer {dummy_token}\n"
                        f"AccountKey={dummy_acct_key}\n"
                        "session flushed ok\n"
                    )
                }
            if "/containerGroups/wb-arya?" in url:
                return {
                    "location": "southeastasia",
                    "properties": {
                        "provisioningState": "Succeeded",
                        "instanceView": {"state": "Succeeded"},
                        "containers": [
                            {
                                "name": "workbench",
                                "properties": {
                                    "image": "ghcr.io/atoktajuddin/nfp-wb:latest",
                                    "resources": {"requests": {"cpu": 1.0, "memoryInGB": 1.5}},
                                    "instanceView": {
                                        "restartCount": 0,
                                        "currentState": {
                                            "state": "Terminated",
                                            "exitCode": 0,
                                            "startTime": "2026-12-16T11:36:26Z",
                                            "finishTime": "2026-12-16T11:50:00Z",
                                        },
                                    },
                                },
                            }
                        ],
                    },
                }
            if "/containerGroups/wb-" in url:
                import urllib.error

                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return {}

        fake_rules = {
            "detectors_loaded": True,
            "detectors": {"c2_beacon": {"min_connections": 8}},
            "ja4_loaded": True,
            "ja4_count": 2,
            "ja4_entries": [{"ja4": "t12d070700_4776054a6845_027b5f3961a7", "label": "Sliver"}],
            "error": None,
        }

        with mock.patch(
            "nfp.azure_client._build_credential",
            return_value=(fake_cred, "cached_browser", "5027241036@student.its.ac.id", True),
        ), mock.patch("nfp.azure_client._arm_get_json", side_effect=fake_arm_get), mock.patch(
            "nfp.azure_client._fetch_active_blob_rules", return_value=fake_rules
        ):
            tel = get_azure_workbench_telemetry("stnfpkel3ev1212")

        self.assertTrue(tel["connected"])
        self.assertEqual(tel["username"], "5027241036@student.its.ac.id")
        self.assertEqual(len(tel["resources"]), 2)
        self.assertEqual(tel["job_executions"][0]["name"], "job-nfp-dcq2v")
        self.assertEqual(tel["workbenches"][0]["name"], "wb-arya")
        self.assertEqual(tel["workbenches"][0]["container_state"], "Terminated")
        joined_logs = "\n".join(tel["workbench_logs"]["lines"])
        self.assertIn("watchdog started", joined_logs)
        self.assertIn("[REDACTED]", joined_logs)
        self.assertNotIn("tok_000000000000", joined_logs)
        self.assertNotIn("AAAAAAAAAAAA==", joined_logs)
        self.assertTrue(tel["active_rules"]["detectors_loaded"])

        # Fail-safe ketika tidak ada kredensial
        with mock.patch("nfp.azure_client._build_credential", side_effect=RuntimeError("Not logged in")):
            off = get_azure_workbench_telemetry("stnfpkel3ev1212")
        self.assertFalse(off["connected"])
        self.assertIn("Not logged in", off["error"])

    def test_workbench_aci_start_stop_exec_state_and_allowlists(self):
        # 1. Allowlist ketat workbench menolak nama ilegal
        for bad_wb in ("wb-evil", "../wb-arya", "job-nfp", "", "wb-arya;rm"):
            with self.subTest(bad_wb=bad_wb):
                with self.assertRaises(ValueError):
                    start_azure_workbench(bad_wb)
                with self.assertRaises(ValueError):
                    stop_azure_workbench(bad_wb)
                with self.assertRaises(ValueError):
                    request_azure_workbench_exec(bad_wb)
                with self.assertRaises(ValueError):
                    get_workbench_state(bad_wb)

        # 2. Allowlist ketat command exec menolak perintah ilegal
        for bad_cmd in ("/bin/bash -c id", "rm -rf /", "python3", ""):
            with self.subTest(bad_cmd=bad_cmd):
                with self.assertRaises(ValueError):
                    request_azure_workbench_exec("wb-arya", command=bad_cmd)

        # 3. Verifikasi panggilan POST ARM /start, /stop, /exec dan GET state
        calls = []

        def fake_post(url, token, payload=None, *, timeout=25):
            calls.append((url, token, payload))
            if url.endswith("/exec?api-version=2023-05-01"):
                return 200, {"webSocketUri": "wss://aci.example/ws", "password": "ephemeral-secret"}
            return 204, {}

        fake_cg = {
            "properties": {
                "provisioningState": "Succeeded",
                "instanceView": {"state": "Running"},
                "containers": [
                    {
                        "name": "workbench",
                        "properties": {
                            "instanceView": {
                                "currentState": {
                                    "state": "Running",
                                    "startTime": "2026-12-17T15:00:00Z",
                                }
                            }
                        },
                    }
                ],
            }
        }

        with mock.patch("nfp.azure_client._arm_access_token", return_value="arm-tok"), mock.patch(
            "nfp.azure_client._arm_post_json", side_effect=fake_post
        ), mock.patch("nfp.azure_client._arm_get_json", return_value=fake_cg):
            st_start = start_azure_workbench("wb-arya")
            self.assertEqual(st_start["ok"], True)
            self.assertEqual(st_start["workbench"], "wb-arya")
            self.assertEqual(st_start["status"], "starting")

            st_state = get_workbench_state("wb-arya")
            self.assertTrue(st_state["ok"])
            self.assertTrue(st_state["running"])
            self.assertEqual(st_state["container_state"], "Running")

            st_exec = request_azure_workbench_exec("wb-arya", command="/bin/bash", rows=30, cols=110)
            self.assertTrue(st_exec["ok"])
            self.assertEqual(st_exec["workbench"], "wb-arya")
            self.assertEqual(st_exec["webSocketUri"], "wss://aci.example/ws")
            self.assertEqual(st_exec["password"], "ephemeral-secret")

            st_stop = stop_azure_workbench("wb-arya")
            self.assertTrue(st_stop["ok"])
            self.assertEqual(st_stop["status"], "stopping")

        self.assertIn("/containerGroups/wb-arya/start?api-version=2023-05-01", calls[0][0])
        self.assertIn("/containerGroups/wb-arya/containers/workbench/exec?api-version=2023-05-01", calls[1][0])
        self.assertEqual(calls[1][2], {"command": "/bin/bash", "terminalSize": {"rows": 30, "cols": 110}})
        self.assertIn("/containerGroups/wb-arya/stop?api-version=2023-05-01", calls[2][0])


if __name__ == "__main__":
    unittest.main()
