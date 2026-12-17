"""Unit and HTTP integration tests for the local Network Forensics Web Studio."""

from __future__ import annotations

import json
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from unittest import mock

from nfp.web import create_server
from nfp.web.server import (
    CASE_ID_RE,
    SKIP_DIR_NAMES,
    SKIP_DIR_PREFIXES,
    _clean_terminal_text,
    _read_packets_sqlite,
    _safe_slug,
    discover_cases,
)


def _http_request(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict[str, str] | None = None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def _build_minimal_pcap_bytes() -> bytes:
    """Build a valid tiny little-endian PCAP with one Ethernet/IPv4/UDP DNS-like frame."""
    # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    # Minimal 20-byte IPv4 header (10.0.0.5 -> 192.0.2.53, proto=17 UDP, total_len=28)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 17, 0, bytes([10, 0, 0, 5]), bytes([192, 0, 2, 53]))
    # Minimal 8-byte UDP header (51515 -> 53, len=8)
    udp = struct.pack("!HHHH", 51515, 53, 8, 0)
    pkt = eth + ip + udp
    phdr = struct.pack("<IIII", 1764558841, 1000, len(pkt), len(pkt))
    return ghdr + phdr + pkt


def _multipart_body(boundary: str, fields: dict[str, str], files: dict[str, tuple[str, bytes]]) -> tuple[bytes, str]:
    parts: list[bytes] = []
    b = boundary.encode("ascii")
    for k, v in fields.items():
        parts.append(
            b"--" + b + b"\r\n"
            + f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8")
            + v.encode("utf-8")
            + b"\r\n"
        )
    for k, (fname, payload) in files.items():
        parts.append(
            b"--" + b + b"\r\n"
            + f'Content-Disposition: form-data; name="{k}"; filename="{fname}"\r\n'.encode("utf-8")
            + b"Content-Type: application/octet-stream\r\n\r\n"
            + payload
            + b"\r\n"
        )
    parts.append(b"--" + b + b"--\r\n")
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class TestWebStudioServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cases_dir = Path(self._tmp.name) / "cases"
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.server = create_server(host="127.0.0.1", port=0, cases_dir=self.cases_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = self.server.url

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def _run_synthetic_case(self, name: str = "unit-demo") -> str:
        payload = json.dumps({"demo_synthetic": True, "case_name": name, "ai_mode": "off"}).encode("utf-8")
        status, _, body = _http_request(
            f"{self.base}/api/cases/run",
            method="POST",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 202, body.decode("utf-8", errors="replace"))
        job = json.loads(body)
        job_id = job["job_id"]
        deadline = time.time() + 25
        while time.time() < deadline:
            st, _, jbody = _http_request(f"{self.base}/api/jobs/{job_id}")
            self.assertEqual(st, 200)
            current = json.loads(jbody)
            if current["status"] in ("completed", "failed"):
                self.assertEqual(current["status"], "completed", f"Job failed: {current.get('error')}")
                return current["case_id"]
            time.sleep(0.1)
        self.fail("Synthetic demo job timed out.")

    def test_static_assets_csp_and_offline_guarantees(self) -> None:
        for path, mime_prefix in (
            ("/", "text/html"),
            ("/static/styles.css", "text/css"),
            ("/static/app.js", "application/javascript"),
        ):
            status, headers, body = _http_request(f"{self.base}{path}")
            self.assertEqual(status, 200)
            self.assertTrue(headers.get("Content-Type", "").startswith(mime_prefix))
            csp = headers.get("Content-Security-Policy", "")
            self.assertIn("default-src 'self'", csp)
            self.assertIn("script-src 'self'", csp)
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            text = body.decode("utf-8")
            for forbidden in ("fonts.googleapis.com", "unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com"):
                self.assertNotIn(forbidden, text)

        # Ensure zero em-dashes or div onclick anti-patterns in UI markup + inline favicon + V2 controls
        html = _http_request(f"{self.base}/")[2].decode("utf-8")
        self.assertIn('<html lang="id">', html)
        self.assertIn('rel="icon"', html)
        self.assertIn('data-port="out-ok"', html)
        self.assertIn('data-port="out-reject"', html)
        self.assertIn('id="ai-popup"', html)
        self.assertIn('id="btn-ai-fab"', html)
        self.assertIn('id="keylog-help-box"', html)
        self.assertIn('id="btn-azure-connect"', html)
        self.assertNotIn("\u2014", html)
        self.assertNotIn("\u2013", html)
        self.assertNotIn("<div onclick", html.lower())

        # GET /favicon.ico returns 204 No Content (zero 404 console noise)
        fav_st, _, _ = _http_request(f"{self.base}/favicon.ico")
        self.assertEqual(fav_st, 204)

    def test_path_traversal_and_invalid_artifacts_blocked(self) -> None:
        for bad_path in (
            "/static/../server.py",
            "/static/%2e%2e/server.py",
            "/api/cases/..%2fetc",
            "/api/cases/demo/artifact/../../README.md",
            "/api/cases/demo/artifact/packets.sqlite",
            "/static/not-allowed.txt",
        ):
            status, _, _ = _http_request(f"{self.base}{bad_path}")
            self.assertIn(status, (400, 404), f"Expected 400/404 for {bad_path}, got {status}")

    def test_status_endpoint_live_structure(self) -> None:
        with mock.patch("nfp.web.server.probe_azure", return_value={
            "sdk_installed": True,
            "storage_account": "stnfpkel3ev1212",
            "subscription_id": "efcd4c84-c375-46a9-8f97-83aaa0376f84",
            "resource_groups": {"app": "rg-nfp-app", "evidence": "rg-nfp-evidence"},
            "connected": False,
            "auth_source": None,
            "username": None,
            "has_cached_login": False,
            "error": "Tidak ada sesi login Azure",
        }):
            status, _, body = _http_request(f"{self.base}/api/status")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("ollama", data)
        self.assertIn("online", data["ollama"])
        self.assertIsInstance(data["ollama"]["models"], list)
        self.assertIn("extractors", data)
        self.assertTrue(data["extractors"]["python_fallback"])
        self.assertIn("azure", data)
        self.assertEqual(data["azure"]["storage_account"], "stnfpkel3ev1212")
        self.assertEqual(data["azure"]["subscription_id"], "efcd4c84-c375-46a9-8f97-83aaa0376f84")
        self.assertIn("resource_groups", data["azure"])
        self.assertIn("has_cached_login", data["azure"])

    def test_synthetic_demo_full_lifecycle_verify_ask_triage_and_artifacts(self) -> None:
        case_id = self._run_synthetic_case("unit-lifecycle")

        # 1. GET /api/cases lists the newly created real case
        st, _, body = _http_request(f"{self.base}/api/cases")
        self.assertEqual(st, 200)
        listed = json.loads(body)["cases"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["case_id"], case_id)
        self.assertEqual(listed[0]["integrity_status"], "LULUS")
        self.assertTrue(listed[0]["has_pdf"])
        self.assertTrue(listed[0]["has_html"])

        # 2. GET /api/cases/<id> returns complete real artifacts & 7 nodes
        st, _, body = _http_request(f"{self.base}/api/cases/{case_id}")
        self.assertEqual(st, 200)
        detail = json.loads(body)
        self.assertEqual(detail["integrity"]["status"], "LULUS")
        self.assertTrue(detail["integrity"]["closed"])
        self.assertEqual(len(detail["alerts"]), 4)
        self.assertTrue(all(a["wireshark_filter"].startswith("frame.number in") for a in detail["alerts"]))
        self.assertTrue(detail["agent"]["available"])
        self.assertTrue(detail["agent"]["handoff_verified"])
        self.assertEqual(detail["agent"]["verified_count"], 3)
        self.assertEqual(detail["agent"]["rejected_count"], 1)
        self.assertEqual(len(detail["nodes"]), 7)
        head = detail["integrity"]["head"]
        self.assertEqual(len(head), 64)

        # 3. GET /api/cases/<id>/artifact/report.pdf & timeline.html
        st_pdf, hdr_pdf, pdf_bytes = _http_request(f"{self.base}/api/cases/{case_id}/artifact/report.pdf")
        self.assertEqual(st_pdf, 200)
        self.assertEqual(hdr_pdf.get("Content-Type"), "application/pdf")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

        st_html, hdr_html, html_bytes = _http_request(f"{self.base}/api/cases/{case_id}/artifact/timeline.html")
        self.assertEqual(st_html, 200)
        self.assertTrue(hdr_html.get("Content-Type", "").startswith("text/html"))
        self.assertIn(b"<!DOCTYPE html>", html_bytes[:200])

        # Non-allowlisted artifact rejected
        st_bad, _, _ = _http_request(f"{self.base}/api/cases/{case_id}/artifact/packets.sqlite")
        self.assertEqual(st_bad, 400)

        # 4. POST /api/cases/<id>/verify with matching & mismatched head
        st_v, _, v_body = _http_request(
            f"{self.base}/api/cases/{case_id}/verify",
            method="POST",
            data=json.dumps({"head": head}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_v, 200)
        v_data = json.loads(v_body)
        self.assertEqual(v_data["integrity"]["status"], "LULUS")
        self.assertTrue(v_data["handoff_verified"])

        st_vf, _, vf_body = _http_request(
            f"{self.base}/api/cases/{case_id}/verify",
            method="POST",
            data=json.dumps({"head": "0" * 64}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_vf, 200)
        vf_data = json.loads(vf_body)
        self.assertEqual(vf_data["integrity"]["status"], "GAGAL")
        self.assertFalse(vf_data["handoff_verified"])

        # 5. POST /api/cases/<id>/ask (offline mode, verified against closed custody head)
        st_ask, _, ask_body = _http_request(
            f"{self.base}/api/cases/{case_id}/ask",
            method="POST",
            data=json.dumps({"query": "Apa yang terjadi pada frame 5?", "ai_mode": "off", "head": head}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_ask, 200, ask_body.decode("utf-8", errors="replace"))
        ask_data = json.loads(ask_body)
        self.assertEqual(ask_data["mode"], "off")
        self.assertGreaterEqual(len(ask_data["findings"]), 1)
        self.assertTrue(any(f["verified"] and f.get("frame_number") == 5 for f in ask_data["findings"]))
        self.assertNotIn(str(self.cases_dir / case_id), ask_data["session_dir"])

        # 6. POST /api/cases/<id>/triage on closed case writes sibling session & keeps case intact
        st_tr, _, tr_body = _http_request(
            f"{self.base}/api/cases/{case_id}/triage",
            method="POST",
            data=json.dumps({"ai_mode": "off", "register": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_tr, 200)
        tr_data = json.loads(tr_body)
        self.assertFalse(tr_data["registered"])
        self.assertEqual(tr_data["report"]["mode"], "off")

        # Confirm sealed case still passes verify after ask + triage
        st_re, _, re_body = _http_request(
            f"{self.base}/api/cases/{case_id}/verify",
            method="POST",
            data=json.dumps({"head": head}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_re, 200)
        self.assertEqual(json.loads(re_body)["integrity"]["status"], "LULUS")

    def test_nested_case_directory_discovery(self) -> None:
        # Simulate layout like cases/preview-5b/case/
        nested_dir = self.cases_dir / "nested-sample" / "case"
        nested_dir.mkdir(parents=True)
        (nested_dir / "manifest.json").write_text(
            json.dumps({"file_name": "nested.pcap", "format": "pcap", "packet_count": 3}),
            encoding="utf-8",
        )
        (nested_dir / "alerts.json").write_text("[]", encoding="utf-8")
        (nested_dir / "hosts.json").write_text("[]", encoding="utf-8")

        st, _, body = _http_request(f"{self.base}/api/cases")
        self.assertEqual(st, 200)
        ids = [c["case_id"] for c in json.loads(body)["cases"]]
        self.assertIn("nested-sample", ids)

        st_d, _, d_body = _http_request(f"{self.base}/api/cases/nested-sample")
        self.assertEqual(st_d, 200)
        detail = json.loads(d_body)
        self.assertEqual(detail["manifest"]["file"], "nested.pcap")
        self.assertEqual(detail["manifest"]["packets"], 3)

    def test_multipart_pcap_upload_validation_and_real_pipeline_run(self) -> None:
        # 1. Invalid magic bytes rejected with 400
        bad_body, bad_ct = _multipart_body(
            "----NFPBoundaryBad",
            {"case_name": "bad-upload", "ai_mode": "off", "engine": "python"},
            {"pcap": ("notapcap.pcap", b"THIS IS NOT A PCAP FILE AT ALL!!!!")},
        )
        st_bad, _, err_body = _http_request(
            f"{self.base}/api/cases/run",
            method="POST",
            data=bad_body,
            headers={"Content-Type": bad_ct},
        )
        self.assertEqual(st_bad, 400)
        self.assertIn("PCAP", json.loads(err_body)["error"])

        # 2. Valid minimal PCAP runs through real nfp.pipeline.run_pipeline (engine=python, ai_mode=off)
        pcap_bytes = _build_minimal_pcap_bytes()
        ok_body, ok_ct = _multipart_body(
            "----NFPBoundaryOk",
            {"case_name": "upload-real", "ai_mode": "off", "engine": "python"},
            {"pcap": ("sample.pcap", pcap_bytes)},
        )
        st_ok, _, job_body = _http_request(
            f"{self.base}/api/cases/run",
            method="POST",
            data=ok_body,
            headers={"Content-Type": ok_ct},
        )
        self.assertEqual(st_ok, 202, job_body.decode("utf-8", errors="replace"))
        job = json.loads(job_body)
        deadline = time.time() + 25
        final = None
        while time.time() < deadline:
            _, _, jb = _http_request(f"{self.base}/api/jobs/{job['job_id']}")
            final = json.loads(jb)
            if final["status"] in ("completed", "failed"):
                break
            time.sleep(0.1)
        self.assertIsNotNone(final)
        self.assertEqual(final["status"], "completed", f"PCAP pipeline job failed: {final.get('error')}")
        st_case, _, c_body = _http_request(f"{self.base}/api/cases/{final['case_id']}")
        self.assertEqual(st_case, 200)
        c_data = json.loads(c_body)
        self.assertEqual(c_data["integrity"]["status"], "LULUS")
        self.assertEqual(c_data["manifest"]["packets"], 1)
        self.assertTrue(c_data["report"]["has_pdf"])
        self.assertTrue(c_data["report"]["has_html"])

    def test_azure_endpoints_honest_offline_handling(self) -> None:
        with mock.patch("nfp.azure_client.list_azure_cases", return_value={
            "connected": False,
            "storage_account": "stnfpkel3ev1212",
            "cases": [],
            "evidence": [],
            "error": "CredentialUnavailableError: az login belum dijalankan",
        }):
            st, _, body = _http_request(f"{self.base}/api/azure/cases")
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertFalse(data["connected"])
        self.assertEqual(data["cases"], [])
        self.assertIn("az login", data["hint"])
        self.assertNotIn("AZURE_STORAGE_CONNECTION_STRING", data["hint"])
        self.assertNotIn("`", data["hint"])

        # Invalid Azure import case_id rejected with 400
        st_imp, _, _ = _http_request(
            f"{self.base}/api/azure/import",
            method="POST",
            data=json.dumps({"case_id": "../evil"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_imp, 400)

    def test_forged_5b_claims_suppressed_with_and_without_custody(self) -> None:
        # 1. Sealed real case with tampered/forged agent_findings.json -> completely suppressed
        case_id = self._run_synthetic_case("forged-custody")
        case_dir = self.cases_dir / case_id
        forged_payload = {
            "requested_mode": "local",
            "mode": "local",
            "status": "ok",
            "query": None,
            "tool_calls": 1,
            "truncated": False,
            "findings": [
                {
                    "verified": True,
                    "claim": "Klaim palsu yang disisipkan penyerang.",
                    "citations": ["A-01", "frame 5"],
                    "tactic": "Command and Control",
                }
            ],
            "trace_sha256": "0" * 64,
        }
        (case_dir / "agent_findings.json").write_text(json.dumps(forged_payload), encoding="utf-8")

        st_list, _, list_body = _http_request(f"{self.base}/api/cases")
        self.assertEqual(st_list, 200)
        summary = next(c for c in json.loads(list_body)["cases"] if c["case_id"] == case_id)
        self.assertEqual(summary["verified_count"], 0)
        self.assertEqual(summary["rejected_count"], 0)

        st_det, _, det_body = _http_request(f"{self.base}/api/cases/{case_id}")
        self.assertEqual(st_det, 200)
        detail = json.loads(det_body)
        self.assertFalse(detail["agent"]["handoff_verified"])
        self.assertTrue(detail["agent"]["handoff_error"])
        self.assertEqual(detail["agent"]["findings"], [])
        self.assertEqual(detail["agent"]["verified_count"], 0)
        self.assertEqual(detail["agent"]["rejected_count"], 0)

        # 2. Case without custody.jsonl containing BOTH citation-less AND cited forged verified=True claims -> ALL downgraded
        nocust_dir = self.cases_dir / "nocustody-case"
        nocust_dir.mkdir(parents=True)
        (nocust_dir / "manifest.json").write_text(json.dumps({"file": "a.pcap", "packets": 1}), encoding="utf-8")
        (nocust_dir / "alerts.json").write_text("[]", encoding="utf-8")
        (nocust_dir / "hosts.json").write_text("[]", encoding="utf-8")
        (nocust_dir / "agent_findings.json").write_text(
            json.dumps({
                "mode": "local",
                "findings": [
                    {"verified": True, "claim": "Klaim tanpa sitasi.", "citations": []},
                    {"verified": True, "claim": "Klaim palsu bersitasi palsu.", "citations": ["alert:FAKE"]},
                ],
            }),
            encoding="utf-8",
        )
        st_nc_list, _, nc_list_body = _http_request(f"{self.base}/api/cases")
        self.assertEqual(st_nc_list, 200)
        nc_summary = next(c for c in json.loads(nc_list_body)["cases"] if c["case_id"] == "nocustody-case")
        self.assertEqual(nc_summary["verified_count"], 0)
        self.assertEqual(nc_summary["rejected_count"], 2)

        st_nc, _, nc_body = _http_request(f"{self.base}/api/cases/nocustody-case")
        self.assertEqual(st_nc, 200)
        nc = json.loads(nc_body)
        self.assertFalse(nc["agent"]["handoff_verified"])
        self.assertTrue(nc["agent"]["handoff_error"])
        self.assertEqual(nc["agent"]["verified_count"], 0)
        self.assertEqual(nc["agent"]["rejected_count"], 2)
        for item in nc["agent"]["findings"]:
            self.assertFalse(item["verified"])
            self.assertEqual(item["claim"], "TIDAK TERVERIFIKASI")
            self.assertEqual(item["citations"], [])

    def test_safe_slug_edge_cases_and_discoverability(self) -> None:
        for raw in ("qa-lab1", "triage-01", "_sample", "test..v2", "runtime", "..."):
            slug = _safe_slug(raw)
            self.assertRegex(slug, CASE_ID_RE, f"slug={slug!r} from {raw!r}")
            self.assertNotIn("..", slug)
            self.assertNotIn(slug.lower(), SKIP_DIR_NAMES)
            self.assertFalse(any(slug.lower().startswith(p) for p in SKIP_DIR_PREFIXES), slug)
            d = self.cases_dir / slug
            d.mkdir(exist_ok=True)
            (d / "manifest.json").write_text(json.dumps({"file": "x.pcap", "packets": 1}), encoding="utf-8")
            self.assertIn(slug, discover_cases(self.cases_dir))

    def test_ipv6_host_alert_count(self) -> None:
        ipv6_dir = self.cases_dir / "ipv6-case"
        ipv6_dir.mkdir(parents=True)
        (ipv6_dir / "manifest.json").write_text(json.dumps({"file": "v6.pcap", "packets": 2}), encoding="utf-8")
        (ipv6_dir / "hosts.json").write_text(
            json.dumps([
                {"ip": "2001:db8::99", "hostname": "V6-CLIENT"},
                {"ip": "2001:db8::1", "hostname": "V6-GW"},
            ]),
            encoding="utf-8",
        )
        (ipv6_dir / "alerts.json").write_text(
            json.dumps([
                {
                    "alert_id": "A-V6",
                    "type": "tls_anomaly",
                    "severity": "high",
                    "src": "[2001:db8::99]:8443",
                    "dst": "[2001:db8::1]:443",
                    "start_utc": "2026-12-01T00:00:01Z",
                    "end_utc": "2026-12-01T00:00:02Z",
                    "zeek_uid": ["Cv6"],
                    "frame_number": [1],
                    "reasons": ["IPv6 test"],
                }
            ]),
            encoding="utf-8",
        )
        st, _, body = _http_request(f"{self.base}/api/cases/ipv6-case")
        self.assertEqual(st, 200)
        hosts = {h["ip"]: h["alerts"] for h in json.loads(body)["extract"]["hosts"]}
        self.assertEqual(hosts["2001:db8::99"], 1)
        self.assertEqual(hosts["2001:db8::1"], 1)

    def test_csrf_origin_and_content_type_hardening(self) -> None:
        # Cross-origin POST rejected with 403
        st_evil, _, _ = _http_request(
            f"{self.base}/api/cases/run",
            method="POST",
            data=b'{"demo_synthetic": true}',
            headers={
                "Origin": "https://evil.example",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_evil, 403)

        # Wrong localhost port Origin rejected with 403
        st_port, _, _ = _http_request(
            f"{self.base}/api/cases/run",
            method="POST",
            data=b'{"demo_synthetic": true}',
            headers={
                "Origin": "http://127.0.0.1:1",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_port, 403)

        # Non-JSON Content-Type on JSON POST rejected with 415
        st_ct, _, _ = _http_request(
            f"{self.base}/api/cases/run",
            method="POST",
            data=b'{"demo_synthetic": true}',
            headers={
                "Origin": self.base,
                "Content-Type": "text/plain",
            },
        )
        self.assertEqual(st_ct, 415)

        # Missing Content-Type on /verify rejected with 415
        case_id = self._run_synthetic_case("csrf-ct")
        st_v415, _, _ = _http_request(
            f"{self.base}/api/cases/{case_id}/verify",
            method="POST",
            data=b"{}",
            headers={"Origin": self.base},
        )
        self.assertEqual(st_v415, 415)

        # Stress test 30x 4KB early POST rejections (403 Origin & 415 Content-Type) -> 0 WinError 10053 resets
        payload_4k = (b'{"pad":"' + b"x" * 4080 + b'"}')
        for _ in range(30):
            st_403, _, _ = _http_request(
                f"{self.base}/api/cases/run",
                method="POST",
                data=payload_4k,
                headers={"Origin": "https://evil.example", "Content-Type": "application/json"},
            )
            self.assertEqual(st_403, 403)
            st_415, _, _ = _http_request(
                f"{self.base}/api/cases/run",
                method="POST",
                data=payload_4k,
                headers={"Origin": self.base, "Content-Type": "text/plain"},
            )
            self.assertEqual(st_415, 415)

    def test_sqlite_hash_in_path_and_dotted_frame_column(self) -> None:
        tricky_dir = self.cases_dir / "dir#with#hash"
        tricky_dir.mkdir(parents=True)
        db_path = tricky_dir / "packets.sqlite"
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute('CREATE TABLE packets ("frame.number" INTEGER PRIMARY KEY, ts_utc TEXT, src_ip TEXT, dst_ip TEXT)')
            conn.execute(
                'INSERT INTO packets VALUES (7, "2026-12-01T00:00:07Z", "10.0.0.1", "192.0.2.1")'
            )
        total, rows = _read_packets_sqlite(db_path, limit=10)
        self.assertEqual(total, 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["frame_number"], 7)
        self.assertEqual(rows[0]["src_ip"], "10.0.0.1")

    def test_azure_connect_logout_and_worm_upload_guards(self) -> None:
        import nfp.azure_client as az_mod

        # 1. Cross-origin CSRF blocked on /api/azure/connect
        st_csrf, _, _ = _http_request(
            f"{self.base}/api/azure/connect",
            method="POST",
            data=b"{}",
            headers={"Origin": "https://attacker.example", "Content-Type": "application/json"},
        )
        self.assertEqual(st_csrf, 403)

        # 2. Successful /api/azure/connect with mocked interactive login
        fake_connected = {
            "sdk_installed": True,
            "storage_account": "stnfpkel3ev1212",
            "subscription_id": "efcd4c84-c375-46a9-8f97-83aaa0376f84",
            "resource_groups": {"app": "rg-nfp-app", "evidence": "rg-nfp-evidence"},
            "connected": True,
            "auth_source": "interactive_browser",
            "username": "5027241036@student.its.ac.id",
            "has_cached_login": True,
            "error": None,
        }
        with mock.patch.object(az_mod, "login_azure_interactive", create=True, return_value=fake_connected):
            st_c, _, c_body = _http_request(
                f"{self.base}/api/azure/connect",
                method="POST",
                data=b"{}",
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
        self.assertEqual(st_c, 200, c_body.decode("utf-8", errors="replace"))
        c_data = json.loads(c_body)
        self.assertTrue(c_data["connected"])
        self.assertEqual(c_data["username"], "5027241036@student.its.ac.id")

        # 3. /api/azure/logout calls logout_azure and returns disconnected status
        fake_off = {**fake_connected, "connected": False, "has_cached_login": False, "username": None}
        with mock.patch.object(az_mod, "logout_azure", create=True, return_value=None) as m_logout, \
             mock.patch("nfp.web.server.probe_azure", return_value=fake_off):
            st_l, _, l_body = _http_request(
                f"{self.base}/api/azure/logout",
                method="POST",
                data=b"{}",
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
        self.assertEqual(st_l, 200)
        self.assertTrue(m_logout.called)
        self.assertFalse(json.loads(l_body)["connected"])

        # 4. /api/azure/upload rejects confirm_worm != true (JSON and multipart)
        case_id = self._run_synthetic_case("worm-test")
        with mock.patch.object(az_mod, "upload_evidence_to_azure", create=True) as m_up:
            st_no_worm, _, _ = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=json.dumps({"case_id": case_id, "case_slug": "demo-worm", "confirm_worm": False}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_no_worm, 400)
            self.assertFalse(m_up.called)

            mp_no, mp_ct = _multipart_body(
                "----WormNoConfirm",
                {"case_slug": "demo-worm", "confirm_worm": "false"},
                {"pcap": ("sample.pcap", _build_minimal_pcap_bytes())},
            )
            st_mp_no, _, _ = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=mp_no,
                headers={"Origin": self.base, "Content-Type": mp_ct},
            )
            self.assertEqual(st_mp_no, 400)
            self.assertFalse(m_up.called)

            # 5. /api/azure/upload succeeds with confirm_worm=true
            m_up.return_value = {"uploaded": True, "blob": "evidence/demo-worm/sample.pcap", "sha256": "a" * 64}
            st_ok, _, ok_body = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=json.dumps({"case_id": case_id, "case_slug": "demo-worm", "confirm_worm": True}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_ok, 200, ok_body.decode("utf-8", errors="replace"))
            self.assertTrue(m_up.called)
            self.assertEqual(json.loads(ok_body)["blob"], "evidence/demo-worm/sample.pcap")

            # 6. Duplicate WORM blob returns 409 Conflict
            m_up.side_effect = FileExistsError("blob already exists")
            st_dup, _, _ = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=json.dumps({"case_id": case_id, "case_slug": "demo-worm", "confirm_worm": True}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_dup, 409)

            # 7. ValueError from upload_evidence_to_azure maps to 400 Bad Request
            m_up.side_effect = ValueError("format tidak didukung")
            st_val, _, _ = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=json.dumps({"case_id": case_id, "case_slug": "demo-worm", "confirm_worm": True}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_val, 400)

            # 8. Strict validation: .cap rejected 400, case_slug traversal rejected 400
            m_up.reset_mock()
            m_up.side_effect = None
            mp_cap, mp_cap_ct = _multipart_body(
                "----WormCap",
                {"case_slug": "demo-worm", "confirm_worm": "true"},
                {"pcap": ("capture.cap", _build_minimal_pcap_bytes())},
            )
            st_cap, _, _ = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=mp_cap,
                headers={"Origin": self.base, "Content-Type": mp_cap_ct},
            )
            self.assertEqual(st_cap, 400)
            self.assertFalse(m_up.called)

            for bad_slug in ("../escape", "a/b", ""):
                st_bad_slug, _, _ = _http_request(
                    f"{self.base}/api/azure/upload",
                    method="POST",
                    data=json.dumps({"case_id": case_id, "case_slug": bad_slug, "confirm_worm": True}).encode("utf-8"),
                    headers={"Origin": self.base, "Content-Type": "application/json"},
                )
                self.assertEqual(st_bad_slug, 400, f"Expected 400 for case_slug={bad_slug!r}")

            # 9. Multipart upload uses temp staging with clean filename & leaves 0 orphan files in _uploads
            uploads_dir = self.cases_dir / "_uploads"
            before_files = set(p.name for p in uploads_dir.iterdir()) if uploads_dir.is_dir() else set()
            seen_names: list[str] = []

            def _capture_upload(p, slug, **kw):
                seen_names.append(Path(p).name)
                return {"uploaded": True, "blob": f"evidence/{slug}/{Path(p).name}"}

            m_up.side_effect = _capture_upload
            mp_ok, mp_ok_ct = _multipart_body(
                "----WormOk",
                {"case_slug": "demo-worm", "confirm_worm": "true"},
                {"pcap": ("sample.pcap", _build_minimal_pcap_bytes())},
            )
            st_mp_ok, _, mp_ok_body = _http_request(
                f"{self.base}/api/azure/upload",
                method="POST",
                data=mp_ok,
                headers={"Origin": self.base, "Content-Type": mp_ok_ct},
            )
            self.assertEqual(st_mp_ok, 200, mp_ok_body.decode("utf-8", errors="replace"))
            self.assertEqual(seen_names, ["sample.pcap"])
            after_files = set(p.name for p in uploads_dir.iterdir()) if uploads_dir.is_dir() else set()
            self.assertEqual(before_files, after_files)

    def test_rejected_finding_preserves_structured_mismatch_and_locks_claim(self) -> None:
        case_id = self._run_synthetic_case("mismatch-preserve")
        verified_stub = {
            "mode": "local",
            "requested_mode": "local",
            "status": "ok",
            "truncated": False,
            "tool_calls": 1,
            "findings": [
                {
                    "verified": False,
                    "claim": "Teks bebas tidak terpercaya tidak boleh lolos",
                    "reason": "Kandidat A-04 (UID CdemoHttp, frame 7) gagal: aliran paket tidak cocok.",
                    "alert_id": "A-04",
                    "zeek_uid": "CdemoHttp",
                    "frame_number": 7,
                    "citations": ["should-be-stripped"],
                    "mismatch": {
                        "checks_failed": ["packet_not_in_conn"],
                        "candidate": {"alert_id": "A-04", "zeek_uid": "CdemoHttp", "frame_number": 7},
                        "expected": {"zeek_conn": "10.0.0.7:51000 -> 192.0.2.80:80 (tcp)"},
                        "observed": {"packet_flow": "10.0.0.9:52000 -> 192.0.2.53:53 (udp)"},
                    },
                }
            ],
        }
        with mock.patch("nfp.web.server.verify_handoff", return_value=verified_stub):
            st, _, body = _http_request(f"{self.base}/api/cases/{case_id}")
        self.assertEqual(st, 200)
        detail = json.loads(body)
        self.assertTrue(detail["agent"]["handoff_verified"])
        findings = detail["agent"]["findings"]
        self.assertEqual(len(findings), 1)
        rej = findings[0]
        self.assertFalse(rej["verified"])
        self.assertEqual(rej["claim"], "TIDAK TERVERIFIKASI")
        self.assertEqual(rej["citations"], [])
        self.assertEqual(rej["alert_id"], "A-04")
        self.assertEqual(rej["zeek_uid"], "CdemoHttp")
        self.assertEqual(rej["frame_number"], 7)
        self.assertEqual(rej["mismatch"]["checks_failed"], ["packet_not_in_conn"])
        self.assertIn("packet_flow", rej["mismatch"]["observed"])

    def test_v3_fonts_and_logos_serving_and_allowlist(self) -> None:
        # 1. Local Google Sans & Google Sans Code fonts served with font/ttf & font-src 'self'
        for font_name in ("GoogleSans-Regular.ttf", "GoogleSans-Bold.ttf", "GoogleSansCode-Regular.ttf"):
            st, hdrs, body = _http_request(f"{self.base}/static/fonts/{font_name}")
            self.assertEqual(st, 200, f"Expected 200 for font {font_name}")
            self.assertEqual(hdrs.get("Content-Type"), "font/ttf")
            self.assertIn("font-src 'self'", hdrs.get("Content-Security-Policy", ""))
            self.assertGreater(len(body), 1024)

        # 2. All 12 official brand logos served cleanly
        logo_mimes = {
            "its.png": "image/png",
            "zeek.png": "image/png",
            "azure.svg": "image/svg+xml",
            "wireshark.svg": "image/svg+xml",
            "ollama.svg": "image/svg+xml",
            "qwen.svg": "image/svg+xml",
            "python.svg": "image/svg+xml",
            "sqlite.svg": "image/svg+xml",
            "docker.svg": "image/svg+xml",
            "githubactions.svg": "image/svg+xml",
            "mitre-attack.svg": "image/svg+xml",
            "stix.svg": "image/svg+xml",
        }
        for logo_name, expected_mime in logo_mimes.items():
            st, hdrs, body = _http_request(f"{self.base}/static/logos/{logo_name}")
            self.assertEqual(st, 200, f"Expected 200 for logo {logo_name}")
            self.assertEqual(hdrs.get("Content-Type"), expected_mime)
            self.assertGreater(len(body), 50)

        # 3. Non-allowlisted / traversal paths strictly blocked
        for bad_asset in (
            "/static/fonts/OFL.txt",
            "/static/fonts/evil.ttf",
            "/static/fonts/../server.py",
            "/static/fonts/%2e%2e/server.py",
            "/static/logos/evil.svg",
            "/static/logos/../app.js",
            "/static/logos/%2e%2e/app.js",
        ):
            st, _, _ = _http_request(f"{self.base}{bad_asset}")
            self.assertIn(st, (400, 404), f"Expected 400/404 for {bad_asset}, got {st}")

    def test_v3_azure_workbench_telemetry_endpoint(self) -> None:
        import nfp.azure_client as az_mod

        fake_wb = {
            "connected": True,
            "storage_account": "stnfpkel3ev1212",
            "subscription_id": "efcd4c84-c375-46a9-8f97-83aaa0376f84",
            "resource_groups": {"app": "rg-nfp-app", "evidence": "rg-nfp-evidence"},
            "username": "5027241036@student.its.ac.id",
            "auth_source": "interactive_browser",
            "resources": [{"name": "job-nfp", "type": "Microsoft.App/jobs", "location": "indonesiacentral"}],
            "job_executions": [
                {
                    "name": "job-nfp-dcq2v",
                    "status": "Succeeded",
                    "start_time": "2026-12-17T10:00:00Z",
                    "end_time": "2026-12-17T10:00:45Z",
                    "image": "acrnfpkel3.azurecr.io/nfp-worker:latest",
                }
            ],
            "workbenches": [
                {
                    "name": "wb-arya",
                    "member": "arya",
                    "location": "indonesiacentral",
                    "provisioning_state": "Succeeded",
                    "group_state": "Running",
                    "container_name": "workbench",
                    "container_state": "Running",
                    "cpu": 1.0,
                    "memory_gb": 1.5,
                }
            ],
            "workbench_logs": {
                "container_group": "wb-arya",
                "container": "workbench",
                "lines": ["[wb-arya] ready", "[wb-arya] zeek 7.0.4"],
                "line_count": 2,
                "error": None,
            },
            "active_rules": {
                "detectors_loaded": True,
                "detectors": {"dns_tunnel": {"min_entropy": 3.5}},
                "ja4_loaded": True,
                "ja4_count": 1,
                "ja4_entries": [{"ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1", "label": "CobaltStrike"}],
                "error": None,
            },
            "error": None,
        }
        with mock.patch.object(az_mod, "get_azure_workbench_telemetry", return_value=fake_wb):
            st, _, body = _http_request(f"{self.base}/api/azure/workbench")
        self.assertEqual(st, 200)
        data = json.loads(body)
        self.assertTrue(data["connected"])
        self.assertEqual(data["job_executions"][0]["name"], "job-nfp-dcq2v")
        self.assertEqual(data["workbenches"][0]["name"], "wb-arya")
        self.assertEqual(data["workbench_logs"]["lines"][0], "[wb-arya] ready")
        self.assertEqual(data["active_rules"]["ja4_count"], 1)

        # Honest offline fallback on exception
        with mock.patch.object(az_mod, "get_azure_workbench_telemetry", side_effect=RuntimeError("az login diperlukan")):
            st_off, _, off_body = _http_request(f"{self.base}/api/azure/workbench")
        self.assertEqual(st_off, 200)
        off = json.loads(off_body)
        self.assertFalse(off["connected"])
        self.assertIn("az login", off["error"])

    def test_v3_case_detail_terminal_views_and_azure_run_log(self) -> None:
        case_id = self._run_synthetic_case("v3-terminal")
        case_dir = self.cases_dir / case_id
        azure_dir = case_dir / "azure"
        azure_dir.mkdir(exist_ok=True)
        (azure_dir / "run.json").write_text(
            json.dumps({"case_id": case_id, "blob": f"evidence/{case_id}/sample.pcap", "job": "job-nfp-dcq2v"}),
            encoding="utf-8",
        )
        (azure_dir / "run.log").write_text(
            "[job-nfp-dcq2v] start Zeek + JA4 extraction\n[job-nfp-dcq2v] STIX 2.1 bundle written\n",
            encoding="utf-8",
        )

        st, _, body = _http_request(f"{self.base}/api/cases/{case_id}")
        self.assertEqual(st, 200)
        detail = json.loads(body)

        self.assertTrue(detail["azure_meta"]["has_run_log"])
        self.assertIn("[job-nfp-dcq2v] start Zeek + JA4 extraction", detail["azure_meta"]["run_log"])

        tv = detail["terminal_views"]
        expected_nodes = ("collect", "protect", "extract", "detect", "agent", "quarantine", "report", "azure")
        for node_id in expected_nodes:
            self.assertIn(node_id, tv)
            entry = tv[node_id]
            self.assertTrue(entry["title"])
            self.assertTrue(entry["azure_cmd"])
            self.assertTrue(entry["local_cmd"])
            self.assertIsInstance(entry["output_lines"], list)
            self.assertGreaterEqual(len(entry["output_lines"]), 1)

        joined_azure_out = "\n".join(tv["azure"]["output_lines"])
        self.assertIn("job-nfp-dcq2v", joined_azure_out)

    def test_v3_frontend_cardiology_popup_terminal_and_static_mode_contracts(self) -> None:
        html = _http_request(f"{self.base}/")[2].decode("utf-8")
        css = _http_request(f"{self.base}/static/styles.css")[2].decode("utf-8")
        js = _http_request(f"{self.base}/static/app.js")[2].decode("utf-8")

        # 1. Cardiology shell, Google Sans fonts, official logos, sparkline, dual-mode toggle
        self.assertIn("folder-swoop", html)
        self.assertIn('id="vitals-sparkline-svg"', html)
        self.assertIn('data-inspector-mode="terminal"', html)
        self.assertIn('data-inspector-mode="web"', html)
        self.assertIn('id="azure-workbench-body"', html)
        for logo in (
            "its.png", "azure.svg", "wireshark.svg", "zeek.png", "ollama.svg", "qwen.svg",
            "python.svg", "sqlite.svg", "docker.svg", "githubactions.svg", "mitre-attack.svg", "stix.svg",
        ):
            self.assertIn(f"static/logos/{logo}", html, f"Logo {logo} missing from index.html")

        self.assertIn('font-family: "Google Sans"', css)
        self.assertIn('font-family: "Google Sans Code"', css)
        self.assertIn("fonts/GoogleSans-Regular.ttf", css)
        self.assertIn("[hidden]", css)
        self.assertIn(".inspector-body > *", css)
        self.assertIn("flex-shrink: 0;", css)
        self.assertIn(".brand-logo-wide", css)

        # 2. Direct AI Pop-Up guarantee + Audit 5b planner-friendly prefill + DOM Node support in el() + terminal re-render
        self.assertIn('data-open-popup="true"', html)
        self.assertIn('"Buka Tanya Jawab AI"', js)
        self.assertIn("openAiPopup(", js)
        self.assertNotIn('switchView("ask");\n      openAiPopup', js)
        self.assertIn("children instanceof Node", js)
        self.assertIn("if (state.inspectorMode === \"terminal\") renderInspector();", js)
        self.assertIn("urutan alert", js)

        # 3. GitHub Pages static mode support (including sanitized snapshot download instead of 404 raw JSON links)
        self.assertIn("NFP_STATIC_MODE", js)
        self.assertIn("./data/cases.json", js)
        self.assertIn("./data/status.json", js)
        self.assertIn("./data/azure-workbench.json", js)
        self.assertIn("Mode Pratinjau Statis", js)
        self.assertIn("Unduh Snapshot Kasus (JSON Tersanitasi)", js)
        rep_fn_idx = js.index("function renderInspectorReport(")
        rep_fn_end = js.index("function renderInspectorAzure(", rep_fn_idx)
        rep_fn_src = js[rep_fn_idx:rep_fn_end]
        self.assertIn("if (isStaticMode())", rep_fn_src)
        self.assertIn("./data/cases/${encodeURIComponent(detail.case_id)}.json", rep_fn_src)
        self.assertIn('"custody.jsonl"', rep_fn_src)

        # 4. Strict anti-slop & security hygiene across all 3 static assets
        for fname, text in (("index.html", html), ("styles.css", css), ("app.js", js)):
            self.assertNotIn("\u2014", text, f"Em-dash found in {fname}")
            self.assertNotIn("\u2013", text, f"En-dash found in {fname}")
            self.assertNotIn("innerHTML", text, f"innerHTML found in {fname}")
            self.assertNotIn("<div onclick", text.lower(), f"div onclick found in {fname}")
            for ch in text:
                cp = ord(ch)
                self.assertFalse(
                    (0x1F300 <= cp <= 0x1FAFF) or (0x2600 <= cp <= 0x27BF),
                    f"Emoji codepoint U+{cp:04X} found in {fname}",
                )

        # 5. V4 visual polish & VS Code live terminal contracts
        self.assertIn('id="vscode-terminal-drawer"', html)
        self.assertIn('id="btn-toggle-terminal"', html)
        self.assertIn('id="term-resize-handle"', html)
        self.assertIn('id="btn-ai-reset-pos"', html)
        self.assertIn('viewBox="0 0 64 68"', html)
        self.assertIn('viewBox="0 0 1320 580"', html)

        self.assertIn("border-top-right-radius: 0;", css)
        self.assertIn("width: 1278px; height: 184px;", css)
        self.assertIn("--ease-out-expo:", css)
        self.assertNotIn("transition: all", css)
        self.assertIn("makeDraggable(", js)
        self.assertIn("nfp_pos_ai_fab", js)
        self.assertIn("openBottomTerminal(", js)
        self.assertIn("reqSeq", js)
        self.assertIn('await apiJson("/api/terminal/stop"', js)
        self.assertIn("height: min(62dvh, 460px);", css)

    def test_v4_terminal_endpoints_csrf_allowlist_sse_and_zero_secret_leak(self) -> None:
        import nfp.azure_client as az_mod

        # 1. CSRF Origin 403 & Content-Type 415 on terminal POST endpoints
        for ep in ("/api/terminal/start", "/api/terminal/input", "/api/terminal/stop"):
            st_403, _, _ = _http_request(
                f"{self.base}{ep}",
                method="POST",
                data=b"{}",
                headers={"Origin": "https://evil.example", "Content-Type": "application/json"},
            )
            self.assertEqual(st_403, 403, f"Expected 403 CSRF on {ep}")
            st_415, _, _ = _http_request(
                f"{self.base}{ep}",
                method="POST",
                data=b"{}",
                headers={"Origin": self.base, "Content-Type": "text/plain"},
            )
            self.assertEqual(st_415, 415, f"Expected 415 CT on {ep}")

        # 2. Invalid mode / action / workbench rejected with 400
        for bad_payload in (
            {"mode": "shell_exec"},
            {"mode": "local_nfp", "action": "rm_rf"},
            {"mode": "azure_wb", "workbench": "wb-evil"},
        ):
            st_bad, _, _ = _http_request(
                f"{self.base}/api/terminal/start",
                method="POST",
                data=json.dumps(bad_payload).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_bad, 400, f"Expected 400 for {bad_payload}")

        # 3. local_nfp real streaming + allowlisted input + unsafe shell rejection
        st_loc, _, loc_body = _http_request(
            f"{self.base}/api/terminal/start",
            method="POST",
            data=json.dumps({"mode": "local_nfp", "action": "validate_rules", "one_shot": False}).encode("utf-8"),
            headers={"Origin": self.base, "Content-Type": "application/json"},
        )
        self.assertEqual(st_loc, 200, loc_body.decode("utf-8", errors="replace"))
        loc_info = json.loads(loc_body)
        loc_sid = loc_info["session_id"]

        # Send allowlisted 'help' & disallowed shell metacharacter command
        st_help, _, help_body = _http_request(
            f"{self.base}/api/terminal/input",
            method="POST",
            data=json.dumps({"session_id": loc_sid, "data": "help"}).encode("utf-8"),
            headers={"Origin": self.base, "Content-Type": "application/json"},
        )
        self.assertEqual(st_help, 200)
        self.assertTrue(json.loads(help_body)["accepted"])

        st_inj, _, inj_body = _http_request(
            f"{self.base}/api/terminal/input",
            method="POST",
            data=json.dumps({"session_id": loc_sid, "data": "whoami; rm -rf /"}).encode("utf-8"),
            headers={"Origin": self.base, "Content-Type": "application/json"},
        )
        self.assertEqual(st_inj, 200)
        self.assertTrue(json.loads(inj_body).get("rejected"))

        # Stop local_nfp session cleanly & read SSE stream replay
        st_stop, _, _ = _http_request(
            f"{self.base}/api/terminal/stop",
            method="POST",
            data=json.dumps({"session_id": loc_sid, "stop_azure_aci": False}).encode("utf-8"),
            headers={"Origin": self.base, "Content-Type": "application/json"},
        )
        self.assertEqual(st_stop, 200)

        st_sse, sse_hdrs, sse_raw = _http_request(f"{self.base}/api/terminal/stream?session_id={loc_sid}")
        self.assertEqual(st_sse, 200)
        self.assertTrue(sse_hdrs.get("Content-Type", "").startswith("text/event-stream"))
        sse_text = sse_raw.decode("utf-8", errors="replace")
        self.assertIn("event: chunk", sse_text)
        self.assertIn("event: done", sse_text)
        self.assertIn("Perintah aman terminal lokal", sse_text)
        self.assertIn("Operator shell tidak diizinkan", sse_text)

        # 4. cloud_logs streams live telemetry + active case azure/run.log
        case_id = self._run_synthetic_case("v4-cloud-log")
        az_dir = self.cases_dir / case_id / "azure"
        az_dir.mkdir(exist_ok=True)
        (az_dir / "run.log").write_text("[job-nfp-v4] zeek extraction ok\n", encoding="utf-8")

        fake_tel = {
            "connected": True,
            "username": "5027241036@student.its.ac.id",
            "job_executions": [{"name": "job-nfp-dcq2v", "status": "Succeeded", "start_time": "2026-12-17T10:00:00Z"}],
            "workbenches": [{"name": "wb-arya", "group_state": "Stopped", "location": "indonesiacentral"}],
            "workbench_logs": {"container_group": "wb-arya", "lines": ["[wb-arya] log line 1"], "line_count": 1, "error": None},
        }
        with mock.patch.object(az_mod, "get_azure_workbench_telemetry", return_value=fake_tel):
            st_cl, _, cl_body = _http_request(
                f"{self.base}/api/terminal/start",
                method="POST",
                data=json.dumps({"mode": "cloud_logs", "case_id": case_id}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_cl, 200)
            cl_sid = json.loads(cl_body)["session_id"]
            st_cl_s, _, cl_stream = _http_request(f"{self.base}/api/terminal/stream?session_id={cl_sid}")
        self.assertEqual(st_cl_s, 200)
        cl_text = cl_stream.decode("utf-8", errors="replace")
        self.assertIn("job-nfp-dcq2v", cl_text)
        self.assertIn("[wb-arya] log line 1", cl_text)
        self.assertIn("[job-nfp-v4] zeek extraction ok", cl_text)
        self.assertIn("event: done", cl_text)

        # 5. azure_wb PTY bridge: NEVER leaks webSocketUri or password to JSON or SSE, supports stop_azure_aci
        secret_uri = "wss://aci-exec.indonesiacentral.azurecontainer.io/exec/placeholder-uri-0001"
        secret_pw = "pty-" + "0" * 8
        sent_frames: list[str | bytes] = []

        class _FakeWs:
            def __init__(self) -> None:
                self._msgs = [
                    f"Welcome {secret_pw} from {secret_uri}\r\n",
                    "\x1b[32mzeek version 7.0.4\x1b[0m\r\n",
                ]

            def __enter__(self) -> "_FakeWs":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def send(self, msg: str | bytes) -> None:
                sent_frames.append(msg)

            def recv(self, timeout: float = 1.0) -> str | None:
                if self._msgs:
                    return self._msgs.pop(0)
                return None

            def close(self) -> None:
                return None

        import websockets.sync.client as ws_client_mod

        with mock.patch.object(
            az_mod,
            "get_workbench_state",
            create=True,
            return_value={"group_state": "Running", "container_state": "Running"},
        ), \
             mock.patch.object(
                 az_mod,
                 "request_azure_workbench_exec",
                 create=True,
                 return_value={"webSocketUri": secret_uri, "password": secret_pw, "workbench": "wb-arya"},
             ), \
             mock.patch.object(az_mod, "stop_azure_workbench", create=True, return_value={"stopped": True}) as m_stop_aci, \
             mock.patch.object(ws_client_mod, "connect", return_value=_FakeWs()):
            st_wb, _, wb_body = _http_request(
                f"{self.base}/api/terminal/start",
                method="POST",
                data=json.dumps({"mode": "azure_wb", "workbench": "wb-arya", "auto_start": False, "auto_commands": True}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_wb, 200)
            wb_text_json = wb_body.decode("utf-8", errors="replace")
            self.assertNotIn(secret_uri, wb_text_json)
            self.assertNotIn(secret_pw, wb_text_json)
            wb_sid = json.loads(wb_body)["session_id"]

            st_wb_sse, _, wb_sse_raw = _http_request(f"{self.base}/api/terminal/stream?session_id={wb_sid}")
            self.assertEqual(st_wb_sse, 200)
            wb_sse_text = wb_sse_raw.decode("utf-8", errors="replace")
            self.assertNotIn(secret_uri, wb_sse_text)
            self.assertNotIn(secret_pw, wb_sse_text)
            self.assertIn("zeek version 7.0.4", wb_sse_text)
            self.assertNotIn("\x1b[32m", wb_sse_text)
            self.assertGreaterEqual(len(sent_frames), 2)
            self.assertIsInstance(sent_frames[0], str)
            self.assertEqual(sent_frames[0], secret_pw)
            self.assertIsInstance(sent_frames[1], bytes)

            st_wb_stop, _, stop_body = _http_request(
                f"{self.base}/api/terminal/stop",
                method="POST",
                data=json.dumps({"session_id": wb_sid, "stop_azure_aci": True, "workbench": "wb-arya"}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_wb_stop, 200)
            self.assertTrue(m_stop_aci.called)
            self.assertTrue(json.loads(stop_body)["stop_azure_aci"])

    def test_v4_fix1_secret_redaction_bearer_jwt_sas_and_account_key(self) -> None:
        sample = (
            "Authorization: Bearer test-token-00001111\n"
            "jwt=eyJaaaaaaaaaa.bbbbbbbbbbbb.cccccccccccc\n"
            "AccountKey=aaaa0000bbbb1111==;SharedAccessKey=cccc2222dddd3333==\n"
            "https://example.blob.core.windows.net/c/f?sv=2024-01-01&sig=test-sig-0000\n"
            "short_pw=abc\n"
        )
        cleaned = _clean_terminal_text(sample, {"abc"})
        self.assertNotIn("test-token-00001111", cleaned)
        self.assertIn("Bearer [REDACTED]", cleaned)
        self.assertNotIn("eyJaaaaaaaaaa", cleaned)
        self.assertIn("[REDACTED_JWT]", cleaned)
        self.assertNotIn("aaaa0000bbbb1111==", cleaned)
        self.assertIn("AccountKey=[REDACTED]", cleaned)
        self.assertNotIn("cccc2222dddd3333==", cleaned)
        self.assertIn("SharedAccessKey=[REDACTED]", cleaned)
        self.assertNotIn("test-sig-0000", cleaned)
        self.assertIn("sig=[REDACTED]", cleaned)
        self.assertIn("sv=[REDACTED]", cleaned)
        self.assertNotIn("=abc", cleaned)

    def test_v4_fix1_zombie_session_race_prevented(self) -> None:
        tm = self.server.terminal_manager
        info = tm.start_session(mode="local_nfp", action="validate_rules", one_shot=False)
        sid = info["session_id"]
        sess = tm.get(sid)
        self.assertIsNotNone(sess)
        assert sess is not None

        # Hold cmd_lock so queued follow-up thread blocks until after stop_session
        with sess.cmd_lock:
            res = tm.send_input(sid, "nfp azure status")
            self.assertTrue(res["accepted"])
            tm.stop_session(sid, stop_azure_aci=False)
            # Even explicit non-terminal set_status while stop_event is set must be ignored
            sess.set_status("running", "zombie attempt")
            self.assertIn(sess.status, ("closed", "done"))

        # Give follow-up thread a moment after lock release to see stop_event and exit cleanly
        time.sleep(0.15)
        self.assertIn(sess.status, ("closed", "done"))
        with tm._lock:
            self.assertEqual(tm._active_count_locked(), 0)

    def test_v4_fix1_sse_drains_queued_chunks_and_done_on_close(self) -> None:
        tm = self.server.terminal_manager
        info = tm.start_session(mode="local_nfp", action="validate_rules", one_shot=False)
        sid = info["session_id"]
        sess = tm.get(sid)
        self.assertIsNotNone(sess)
        assert sess is not None

        # Wait until initial batch finishes and session is in interactive 'ready' state
        deadline = time.time() + 10.0
        while time.time() < deadline and sess.status not in ("ready", "done", "closed"):
            time.sleep(0.05)

        received: list[str] = []

        def _reader() -> None:
            st, _, raw = _http_request(f"{self.base}/api/terminal/stream?session_id={sid}")
            self.assertEqual(st, 200)
            received.append(raw.decode("utf-8", errors="replace"))

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        # Wait until SSE subscriber is attached
        sub_deadline = time.time() + 5.0
        while time.time() < sub_deadline:
            with sess.lock:
                if sess.subscribers:
                    break
            time.sleep(0.02)

        sess.emit("chunk", {"text": "FINAL_QUEUED_CHUNK_42\n", "kind": "ok"})
        sess.close()
        t.join(timeout=8.0)
        self.assertFalse(t.is_alive(), "SSE stream did not terminate after sess.close()")
        self.assertEqual(len(received), 1)
        self.assertIn("FINAL_QUEUED_CHUNK_42", received[0])
        self.assertIn("event: done", received[0])

    def test_v4_fix1_azure_aci_container_wait_binary_stdin_and_retry(self) -> None:
        import nfp.azure_client as az_mod
        import websockets.sync.client as ws_client_mod

        states = [
            {"group_state": "Running", "container_state": "Waiting"},
            {"group_state": "Running", "container_state": "Running"},
        ]
        state_idx = {"i": 0}
        exec_called_at_state: list[tuple[str, str]] = []
        sent_frames: list[tuple[int, str | bytes]] = []
        ws_attempt = {"n": 0}
        stdin_received = threading.Event()
        ws_ready = threading.Event()
        release_ws = threading.Event()

        def _fake_get_state(_wb: str) -> dict:
            idx = min(state_idx["i"], len(states) - 1)
            cur = states[idx]
            state_idx["i"] += 1
            return cur

        def _fake_exec(_wb: str, **_kw: object) -> dict:
            # Record latest state observed when exec was called
            cur = states[min(max(0, state_idx["i"] - 1), len(states) - 1)]
            exec_called_at_state.append((cur["group_state"], cur["container_state"]))
            return {
                "webSocketUri": "wss://aci-exec.indonesiacentral.azurecontainer.io/exec/placeholder-uri-0002",
                "password": "pty-" + "1" * 8,
                "workbench": "wb-arya",
            }

        class _RetryFakeWs:
            def __init__(self, attempt_num: int) -> None:
                self._attempt = attempt_num
                self._emitted = False

            def __enter__(self) -> "_RetryFakeWs":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def send(self, msg: str | bytes) -> None:
                sent_frames.append((self._attempt, msg))
                if self._attempt == 2 and msg == b"ls -la /work\n":
                    stdin_received.set()
                    release_ws.set()

            def recv(self, timeout: float = 1.0) -> bytes | None:
                if self._attempt == 1:
                    # Simulate immediate 0-byte close right after container boot -> must trigger retry!
                    return None
                if not self._emitted:
                    self._emitted = True
                    ws_ready.set()
                    return b"zeek version 7.0.4\r\n"
                release_ws.wait(timeout=2.0)
                return None

            def close(self) -> None:
                release_ws.set()

        def _fake_connect(_uri: str, **_kw: object) -> _RetryFakeWs:
            ws_attempt["n"] += 1
            return _RetryFakeWs(ws_attempt["n"])

        orig_wait = threading.Event.wait

        def _fast_wait(ev: threading.Event, timeout: float | None = None) -> bool:
            if ev not in (ws_ready, stdin_received, release_ws) and timeout is not None and timeout >= 0.5:
                return orig_wait(ev, min(timeout, 0.02))
            return orig_wait(ev, timeout)

        with mock.patch.object(az_mod, "get_workbench_state", create=True, side_effect=_fake_get_state), \
             mock.patch.object(az_mod, "start_azure_workbench", create=True, return_value={"ok": True}) as m_start, \
             mock.patch.object(az_mod, "request_azure_workbench_exec", create=True, side_effect=_fake_exec), \
             mock.patch.object(ws_client_mod, "connect", side_effect=_fake_connect), \
             mock.patch.object(threading.Event, "wait", _fast_wait):
            st, _, body = _http_request(
                f"{self.base}/api/terminal/start",
                method="POST",
                data=json.dumps({
                    "mode": "azure_wb",
                    "workbench": "wb-arya",
                    "auto_start": True,
                    "auto_commands": True,
                }).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
            sid = json.loads(body)["session_id"]
            self.assertTrue(ws_ready.wait(timeout=5.0), "Second PTY attempt never connected")

            # Send interactive STDIN while connected -> MUST arrive as bytes (opcode 0x2)
            st_in, _, in_body = _http_request(
                f"{self.base}/api/terminal/input",
                method="POST",
                data=json.dumps({"session_id": sid, "data": "ls -la /work"}).encode("utf-8"),
                headers={"Origin": self.base, "Content-Type": "application/json"},
            )
            self.assertEqual(st_in, 200, in_body.decode("utf-8", errors="replace"))
            self.assertTrue(stdin_received.wait(timeout=5.0))

            st_sse, _, sse_raw = _http_request(f"{self.base}/api/terminal/stream?session_id={sid}")
            self.assertEqual(st_sse, 200)
            sse_text = sse_raw.decode("utf-8", errors="replace")

        # 1. exec_fn was NEVER called while container_state was Waiting; ONLY when both Running!
        self.assertGreaterEqual(len(exec_called_at_state), 2)
        self.assertTrue(all(g == "Running" and c == "Running" for g, c in exec_called_at_state))
        self.assertFalse(m_start.called)  # Already group=Running, container=Waiting -> no duplicate start call
        self.assertIn("group=Running, container=Waiting", sse_text)
        self.assertIn("group=Running, container=Running", sse_text)
        self.assertIn("zeek version 7.0.4", sse_text)

        # 2. Attempt 2 sent password as str (TEXT 0x1), auto_commands + interactive stdin as bytes (BINARY 0x2)
        att2 = [msg for att, msg in sent_frames if att == 2]
        self.assertGreaterEqual(len(att2), 3)
        self.assertIsInstance(att2[0], str)
        self.assertEqual(att2[0], "pty-" + "1" * 8)
        self.assertIsInstance(att2[1], bytes)
        self.assertIn(b"wb status", att2[1])
        self.assertIsInstance(att2[2], bytes)
        self.assertEqual(att2[2], b"ls -la /work\n")


if __name__ == "__main__":
    unittest.main()
