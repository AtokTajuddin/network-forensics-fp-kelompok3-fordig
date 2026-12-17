"""Uji Lapisan 5b. Semua kasus dibangun ulang, tanpa PCAP atau layanan eksternal."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from nfp.agent import CaseTools, run_triage, verify_candidate
from nfp.agent.cli import main
from nfp.agent.model import Ollama
from scripts.demo_agent import make_case


def chat_response(content, tag="qwen2.5:1.5b", **fields):
    response = Mock(status=200)
    body = {
        "model": tag,
        "message": {"role": "assistant", "content": json.dumps(content)},
        "done": True,
        "eval_count": 12,
        **fields,
    }
    response.read.return_value = json.dumps(body).encode()
    return response


def snapshot(root):
    return {
        p.relative_to(root): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in root.rglob("*")
        if p.is_file()
    }


class AgentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = self.root / "kasus"
        make_case(self.case)
        self.tools = CaseTools(self.case)
        self.citation = {
            "alert_id": "A-01",
            "zeek_uid": "CdemoHttp",
            "frame_number": 5,
            "ip": "10.0.0.7",
            "domain": "unduh.example",
            "sha256": hashlib.sha256(b"demo").hexdigest(),
        }

    def test_match(self):
        result = verify_candidate(self.tools, self.citation)
        self.assertTrue(result["verified"], result)
        self.assertIn("10.0.0.7", result["claim"])
        self.assertIn("frame 5", result["citations"])
        self.assertIn("T1105", result["attack"])

    def test_forged_or_mixed_citations(self):
        for field, value in [
            ("alert_id", "A-02"),
            ("zeek_uid", "Cfake"),
            ("frame_number", 777),
            ("frame_number", 7),
            ("frame_number", True),
            ("ip", "10.0.0.9"),
            ("domain", "unduh.example.evil"),
            ("sha256", "a" * 64),
            ("sha256", "a"),
            ("claim", "Ada host baru 10.0.0.9"),
            ("verified", True),
        ]:
            with self.subTest(field=field, value=value):
                self.assertFalse(verify_candidate(self.tools, {**self.citation, field: value})["verified"])

    def test_spoofed_packet(self):
        for key, value in [
            ("src_port", 9999),
            ("proto", "udp"),
            ("dst_ip", "10.0.0.9"),
            ("ts_utc", "2026-01-01T00:00:00Z"),
        ]:
            with self.subTest(key=key), closing(sqlite3.connect(self.case / "packets.sqlite")) as db:
                previous = db.execute(f"SELECT {key} FROM packets WHERE frame_number=5").fetchone()[0]
                db.execute(f"UPDATE packets SET {key}=? WHERE frame_number=5", [value])
                db.commit()
                self.assertFalse(verify_candidate(CaseTools(self.case), self.citation)["verified"])
                db.execute(f"UPDATE packets SET {key}=? WHERE frame_number=5", [previous])
                db.commit()

    def test_offline(self):
        before = snapshot(self.case)
        out = self.root / "hasil"
        answer = run_triage(self.case, out, ai_mode="off", query="Host mana yang pertama mengunduh payload?")
        self.assertEqual(snapshot(self.case), before)
        self.assertEqual([f["alert_id"] for f in answer["findings"] if f["verified"]], ["A-01"])
        self.assertIn("LAB-07", answer["findings"][0]["claim"])
        self.assertEqual(answer, json.loads((out / "agent_findings.json").read_text()))
        trace = [json.loads(line) for line in (out / "agent_trace.jsonl").read_text().splitlines()]
        self.assertEqual(trace[0]["tool"], "query_alerts")
        self.assertEqual(trace[-1]["event"], "finish")

        self.assertEqual(
            answer["trace_sha256"], hashlib.sha256((out / "agent_trace.jsonl").read_bytes()).hexdigest()
        )

    def test_tools(self):
        t = self.tools
        self.assertEqual(t.query_alerts(limit=1, offset=1)[0]["alert_id"], "A-02")
        self.assertEqual(t.query_alerts(host="LAB-09", category="dns_tunneling")[0]["src"], "10.0.0.9")
        self.assertFalse(t.query_alerts(min_score=90))
        self.assertEqual(t.get_host_profile("lab-07")[0]["ip"], "10.0.0.7")
        self.assertEqual(t.get_host_profile("10.0.0.7")[0]["user_agents"], ["demo/1"])
        self.assertEqual(
            t.query_zeek("http", {"domain": "UNDUH.EXAMPLE.", "uid": "CdemoHttp"})[0]["method"], "GET"
        )
        self.assertFalse(t.query_zeek("dns", {"ip": "10.0.0.7"}))
        self.assertFalse(t.query_zeek("ssl", {"end_utc": "2026-12-01T03:14:05Z"}))
        self.assertEqual(t.query_zeek("files", {"uid": "CdemoHttp"})[0]["sha256"], self.citation["sha256"])
        self.assertEqual(t.lookup_packets(zeek_uid="CdemoHttp")["frame_number"], list(range(1, 7)))
        self.assertEqual(
            t.lookup_packets(
                ip="192.0.2.80", port=80, window=["2026-12-01T10:14:04+07:00", "2026-12-01T03:14:05Z"]
            )["filter"],
            "frame.number in {4, 5}",
        )
        self.assertEqual(t.get_http_object_meta(filename="demo.bin.quarantine")[0]["size_bytes"], 4)
        self.assertEqual(t.get_http_object_meta(sha256=self.citation["sha256"])[0]["uri"], "/demo")
        self.assertEqual(t.get_http_object_meta(filename="../../alerts.json"), [])

    def test_boundaries(self):
        before = snapshot(self.case)
        for name, args in [
            ("read_file", {}),
            ("__class__", {}),
            ("query_zeek", {"log_type": "../capture"}),
            ("query_zeek", {"log_type": "conn", "filter_expr": "True"}),
            ("query_zeek", {"log_type": "conn", "filter_expr": {"sql": "SELECT 1"}}),
            ("query_alerts", {"limit": 101}),
            ("query_alerts", {"offset": -1}),
            ("lookup_packets", {"zeek_uid": "unknown"}),
            ("lookup_packets", {"ip": "10.0.0.7"}),
            ("get_http_object_meta", {"sha256": "fake"}),
        ]:
            with self.subTest(tool=name), self.assertRaises(ValueError):
                self.tools.call(name, args)
        with self.assertRaises(ValueError):
            run_triage(self.case, self.case / "bad", ai_mode="off")
        self.assertEqual(snapshot(self.case), before)

    def test_cross_link_and_utc(self):
        out = self.root / "out"
        result = run_triage(self.case, out, ai_mode="off")
        self.assertEqual([i["alert_id"] for i in result["findings"]], ["A-01", "A-02", "A-03", "A-04"])
        first, dns, tls, wrong = result["findings"]
        self.assertTrue(first["verified"])
        self.assertNotIn("previous_alert_id", dns)
        self.assertEqual(tls["previous_alert_id"], first["alert_id"])
        self.assertFalse(wrong["verified"])
        self.assertNotIn("T1041", json.dumps(result))
        with self.assertRaises(ValueError):
            run_triage(self.case, out, ai_mode="off")

    def test_question_set(self):
        questions = [
            ("DNS tunneling dari IP mana?", ["A-02"]),
            ("Tampilkan beacon C2", ["A-03"]),
            ("frame.number == 5", ["A-01"]),
            ("UID CdemoTls", ["A-03"]),
            ("alert 10.0.0.9", ["A-02"]),
            ("unduh.example", ["A-01"]),
            (self.citation["sha256"], ["A-01"]),
            ("frame 600", []),
            ("Cuaca besok?", []),
            ("alert A-9999", []),
            ("alert LAB-09?", ["A-02"]),
            ("alert 10.0.0.123", []),
            ("alert di host 10.0.0.7", ["A-01", "A-03"]),
        ]
        for n, (query, ids) in enumerate(questions):
            with self.subTest(query=query):
                result = run_triage(self.case, self.root / str(n), query=query, ai_mode="off")
                self.assertEqual([f["alert_id"] for f in result["findings"] if f["verified"]], ids)

    def test_model_and_audit(self):
        replies = iter(
            [
                {"tool": "get_host_profile", "args": {"ip_or_hostname": "10.0.0.7"}},
                {"tool": "query_zeek", "args": {"log_type": "http", "filter_expr": {"uid": "CdemoHttp"}}},
                {"tool": "lookup_packets", "args": {"zeek_uid": "CdemoHttp"}},
                {"tool": "get_http_object_meta", "args": {"sha256": self.citation["sha256"]}},
                {
                    "findings": [
                        self.citation,
                        {**self.citation, "frame_number": 888},
                        {**self.citation, "claim": "fabricated claim"},
                    ]
                },
            ]
        )
        out = self.root / "react"
        before = snapshot(self.case)
        result = run_triage(self.case, out, model=lambda messages: next(replies))
        self.assertEqual(result["mode"], "local")
        self.assertEqual([f["verified"] for f in result["findings"]], [True, False, False])
        self.assertNotIn("fabricated claim", json.dumps(result))
        trace = [json.loads(line) for line in (out / "agent_trace.jsonl").read_text().splitlines()]
        self.assertEqual(
            [e["tool"] for e in trace[:-1]],
            ["query_alerts", "get_host_profile", "query_zeek", "lookup_packets", "get_http_object_meta"],
        )
        for event in trace[:-1]:
            self.assertTrue(event["ts_utc"].endswith("Z"))
            self.assertIn("args", event)
            self.assertGreater(event["count"], 0)
        self.assertEqual(before, snapshot(self.case))

    def test_iteration_limit_and_denied_call(self):
        for name, expected in [("query_alerts", 8), ("exec", 2)]:
            out = self.root / name
            result = run_triage(self.case, out, model=lambda messages, tool=name: {"tool": tool, "args": {}})
            self.assertEqual(result["mode"], "off")
            self.assertEqual(result["tool_calls"], expected)
            if name == "exec":
                self.assertIn("ditolak", (out / "agent_trace.jsonl").read_text())

    def test_timeout_and_no_network_modes(self):
        def timeout(messages):
            raise TimeoutError

        def unexpected(messages):
            self.fail("Mode ini harus tanpa jaringan")

        for mode in ("off", "api", "local"):
            answer = run_triage(
                self.case, self.root / mode, ai_mode=mode, model=timeout if mode == "local" else unexpected
            )
            self.assertEqual(answer["mode"], "off")
            self.assertTrue(answer["findings"][0]["verified"])

    def test_missing_source(self):
        (self.case / "packets.sqlite").unlink()
        self.assertFalse(verify_candidate(self.tools, self.citation)["verified"])
        self.assertFalse((self.case / "packets.sqlite").exists())

    def test_duplicate_uid(self):
        p = self.case / "zeek/conn.log"
        p.write_bytes(p.read_bytes() * 2)
        self.assertFalse(verify_candidate(self.tools, self.citation)["verified"])

    def test_cli_does_not_change_case(self):
        before = snapshot(self.case)
        with redirect_stdout(StringIO()) as capture:
            code = main(["ask", "--case", str(self.case), "--query", "frame 5", "--ai-mode", "off"])
        self.assertEqual(code, 0)
        self.assertIn("frame.number in {5}", capture.getvalue())
        self.assertEqual(before, snapshot(self.case))

    def test_no_alerts(self):
        (self.case / "alerts.json").write_text("[]")
        result = run_triage(self.case, self.root / "empty", model=lambda _: self.fail("No model needed"))
        self.assertEqual(result["findings"], [])

    def test_index_uid_and_reused_port(self):
        with closing(sqlite3.connect(self.case / "packets.sqlite")) as db, db:
            db.execute("ALTER TABLE packets ADD COLUMN zeek_uid TEXT")
            db.execute("UPDATE packets SET zeek_uid='Cother' WHERE frame_number=5")
        self.assertFalse(verify_candidate(self.tools, self.citation)["verified"])

    def test_explicit_query_must_constrain_model(self):
        result = run_triage(
            self.case, self.root / "qa", query="DNS tunneling?", model=lambda _: {"findings": [self.citation]}
        )
        self.assertFalse(result["findings"][0]["verified"])

    def test_realistic_model_transport(self):
        with patch("nfp.agent.model.HTTPConnection") as http:
            response = chat_response({"findings": [self.citation]}, "qwen2.5:7b")
            http.return_value.getresponse.return_value = response
            result = run_triage(self.case, self.root / "api-mock")
            self.assertTrue(result["findings"][0]["verified"])
            http.assert_called_once_with("127.0.0.1", 11434, timeout=45)
            method, path, body, _ = http.return_value.request.call_args.args
            self.assertEqual((method, path), ("POST", "/api/chat"))
            self.assertFalse(json.loads(body)["stream"])
            response.status = 302
            result = run_triage(self.case, self.root / "redirect")
            self.assertEqual(result["mode"], "off")
            self.assertEqual(http.return_value.request.call_count, 2)

    @patch("nfp.agent.model.HTTPConnection")
    def test_small_model_after_missing_tag_and_audit(self, http):
        reply = {"findings": [self.citation]}
        http.return_value.getresponse.side_effect = [Mock(status=404), chat_response(reply)]
        out = self.root / "small"
        result = run_triage(self.case, out, query="frame 5")
        self.assertEqual(result["mode"], "local")
        self.assertTrue(result["findings"][0]["verified"])
        calls = [json.loads(c.args[2]) for c in http.return_value.request.call_args_list]
        self.assertEqual([c["model"] for c in calls], ["qwen2.5:7b", "qwen2.5:1.5b"])
        log = (out / "agent_trace.jsonl").read_text()
        stats = json.loads(log.splitlines()[-1])["inference"][0]
        self.assertEqual(stats["model"], "qwen2.5:1.5b")
        self.assertEqual(stats["eval_count"], 12)
        self.assertEqual(stats["reply_sha256"], hashlib.sha256(json.dumps(reply).encode()).hexdigest())
        self.assertNotIn("CdemoHttp", log)

    @patch("nfp.agent.model.HTTPConnection")
    def test_offline_trace_never_inherits_previous_inference(self, http):
        http.return_value.getresponse.return_value = chat_response(
            {"findings": [self.citation]}, "qwen2.5:7b"
        )
        model = Ollama()
        run_triage(self.case, self.root / "live", model=model)
        out = self.root / "offline"
        run_triage(self.case, out, ai_mode="off", model=model)
        self.assertEqual(http.return_value.request.call_count, 1)
        self.assertNotIn("inference", (out / "agent_trace.jsonl").read_text())

    @patch("nfp.agent.model.HTTPConnection")
    def test_incomplete_or_unexpected_model_is_not_reported_as_local(self, http):
        # Sitasi valid agar penolakan hanya bergantung pada metadata respons.
        reply = {"findings": [self.citation]}
        for i, fields in enumerate([{"done": False}, {"done_reason": "length"}, {"model": "unknown"}]):
            http.return_value.getresponse.return_value = chat_response(reply, "qwen2.5:7b", **fields)
            result = run_triage(self.case, self.root / str(i))
            self.assertEqual(result["mode"], "off")
            self.assertTrue(result["findings"][0]["verified"])
        self.assertEqual(http.return_value.request.call_count, 3)

    def _many_alerts(self, n):
        path = self.case / "alerts.json"
        row = json.loads(path.read_text())[0]
        path.write_text(json.dumps([{**row, "alert_id": f"A-{i:03}"} for i in range(n)]))

    @patch("nfp.agent.model.HTTPConnection")
    def test_batch_rows_are_local_to_each_page_and_reverified(self, http):
        self._many_alerts(21)
        path = self.case / "alerts.json"
        data = json.loads(path.read_text())
        data[1]["zeek_uid"] = ["Cfake"]
        path.write_text(json.dumps(data))
        http.return_value.getresponse.side_effect = [
            Mock(status=404),
            chat_response({"rows": [1, 2]}),
            chat_response({"rows": [1]}),
        ]
        result = run_triage(self.case, self.root / "pages")
        self.assertEqual(result["mode"], "local")
        self.assertFalse(result["truncated"])
        self.assertEqual(result["tool_calls"], 2)
        self.assertEqual(http.return_value.request.call_count, 3)
        self.assertEqual(
            [(f["alert_id"], f["verified"]) for f in result["findings"]],
            [("A-000", True), ("A-020", True), ("A-001", False)],
        )

    @patch("nfp.agent.model.HTTPConnection")
    def test_invalid_page_discards_partial_selection(self, http):
        self._many_alerts(43)
        for i, bad in enumerate([[0], [True], [21], [2, 2], "all"]):
            http.return_value.getresponse.side_effect = [
                chat_response({"rows": [1]}, "qwen2.5:7b"),
                chat_response({"rows": bad}, "qwen2.5:7b"),
            ]
            result = run_triage(self.case, self.root / str(i))
            self.assertEqual(result["mode"], "off")
            self.assertFalse(result["truncated"])
            self.assertEqual(len(result["findings"]), 43)

    def test_frame_filter_runs_before_pagination(self):
        path = self.case / "alerts.json"
        rows = {a["alert_id"]: a for a in json.loads(path.read_text())}
        first, last = rows["A-01"], rows["A-03"]
        path.write_text(json.dumps([{**first, "alert_id": f"F{i}"} for i in range(30)] + [last]))

        def pick(messages):
            rows = json.loads(messages[-1]["content"].removeprefix("query_alerts: "))
            self.assertEqual([a["alert_id"] for a in rows], ["A-03"])
            return {"findings": [{"alert_id": "A-03", "zeek_uid": "CdemoTls", "frame_number": 8}]}

        result = run_triage(self.case, self.root / "last", model=pick, query="paket 8")
        self.assertTrue(result["findings"][0]["verified"])
        self.assertFalse(result["truncated"])
        self.assertEqual(self.tools.query_alerts(frame_number=9999), [])
        with self.assertRaises(ValueError):
            self.tools.query_alerts(frame_number=True)

    def test_bad_input_does_not_leave_partial_files(self):
        (self.case / "alerts.json").write_text("not json")
        target = self.root / "bad"
        with self.assertRaises(ValueError):
            run_triage(self.case, target, ai_mode="off")
        self.assertFalse(target.exists())

    def test_reject_hardlink_and_never_read_payload(self):
        forbidden = self.case / "http_objects/demo.bin.quarantine"
        forbidden.write_bytes(bytes([255]))
        self.assertTrue(verify_candidate(self.tools, self.citation)["verified"])
        (self.root / "external").hardlink_to(self.case / "alerts.json")
        with self.assertRaises(ValueError):
            CaseTools(self.case).query_alerts()

    def test_extra_page_and_time_offset(self):
        p = self.case / "alerts.json"
        row = json.loads(p.read_text())[2]
        row["start_utc"] = "2026-12-01T10:14:05+07:00"
        p.write_text(json.dumps([{**row, "alert_id": f"A-{n:03}"} for n in range(101)]))
        result = run_triage(self.case, self.root / "page", ai_mode="off", query="alert A-100")
        self.assertEqual(result["tool_calls"], 2)
        self.assertEqual(result["findings"][0]["start_utc"], "2026-12-01T03:14:05Z")
        self.assertFalse(result["truncated"])
        replies = iter(
            [
                {"tool": "query_alerts", "args": {"offset": 100}},
                {"findings": [{**self.citation, "alert_id": "A-100"}]},
            ]
        )
        local = run_triage(self.case, self.root / "local", model=lambda _: next(replies))
        self.assertTrue(local["findings"][0]["verified"])
        self.assertTrue(local["truncated"])

    def test_known_valid_hash_from_other_connection_is_rejected(self):
        other = {"alert_id": "A-03", "zeek_uid": "CdemoTls", "frame_number": 8}
        self.assertTrue(verify_candidate(self.tools, other)["verified"])
        for field in ("sha256", "domain"):
            self.assertFalse(verify_candidate(self.tools, {**other, field: self.citation[field]})["verified"])

    @patch("nfp.agent.model.HTTPConnection")
    def test_timeout_falls_back_to_small_model_and_env_overrides(self, http):
        import os
        from nfp.agent.model import _safe_row

        reply = {"findings": [self.citation]}
        http.return_value.getresponse.side_effect = [TimeoutError("slow 7b"), chat_response(reply)]
        with patch.dict(os.environ, {"NFP_OLLAMA_TIMEOUT": "15", "NFP_OLLAMA_MODEL": "qwen2.5:7b"}):
            result = run_triage(self.case, self.root / "timeout_fb", query="frame 5")
        self.assertEqual(result["mode"], "local")
        self.assertTrue(result["findings"][0]["verified"])
        http.assert_called_with("127.0.0.1", 11434, timeout=15)
        calls = [json.loads(c.args[2]) for c in http.return_value.request.call_args_list]
        self.assertEqual([c["model"] for c in calls], ["qwen2.5:7b", "qwen2.5:1.5b"])
        # Scalar zeek_uid di _safe_row (mis. dari http_objects) harus dipertahankan
        self.assertEqual(_safe_row({"zeek_uid": "CdemoHttp", "filename": "evil.exe"}), {"zeek_uid": "CdemoHttp"})

    def test_null_duration_and_query_hardening(self):
        # conn.log dengan duration=None tidak boleh memicu TypeError
        p = self.case / "zeek/conn.log"
        rows = [json.loads(line) for line in p.read_text().splitlines()]
        rows[1]["duration"] = None
        p.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
        self.assertTrue(CaseTools(self.case).lookup_packets(zeek_uid="CdemoDns")["frame_number"])

        # Kueri dengan IP:port, tanggal ISO, ekstensi file, kata kunci baru, dan tanpa spam ditolak
        for idx, (q, expected) in enumerate(
            [
                ("koneksi ke 198.51.100.20:443", ["A-03"]),
                ("paket 5 pada 2026-12-01", ["A-01"]),
                ("unduhan malware dropper.exe", ["A-01"]),
                ("ringkasan semua serangan", ["A-01", "A-02", "A-03"]),
            ]
        ):
            res = run_triage(self.case, self.root / f"qh_{idx}", query=q, ai_mode="off")
            self.assertEqual([f["alert_id"] for f in res["findings"] if f["verified"]], expected, q)

        # Kueri domain di mode off tidak boleh mengeluarkan spam TIDAK TERVERIFIKASI dari alert lain
        dom_res = run_triage(self.case, self.root / "dom_clean", query="unduh.example", ai_mode="off")
        self.assertEqual(len(dom_res["findings"]), 1)
        self.assertTrue(dom_res["findings"][0]["verified"])

    def test_detailed_rejection_diagnostics_and_schema_compliance(self):
        import jsonschema

        out = self.root / "diag_schema"
        result = run_triage(self.case, out, ai_mode="off")
        schema = json.loads(
            (Path(__file__).resolve().parents[2] / "schemas" / "agent_findings.schema.json").read_text(encoding="utf-8")
        )
        jsonschema.validate(result, schema)

        rej = next(f for f in result["findings"] if not f["verified"])
        self.assertEqual(rej["alert_id"], "A-04")
        self.assertEqual(rej["zeek_uid"], "CdemoHttp")
        self.assertEqual(rej["frame_number"], 7)
        self.assertIn("A-04", rej["reason"])
        self.assertIn("CdemoHttp", rej["reason"])
        self.assertIn("frame 7", rej["reason"])
        self.assertIn("UDP 10.0.0.9:52000 -> 192.0.2.53:53", rej["reason"])
        self.assertIn("packet_not_in_conn", rej["mismatch"]["checks_failed"])
        self.assertIn("zeek_conn", rej["mismatch"]["expected"])
        self.assertIn("packet_flow", rej["mismatch"]["observed"])

        # Uji jalur penolakan spesifik lainnya & jaminan tidak membocorkan teks bebas LLM
        bad_uid = verify_candidate(self.tools, {**self.citation, "zeek_uid": "Cfake"})
        self.assertEqual(bad_uid["mismatch"]["checks_failed"], ["uid_not_in_alert"])
        self.assertIn("CdemoHttp", bad_uid["reason"])

        bad_frame = verify_candidate(self.tools, {**self.citation, "frame_number": 999})
        self.assertEqual(bad_frame["mismatch"]["checks_failed"], ["frame_not_in_alert"])
        self.assertIn("999", bad_frame["reason"])

        bad_domain = verify_candidate(self.tools, {**self.citation, "domain": "palsu.example"})
        self.assertEqual(bad_domain["mismatch"]["checks_failed"], ["domain_mismatch"])
        self.assertIn("unduh.example", bad_domain["reason"])

        bad_fmt = verify_candidate(self.tools, {**self.citation, "claim": "TEKS_INJEKSI_LLM_BEBAS"})
        self.assertEqual(bad_fmt["mismatch"]["checks_failed"], ["format_invalid"])
        self.assertNotIn("TEKS_INJEKSI_LLM_BEBAS", json.dumps(bad_fmt))
