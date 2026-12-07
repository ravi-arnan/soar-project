#!/usr/bin/env python3
"""Unit test untuk scan_enrichment, persistensi scan SQLite, Threat Intel, dan AI triage."""

import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

_TEST_DIR = tempfile.TemporaryDirectory()
os.environ["FLEET_EVENTS_DB"] = os.path.join(_TEST_DIR.name, "test-scan-enrichment.db")
os.environ["FLEET_COMMAND_TOKEN"] = "test-command-token-scan-1234567890"
os.environ["SOAR_DISABLE_SCAN_ASYNC"] = "1"

from fleet import scan_enrichment  # noqa: E402

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor_scan", MODULE_PATH)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fm)


class TestScanEnrichmentPrimitives(unittest.TestCase):
    def test_01_classify_file_risk_and_double_ext(self):
        d = scan_enrichment.classify_file_risk("/home/ravi/Downloads/invoice_2026.png.exe")
        self.assertTrue(d["risky_ext"])
        self.assertTrue(d["double_ext"])
        self.assertFalse(d["quarantined"])

        s = scan_enrichment.classify_file_risk(r"C:\Users\Admin\Downloads\setup.ps1")
        self.assertTrue(s["risky_ext"])
        self.assertFalse(s["double_ext"])

        b = scan_enrichment.classify_file_risk("/home/ravi/Downloads/Form Logbook KP.doc")
        self.assertFalse(b["risky_ext"])
        self.assertFalse(b["double_ext"])

        q = scan_enrichment.classify_file_risk("/home/ravi/.soar-quarantine/bad.exe.123.quarantined")
        self.assertTrue(q["quarantined"])

    def test_02_priority_sort_order(self):
        rows = [
            {"path": "/tmp/a.txt", "new": False, "threat_level": "normal"},
            {"path": "/tmp/b.txt", "new": True, "threat_level": "normal"},
            {"path": "/tmp/c.ps1", "new": False, "risky_ext": True, "threat_level": "suspicious"},
            {"path": "/tmp/d.exe", "new": True, "malicious": True, "threat_level": "malicious"},
        ]
        rows.sort(key=scan_enrichment.file_sort_key)
        self.assertEqual([r["path"] for r in rows], ["/tmp/d.exe", "/tmp/c.ps1", "/tmp/b.txt", "/tmp/a.txt"])

    def test_03_parse_ai_triage_json_with_fences(self):
        raw = '```json\n{"verdict":"THREAT","risk_level":"HIGH","summary":"Ditemukan payload.","highlights":["a.exe"],"recommendations":["Karantina"]}\n```'
        parsed = scan_enrichment.parse_ai_triage_json(raw)
        self.assertEqual(parsed["verdict"], "THREAT")
        self.assertEqual(parsed["risk_level"], "HIGH")
        self.assertEqual(parsed["recommendations"], ["Karantina"])


class TestScanPersistenceAndAi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fm._event_store_init()

    def test_01_persist_enrichment_and_ai_triage(self):
        h_bad = "a" * 64
        h_doc = "b" * 64
        scan_obj = {
            "agent_id": "009",
            "agent_name": "nixbox",
            "path": "/home/ravi/Downloads",
            "trigger": "on-demand",
            "started": "2026-12-01T17:00:00+08:00",
            "finished": "2026-12-01T17:00:05+08:00",
            "elapsed_ms": 500,
            "scanned": 2,
            "new_hashes": 2,
            "known_hashes": 0,
            "malicious_hashes": 0,
            "risky_files": 1,
            "total_bytes": 1024,
            "truncated": False,
            "analysis_status": "idle",
            "ai_triage": None,
            "files": [
                {"path": "/home/ravi/Downloads/doc.txt", "size": 100, "sha256": h_doc, "new": True},
                {"path": "/home/ravi/Downloads/photo.png.exe", "size": 924, "sha256": h_bad, "new": True},
            ],
        }
        with fm._fleet_locks.SCAN_LOCK:
            fm.SCAN_RESULTS["009"] = scan_obj
        fm._scan_store_save(scan_obj, seen_hashes=[h_doc, h_bad], now_ts=1760000000.0)

        ai_payload = {
            "verdict": "THREAT",
            "risk_level": "HIGH",
            "summary": "Terdeteksi file double extension berisiko tinggi pada folder Downloads.",
            "highlights": ["photo.png.exe cocok dengan IOC MISP"],
            "recommendations": ["Karantina /home/ravi/Downloads/photo.png.exe segera"],
        }
        with (
            mock.patch.object(fm, "check_http", return_value=True),
            mock.patch.object(
                fm._fleet_scan,
                "lookup_misp_hash",
                side_effect=lambda h, url: {"hit": True, "event_info": "Trojan.Yogi"} if h == h_bad else {"hit": False},
            ),
            mock.patch.object(
                fm,
                "_test_ai_inference",
                return_value={
                    "success": True,
                    "provider": "google",
                    "model": "gemini-2.5-flash",
                    "latency_ms": 420,
                    "response": json.dumps(ai_payload),
                },
            ),
        ):
            res = fm._run_scan_enrichment_and_ai("009", run_active_intel=True, run_ai=True)

        self.assertIsNotNone(res)
        self.assertEqual(res["analysis_status"], "done")
        self.assertEqual(res["malicious_hashes"], 1)
        self.assertEqual(res["misp_hits"], 1)
        self.assertEqual(res["ai_triage"]["verdict"], "THREAT")
        self.assertEqual(res["files"][0]["path"], "/home/ravi/Downloads/photo.png.exe")
        self.assertTrue(res["files"][0]["misp_hit"])

        # Simulasi restart: bersihkan RAM lalu muat ulang dari SQLite
        with fm._fleet_locks.SCAN_LOCK:
            fm.SCAN_RESULTS.clear()
            fm.KNOWN_HASHES.clear()
        with closing(fm._db()) as conn:
            fm._scan_store_load(conn)

        self.assertIn("009", fm.SCAN_RESULTS)
        self.assertEqual(fm.SCAN_RESULTS["009"]["ai_triage"]["verdict"], "THREAT")
        self.assertIn(h_bad, fm.KNOWN_HASHES)

    def test_02_collect_background_tasks(self):
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        now_epoch = now_dt.timestamp()
        with closing(fm._db()) as conn:
            conn.execute(
                """INSERT INTO commands (id, agent_id, action, target, status, requested_by, created_at, created_epoch, delivered_at, completed_at, output)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "cmd-run-1",
                    "009",
                    "scan",
                    "/home/ravi/Downloads",
                    "delivered",
                    "test",
                    now_iso,
                    now_epoch,
                    now_iso,
                    "",
                    "",
                ),
            )
            conn.execute(
                """INSERT INTO commands (id, agent_id, action, target, status, requested_by, created_at, created_epoch, delivered_at, completed_at, output)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "cmd-done-1",
                    "009",
                    "quarantine",
                    "/tmp/evil.sh",
                    "succeeded",
                    "test",
                    now_iso,
                    now_epoch,
                    now_iso,
                    now_iso,
                    "File dikarantina",
                ),
            )
            conn.commit()

        with fm._fleet_locks.SCAN_LOCK:
            fm.SCAN_RESULTS["009"] = {
                "agent_id": "009",
                "agent_name": "desktop-test",
                "path": "/home/ravi/Downloads",
                "scanned": 120,
                "finished": datetime.now(timezone.utc).isoformat(),
                "analysis_status": "running",
                "files": [],
            }

        res = fm._collect_background_tasks([{"id": "009", "name": "desktop-test"}])
        self.assertEqual(res["running_count"], 2)
        by_id = {it["id"]: it for it in res["items"]}
        self.assertIn("cmd-run-1", by_id)
        self.assertTrue(by_id["cmd-run-1"]["active"])
        self.assertIn("ai-scan-009", by_id)
        self.assertTrue(by_id["ai-scan-009"]["active"])
        self.assertIn("cmd-done-1", by_id)
        self.assertFalse(by_id["cmd-done-1"]["active"])
        self.assertEqual(by_id["cmd-done-1"]["status"], "succeeded")

    def test_03_stale_scan_worker_and_expired_vt_and_missing_ai_fields(self):
        h_exp = "c" * 64
        with fm._fleet_locks.VT_CACHE_LOCK:
            fm.VT_CACHE[h_exp] = {
                "stats": {"malicious": 0, "undetected": 50},
                "known": True,
                "malicious": 0,
                "stored_at": time.time() - 999999,
                "ttl": 60,
            }
        scan_gen2 = {
            "agent_id": "012",
            "agent_name": "node-12",
            "path": "/tmp",
            "trigger": "on-demand",
            "started": "2026-12-02T10:00:00+08:00",
            "finished": "2026-12-02T10:00:05+08:00",
            "elapsed_ms": 100,
            "scanned": 1,
            "new_hashes": 1,
            "known_hashes": 0,
            "malicious_hashes": 0,
            "risky_files": 1,
            "total_bytes": 100,
            "truncated": False,
            "analysis_status": "idle",
            "ai_triage": None,
            "scan_gen": 2,
            "files": [{"path": "/tmp/drop.exe", "size": 100, "sha256": h_exp, "new": True}],
        }
        with fm._fleet_locks.SCAN_LOCK:
            fm.SCAN_RESULTS["012"] = scan_gen2
            fm._SCAN_GENERATIONS["012"] = 2
        fm._scan_store_save(scan_gen2)

        # Stale worker with expected_gen=1 must not overwrite gen=2
        stale = fm._run_scan_enrichment_and_ai("012", run_active_intel=False, run_ai=False, expected_gen=1)
        self.assertIsNone(stale)

        # Current worker evicts expired VT entry, queries VT, and falls back to rule-based verdict when AI omits fields
        with (
            mock.patch.object(fm, "check_http", return_value=False),
            mock.patch.object(
                fm._fleet_scan,
                "lookup_virustotal_hash",
                return_value={"ok": True, "found": True, "malicious": 12, "total": 70, "status": "malicious"},
            ),
            mock.patch.object(
                fm,
                "_test_ai_inference",
                return_value={
                    "success": True,
                    "provider": "google",
                    "model": "gemini-2.5-flash",
                    "latency_ms": 120,
                    "response": json.dumps({"summary": "Perlu perhatian"}),
                },
            ),
            mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "vt-test-key"}),
        ):
            res = fm._run_scan_enrichment_and_ai("012", run_active_intel=True, run_ai=True, expected_gen=2)

        self.assertIsNotNone(res)
        self.assertEqual(res["malicious_hashes"], 1)
        self.assertEqual(res["ai_triage"]["verdict"], "THREAT")
        self.assertEqual(res["ai_triage"]["risk_level"], "HIGH")

        # Unhandled exception sets terminal error status
        with mock.patch.object(fm, "_get_system_setting", side_effect=RuntimeError("db error")):
            err_res = fm._run_scan_enrichment_and_ai("012", run_active_intel=False, run_ai=True, expected_gen=2)
        self.assertEqual(err_res["analysis_status"], "error")

    def test_04_analyze_scope_and_db_fallback_for_many_agents(self):
        write_only = fm._api_key_create("writer-only", ["write:actions"])
        read_write = fm._api_key_create("reader-writer", ["write:actions", "read:fleet"])
        scan_055 = {
            "agent_id": "055",
            "agent_name": "node-55",
            "path": "/tmp",
            "trigger": "on-demand",
            "started": "2026-12-02T11:00:00+08:00",
            "finished": "2026-12-02T11:00:01+08:00",
            "elapsed_ms": 50,
            "scanned": 1,
            "new_hashes": 0,
            "known_hashes": 1,
            "malicious_hashes": 0,
            "risky_files": 0,
            "total_bytes": 10,
            "truncated": False,
            "analysis_status": "done",
            "ai_triage": None,
            "scan_gen": 1,
            "files": [{"path": "/tmp/secret.txt", "size": 10, "sha256": "d" * 64, "new": False}],
        }
        fm._scan_store_save(scan_055)
        with fm._fleet_locks.SCAN_LOCK:
            fm.SCAN_RESULTS.pop("055", None)

        server = ThreadingHTTPServer(("127.0.0.1", 0), fm.Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            def call_api(method, path, token, payload=None):
                headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
                data = None
                if payload is not None:
                    headers["Content-Type"] = "application/json"
                    data = json.dumps(payload).encode("utf-8")
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))

            st_get, body_get = call_api("GET", "/api/scan-results?agent_id=055", read_write["token"])
            self.assertEqual(st_get, 200)
            self.assertEqual(body_get["scan"]["agent_id"], "055")

            with mock.patch.object(fm, "_run_scan_enrichment_and_ai", return_value=scan_055):
                st_wo, body_wo = call_api("POST", "/api/scan-results/analyze", write_only["token"], {"agent_id": "055"})
                self.assertEqual(st_wo, 200)
                self.assertNotIn("scan", body_wo)
                self.assertEqual(body_wo["agent_id"], "055")

                st_rw, body_rw = call_api("POST", "/api/scan-results/analyze", read_write["token"], {"agent_id": "055"})
                self.assertEqual(st_rw, 200)
                self.assertIn("scan", body_rw)
        finally:
            server.shutdown()
            server.server_close()

    def test_07_lookup_misp_hash_accepts_found_key_and_sends_bearer_token(self):
        captured = []

        class _FakeResp:
            def __init__(self, payload):
                self._payload = payload

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return json.dumps(self._payload).encode("utf-8")

        def fake_urlopen(req, timeout=0.8):
            captured.append((req.full_url, {k.lower(): v for k, v in req.header_items()}))
            return _FakeResp({"found": True, "matches": [{"event_info": "LummaStealer"}]})

        with (
            mock.patch.dict(os.environ, {"MISP_API_TOKEN": "misp-tok-123"}, clear=False),
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            hit = fm._fleet_scan.lookup_misp_hash("a" * 64, "http://127.0.0.1:8090/lookup")
        self.assertEqual(hit, {"hit": True, "event_info": "LummaStealer"})
        self.assertEqual(captured[0][1].get("authorization"), "Bearer misp-tok-123")

        with mock.patch("urllib.request.urlopen", return_value=_FakeResp({"found": False, "matches": []})):
            miss = fm._fleet_scan.lookup_misp_hash("b" * 64, "http://127.0.0.1:8090/lookup")
        self.assertEqual(miss, {"hit": False})


if __name__ == "__main__":
    unittest.main()
