#!/usr/bin/env python3
"""Unit test untuk scan_enrichment, persistensi scan SQLite, Threat Intel, dan AI triage."""

import importlib.util
import json
import os
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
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


if __name__ == "__main__":
    unittest.main()
