#!/usr/bin/env python3
"""Compatibility test: jalankan binary soar-indexer-rs dan uji lewat helper fleet-monitor.py."""

import base64
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN_CANDIDATES = [
    ROOT / "soar-indexer-rs" / "target" / "release" / "soar-indexer-rs",
    ROOT / "soar-indexer-rs" / "target" / "debug" / "soar-indexer-rs",
]


def _find_binary():
    for p in BIN_CANDIDATES:
        if p.is_file() and os.access(p, os.X_OK):
            return p
    return None


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _load_fleet_monitor():
    spec = importlib.util.spec_from_file_location(
        "fleet_monitor_compat",
        ROOT / "scripts" / "fleet-monitor.py",
    )
    mod = importlib.util.module_from_spec(spec)
    os.environ.setdefault("FLEET_COMMAND_TOKEN", "compat-cmd-token-32bytes-minimum-ok!")
    os.environ.setdefault("FLEET_AGENT_POLL_TOKENS_JSON", '{"003":"compat-agent-token-003-valid-32bytes"}')
    os.environ.setdefault("FLEET_EVENTS_DB", str(Path(tempfile.gettempdir()) / "soar-compat-unused.db"))
    spec.loader.exec_module(mod)
    return mod


class SoarIndexerCompatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_path = _find_binary()
        if not cls.bin_path:
            raise unittest.SkipTest("binary soar-indexer-rs belum di-build; lewati compat live test")

        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / "soar-indexer.db"
        cls.port = _free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.password = "compat-secret-pass"
        env = dict(os.environ)
        env["SOAR_INDEXER_PASS"] = cls.password
        env["RUST_LOG"] = "warn"
        cls.proc = subprocess.Popen(
            [
                str(cls.bin_path),
                "--bind",
                f"127.0.0.1:{cls.port}",
                "--db",
                str(cls.db_path),
                "--username",
                "admin",
                "--retention-days",
                "90",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        deadline = time.time() + 10
        while time.time() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate()
                raise RuntimeError(f"soar-indexer-rs exit dini: {out!r} {err!r}")
            try:
                with urllib.request.urlopen(f"{cls.base_url}/healthz", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            cls.proc.kill()
            raise RuntimeError("soar-indexer-rs timeout menunggu /healthz")

        cls.fm = _load_fleet_monitor()
        cls._orig_url = cls.fm.INDEXER_URL
        cls._orig_user = cls.fm.INDEXER_USER
        cls._orig_pass = cls.fm.INDEXER_PASS
        cls.fm.INDEXER_URL = cls.base_url
        cls.fm.INDEXER_USER = "admin"
        cls.fm.INDEXER_PASS = cls.password

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "fm"):
            cls.fm.INDEXER_URL = cls._orig_url
            cls.fm.INDEXER_USER = cls._orig_user
            cls.fm.INDEXER_PASS = cls._orig_pass
        if getattr(cls, "proc", None) is not None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=2)
            if cls.proc.stdout:
                cls.proc.stdout.close()
            if cls.proc.stderr:
                cls.proc.stderr.close()
        if getattr(cls, "tmpdir", None) is not None:
            cls.tmpdir.cleanup()

    def _auth_headers(self, content_type="application/json"):
        tok = base64.b64encode(f"admin:{self.password}".encode()).decode()
        return {
            "Authorization": f"Basic {tok}",
            "Content-Type": content_type,
        }

    def test_01_auth_and_bulk_ingest_then_fleet_monitor_queries(self):
        # Unauthorized search ditolak 401
        req_unauth = urllib.request.Request(
            f"{self.base_url}/wazuh-alerts-*/_search",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_unauth, timeout=3)
        self.assertEqual(ctx.exception.code, 401)

        docs = [
            (
                {"index": {"_index": "wazuh-alerts-4.x-2026.12.02", "_id": "fim-1"}},
                {
                    "@timestamp": "2026-12-02T17:15:00Z",  # 2026-12-03 01:15+08:00 (WITA)
                    "rule": {
                        "id": "100005",
                        "level": 12,
                        "description": "Double extension eicar-dropper.pdf.exe",
                        "mitre": {"id": ["T1036.007"]},
                    },
                    "agent": {"id": "003", "name": "ravi-debian"},
                    "syscheck": {
                        "path": "/home/ravi/Downloads/eicar-dropper.pdf.exe",
                        "sha256_after": "f" * 64,
                        "size_after": "1234",
                        "perm_after": "0755",
                    },
                    "data": {"path": "/home/ravi/Downloads/eicar-dropper.pdf.exe"},
                },
            ),
            (
                {"index": {"_index": "wazuh-alerts-4.x-2026.12.03", "_id": "chain-1"}},
                {
                    "@timestamp": "2026-12-03T02:00:00Z",
                    "rule": {
                        "id": "110039",
                        "level": 12,
                        "description": "Ransomware T1490 vssadmin delete shadows",
                        "groups": ["process_chain", "attack_T1490"],
                    },
                    "agent": {"id": "004", "name": "pc-kasir"},
                    "data": {
                        "win": {
                            "eventdata": {
                                "image": r"C:\Windows\System32\vssadmin.exe",
                                "commandLine": "vssadmin.exe delete shadows /all /quiet",
                            }
                        }
                    },
                },
            ),
            (
                {"index": {"_index": "wazuh-alerts-4.x-2026.12.03", "_id": "fim-2"}},
                {
                    "@timestamp": "2026-12-03T03:00:00Z",
                    "rule": {"id": "550", "level": 7, "description": "Integrity checksum changed"},
                    "agent": {"id": "003", "name": "ravi-debian"},
                    "syscheck": {"path": "/etc/hosts"},
                },
            ),
        ]
        ndjson = "\n".join(json.dumps(line) for pair in docs for line in pair) + "\n"
        req_bulk = urllib.request.Request(
            f"{self.base_url}/_bulk",
            data=ndjson.encode("utf-8"),
            headers=self._auth_headers("application/x-ndjson"),
            method="POST",
        )
        with urllib.request.urlopen(req_bulk, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            bulk_res = json.loads(resp.read().decode())
            self.assertFalse(bulk_res["errors"])
            self.assertEqual(len(bulk_res["items"]), 3)

        # Stats via helper asli fleet_monitor._indexer_stats
        stats, ok = self.fm._indexer_stats("2026-12-01T00:00:00Z", "2026-12-04T00:00:00Z")
        self.assertTrue(ok)
        self.assertEqual(stats["severity"]["CRITICAL"], 2)
        self.assertEqual(stats["severity"]["HIGH"], 1)
        self.assertEqual(stats["daily"], [{"date": "2026-12-03", "count": 3}])
        self.assertEqual(stats["top_agents"][0], {"key": "ravi-debian", "count": 2})
        self.assertEqual(len(stats["top_paths"]), 2)

        # Search + _indexer_map via helper asli fleet_monitor
        hits, search_ok, matched = self.fm._indexer_search_full(
            "2026-12-01T00:00:00Z",
            "2026-12-04T00:00:00Z",
            100,
            severity=["CRITICAL"],
            agent_id="003",
            q=["eicar-dropper"],
        )
        self.assertTrue(search_ok)
        self.assertEqual(matched, 1)
        mapped = self.fm._indexer_map(hits[0])
        self.assertEqual(mapped["agent_id"], "003")
        self.assertEqual(mapped["severity"], "CRITICAL")
        self.assertEqual(mapped["hash"], "f" * 64)
        self.assertEqual(mapped["source"], "wazuh")

        # MITRE endpoint /api/mitre/hits
        req_mitre = urllib.request.Request(
            f"{self.base_url}/api/mitre/hits",
            headers=self._auth_headers(),
            method="GET",
        )
        with urllib.request.urlopen(req_mitre, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            mitre = json.loads(resp.read().decode())
            self.assertEqual(mitre["total_events"], 2)
            tids = {t["technique_id"] for t in mitre["techniques"]}
            self.assertEqual(tids, {"T1036.007", "T1490"})

    def test_02_migrate_from_events_db_and_direct_push_event(self):
        import sqlite3

        mig_spec = importlib.util.spec_from_file_location(
            "migrate_to_soar_indexer",
            ROOT / "scripts" / "migrate-to-soar-indexer.py",
        )
        mig = importlib.util.module_from_spec(mig_spec)
        mig_spec.loader.exec_module(mig)

        events_db = Path(self.tmpdir.name) / "legacy-events.db"
        conn = sqlite3.connect(events_db)
        conn.execute(
            """CREATE TABLE events (
                id TEXT PRIMARY KEY, ts TEXT NOT NULL,
                agent TEXT, agent_id TEXT, path TEXT, hash TEXT,
                severity TEXT, status TEXT, ai TEXT, url TEXT, verdict TEXT,
                rule_id TEXT, rule_level INTEGER, rule_desc TEXT,
                source TEXT NOT NULL DEFAULT 'soar',
                size TEXT, perm TEXT, uname TEXT, uid TEXT,
                gname TEXT, gid TEXT, mtime TEXT, inode TEXT,
                md5 TEXT, sha1 TEXT
            )"""
        )
        conn.execute(
            """INSERT INTO events (id, ts, agent, agent_id, path, hash, severity, status, ai, url, verdict, rule_id, rule_level, rule_desc, source)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "mig-ev-1",
                "2026-12-03T04:10:00Z",
                "pc-migrasi",
                "008",
                "/tmp/mig-dropper.ps1",
                "e" * 64,
                "HIGH",
                "isolated",
                "",
                "",
                "MALICIOUS",
                "110008",
                8,
                "PowerShell dropper script T1059",
                "soar",
            ),
        )
        conn.commit()
        conn.close()

        ok_cnt, err_cnt = mig.migrate_from_events_db(
            str(events_db),
            self.base_url,
            "admin",
            self.password,
            batch_size=10,
        )
        self.assertEqual(ok_cnt, 1)
        self.assertEqual(err_cnt, 0)

        # Push 1 event lagi via helper live _indexer_push_event
        pushed = self.fm._indexer_push_event(
            {
                "id": "push-ev-2",
                "ts": "2026-12-03T04:12:00Z",
                "agent": "pc-push",
                "agent_id": "009",
                "path": "/tmp/push-sample.exe",
                "hash": "d" * 64,
                "severity": "CRITICAL",
                "status": "isolated",
                "rule_id": "100004",
                "rule_level": 12,
                "rule_desc": "Canary ransomware triggered T1486",
            }
        )
        self.assertTrue(pushed)

        hits, search_ok, matched = self.fm._indexer_search_full(
            "2026-12-01T00:00:00Z",
            "2026-12-04T00:00:00Z",
            100,
            q=["mig-dropper"],
        )
        self.assertTrue(search_ok)
        self.assertEqual(matched, 1)
        self.assertEqual(self.fm._indexer_map(hits[0])["agent_id"], "008")

        req_mitre = urllib.request.Request(
            f"{self.base_url}/api/mitre/hits",
            headers=self._auth_headers(),
            method="GET",
        )
        with urllib.request.urlopen(req_mitre, timeout=5) as resp:
            mitre = json.loads(resp.read().decode())
            tids = {t["technique_id"] for t in mitre["techniques"]}
            self.assertTrue({"T1059", "T1486"}.issubset(tids))


if __name__ == "__main__":
    unittest.main()
