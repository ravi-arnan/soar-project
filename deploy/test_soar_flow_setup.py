"""Unit and schema integrity tests for soar-flow-setup.py and soar-flow-workflows/*.json."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent
WORKFLOWS_DIR = REPO_ROOT / "soar-flow-workflows"

VALID_NODE_TYPES = {
    "aggregator",
    "ai-agent",
    "batch",
    "classifier",
    "conversation-memory",
    "crm",
    "cron-trigger",
    "csv",
    "database",
    "debug",
    "delay",
    "embeddings",
    "filter",
    "function",
    "http-in",
    "http-out",
    "http-request",
    "human-handoff",
    "if-else",
    "image-gen",
    "json",
    "llm",
    "loop",
    "mapper",
    "mqtt",
    "prompt-template",
    "sanitize",
    "soar-ai-triage",
    "soar-alert-extract",
    "soar-confidence-matrix",
    "soar-fleet-action",
    "soar-intel-cache",
    "soar-telegram-hitl",
    "structured-output",
    "stt",
    "summarizer",
    "switch",
    "text-splitter",
    "timer",
    "tts",
    "twilio",
    "vector-store",
    "webhook",
    "webhook-trigger",
    "whatsapp",
}

SECRET_KEY_RE = re.compile(r'"(?:apiKey|fallbackApiKey|botToken)"\s*:\s*"([^"]+)"')


def load_setup_module():
    spec = importlib.util.spec_from_file_location(
        "soar_flow_setup", DEPLOY_DIR / "soar-flow-setup.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeSoarFlowClient:
    def __init__(self) -> None:
        self.flows: list[dict] = []
        self.deployed: list[str] = []
        self.updated_ids: list[str] = []
        self.vault: dict[str, str] = {}
        self._next_id = 1

    def store_secret(self, key: str, value: str) -> dict:
        self.vault[key] = value
        return {"status": "stored", "key": key}

    def list_flows(self) -> list[dict]:
        return list(self.flows)

    def import_flow(self, doc: dict) -> dict:
        fid = f"flow-{self._next_id}"
        self._next_id += 1
        rec = {
            "id": fid,
            "name": doc["flow"]["name"],
            "description": doc["flow"].get("description", ""),
        }
        self.flows.append(rec)
        return rec

    def update_flow(self, flow_id: str, doc: dict) -> dict:
        self.updated_ids.append(flow_id)
        for rec in self.flows:
            if rec["id"] == flow_id:
                rec["name"] = doc["flow"]["name"]
        return {"id": flow_id, "name": doc["flow"]["name"], "status": "idle"}

    def start_flow(self, flow_id: str) -> dict:
        self.deployed.append(flow_id)
        return {"flow_id": flow_id, "status": "deployed", "routes": []}


class WorkflowExportsTest(unittest.TestCase):
    def test_expected_five_workflows_exist_and_are_valid_graphs(self) -> None:
        mod = load_setup_module()
        docs = mod.load_workflow_docs(WORKFLOWS_DIR)
        self.assertEqual(len(docs), 5)

        webhook_paths: set[str] = set()
        cron_exprs: list[tuple[str, str]] = []

        for slug, doc in docs:
            raw_text = (WORKFLOWS_DIR / f"{slug}.json").read_text(encoding="utf-8")
            for match in SECRET_KEY_RE.finditer(raw_text):
                self.fail(f"Hardcoded secret found in {slug}.json: {match.group(0)}")
            self.assertNotIn("\u2014", raw_text, f"Em dash found in {slug}.json")

            self.assertEqual(doc.get("export_format"), 1)
            flow = doc["flow"]
            nodes = flow["canvas_nodes"]
            edges = flow["canvas_edges"]
            self.assertGreater(len(nodes), 0)

            nodes_by_id: dict[str, dict] = {}
            for node in nodes:
                nid = node["id"]
                self.assertEqual(
                    node.get("type"),
                    "z8node",
                    f"Node {nid} in {slug} must use lowercase 'z8node' for React Flow",
                )
                self.assertNotIn(nid, nodes_by_id, f"Duplicate node id {nid} in {slug}")
                nodes_by_id[nid] = node
                data = node["data"]
                ntype = data["type"]
                self.assertIn(ntype, VALID_NODE_TYPES, f"Unknown node type {ntype} in {slug}")

                if ntype == "webhook-trigger":
                    webhook_paths.add(data["config"]["path"])
                elif ntype == "cron-trigger":
                    cron_exprs.append(
                        (data["config"]["cron"], data["config"]["timezone"])
                    )

            for edge in edges:
                src = edge["source"]
                tgt = edge["target"]
                self.assertIn(src, nodes_by_id, f"Missing source {src} in {slug}")
                self.assertIn(tgt, nodes_by_id, f"Missing target {tgt} in {slug}")
                src_ports = {p["id"] for p in nodes_by_id[src]["data"]["outputs"]}
                self.assertIn(
                    edge["sourceHandle"],
                    src_ports,
                    f"Edge handle {edge['sourceHandle']} not in {src} outputs of {slug}",
                )

        self.assertEqual(webhook_paths, {"/wazuh-alert", "/wazuh-phishing", "/tg-callback"})
        self.assertIn(("*/5 * * * *", "Asia/Makassar"), cron_exprs)
        self.assertIn(("0 * * * *", "Asia/Makassar"), cron_exprs)


class SetupCliUnitTest(unittest.TestCase):
    def test_load_env_file_process_env_takes_precedence(self) -> None:
        mod = load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                'FOO="from_file"\nBAR=\'single_quoted\'\n# comment\nBAZ=from_file\n',
                encoding="utf-8",
            )
            loaded = mod.load_env_file(
                env_path,
                process_env={"FOO": "from_process", "EMPTY": ""},
            )
            self.assertEqual(loaded["FOO"], "from_process")
            self.assertEqual(loaded["BAR"], "single_quoted")
            self.assertEqual(loaded["BAZ"], "from_file")
            self.assertNotIn("EMPTY", loaded)

    def test_extract_session_cookie_parses_z8_session(self) -> None:
        mod = load_setup_module()
        msg = Message()
        msg.add_header("Set-Cookie", "other=1; Path=/")
        msg.add_header(
            "Set-Cookie",
            "z8_session=eyJabc.def.ghi; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400",
        )
        self.assertEqual(mod.extract_session_cookie(msg), "eyJabc.def.ghi")

    def test_sync_workflows_is_idempotent_across_runs(self) -> None:
        mod = load_setup_module()
        docs = mod.load_workflow_docs(WORKFLOWS_DIR)
        client = FakeSoarFlowClient()

        first = mod.sync_workflows(client, docs, deploy=True)
        self.assertEqual(len(first), 5)
        self.assertTrue(all(r["action"] == "imported" for r in first))
        self.assertEqual(len(client.flows), 5)
        self.assertEqual(len(client.updated_ids), 0)

        second = mod.sync_workflows(client, docs, deploy=True)
        self.assertEqual(len(second), 5)
        self.assertTrue(all(r["action"] == "updated" for r in second))
        self.assertEqual(len(client.flows), 5)
        self.assertEqual(len(client.updated_ids), 5)
        self.assertEqual(len(client.deployed), 10)

    def test_main_requires_admin_password_when_not_dry_run(self) -> None:
        mod = load_setup_module()
        with patch.dict(
            os.environ,
            {
                "SOAR_FLOW_ADMIN_PASSWORD": "",
                "DASHBOARD_LOGIN_TOKEN": "",
            },
            clear=False,
        ):
            with self.assertRaises(SystemExit) as ctx:
                mod.main(["--url", "http://127.0.0.1:7700", "--env-file", "/dev/null", "--all"])
            self.assertIn("SOAR_FLOW_ADMIN_PASSWORD", str(ctx.exception))

    def test_dry_run_prefers_soar_flow_base_url_fallback(self) -> None:
        mod = load_setup_module()
        with patch.dict(
            os.environ,
            {
                "SOAR_FLOW_URL": "",
                "SOAR_FLOW_BASE_URL": "http://127.0.0.1:17700/",
            },
            clear=False,
        ), patch("builtins.print") as mock_print:
            rc = mod.main(["--env-file", "/dev/null", "--dry-run"])
        self.assertEqual(rc, 0)
        plan = json.loads(mock_print.call_args.args[0])
        self.assertEqual(plan["url"], "http://127.0.0.1:17700")


if __name__ == "__main__":
    unittest.main()
