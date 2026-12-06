#!/usr/bin/env python3
"""soar-flow-setup.py - Idempotent vault sync, workflow importer, and deployer for soar-flow.

Replaces n8n-setup.py for the native Rust soar-flow orchestrator:
- Authenticates via POST /auth/login (or auto-registers via POST /auth/register)
  using z8_session cookie / Bearer JWT.
- Syncs non-empty SOAR secrets from environment or .env to /api/v1/vault.
- Imports or updates the 5 SOAR workflows in soar-flow-workflows/*.json by name.
- Deploys all workflows via POST /api/v1/flows/{id}/start so webhook triggers
  (/webhook/*) and cron schedules become active immediately.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORKFLOWS_DIR = REPO_ROOT / "soar-flow-workflows"
DEFAULT_ENV_FILE = REPO_ROOT / ".env"

WORKFLOWS = [
    "sla-eskalasi-hitl",
    "telegram-callback-handler",
    "proaktif-phishing",
    "deteksi-phishing",
    "deteksi-malware",
]

VAULT_ENV_KEYS = [
    "VIRUSTOTAL_API_KEY",
    "VT_API_KEY",
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "GSB_API_KEY",
    "URLSCAN_API_KEY",
    "MALWAREBAZAAR_API_KEY",
    "OTX_API_KEY",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "POLLINATIONS_API_KEY",
    "EXPERIENTIAL_API_KEY",
    "HCNSEC_API_KEY",
    "FLEET_COMMAND_TOKEN",
    "ALERT_LOG_TOKEN",
    "MISP_INDEX_TOKEN",
    "MISP_API_TOKEN",
    "SOAR_WEBHOOK_SECRET",
    "N8N_WEBHOOK_SECRET",
]

PLACEHOLDER_PREFIXES = (
    "replace-with-",
    "your-",
    "change-me",
    "123456:abc-your",
    "xpl_your-",
    "re_your-",
)


def is_placeholder(value: str) -> bool:
    v = value.strip().lower()
    if not v:
        return True
    return any(v.startswith(p) for p in PLACEHOLDER_PREFIXES)


def load_env_file(
    env_file: Path | None,
    process_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Load optional .env file, letting non-empty process env take precedence."""
    merged: dict[str, str] = {}
    if env_file and env_file.is_file():
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if key:
                merged[key] = val

    proc = os.environ if process_env is None else process_env
    for key, val in proc.items():
        if val != "":
            merged[key] = val
    return merged


def extract_session_cookie(headers: Any, cookie_name: str = "z8_session") -> str | None:
    """Extract the session JWT from HTTP response Set-Cookie headers."""
    candidates: list[str] = []
    if hasattr(headers, "get_all"):
        candidates.extend(headers.get_all("Set-Cookie") or [])
    elif isinstance(headers, dict):
        for k, v in headers.items():
            if k.lower() == "set-cookie":
                if isinstance(v, list):
                    candidates.extend(str(item) for item in v)
                else:
                    candidates.append(str(v))
    elif isinstance(headers, (list, tuple)):
        for k, v in headers:
            if str(k).lower() == "set-cookie":
                candidates.append(str(v))

    prefix = f"{cookie_name}="
    for raw in candidates:
        first_part = raw.split(";", 1)[0].strip()
        if first_part.startswith(prefix):
            token = first_part[len(prefix) :].strip()
            if token:
                return token
    return None


def load_workflow_docs(workflows_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    docs: list[tuple[str, dict[str, Any]]] = []
    for slug in WORKFLOWS:
        path = workflows_dir / f"{slug}.json"
        if not path.is_file():
            raise FileNotFoundError(f"Missing workflow file: {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        flow = raw.get("flow")
        if not isinstance(flow, dict) or not isinstance(flow.get("name"), str) or not flow["name"].strip():
            raise ValueError(f"Invalid workflow JSON format in {path}: missing flow.name")
        if not isinstance(flow.get("canvas_nodes"), list) or not isinstance(flow.get("canvas_edges"), list):
            raise ValueError(f"Invalid workflow JSON format in {path}: missing canvas_nodes/canvas_edges")
        docs.append((slug, raw))
    return docs


class SoarFlowClient:
    """Minimal stdlib HTTP client for soar-flow REST API v1."""

    def __init__(self, base_url: str, timeout: int = 15) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token: str | None = None

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any], http.client.HTTPMessage]:
        url = f"{self.base_url}{path}"
        data = None
        headers: dict[str, str] = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
            headers["Cookie"] = f"z8_session={self.token}"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw_body = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw_body) if raw_body.strip() else {}
                return resp.status, parsed, resp.headers
        except urllib.error.HTTPError as err:
            raw_body = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_body) if raw_body.strip() else {}
            except json.JSONDecodeError:
                parsed = {"error": raw_body}
            return err.code, parsed, err.headers

    def authenticate(self, email: str, username: str, password: str) -> str:
        if len(password) < 8:
            raise RuntimeError("Admin password must be at least 8 characters")

        status, body, headers = self._request(
            "POST",
            "/auth/login",
            {"email": email, "password": password},
        )
        if status == 401 or status == 404:
            status, body, headers = self._request(
                "POST",
                "/auth/register",
                {"email": email, "username": username, "password": password},
            )
        if status not in (200, 201):
            raise RuntimeError(f"Authentication failed ({status}): {body}")

        token = extract_session_cookie(headers)
        if not token:
            raise RuntimeError("Authentication succeeded but z8_session cookie was missing")
        self.token = token
        return token

    def store_secret(self, key: str, value: str) -> dict[str, Any]:
        status, body, _ = self._request("POST", "/api/v1/vault", {"key": key, "value": value})
        if status not in (200, 201):
            raise RuntimeError(f"Failed to store vault key '{key}' ({status}): {body}")
        return body

    def list_flows(self) -> list[dict[str, Any]]:
        status, body, _ = self._request("GET", "/api/v1/flows")
        if status != 200:
            raise RuntimeError(f"Failed to list flows ({status}): {body}")
        flows = body.get("flows", [])
        if not isinstance(flows, list):
            raise RuntimeError(f"Unexpected /api/v1/flows response shape: {body}")
        return flows

    def import_flow(self, doc: dict[str, Any]) -> dict[str, Any]:
        status, body, _ = self._request("POST", "/api/v1/flows/import", doc)
        if status not in (200, 201):
            raise RuntimeError(f"Failed to import flow ({status}): {body}")
        return body

    def update_flow(self, flow_id: str, doc: dict[str, Any]) -> dict[str, Any]:
        flow = doc["flow"]
        payload = {
            "name": flow["name"],
            "description": flow.get("description", ""),
            "canvas_nodes": flow.get("canvas_nodes", []),
            "canvas_edges": flow.get("canvas_edges", []),
            "viewport": flow.get("viewport", {"x": 0, "y": 0, "zoom": 1}),
        }
        status, body, _ = self._request("PUT", f"/api/v1/flows/{flow_id}", payload)
        if status not in (200, 201):
            raise RuntimeError(f"Failed to update flow '{flow_id}' ({status}): {body}")
        return body

    def start_flow(self, flow_id: str) -> dict[str, Any]:
        status, body, _ = self._request("POST", f"/api/v1/flows/{flow_id}/start", {})
        if status not in (200, 201):
            raise RuntimeError(f"Failed to start flow '{flow_id}' ({status}): {body}")
        return body


def collect_vault_entries(env: dict[str, str]) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for key in VAULT_ENV_KEYS:
        val = env.get(key, "").strip()
        if val and not is_placeholder(val):
            entries.append((key, val))
    return entries


def sync_vault(client: Any, env: dict[str, str]) -> list[str]:
    stored: list[str] = []
    for key, val in collect_vault_entries(env):
        client.store_secret(key, val)
        stored.append(key)
    return stored


def sync_workflows(
    client: Any,
    docs: list[tuple[str, dict[str, Any]]],
    deploy: bool = False,
) -> list[dict[str, Any]]:
    existing_by_name = {
        f["name"]: f["id"]
        for f in client.list_flows()
        if isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("id"), str)
    }

    results: list[dict[str, Any]] = []
    for slug, doc in docs:
        name = doc["flow"]["name"]
        if name in existing_by_name:
            flow_id = existing_by_name[name]
            client.update_flow(flow_id, doc)
            action = "updated"
        else:
            created = client.import_flow(doc)
            flow_id = str(created["id"])
            existing_by_name[name] = flow_id
            action = "imported"

        deploy_status = None
        routes: list[Any] = []
        if deploy:
            start_resp = client.start_flow(flow_id)
            deploy_status = start_resp.get("status")
            routes = start_resp.get("routes", [])
            if deploy_status != "deployed":
                raise RuntimeError(
                    f"Expected flow '{name}' ({flow_id}) status='deployed', got {start_resp}"
                )

        results.append(
            {
                "slug": slug,
                "name": name,
                "id": flow_id,
                "action": action,
                "status": deploy_status,
                "routes": routes,
            }
        )
    return results


def deploy_existing(
    client: Any,
    docs: list[tuple[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    existing_by_name = {
        f["name"]: f["id"]
        for f in client.list_flows()
        if isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("id"), str)
    }
    results: list[dict[str, Any]] = []
    for slug, doc in docs:
        name = doc["flow"]["name"]
        flow_id = existing_by_name.get(name)
        if not flow_id:
            raise RuntimeError(f"Cannot deploy '{name}': not found in soar-flow (import first)")
        start_resp = client.start_flow(flow_id)
        deploy_status = start_resp.get("status")
        if deploy_status != "deployed":
            raise RuntimeError(
                f"Expected flow '{name}' ({flow_id}) status='deployed', got {start_resp}"
            )
        results.append(
            {
                "slug": slug,
                "name": name,
                "id": flow_id,
                "action": "deployed",
                "status": deploy_status,
                "routes": start_resp.get("routes", []),
            }
        )
    return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotent vault + workflow setup for soar-flow"
    )
    parser.add_argument(
        "--url",
        default=None,
        help="soar-flow base URL (default: SOAR_FLOW_URL, SOAR_FLOW_BASE_URL, or http://127.0.0.1:7700)",
    )
    parser.add_argument(
        "--env-file",
        default=str(DEFAULT_ENV_FILE),
        help="Optional path to .env file (default: <repo>/.env)",
    )
    parser.add_argument(
        "--workflows-dir",
        default=str(DEFAULT_WORKFLOWS_DIR),
        help="Directory containing SOAR workflow JSON exports",
    )
    parser.add_argument("--email", default=None, help="soar-flow login email")
    parser.add_argument("--username", default=None, help="soar-flow register username")
    parser.add_argument("--password", default=None, help="soar-flow login password")
    parser.add_argument(
        "--push-vault",
        action="store_true",
        help="Sync non-empty secrets from env/.env to /api/v1/vault",
    )
    parser.add_argument(
        "--import-workflows",
        action="store_true",
        help="Import or update all 5 SOAR workflows by name",
    )
    parser.add_argument(
        "--deploy",
        action="store_true",
        help="Deploy all 5 SOAR workflows via POST /api/v1/flows/{id}/start",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run --push-vault, --import-workflows, and --deploy",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate workflow JSONs locally and print planned actions without HTTP requests",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    env_path = Path(args.env_file) if args.env_file else None
    env = load_env_file(env_path)
    workflows_dir = Path(args.workflows_dir)
    docs = load_workflow_docs(workflows_dir)

    base_url = (
        args.url
        or env.get("SOAR_FLOW_URL")
        or env.get("SOAR_FLOW_BASE_URL")
        or "http://127.0.0.1:7700"
    ).rstrip("/")
    do_vault = args.all or args.push_vault
    do_import = args.all or args.import_workflows
    do_deploy = args.all or args.deploy
    if not (do_vault or do_import or do_deploy):
        do_import = True
        do_deploy = True

    if args.dry_run:
        vault_keys = [k for k, _ in collect_vault_entries(env)]
        plan = {
            "dry_run": True,
            "url": base_url,
            "vault_keys": vault_keys if do_vault else [],
            "workflows": [
                {
                    "slug": slug,
                    "name": doc["flow"]["name"],
                    "nodes": len(doc["flow"]["canvas_nodes"]),
                    "edges": len(doc["flow"]["canvas_edges"]),
                    "import": do_import,
                    "deploy": do_deploy,
                }
                for slug, doc in docs
            ],
        }
        print(json.dumps(plan, indent=2))
        return 0

    email = args.email or env.get("SOAR_FLOW_ADMIN_EMAIL") or "admin@soar.local"
    username = args.username or env.get("SOAR_FLOW_ADMIN_USER") or "soaradmin"
    password = (
        args.password
        or env.get("SOAR_FLOW_ADMIN_PASSWORD")
        or env.get("DASHBOARD_LOGIN_TOKEN")
        or ""
    ).strip()
    if not password:
        raise SystemExit(
            "ERROR: admin password wajib diisi via --password atau env SOAR_FLOW_ADMIN_PASSWORD"
        )

    client = SoarFlowClient(base_url)
    client.authenticate(email=email, username=username, password=password)

    summary: dict[str, Any] = {"url": base_url}
    if do_vault:
        summary["vault_keys_stored"] = sync_vault(client, env)
    if do_import:
        summary["workflows"] = sync_workflows(client, docs, deploy=do_deploy)
    elif do_deploy:
        summary["workflows"] = deploy_existing(client, docs)

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
