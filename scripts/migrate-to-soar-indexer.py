#!/usr/bin/env python3
"""Migrasi riwayat alert dari SQLite (events.db) atau OpenSearch ke soar-indexer-rs.

Penggunaan:
  # Migrasi dari SQLite SOAR:
  WAZUH_INDEXER_PASS=secret python3 scripts/migrate-to-soar-indexer.py \
      --from-events-db state/events.db --to http://127.0.0.1:9200

  # Migrasi dari Wazuh OpenSearch sebelum mematikan container Wazuh:
  WAZUH_INDEXER_PASS=secret python3 scripts/migrate-to-soar-indexer.py \
      --from-opensearch https://127.0.0.1:9200 --to http://127.0.0.1:9201
"""

import argparse
import base64
import importlib.util
import json
import os
import sqlite3
import ssl
import sys
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_fleet_helpers():
    spec = importlib.util.spec_from_file_location(
        "fleet_monitor_migrate",
        ROOT / "scripts" / "fleet-monitor.py",
    )
    mod = importlib.util.module_from_spec(spec)
    os.environ.setdefault("FLEET_COMMAND_TOKEN", "migrate-placeholder-token-32bytes-ok")
    os.environ.setdefault("FLEET_AGENT_POLL_TOKENS_JSON", '{"000":"migrate-placeholder-agent-token-32"}')
    spec.loader.exec_module(mod)
    return mod


def _build_ssl_context(ca_file=None, insecure=False):
    if insecure:
        return ssl._create_unverified_context()
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _basic_header(user, password):
    if not password:
        return {}
    tok = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


def bulk_push(target_url, user, password, items, dry_run=False, ssl_ctx=None):
    """Kirim batch [(index_name, doc_id, doc_dict)] ke endpoint POST /_bulk."""
    if not items or dry_run:
        return len(items), 0
    lines = []
    for idx_name, doc_id, doc in items:
        lines.append(json.dumps({"index": {"_index": idx_name, "_id": str(doc_id)}}))
        lines.append(json.dumps(doc))
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    headers = {"Content-Type": "application/x-ndjson", **_basic_header(user, password)}
    ctx = ssl_ctx or _build_ssl_context()
    req = urllib.request.Request(
        f"{target_url.rstrip('/')}/_bulk",
        data=payload,
        method="POST",
        headers=headers,
    )
    with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
        res = json.load(resp)
    ok_cnt = 0
    err_cnt = 0
    for item in res.get("items", []):
        st = (item.get("index") or {}).get("status", 500)
        if 200 <= st < 300:
            ok_cnt += 1
        else:
            err_cnt += 1
    return ok_cnt, err_cnt


def migrate_from_events_db(
    db_path,
    target_url,
    user,
    password,
    batch_size=500,
    dry_run=False,
    ssl_ctx=None,
):
    batch_size = max(1, min(int(batch_size or 500), 5000))
    fm = _load_fleet_helpers()
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"events.db tidak ditemukan: {db_path}")

    migrated = 0
    errors = 0
    batch = []
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute("SELECT * FROM events ORDER BY ts ASC")
        for row in cur:
            ev = dict(row)
            doc = fm._event_to_indexer_doc(ev)
            day = str(doc["@timestamp"])[:10].replace("-", ".") or datetime.now(timezone.utc).strftime("%Y.%m.%d")
            idx_name = f"wazuh-alerts-4.x-{day}"
            batch.append((idx_name, ev["id"], doc))
            if len(batch) >= batch_size:
                ok_n, err_n = bulk_push(target_url, user, password, batch, dry_run=dry_run, ssl_ctx=ssl_ctx)
                migrated += ok_n
                errors += err_n
                batch.clear()
    if batch:
        ok_n, err_n = bulk_push(target_url, user, password, batch, dry_run=dry_run, ssl_ctx=ssl_ctx)
        migrated += ok_n
        errors += err_n
    return migrated, errors


def migrate_from_opensearch(
    src_url,
    src_user,
    src_pass,
    target_url,
    dst_user,
    dst_pass,
    since="now-90d",
    index_pattern="wazuh-alerts-*",
    batch_size=500,
    dry_run=False,
    src_ssl_ctx=None,
    dst_ssl_ctx=None,
):
    batch_size = max(1, min(int(batch_size or 500), 5000))
    ctx = src_ssl_ctx or _build_ssl_context()
    headers = {"Content-Type": "application/json", **_basic_header(src_user, src_pass)}
    migrated = 0
    errors = 0
    search_after = None

    while True:
        body = {
            "size": batch_size,
            "sort": [{"@timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}],
            "query": {"range": {"@timestamp": {"gte": since, "lte": "now"}}},
        }
        if search_after is not None:
            body["search_after"] = search_after
        req = urllib.request.Request(
            f"{src_url.rstrip('/')}/{index_pattern}/_search",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            data = json.load(resp)
        hits = (data.get("hits") or {}).get("hits") or []
        if not hits:
            break
        batch = []
        for h in hits:
            idx_name = h.get("_index") or "wazuh-alerts-4.x"
            doc_id = h.get("_id")
            src_doc = h.get("_source") or {}
            if doc_id:
                batch.append((idx_name, doc_id, src_doc))
        ok_n, err_n = bulk_push(target_url, dst_user, dst_pass, batch, dry_run=dry_run, ssl_ctx=dst_ssl_ctx)
        migrated += ok_n
        errors += err_n
        last_sort = hits[-1].get("sort")
        if not last_sort or len(hits) < batch_size:
            break
        search_after = last_sort

    return migrated, errors


def main():
    parser = argparse.ArgumentParser(description="Migrasi riwayat alert ke soar-indexer-rs")
    parser.add_argument("--from-events-db", default="", help="Path ke SQLite state/events.db")
    parser.add_argument("--from-opensearch", default="", help="URL sumber OpenSearch (mis. https://127.0.0.1:9200)")
    parser.add_argument("--src-user", default=os.environ.get("WAZUH_INDEXER_USER", "admin"))
    parser.add_argument("--src-pass", default=os.environ.get("WAZUH_INDEXER_PASS", ""))
    parser.add_argument("--since", default="now-90d")
    parser.add_argument("--to", default="http://127.0.0.1:9200", help="URL tujuan soar-indexer-rs")
    parser.add_argument("--dst-user", default=os.environ.get("SOAR_INDEXER_USER", os.environ.get("WAZUH_INDEXER_USER", "admin")))
    parser.add_argument("--dst-pass", default=os.environ.get("SOAR_INDEXER_PASS", os.environ.get("WAZUH_INDEXER_PASS", "")))
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--ca-file", default="", help="Path sertifikat CA kustom untuk HTTPS self-signed")
    parser.add_argument("--insecure", action="store_true", help="Nonaktifkan verifikasi TLS secara eksplisit (tidak disarankan untuk produksi)")
    args = parser.parse_args()

    if not args.from_events_db and not args.from_opensearch:
        parser.error("Isi minimal salah satu --from-events-db atau --from-opensearch")

    ssl_ctx = _build_ssl_context(ca_file=args.ca_file or None, insecure=args.insecure)
    total_ok = 0
    total_err = 0
    if args.from_events_db:
        ok_n, err_n = migrate_from_events_db(
            args.from_events_db,
            args.to,
            args.dst_user,
            args.dst_pass,
            batch_size=args.batch_size,
            dry_run=args.dry_run,
            ssl_ctx=ssl_ctx,
        )
        print(f"[events.db] migrated={ok_n} errors={err_n} dry_run={args.dry_run}")
        total_ok += ok_n
        total_err += err_n

    if args.from_opensearch:
        ok_n, err_n = migrate_from_opensearch(
            args.from_opensearch,
            args.src_user,
            args.src_pass,
            args.to,
            args.dst_user,
            args.dst_pass,
            since=args.since,
            batch_size=args.batch_size,
            dry_run=args.dry_run,
            src_ssl_ctx=ssl_ctx,
            dst_ssl_ctx=ssl_ctx,
        )
        print(f"[opensearch] migrated={ok_n} errors={err_n} dry_run={args.dry_run}")
        total_ok += ok_n
        total_err += err_n

    sys.exit(1 if total_err > 0 else 0)


if __name__ == "__main__":
    main()
