# soar-indexer-rs

Indexer alert ringan SOAR berbasis Axum + SQLite WAL/FTS5 (Roadmap H6 Tahap 2),
dirancang sebagai pengganti OpenSearch/Wazuh Indexer (`:9200`) dengan footprint
memori ~10-30 MB.

## Endpoint yang Didukung

- `GET /` & `GET /_cluster/health` — metadata & status cluster OpenSearch-compatible
- `GET /healthz` — healthcheck tanpa autentikasi (jumlah dokumen aktif)
- `POST /{index}/_doc`, `PUT|POST /{index}/_doc/{id}` — ingest 1 dokumen alert JSON
- `POST /_bulk`, `POST /{index}/_bulk` — ingest batch NDJSON (format OpenSearch bulk)
- `POST|GET /_search`, `POST|GET /{index}/_search` — OpenSearch Query DSL (`range` `@timestamp`/`rule.level`, `term`, `terms`, `wildcard`, `bool`, `match_all`, `match_none`, `query_string` FTS5, `sort`, `_source` projection) + aggregations (`filters` severity, `date_histogram` dengan `time_zone` seperti `+08:00`, `terms` untuk `agent.name`, `syscheck.path`, `rule.id`, `rule.mitre.id`)
- `GET /api/mitre/hits` — agregasi teknik MITRE ATT&CK (`since`, `until`, `agent_id`, `limit`)
- `POST /api/prune` — pemangkasan event lebih tua dari `--retention-days`

## Menjalankan Lokal

```bash
SOAR_INDEXER_PASS=secret cargo run --release -- \
  --bind 127.0.0.1:9200 \
  --db ./state/soar-indexer.db \
  --retention-days 90
```

Bind ke alamat non-loopback (`0.0.0.0:9200`) mewajibkan `SOAR_INDEXER_PASS` diisi.
