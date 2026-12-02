//! Engine penyimpanan dan query OpenSearch-compatible berbasis SQLite WAL + FTS5.

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, FixedOffset, NaiveDate, TimeZone, Utc};
use rusqlite::{params, types::Value as SqlValue, Connection, OpenFlags};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Wrapper thread-safe di atas koneksi SQLite WAL.
#[derive(Clone)]
pub struct AlertStore {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct SearchOutcome {
    pub took_ms: u64,
    pub total_hits: u64,
    pub hits: Vec<Value>,
    pub aggregations: Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct IngestDoc {
    pub id: String,
    pub index_name: String,
    pub body: Value,
}

#[derive(Debug, Clone)]
struct NormalizedAlert {
    doc_id: String,
    index_name: String,
    ts_epoch_ms: i64,
    ts_iso: String,
    agent_id: String,
    agent_name: String,
    rule_id: String,
    rule_level: i64,
    rule_desc: String,
    syscheck_path: Option<String>,
    data_path: String,
    sha256: String,
    url: String,
    mitre_ids_json: String,
    searchable_text: String,
    source_json: String,
}

impl AlertStore {
    pub fn open<P: AsRef<Path>>(db_path: P) -> Result<Self> {
        let path_ref = db_path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("gagal membuat direktori DB {}", parent.display()))?;
            }
        }
        let conn = Connection::open_with_flags(
            path_ref,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .with_context(|| format!("gagal membuka SQLite {}", path_ref.display()))?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn index_doc(&self, doc: IngestDoc) -> Result<String> {
        let norm = normalize_doc(doc);
        let doc_id = norm.doc_id.clone();
        let conn = self.conn.lock().unwrap();
        upsert_normalized(&conn, &norm)?;
        Ok(doc_id)
    }

    pub fn bulk_index(&self, docs: Vec<IngestDoc>) -> Result<Vec<std::result::Result<(String, String), String>>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut results = Vec::with_capacity(docs.len());
        for doc in docs {
            let index_name = doc.index_name.clone();
            let norm = normalize_doc(doc);
            let doc_id = norm.doc_id.clone();
            match upsert_normalized(&tx, &norm) {
                Ok(()) => results.push(Ok((index_name, doc_id))),
                Err(e) => results.push(Err(e.to_string())),
            }
        }
        tx.commit()?;
        Ok(results)
    }

    pub fn prune_older_than_days(&self, retention_days: u64) -> Result<usize> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff_ms = (Utc::now() - Duration::days(retention_days as i64)).timestamp_millis();
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute("DELETE FROM alerts WHERE ts_epoch_ms < ?1", [cutoff_ms])?;
        Ok(deleted)
    }

    pub fn count_docs(&self) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    /// Eksekusi OpenSearch `_search` DSL query (`query`, `size`, `sort`, `_source`, `aggs`).
    pub fn search(&self, index_pattern: Option<&str>, body: &Value) -> Result<SearchOutcome> {
        let started = std::time::Instant::now();
        let now = Utc::now();

        let size = body
            .get("size")
            .and_then(|v| v.as_i64())
            .unwrap_or(10)
            .clamp(0, 10_000) as usize;
        let from = body
            .get("from")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .clamp(0, 100_000) as usize;

        let order_dir = extract_sort_direction(body);
        let source_filter = extract_source_filter(body);

        let mut sql_parts = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(pat) = index_pattern {
            let likes = index_pattern_likes(pat);
            if !likes.is_empty() {
                let mut or_parts = Vec::with_capacity(likes.len());
                for like_pat in likes {
                    let idx = push_param(&mut params, SqlValue::Text(like_pat));
                    or_parts.push(format!("index_name LIKE ?{} ESCAPE '\\'", idx));
                }
                sql_parts.push(format!("({})", or_parts.join(" OR ")));
            }
        }

        if let Some(query_val) = body.get("query") {
            let cond = compile_query(query_val, &mut params, now)?;
            sql_parts.push(cond);
        }

        let where_clause = if sql_parts.is_empty() {
            "1 = 1".to_string()
        } else {
            sql_parts.join(" AND ")
        };

        let conn = self.conn.lock().unwrap();

        let count_sql = format!("SELECT COUNT(*) FROM alerts WHERE {}", where_clause);
        let total_hits: i64 = conn.query_row(&count_sql, rusqlite::params_from_iter(params.iter()), |r| r.get(0))?;

        let mut hits = Vec::new();
        if size > 0 {
            let hits_sql = format!(
                "SELECT index_name, doc_id, source_json FROM alerts WHERE {} ORDER BY ts_epoch_ms {} LIMIT ?{} OFFSET ?{}",
                where_clause,
                order_dir,
                params.len() + 1,
                params.len() + 2
            );
            let mut hit_params = params.clone();
            hit_params.push(SqlValue::Integer(size as i64));
            hit_params.push(SqlValue::Integer(from as i64));

            let mut stmt = conn.prepare(&hits_sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(hit_params.iter()), |row| {
                let idx_name: String = row.get(0)?;
                let doc_id: String = row.get(1)?;
                let src_raw: String = row.get(2)?;
                Ok((idx_name, doc_id, src_raw))
            })?;

            for row in rows {
                let (idx_name, doc_id, src_raw) = row?;
                let mut src: Value = serde_json::from_str(&src_raw).unwrap_or_else(|_| json!({}));
                if let Some(fields) = &source_filter {
                    src = project_source(&src, fields);
                }
                hits.push(json!({
                    "_index": idx_name,
                    "_id": doc_id,
                    "_source": src,
                }));
            }
        }

        let aggregations = if let Some(aggs_obj) = body.get("aggs").or_else(|| body.get("aggregations")).and_then(|v| v.as_object()) {
            compute_aggregations(&conn, &where_clause, &params, aggs_obj, now)?
        } else {
            Map::new()
        };

        Ok(SearchOutcome {
            took_ms: started.elapsed().as_millis() as u64,
            total_hits: total_hits.max(0) as u64,
            hits,
            aggregations,
        })
    }

    /// Ringkasan MITRE ATT&CK hits langsung untuk view MITRE / SOAR.
    pub fn mitre_hits(&self, since: Option<&str>, until: Option<&str>, agent_id: Option<&str>, limit: usize) -> Result<Value> {
        let now = Utc::now();
        let mut clauses = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(s) = since {
            if let Some(ms) = parse_opensearch_time(s, now, false) {
                let p = push_param(&mut params, SqlValue::Integer(ms));
                clauses.push(format!("ts_epoch_ms >= ?{}", p));
            }
        }
        if let Some(u) = until {
            if let Some(ms) = parse_opensearch_time(u, now, true) {
                let p = push_param(&mut params, SqlValue::Integer(ms));
                clauses.push(format!("ts_epoch_ms <= ?{}", p));
            }
        }
        if let Some(aid) = agent_id.filter(|s| !s.trim().is_empty()) {
            let p = push_param(&mut params, SqlValue::Text(aid.trim().to_string()));
            clauses.push(format!("agent_id = ?{}", p));
        }

        let where_sql = if clauses.is_empty() {
            "mitre_ids_json != '[]'".to_string()
        } else {
            format!("mitre_ids_json != '[]' AND {}", clauses.join(" AND "))
        };

        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT mitre_ids_json, rule_id, rule_level, rule_desc, ts_iso, agent_id, agent_name FROM alerts WHERE {} ORDER BY ts_epoch_ms DESC",
            where_sql
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;

        let mut counts: HashMap<String, u64> = HashMap::new();
        let mut max_level: HashMap<String, i64> = HashMap::new();
        let mut last_seen: HashMap<String, String> = HashMap::new();
        let mut sample_rules: HashMap<String, HashSet<String>> = HashMap::new();
        let mut total_events_with_mitre = 0u64;

        for row in rows {
            let (mjson, rid, rlvl, _rdesc, ts_iso, _aid, _aname) = row?;
            let ids: Vec<String> = serde_json::from_str(&mjson).unwrap_or_default();
            if ids.is_empty() {
                continue;
            }
            total_events_with_mitre += 1;
            for tid in ids {
                *counts.entry(tid.clone()).or_insert(0) += 1;
                max_level
                    .entry(tid.clone())
                    .and_modify(|cur| *cur = (*cur).max(rlvl))
                    .or_insert(rlvl);
                last_seen.entry(tid.clone()).or_insert_with(|| ts_iso.clone());
                if !rid.is_empty() {
                    sample_rules.entry(tid).or_default().insert(rid.clone());
                }
            }
        }

        let mut techniques: Vec<Value> = counts
            .into_iter()
            .map(|(tid, count)| {
                let mut rules: Vec<String> = sample_rules
                    .remove(&tid)
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default();
                rules.sort();
                json!({
                    "technique_id": tid,
                    "count": count,
                    "max_level": max_level.get(&tid).copied().unwrap_or(0),
                    "last_seen": last_seen.get(&tid).cloned().unwrap_or_default(),
                    "rule_ids": rules,
                })
            })
            .collect();

        techniques.sort_by(|a, b| {
            let ca = a["count"].as_u64().unwrap_or(0);
            let cb = b["count"].as_u64().unwrap_or(0);
            cb.cmp(&ca).then_with(|| a["technique_id"].as_str().cmp(&b["technique_id"].as_str()))
        });
        techniques.truncate(limit.clamp(1, 200));

        Ok(json!({
            "total_events": total_events_with_mitre,
            "techniques": techniques,
        }))
    }
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -8000;
        PRAGMA busy_timeout = 10000;

        CREATE TABLE IF NOT EXISTS alerts (
            rowid INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL UNIQUE,
            index_name TEXT NOT NULL,
            ts_epoch_ms INTEGER NOT NULL,
            ts_iso TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            agent_name TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_level INTEGER NOT NULL,
            rule_desc TEXT NOT NULL,
            syscheck_path TEXT,
            data_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            url TEXT NOT NULL,
            mitre_ids_json TEXT NOT NULL,
            searchable_text TEXT NOT NULL,
            source_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_agent_ts ON alerts(agent_id, ts_epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_level_ts ON alerts(rule_level, ts_epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_path ON alerts(syscheck_path);
        CREATE INDEX IF NOT EXISTS idx_alerts_index_ts ON alerts(index_name, ts_epoch_ms DESC);

        CREATE VIRTUAL TABLE IF NOT EXISTS alerts_fts USING fts5(
            searchable_text,
            content='alerts',
            content_rowid='rowid',
            tokenize='unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS alerts_ai AFTER INSERT ON alerts BEGIN
            INSERT INTO alerts_fts(rowid, searchable_text) VALUES (new.rowid, new.searchable_text);
        END;
        CREATE TRIGGER IF NOT EXISTS alerts_ad AFTER DELETE ON alerts BEGIN
            INSERT INTO alerts_fts(alerts_fts, rowid, searchable_text) VALUES ('delete', old.rowid, old.searchable_text);
        END;
        CREATE TRIGGER IF NOT EXISTS alerts_au AFTER UPDATE ON alerts BEGIN
            INSERT INTO alerts_fts(alerts_fts, rowid, searchable_text) VALUES ('delete', old.rowid, old.searchable_text);
            INSERT INTO alerts_fts(rowid, searchable_text) VALUES (new.rowid, new.searchable_text);
        END;
        ",
    )?;
    Ok(())
}

fn upsert_normalized(conn: &Connection, n: &NormalizedAlert) -> Result<()> {
    conn.execute(
        "INSERT INTO alerts (
            doc_id, index_name, ts_epoch_ms, ts_iso, agent_id, agent_name,
            rule_id, rule_level, rule_desc, syscheck_path, data_path,
            sha256, url, mitre_ids_json, searchable_text, source_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
        ON CONFLICT(doc_id) DO UPDATE SET
            index_name = excluded.index_name,
            ts_epoch_ms = excluded.ts_epoch_ms,
            ts_iso = excluded.ts_iso,
            agent_id = excluded.agent_id,
            agent_name = excluded.agent_name,
            rule_id = excluded.rule_id,
            rule_level = excluded.rule_level,
            rule_desc = excluded.rule_desc,
            syscheck_path = excluded.syscheck_path,
            data_path = excluded.data_path,
            sha256 = excluded.sha256,
            url = excluded.url,
            mitre_ids_json = excluded.mitre_ids_json,
            searchable_text = excluded.searchable_text,
            source_json = excluded.source_json",
        params![
            n.doc_id,
            n.index_name,
            n.ts_epoch_ms,
            n.ts_iso,
            n.agent_id,
            n.agent_name,
            n.rule_id,
            n.rule_level,
            n.rule_desc,
            n.syscheck_path,
            n.data_path,
            n.sha256,
            n.url,
            n.mitre_ids_json,
            n.searchable_text,
            n.source_json,
        ],
    )?;
    Ok(())
}

fn normalize_doc(doc: IngestDoc) -> NormalizedAlert {
    let now = Utc::now();
    let mut body = doc.body;
    if !body.is_object() {
        body = json!({ "raw": body });
    }

    let raw_ts = body
        .get("@timestamp")
        .or_else(|| body.get("timestamp"))
        .or_else(|| body.get("ts"))
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| now.to_rfc3339());

    let ts_ms = parse_opensearch_time(&raw_ts, now, false).unwrap_or_else(|| now.timestamp_millis());
    let ts_iso = DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| now.to_rfc3339());

    // Pastikan `@timestamp` selalu ada di `_source` agar kompatibel dengan `_indexer_map`
    if let Some(obj) = body.as_object_mut() {
        obj.entry("@timestamp").or_insert_with(|| json!(ts_iso.clone()));
    }

    let agent_id = body
        .pointer("/agent/id")
        .or_else(|| body.get("agent_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string();

    let agent_name = body
        .pointer("/agent/name")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("agent").and_then(|v| v.as_str()))
        .or_else(|| body.get("agent_name").and_then(|v| v.as_str()))
        .unwrap_or("-")
        .to_string();

    let rule_id = body
        .pointer("/rule/id")
        .or_else(|| body.get("rule_id"))
        .map(val_to_string)
        .unwrap_or_default();

    let rule_level = body
        .pointer("/rule/level")
        .or_else(|| body.get("rule_level"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0);

    let rule_desc = body
        .pointer("/rule/description")
        .or_else(|| body.get("rule_desc"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let syscheck_path = body
        .pointer("/syscheck/path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_string);

    let data_path = body
        .pointer("/data/path")
        .or_else(|| body.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let sha256 = body
        .pointer("/syscheck/sha256_after")
        .or_else(|| body.pointer("/syscheck/sha256_before"))
        .or_else(|| body.pointer("/data/sha256_after"))
        .or_else(|| body.pointer("/data/sha256"))
        .or_else(|| body.get("hash"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let url = body
        .pointer("/data/url")
        .or_else(|| body.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let win_image = body
        .pointer("/data/win/eventdata/image")
        .or_else(|| body.pointer("/data/win/eventdata/Image"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let win_cmd = body
        .pointer("/data/win/eventdata/commandLine")
        .or_else(|| body.pointer("/data/win/eventdata/CommandLine"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let mitre_ids = extract_mitre_ids(&body);
    let mitre_ids_json = serde_json::to_string(&mitre_ids).unwrap_or_else(|_| "[]".to_string());

    let searchable_text = [
        syscheck_path.as_deref().unwrap_or(""),
        &data_path,
        &sha256,
        &url,
        &agent_name,
        &rule_desc,
        &rule_id,
        win_image,
        win_cmd,
        &mitre_ids.join(" "),
    ]
    .join("\n")
    .to_lowercase();

    let source_json = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());

    NormalizedAlert {
        doc_id: doc.id,
        index_name: doc.index_name,
        ts_epoch_ms: ts_ms,
        ts_iso,
        agent_id,
        agent_name,
        rule_id,
        rule_level,
        rule_desc,
        syscheck_path,
        data_path,
        sha256,
        url,
        mitre_ids_json,
        searchable_text,
        source_json,
    }
}

fn val_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// Ekstrak ID MITRE ATT&CK (`T1059.001`, `T1490`, dll) dari `rule.mitre.id` maupun `rule.groups` (`attack_T...`).
pub fn extract_mitre_ids(doc: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_id = |raw: &str| {
        let trimmed = raw.trim().to_ascii_uppercase();
        if trimmed.starts_with('T')
            && trimmed.len() >= 5
            && trimmed[1..5].bytes().all(|b| b.is_ascii_digit())
            && seen.insert(trimmed.clone())
        {
            out.push(trimmed);
        }
    };

    if let Some(m) = doc.pointer("/rule/mitre/id") {
        match m {
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_id(s);
                    }
                }
            }
            Value::String(s) => push_id(s),
            _ => {}
        }
    }

    if let Some(groups) = doc.pointer("/rule/groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(s) = g.as_str() {
                let lower = s.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix("attack_") {
                    push_id(rest);
                }
            }
        }
    }

    out
}

fn push_param(params: &mut Vec<SqlValue>, val: SqlValue) -> usize {
    params.push(val);
    params.len()
}

fn index_pattern_likes(pat: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in pat.split(',') {
        let p = raw.trim();
        if p.is_empty() || p == "*" || p == "_all" {
            return Vec::new();
        }
        let escaped = p
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
            .replace('*', "%")
            .replace('?', "_");
        out.push(escaped);
    }
    out
}

fn extract_sort_direction(body: &Value) -> &'static str {
    if let Some(arr) = body.get("sort").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(dir) = item
                .get("@timestamp")
                .or_else(|| item.get("timestamp"))
                .and_then(|v| {
                    v.as_str()
                        .or_else(|| v.get("order").and_then(|o| o.as_str()))
                })
            {
                if dir.eq_ignore_ascii_case("asc") {
                    return "ASC";
                }
            }
        }
    }
    "DESC"
}

fn extract_source_filter(body: &Value) -> Option<Vec<String>> {
    match body.get("_source") {
        Some(Value::Bool(false)) => Some(Vec::new()),
        Some(Value::Array(arr)) => {
            let fields: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            Some(fields)
        }
        _ => None,
    }
}

fn project_source(src: &Value, fields: &[String]) -> Value {
    let Some(obj) = src.as_object() else {
        return src.clone();
    };
    let mut out = Map::new();
    for f in fields {
        let top = f.split('.').next().unwrap_or(f.as_str());
        if let Some(val) = obj.get(top) {
            out.insert(top.to_string(), val.clone());
        }
    }
    Value::Object(out)
}

/// Kompilasi OpenSearch Query DSL ke ekspresi SQL parameter-bound yang aman.
fn compile_query(q: &Value, params: &mut Vec<SqlValue>, now: DateTime<Utc>) -> Result<String> {
    let Some(obj) = q.as_object() else {
        return Ok("1 = 1".to_string());
    };
    if obj.is_empty() || obj.contains_key("match_all") {
        return Ok("1 = 1".to_string());
    }
    if obj.contains_key("match_none") {
        return Ok("1 = 0".to_string());
    }
    if let Some(bool_val) = obj.get("bool").and_then(|v| v.as_object()) {
        return compile_bool(bool_val, params, now);
    }
    if let Some(range_val) = obj.get("range").and_then(|v| v.as_object()) {
        return compile_range(range_val, params, now);
    }
    if let Some(term_val) = obj.get("term").and_then(|v| v.as_object()) {
        return compile_term(term_val, params);
    }
    if let Some(terms_val) = obj.get("terms").and_then(|v| v.as_object()) {
        return compile_terms(terms_val, params);
    }
    if let Some(wc_val) = obj.get("wildcard").and_then(|v| v.as_object()) {
        return compile_wildcard(wc_val, params);
    }
    if let Some(qs_val) = obj.get("query_string").and_then(|v| v.as_object()) {
        if let Some(query_str) = qs_val.get("query").and_then(|v| v.as_str()) {
            return Ok(compile_fts_or_substr(query_str, params));
        }
    }
    Ok("1 = 1".to_string())
}

fn compile_bool(bool_obj: &Map<String, Value>, params: &mut Vec<SqlValue>, now: DateTime<Utc>) -> Result<String> {
    let mut and_parts = Vec::new();

    for key in ["filter", "must"] {
        if let Some(val) = bool_obj.get(key) {
            let items: Vec<&Value> = match val {
                Value::Array(arr) => arr.iter().collect(),
                v if v.is_object() => vec![v],
                _ => Vec::new(),
            };
            for item in items {
                and_parts.push(format!("({})", compile_query(item, params, now)?));
            }
        }
    }

    if let Some(val) = bool_obj.get("must_not") {
        let items: Vec<&Value> = match val {
            Value::Array(arr) => arr.iter().collect(),
            v if v.is_object() => vec![v],
            _ => Vec::new(),
        };
        for item in items {
            and_parts.push(format!("NOT ({})", compile_query(item, params, now)?));
        }
    }

    if let Some(val) = bool_obj.get("should") {
        let items: Vec<&Value> = match val {
            Value::Array(arr) => arr.iter().collect(),
            v if v.is_object() => vec![v],
            _ => Vec::new(),
        };
        let min_should = bool_obj
            .get("minimum_should_match")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(|| if and_parts.is_empty() { 1 } else { 0 });
        if min_should >= 1 {
            if items.is_empty() {
                and_parts.push("1 = 0".to_string());
            } else {
                let mut or_parts = Vec::with_capacity(items.len());
                for item in items {
                    or_parts.push(format!("({})", compile_query(item, params, now)?));
                }
                and_parts.push(format!("({})", or_parts.join(" OR ")));
            }
        }
    }

    if and_parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(and_parts.join(" AND "))
    }
}

fn compile_range(range_obj: &Map<String, Value>, params: &mut Vec<SqlValue>, now: DateTime<Utc>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, cond_val) in range_obj {
        let Some(cond) = cond_val.as_object() else {
            continue;
        };
        let norm_field = field.trim_end_matches(".keyword");
        match norm_field {
            "@timestamp" | "timestamp" => {
                if let Some(v) = cond.get("gte").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, false) {
                        let idx = push_param(params, SqlValue::Integer(ms));
                        parts.push(format!("ts_epoch_ms >= ?{}", idx));
                    }
                }
                if let Some(v) = cond.get("gt").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, true) {
                        let idx = push_param(params, SqlValue::Integer(ms));
                        parts.push(format!("ts_epoch_ms > ?{}", idx));
                    }
                }
                if let Some(v) = cond.get("lte").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, true) {
                        let idx = push_param(params, SqlValue::Integer(ms));
                        parts.push(format!("ts_epoch_ms <= ?{}", idx));
                    }
                }
                if let Some(v) = cond.get("lt").and_then(val_to_time_str) {
                    if let Some(ms) = parse_opensearch_time(&v, now, false) {
                        let idx = push_param(params, SqlValue::Integer(ms));
                        parts.push(format!("ts_epoch_ms < ?{}", idx));
                    }
                }
            }
            "rule.level" | "rule_level" => {
                for (op_key, sql_op) in [("gte", ">="), ("gt", ">"), ("lte", "<="), ("lt", "<")] {
                    if let Some(n) = cond.get(op_key).and_then(|v| v.as_i64()) {
                        let idx = push_param(params, SqlValue::Integer(n));
                        parts.push(format!("rule_level {} ?{}", sql_op, idx));
                    }
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn val_to_time_str(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::to_string)
        .or_else(|| v.as_i64().map(|n| n.to_string()))
}

fn compile_term(term_obj: &Map<String, Value>, params: &mut Vec<SqlValue>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, raw_val) in term_obj {
        let val = raw_val
            .get("value")
            .unwrap_or(raw_val);
        let text = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        parts.push(compile_field_equals(field, &text, params));
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn compile_terms(terms_obj: &Map<String, Value>, params: &mut Vec<SqlValue>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, raw_arr) in terms_obj {
        let Some(arr) = raw_arr.as_array() else {
            continue;
        };
        if arr.is_empty() {
            parts.push("1 = 0".to_string());
            continue;
        }
        let mut or_parts = Vec::new();
        for item in arr {
            let text = val_to_string(item);
            if !text.is_empty() {
                or_parts.push(compile_field_equals(field, &text, params));
            }
        }
        if or_parts.is_empty() {
            parts.push("1 = 0".to_string());
        } else {
            parts.push(format!("({})", or_parts.join(" OR ")));
        }
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn compile_field_equals(field: &str, value: &str, params: &mut Vec<SqlValue>) -> String {
    let norm = field.trim_end_matches(".keyword");
    match norm {
        "agent.id" | "agent_id" => {
            let idx = push_param(params, SqlValue::Text(value.to_string()));
            format!("agent_id = ?{}", idx)
        }
        "agent.name" | "agent_name" => {
            let idx = push_param(params, SqlValue::Text(value.to_string()));
            format!("agent_name = ?{}", idx)
        }
        "rule.id" | "rule_id" => {
            let idx = push_param(params, SqlValue::Text(value.to_string()));
            format!("rule_id = ?{}", idx)
        }
        "rule.mitre.id" | "mitre.id" => {
            let needle = format!("\"{}\"", value.to_ascii_uppercase());
            let idx = push_param(params, SqlValue::Text(needle));
            format!("INSTR(mitre_ids_json, ?{}) > 0", idx)
        }
        "syscheck.path" => {
            let idx = push_param(params, SqlValue::Text(value.to_string()));
            format!("syscheck_path = ?{}", idx)
        }
        _ => {
            let idx = push_param(params, SqlValue::Text(value.to_lowercase()));
            format!("INSTR(searchable_text, ?{}) > 0", idx)
        }
    }
}

fn compile_wildcard(wc_obj: &Map<String, Value>, params: &mut Vec<SqlValue>) -> Result<String> {
    let mut parts = Vec::new();
    for (field, spec) in wc_obj {
        let pattern = spec
            .as_str()
            .or_else(|| spec.get("value").and_then(|v| v.as_str()))
            .unwrap_or("");
        if pattern.is_empty() || pattern == "*" {
            continue;
        }
        let col_expr = map_wildcard_column(field);

        // Fast-path: `*substring*` (tanpa wildcard di tengah setelah unescape)
        if let Some(plain_sub) = extract_plain_substring_wildcard(pattern) {
            if plain_sub.is_empty() {
                continue;
            }
            let idx = push_param(params, SqlValue::Text(plain_sub.to_lowercase()));
            if col_expr == "searchable_text" {
                parts.push(format!("INSTR(searchable_text, ?{}) > 0", idx));
            } else {
                parts.push(format!("INSTR(LOWER(COALESCE({}, '')), ?{}) > 0", col_expr, idx));
            }
        } else {
            let like_pat = opensearch_wildcard_to_sql_like(pattern);
            let idx = push_param(params, SqlValue::Text(like_pat.to_lowercase()));
            parts.push(format!(
                "LOWER(COALESCE({}, '')) LIKE ?{} ESCAPE '\\'",
                col_expr, idx
            ));
        }
    }
    if parts.is_empty() {
        Ok("1 = 1".to_string())
    } else {
        Ok(parts.join(" AND "))
    }
}

fn map_wildcard_column(field: &str) -> &'static str {
    match field.trim_end_matches(".keyword") {
        "syscheck.path" => "syscheck_path",
        "data.path" => "data_path",
        "data.sha256_after" | "data.sha256" | "syscheck.sha256_after" => "sha256",
        "data.url" | "url" => "url",
        "agent.name" => "agent_name",
        "rule.description" => "rule_desc",
        "rule.id" => "rule_id",
        _ => "searchable_text",
    }
}

/// Jika pola OpenSearch wildcard berbentuk `*<literal tanpa * atau ?>*`, ekstrak `<literal>`.
fn extract_plain_substring_wildcard(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('*').unwrap_or(pattern);
    let inner = inner.strip_suffix('*').unwrap_or(inner);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            },
            '*' | '?' => return None,
            _ => out.push(c),
        }
    }
    Some(out)
}

fn opensearch_wildcard_to_sql_like(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('%') => out.push_str("\\%"),
                Some('_') => out.push_str("\\_"),
                Some('\\') => out.push_str("\\\\"),
                Some(other) => out.push(other),
                None => out.push_str("\\\\"),
            },
            '*' => out.push('%'),
            '?' => out.push('_'),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            _ => out.push(c),
        }
    }
    out
}

fn compile_fts_or_substr(raw_query: &str, params: &mut Vec<SqlValue>) -> String {
    let tokens: Vec<String> = raw_query
        .split_whitespace()
        .map(|t| t.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|t| t.len() >= 2)
        .map(str::to_lowercase)
        .collect();
    if !tokens.is_empty() && tokens.iter().all(|t| t.chars().all(|c| c.is_alphanumeric())) {
        let fts_expr = tokens
            .iter()
            .map(|t| format!("\"{}\"*", t))
            .collect::<Vec<_>>()
            .join(" AND ");
        let idx = push_param(params, SqlValue::Text(fts_expr));
        return format!(
            "rowid IN (SELECT rowid FROM alerts_fts WHERE alerts_fts MATCH ?{})",
            idx
        );
    }
    let idx = push_param(params, SqlValue::Text(raw_query.trim().to_lowercase()));
    format!("INSTR(searchable_text, ?{}) > 0", idx)
}

enum AggAcc<'a> {
    Filters {
        name: &'a str,
        buckets: Vec<(&'a str, &'a Value, u64)>,
    },
    DateHistogram {
        name: &'a str,
        offset: FixedOffset,
        min_doc_count: u64,
        day_counts: BTreeMap<String, (i64, u64)>,
    },
    Terms {
        name: &'a str,
        norm_field: &'a str,
        size: usize,
        counts: HashMap<String, u64>,
    },
}

fn compute_aggregations(
    conn: &Connection,
    where_clause: &str,
    params: &[SqlValue],
    aggs_obj: &Map<String, Value>,
    now: DateTime<Utc>,
) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    if aggs_obj.is_empty() {
        return Ok(out);
    }

    let mut needs_mitre = false;
    let mut accs: Vec<AggAcc<'_>> = Vec::with_capacity(aggs_obj.len());
    for (agg_name, agg_spec) in aggs_obj {
        if let Some(filters_spec) = agg_spec
            .get("filters")
            .and_then(|v| v.get("filters"))
            .and_then(|v| v.as_object())
        {
            let buckets = filters_spec
                .iter()
                .map(|(k, q)| (k.as_str(), q, 0u64))
                .collect();
            accs.push(AggAcc::Filters {
                name: agg_name.as_str(),
                buckets,
            });
        } else if let Some(dh_spec) = agg_spec.get("date_histogram").and_then(|v| v.as_object()) {
            let tz_str = dh_spec.get("time_zone").and_then(|v| v.as_str()).unwrap_or("+00:00");
            let offset = parse_tz_offset(tz_str).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
            let min_doc_count = dh_spec.get("min_doc_count").and_then(|v| v.as_u64()).unwrap_or(0);
            accs.push(AggAcc::DateHistogram {
                name: agg_name.as_str(),
                offset,
                min_doc_count,
                day_counts: BTreeMap::new(),
            });
        } else if let Some(terms_spec) = agg_spec.get("terms").and_then(|v| v.as_object()) {
            let field = terms_spec.get("field").and_then(|v| v.as_str()).unwrap_or("");
            let size = terms_spec
                .get("size")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, 500) as usize;
            let norm_field = field.trim_end_matches(".keyword");
            if matches!(norm_field, "rule.mitre.id" | "mitre.id") {
                needs_mitre = true;
            }
            accs.push(AggAcc::Terms {
                name: agg_name.as_str(),
                norm_field,
                size,
                counts: HashMap::new(),
            });
        }
    }

    if accs.is_empty() {
        return Ok(out);
    }

    // Streaming 1-pass ke accumulator bucket: memori O(buckets), bukan O(total_rows).
    let sql = format!(
        "SELECT ts_epoch_ms, rule_level, agent_name, syscheck_path, rule_id, mitre_ids_json FROM alerts WHERE {}",
        where_clause
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;

    while let Some(r) = rows.next()? {
        let ts_ms: i64 = r.get(0)?;
        let level: i64 = r.get(1)?;
        let agent_name: String = r.get(2)?;
        let syscheck_path: Option<String> = r.get(3)?;
        let rule_id: String = r.get(4)?;
        let mitre_ids: Vec<String> = if needs_mitre {
            let mitre_json: String = r.get(5)?;
            serde_json::from_str(&mitre_json).unwrap_or_default()
        } else {
            Vec::new()
        };

        for acc in &mut accs {
            match acc {
                AggAcc::Filters { buckets, .. } => {
                    for (_, filter_query, count) in buckets.iter_mut() {
                        if row_matches_filter_agg(level, ts_ms, &agent_name, filter_query, now) {
                            *count += 1;
                        }
                    }
                }
                AggAcc::DateHistogram { offset, day_counts, .. } => {
                    if let Some(utc_dt) = DateTime::<Utc>::from_timestamp_millis(ts_ms) {
                        let local_dt = utc_dt.with_timezone(offset);
                        let day_key = local_dt.format("%Y-%m-%d").to_string();
                        if let Some((_, c)) = day_counts.get_mut(&day_key) {
                            *c += 1;
                        } else {
                            let day_start_ms = local_dt
                                .date_naive()
                                .and_hms_opt(0, 0, 0)
                                .and_then(|naive| offset.from_local_datetime(&naive).single())
                                .map(|dt| dt.timestamp_millis())
                                .unwrap_or(ts_ms);
                            day_counts.insert(day_key, (day_start_ms, 1));
                        }
                    }
                }
                AggAcc::Terms { norm_field, counts, .. } => match *norm_field {
                    "agent.name" | "agent_name" => {
                        if !agent_name.is_empty() {
                            *counts.entry(agent_name.clone()).or_insert(0) += 1;
                        }
                    }
                    "syscheck.path" => {
                        if let Some(p) = &syscheck_path {
                            if !p.is_empty() {
                                *counts.entry(p.clone()).or_insert(0) += 1;
                            }
                        }
                    }
                    "rule.id" | "rule_id" => {
                        if !rule_id.is_empty() {
                            *counts.entry(rule_id.clone()).or_insert(0) += 1;
                        }
                    }
                    "rule.mitre.id" | "mitre.id" => {
                        for m in &mitre_ids {
                            *counts.entry(m.clone()).or_insert(0) += 1;
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    for acc in accs {
        match acc {
            AggAcc::Filters { name, buckets } => {
                let mut bucket_map = Map::new();
                for (bname, _, count) in buckets {
                    bucket_map.insert(bname.to_string(), json!({ "doc_count": count }));
                }
                out.insert(name.to_string(), json!({ "buckets": bucket_map }));
            }
            AggAcc::DateHistogram {
                name,
                min_doc_count,
                day_counts,
                ..
            } => {
                let buckets: Vec<Value> = day_counts
                    .into_iter()
                    .filter(|(_, (_, count))| *count >= min_doc_count)
                    .map(|(day_str, (key_ms, doc_count))| {
                        json!({
                            "key_as_string": day_str,
                            "key": key_ms,
                            "doc_count": doc_count,
                        })
                    })
                    .collect();
                out.insert(name.to_string(), json!({ "buckets": buckets }));
            }
            AggAcc::Terms {
                name,
                size,
                counts,
                ..
            } => {
                let mut pairs: Vec<(String, u64)> = counts.into_iter().collect();
                pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                pairs.truncate(size);
                let buckets: Vec<Value> = pairs
                    .into_iter()
                    .map(|(k, c)| json!({ "key": k, "doc_count": c }))
                    .collect();
                out.insert(name.to_string(), json!({ "buckets": buckets }));
            }
        }
    }

    Ok(out)
}

fn row_matches_filter_agg(
    rule_level: i64,
    ts_ms: i64,
    agent_name: &str,
    filter_query: &Value,
    now: DateTime<Utc>,
) -> bool {
    let Some(obj) = filter_query.as_object() else {
        return false;
    };
    if let Some(range) = obj.get("range").and_then(|v| v.as_object()) {
        for (field, cond_val) in range {
            let Some(cond) = cond_val.as_object() else {
                continue;
            };
            match field.trim_end_matches(".keyword") {
                "rule.level" | "rule_level" => {
                    if let Some(gte) = cond.get("gte").and_then(|v| v.as_i64()) {
                        if rule_level < gte {
                            return false;
                        }
                    }
                    if let Some(gt) = cond.get("gt").and_then(|v| v.as_i64()) {
                        if rule_level <= gt {
                            return false;
                        }
                    }
                    if let Some(lte) = cond.get("lte").and_then(|v| v.as_i64()) {
                        if rule_level > lte {
                            return false;
                        }
                    }
                    if let Some(lt) = cond.get("lt").and_then(|v| v.as_i64()) {
                        if rule_level >= lt {
                            return false;
                        }
                    }
                }
                "@timestamp" | "timestamp" => {
                    if let Some(v) = cond.get("gte").and_then(val_to_time_str) {
                        if let Some(ms) = parse_opensearch_time(&v, now, false) {
                            if ts_ms < ms {
                                return false;
                            }
                        }
                    }
                    if let Some(v) = cond.get("lte").and_then(val_to_time_str) {
                        if let Some(ms) = parse_opensearch_time(&v, now, true) {
                            if ts_ms > ms {
                                return false;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        return true;
    }
    if let Some(term) = obj.get("term").and_then(|v| v.as_object()) {
        if let Some(v) = term.get("agent.name").and_then(|x| x.as_str()) {
            return agent_name == v;
        }
    }
    false
}

/// Parse timezone seperti `+08:00`, `-05:00`, `+0800`, atau `Z`/`UTC`.
pub fn parse_tz_offset(tz: &str) -> Option<FixedOffset> {
    let t = tz.trim();
    if t.eq_ignore_ascii_case("z") || t.eq_ignore_ascii_case("utc") {
        return FixedOffset::east_opt(0);
    }
    let sign = match t.as_bytes().first().copied() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return None,
    };
    let rest = &t[1..];
    let (h_str, m_str) = if let Some((h, m)) = rest.split_once(':') {
        (h, m)
    } else if rest.len() == 4 {
        (&rest[..2], &rest[2..])
    } else {
        return None;
    };
    let h: i32 = h_str.parse().ok()?;
    let m: i32 = m_str.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (h * 3600 + m * 60))
}

/// Parse waktu OpenSearch: ISO-8601, epoch (detik/ms), `now`, dan `now-90d` / `now-24h`.
pub fn parse_opensearch_time(raw: &str, now: DateTime<Utc>, is_upper_bound: bool) -> Option<i64> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    if v == "now" {
        return Some(now.timestamp_millis());
    }
    if let Some(rest) = v.strip_prefix("now") {
        // Hilangkan pembulatan opsional `/d`, `/h` setelah offset
        let expr = rest.split('/').next().unwrap_or(rest);
        if expr.is_empty() {
            return Some(now.timestamp_millis());
        }
        let sign = match expr.as_bytes().first().copied() {
            Some(b'-') => -1i64,
            Some(b'+') => 1i64,
            _ => return None,
        };
        let qty_unit = &expr[1..];
        let unit = qty_unit.chars().last()?;
        let num_str = &qty_unit[..qty_unit.len() - unit.len_utf8()];
        let qty: i64 = num_str.parse().ok()?;
        let delta = match unit {
            's' => Duration::seconds(sign * qty),
            'm' => Duration::minutes(sign * qty),
            'h' => Duration::hours(sign * qty),
            'd' => Duration::days(sign * qty),
            'w' => Duration::weeks(sign * qty),
            _ => return None,
        };
        return Some((now + delta).timestamp_millis());
    }

    if v.len() >= 10 && v.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = v.parse::<i64>() {
            return Some(if v.len() >= 13 { n } else { n * 1000 });
        }
    }

    // Normalisasi offset `+0800` -> `+08:00` sebelum parse RFC3339
    let mut normalized = v.to_string();
    if normalized.len() >= 5 {
        let tail = &normalized[normalized.len() - 5..];
        let tb = tail.as_bytes();
        if (tb[0] == b'+' || tb[0] == b'-') && tb[1..].iter().all(|b| b.is_ascii_digit()) {
            let formatted = format!("{}:{}", &tail[..3], &tail[3..]);
            let cut = normalized.len() - 5;
            normalized.replace_range(cut.., &formatted);
        }
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S") {
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S") {
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Ok(date) = NaiveDate::parse_from_str(v, "%Y-%m-%d") {
        let dt = if is_upper_bound {
            date.and_hms_milli_opt(23, 59, 59, 999)?
        } else {
            date.and_hms_opt(0, 0, 0)?
        };
        return Some(Utc.from_utc_datetime(&dt).timestamp_millis());
    }
    None
}
