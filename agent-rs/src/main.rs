use anyhow::Result;
use clap::Parser;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use sysinfo::System;
use tokio::sync::Notify;
use tracing::{error, info, warn};

mod process_chain;

#[derive(Parser, Debug, Clone)]
#[command(name = "soar-agent", about = "Agen ringan SOAR Rust - alternatif Wazuh Agent")]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:5678/webhook/wazuh-alert")]
    webhook: String,

    /// Webhook n8n Deteksi Phishing (kosong = diturunkan otomatis dari --webhook).
    #[arg(long, default_value = "")]
    phishing_webhook: String,

    /// Shared secret opsional untuk header X-SOAR-Webhook-Secret ke n8n (fallback env N8N_WEBHOOK_SECRET).
    #[arg(long, default_value = "")]
    webhook_secret: String,

    #[arg(long, default_value = "003")]
    agent_id: String,

    #[arg(long, default_value = "soar-agent")]
    agent_name: String,

    #[arg(long, value_delimiter = ',')]
    watch: Option<Vec<String>>,

    #[arg(long, default_value = "8787")]
    listen_port: u16,

    #[arg(long, default_value = "http://127.0.0.1:8080/api/heartbeat")]
    fleet_url: String,

    #[arg(long, default_value = "")]
    fleet_poll_token_file: String,

    #[arg(long, default_value = "60")]
    heartbeat_secs: u64,

    /// Interval polling command queue (detik). Dipisah dari heartbeat agar
    /// perintah karantina cepat dieksekusi (memangkas race window user klik).
    #[arg(long, default_value = "5")]
    command_poll_secs: u64,

    /// Interval scan terjadwal (detik). 0 = mati. FIM hanya melihat event
    /// baru, jadi file lama / file yang masuk saat agent mati tidak pernah
    /// ter-scan. Task ini memindai `--scan-roots` tiap interval.
    #[arg(long, default_value = "0")]
    scan_interval_secs: u64,

    /// Root scan terjadwal, dipisah koma. Default = daftar `--watch`.
    #[arg(long, value_delimiter = ',')]
    scan_roots: Option<Vec<String>>,

    /// Interval polling sensor Process-Chain Sysmon Event ID 1 pada Windows (detik, 0 = mati).
    #[arg(long, default_value = "5")]
    process_chain_poll_secs: u64,

    /// File log phishing/proxy eksternal yang di-tail realtime (JSON event_type=phishing_url atau Squid access.log), dipisah koma.
    #[arg(long, value_delimiter = ',')]
    phishing_log: Option<Vec<String>>,
}

fn sha256_file(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn extract_file_metadata(path: &Path) -> (String, String, String, String, String, String, String, String) {
    let mut size = "0".to_string();
    #[allow(unused_mut)]
    let mut perm = "0644".to_string();
    #[allow(unused_mut)]
    let mut uid = "1000".to_string();
    #[allow(unused_mut)]
    let mut gid = "1000".to_string();
    #[allow(unused_mut)]
    let mut inode = "0".to_string();
    let mut mtime = chrono::Utc::now().to_rfc3339();
    let mut uname = "root".to_string();
    let mut gname = "root".to_string();

    let p_str = path.to_string_lossy();
    if let Some(rest) = p_str.strip_prefix("/home/") {
        if let Some((user_part, _)) = rest.split_once('/') {
            if !user_part.is_empty() {
                uname = user_part.to_string();
                gname = user_part.to_string();
            }
        }
    }

    if let Ok(meta) = std::fs::metadata(path) {
        size = meta.len().to_string();
        if let Ok(mod_time) = meta.modified() {
            mtime = chrono::DateTime::<chrono::Utc>::from(mod_time).to_rfc3339();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            perm = format!("{:04o}", meta.permissions().mode() & 0o7777);
            let u = meta.uid();
            let g = meta.gid();
            uid = u.to_string();
            gid = g.to_string();
            inode = meta.ino().to_string();
            if u == 0 {
                uname = "root".to_string();
                gname = "root".to_string();
            }
        }
    }

    (size, perm, uid, gid, inode, mtime, uname, gname)
}

/// Deteksi penyamaran ekstensi ganda (MITRE ATT&CK T1036.007 Masquerading: Double Extension).
/// Penyerang sering menyamarkan file eksekutabel berbahaya sebagai dokumen atau media,
/// misalnya: `invoice.pdf.exe`, `pembayaran.docx.vbs`, `foto.jpg.bat`, `order.xlsx.scr`.
fn has_deceptive_double_extension(path: &Path) -> bool {
    let lower_raw = path.to_string_lossy().to_lowercase();
    let lower = lower_raw.replace('\\', "/");
    let fname = match lower.split('/').last() {
        Some(f) => f,
        None => return false,
    };

    const DANGEROUS_EXT: &[&str] = &[
        ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".ps1", ".scr", ".pif", ".hta", ".cpl", ".msi",
    ];
    const DECEPTIVE_DOC_EXT: &[&str] = &[
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".txt", ".zip", ".rar",
    ];

    if let Some(&ext) = DANGEROUS_EXT.iter().find(|&&e| fname.ends_with(e)) {
        let stem = &fname[..fname.len() - ext.len()];
        if DECEPTIVE_DOC_EXT.iter().any(|&doc| stem.ends_with(doc)) {
            return true;
        }
    }
    false
}

fn build_payload(args: &Args, path: &Path, hash: &str) -> serde_json::Value {
    let (size, perm, uid, gid, inode, mtime, uname, gname) = extract_file_metadata(path);
    let is_double_ext = has_deceptive_double_extension(path);

    serde_json::json!({
        "rule": {
            "id": if is_double_ext { "100005" } else { "554" },
            "level": if is_double_ext { 8 } else { 5 },
            "description": if is_double_ext {
                "Deceptive double extension detected (T1036.007)."
            } else {
                "File added to the system."
            }
        },
        "agent": {"id": args.agent_id, "name": args.agent_name},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": {
            "sha256_after": hash,
            "path": path.to_string_lossy(),
            "srcip": "0.0.0.0",
            "is_double_extension": is_double_ext,
            "size": size,
            "perm": perm,
            "uid": uid,
            "gid": gid,
            "uname": uname,
            "gname": gname,
            "inode": inode,
            "mtime": mtime
        },
        "syscheck": {
            "path": path.to_string_lossy(),
            "sha256_after": hash,
            "event": "added",
            "size_after": size,
            "perm_after": perm,
            "uid_after": uid,
            "gid_after": gid,
            "uname_after": uname,
            "gname_after": gname,
            "inode_after": inode,
            "mtime_after": mtime,
            "mode": "realtime"
        }
    })
}

/// Payload darurat ransomware: terpicu saat berkas umpan (canary decoy) termodifikasi/terenkripsi.
/// Rule 100004 Level 12 (CRITICAL) langsung mengaktifkan isolasi darurat sebelum berkas lain terenkripsi.
fn build_canary_ransomware_payload(args: &Args, path: &Path, hash: &str) -> serde_json::Value {
    let (size, perm, uid, gid, inode, mtime, uname, gname) = extract_file_metadata(path);
    serde_json::json!({
        "rule": {
            "id": "100004",
            "level": 12,
            "description": "Ransomware canary file tampered (T1486 Data Encrypted for Impact)."
        },
        "agent": {"id": args.agent_id, "name": args.agent_name},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": {
            "sha256_after": hash,
            "path": path.to_string_lossy(),
            "srcip": "0.0.0.0",
            "is_canary_tampered": true,
            "attack_technique": "T1486",
            "size": size,
            "perm": perm,
            "uid": uid,
            "gid": gid,
            "uname": uname,
            "gname": gname,
            "inode": inode,
            "mtime": mtime
        },
        "syscheck": {
            "path": path.to_string_lossy(),
            "sha256_after": hash,
            "event": "modified",
            "size_after": size,
            "perm_after": perm,
            "uid_after": uid,
            "gid_after": gid,
            "uname_after": uname,
            "gname_after": gname,
            "inode_after": inode,
            "mtime_after": mtime,
            "mode": "realtime"
        }
    })
}

const CANARY_NAME: &str = ".soar-canary.docx";
const CANARY_BYTES: &[u8] = b"PK\x03\x04\x14\x00\x06\x00SOAR-CANARY-DECOY-EARLY-WARNING\x00";

/// Inisialisasi berkas umpan (decoy canary file) di seluruh direktori pantau.
/// Mengembalikan mapping path canary ke hash sha256 resminya.
fn init_canaries(watch_paths: &[PathBuf]) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();

    for root in watch_paths {
        if !root.is_dir() {
            continue;
        }
        let canary_path = root.join(CANARY_NAME);
        if !canary_path.exists() {
            let _ = std::fs::write(&canary_path, CANARY_BYTES);
        }
        if let Ok(hash) = sha256_file(&canary_path) {
            info!(path = %canary_path.display(), hash = %hash, "canary ransomware aktif");
            map.insert(canary_path, hash);
        }
    }
    map
}

/// Sensor URL phishing: ekstrak http(s) dari file pointer/attachment.
/// Phishing TA sering masuk sebagai lampiran (.url shortcut, .html invoice
/// palsu). Tanpa regex crate: pindai substring, hentikan di delimiter.
/// Baca dibatasi 256KB, maks 5 URL unik per file (hemat kuota GSB/URLScan).
fn extract_urls(path: &Path) -> Vec<String> {
    const MAX_READ: u64 = 256 * 1024;
    const MAX_URLS: usize = 5;
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return vec![],
    };
    let mut buf = Vec::new();
    if file.take(MAX_READ).read_to_end(&mut buf).is_err() {
        return vec![];
    }
    let text = String::from_utf8_lossy(&buf);
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < text.len() && out.len() < MAX_URLS {
        let rest = &text[i..];
        // Ambil kemunculan paling awal dari kedua skema (jangan prioritaskan
        // https: http://a lalu https://b harus kena dua-duanya).
        let start = rest
            .find("https://")
            .into_iter()
            .chain(rest.find("http://"))
            .min()
            .map(|s| i + s);
        let start = match start {
            Some(s) => s,
            None => break,
        };
        let mut end = start;
        for (j, c) in text[start..].char_indices() {
            if c.is_whitespace() || "\"'<>(),;\\".contains(c) {
                break;
            }
            end = start + j + c.len_utf8();
        }
        let url = text[start..end].trim_end_matches(|c| c == '.' || c == ')' || c == ',').to_string();
        if url.len() > 10 && !out.contains(&url) {
            out.push(url);
        }
        i = end.max(start + 1);
    }
    out
}

/// Ekstensi yang memicu sensor phishing (selain tetap/divert jalur malware).
/// Bentuk sama dengan payload uji E3 (rule 100002) yang dipakai benchmark.
fn build_phishing_payload(args: &Args, path: &Path, url: &str) -> serde_json::Value {
    build_phishing_payload_with_src(args, path, url, "0.0.0.0", "file_sensor")
}

fn build_phishing_payload_with_src(
    args: &Args,
    path: &Path,
    url: &str,
    srcip: &str,
    source: &str,
) -> serde_json::Value {
    serde_json::json!({
        "rule": {"id": "100002", "level": 10, "description": "Phishing URL detected."},
        "agent": {"id": args.agent_id, "name": args.agent_name},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": {
            "url": url,
            "srcip": srcip,
            "source": source,
            "event_type": "phishing_url",
            "source_file": path.to_string_lossy()
        }
    })
}

/// Parse 1 baris log phishing eksternal (JSON `/var/log/phishing-events.log` atau Squid access.log).
/// Mengembalikan `(url, srcip, source)` bila baris memuat indikator URL `http(s)://`.
fn parse_phishing_log_line(line: &str) -> Option<(String, String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(ev_type) = v.get("event_type").and_then(|x| x.as_str()) {
                if ev_type != "phishing_url" {
                    return None;
                }
            }
            let url = v
                .pointer("/data/url")
                .or_else(|| v.get("url"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| s.starts_with("https://") || s.starts_with("http://"))?;
            let srcip = v
                .pointer("/data/srcip")
                .or_else(|| v.get("srcip"))
                .or_else(|| v.get("client_ip"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("0.0.0.0");
            let source = v
                .pointer("/data/source")
                .or_else(|| v.get("source"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("phishing_log");
            return Some((url.to_string(), srcip.to_string(), source.to_string()));
        }
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let url = tokens
        .iter()
        .copied()
        .find(|t| t.starts_with("https://") || t.starts_with("http://"))?
        .trim_end_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
    if url.len() <= 10 {
        return None;
    }
    let srcip = tokens
        .get(2)
        .copied()
        .filter(|t| t.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or("0.0.0.0");
    Some((url.to_string(), srcip.to_string(), "proxy_squid".to_string()))
}

fn spawn_phishing_log_tailer(
    log_paths: Vec<PathBuf>,
    http: reqwest::Client,
    args: Args,
    poll_token: String,
) {
    info!(?log_paths, "sensor tail log phishing aktif");
    tokio::spawn(async move {
        let mut offsets: HashMap<PathBuf, u64> = HashMap::new();
        for p in &log_paths {
            let init_len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            offsets.insert(p.clone(), init_len);
        }
        let mut seen: HashMap<String, std::time::Instant> = HashMap::new();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = std::time::Instant::now();
            seen.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
            for p in &log_paths {
                let Ok(meta) = std::fs::metadata(p) else {
                    continue;
                };
                let cur_len = meta.len();
                let prev_off = offsets.get(p).copied().unwrap_or(0);
                let start_off = if cur_len < prev_off { 0 } else { prev_off };
                if cur_len == start_off {
                    continue;
                }
                let Ok(mut f) = File::open(p) else {
                    continue;
                };
                if f.seek(SeekFrom::Start(start_off)).is_err() {
                    continue;
                }
                let mut reader = BufReader::new(f);
                let mut buf = String::new();
                while let Ok(n) = reader.read_line(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if let Some((url, srcip, source)) = parse_phishing_log_line(&buf) {
                        let key = url.to_lowercase();
                        if !seen.contains_key(&key) {
                            seen.insert(key, now);
                            let payload = build_phishing_payload_with_src(&args, p, &url, &srcip, &source);
                            post_payload_with_retry(
                                &http,
                                &args.phishing_webhook,
                                &args.webhook_secret,
                                &poll_token,
                                &payload,
                                &url,
                            )
                            .await;
                        }
                    }
                    buf.clear();
                }
                if let Ok(pos) = reader.stream_position() {
                    offsets.insert(p.clone(), pos);
                }
            }
        }
    });
}

/// Retry 3x backoff dipakai jalur malware, phishing, maupun sensor process-chain.
/// ponytail: client dipakai ulang (satu connection pool). Dulu tiap POST
/// bikin Client baru (rebuild TLS config + pool) = CPU + alokasi sia-sia,
/// apalagi saat event storm.
const MAX_SPOOL_ITEMS: usize = 200;

fn spool_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn event_spool_path() -> PathBuf {
    get_quarantine_dir().join("event-spool.jsonl")
}

fn spool_event_to_path(spool_path: &Path, webhook: &str, payload: &serde_json::Value) {
    let _guard = spool_lock().lock().unwrap();
    if let Some(parent) = spool_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut lines: Vec<String> = if let Ok(content) = std::fs::read_to_string(spool_path) {
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect()
    } else {
        Vec::new()
    };
    let entry = serde_json::json!({ "webhook": webhook, "payload": payload });
    if let Ok(line) = serde_json::to_string(&entry) {
        lines.push(line);
        if lines.len() > MAX_SPOOL_ITEMS {
            let drain = lines.len() - MAX_SPOOL_ITEMS;
            lines.drain(..drain);
        }
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        let _ = std::fs::write(spool_path, body);
    }
}

async fn replay_spool_from_path(
    spool_path: &Path,
    client: &reqwest::Client,
    webhook_secret: &str,
    poll_token: &str,
    max_batch: usize,
) -> usize {
    let lines: Vec<String> = {
        let _guard = spool_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Ok(content) = std::fs::read_to_string(spool_path) else {
            return 0;
        };
        let collected: Vec<String> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect();
        let _ = std::fs::remove_file(spool_path);
        collected
    };
    if lines.is_empty() {
        return 0;
    }

    let mut replayed = 0usize;
    let mut remaining: Vec<String> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if replayed >= max_batch {
            remaining.extend(lines[idx..].iter().cloned());
            break;
        }
        let Ok(item) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(wh) = item.get("webhook").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(payload) = item.get("payload") else {
            continue;
        };
        match post_to_n8n(client, wh, webhook_secret, poll_token, payload).await {
            Ok(_) => replayed += 1,
            Err(_) => {
                remaining.extend(lines[idx..].iter().cloned());
                break;
            }
        }
    }

    if !remaining.is_empty() {
        let _guard = spool_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut combined = remaining;
        if let Ok(newer) = std::fs::read_to_string(spool_path) {
            combined.extend(
                newer
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| l.to_string()),
            );
        }
        let _ = std::fs::write(spool_path, format!("{}\n", combined.join("\n")));
    }
    replayed
}

pub(crate) async fn post_payload_with_retry(
    client: &reqwest::Client,
    webhook: &str,
    webhook_secret: &str,
    poll_token: &str,
    payload: &serde_json::Value,
    target_label: &str,
) -> bool {
    for attempt in 1..=3 {
        match post_to_n8n(client, webhook, webhook_secret, poll_token, payload).await {
            Ok(_) => return true,
            Err(e) => {
                warn!(attempt, target = %target_label, error = %e, "POST gagal, retry");
                tokio::time::sleep(Duration::from_secs(attempt)).await;
            }
        }
    }
    error!(target = %target_label, "POST gagal 3x, spool event ke disk");
    if !cfg!(test) {
        spool_event_to_path(&event_spool_path(), webhook, payload);
    }
    false
}

async fn post_with_retry(
    client: &reqwest::Client,
    webhook: &str,
    webhook_secret: &str,
    poll_token: &str,
    payload: &serde_json::Value,
    path: &Path,
) -> bool {
    let label = path.display().to_string();
    post_payload_with_retry(client, webhook, webhook_secret, poll_token, payload, &label).await
}

async fn post_to_n8n(
    client: &reqwest::Client,
    webhook: &str,
    webhook_secret: &str,
    poll_token: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    let mut req = client.post(webhook).json(payload);
    if !webhook_secret.is_empty() {
        req = req.header("X-SOAR-Webhook-Secret", webhook_secret);
    }
    if !poll_token.is_empty() {
        req = req.bearer_auth(poll_token);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let preview: String = body.chars().take(200).collect();
        anyhow::bail!("n8n webhook {} -> {} body: {}", webhook, status, preview);
    }
    info!(status = %status, "POST ok ke n8n");
    Ok(())
}

fn is_benign_export_media(path: &Path) -> bool {
    let lower_raw = path.to_string_lossy().to_lowercase();
    let lower = lower_raw.replace('\\', "/");

    // Hanya berlaku untuk struktur folder ekspor Telegram / media chat
    let in_export_media_dir = lower.contains("/chatexport_")
        && (lower.contains("/photos/")
            || lower.contains("/video_files/")
            || lower.contains("/stickers/")
            || lower.contains("/images/")
            || lower.contains("/css/"));

    if !in_export_media_dir {
        return false;
    }

    // JANGAN abaikan jika penyamaran ekstensi ganda (mis. foto.jpg.exe)
    if has_deceptive_double_extension(path) {
        return false;
    }

    // JANGAN abaikan jika memiliki ekstensi eksekutabel, skrip, arsip, atau makro
    const DANGEROUS_OR_CONTAINER_EXT: &[&str] = &[
        ".exe", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".scr", ".pif", ".hta", ".cpl", ".msi", ".msp", ".dll",
        ".jar", ".apk", ".bin", ".elf", ".run", ".sh", ".bash", ".deb", ".rpm",
        ".app", ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img", ".dmg",
        ".docm", ".xlsm", ".pptm",
    ];
    if DANGEROUS_OR_CONTAINER_EXT.iter().any(|&e| lower.ends_with(e)) {
        return false;
    }

    // JANGAN abaikan jika file memiliki izin eksekusi (Unix exec bit)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.permissions().mode() & 0o111 != 0 {
                return false;
            }
        }
    }

    // Verifikasi bahwa ekstensi memang berupa media pasif / aset statis murni
    // (.svg dikecualikan karena dapat memuat JavaScript / HTML smuggling)
    const BENIGN_MEDIA_EXT: &[&str] = &[
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico",
        ".mp4", ".mkv", ".avi", ".mov", ".webm", ".mp3", ".wav", ".ogg",
        ".m4a", ".opus", ".css", ".ttf", ".woff", ".woff2",
    ];
    BENIGN_MEDIA_EXT.iter().any(|&e| lower.ends_with(e))
}

fn should_ignore(path: &Path) -> bool {
    // Triage media ekspor Telegram: abaikan foto/video pasif di subfolder media,
    // tapi TETAP loloskan .exe, skrip, arsip zip, double-extension, dan file di files/.
    if is_benign_export_media(path) {
        return true;
    }

    // Filter noise FIM; .iso/.dmg dan /var/tmp/ SENGAJA tidak diabaikan karena
    // merupakan vektor Mark-of-the-Web bypass (T1553.005) & staging malware Linux.
    let lower_raw = path.to_string_lossy().to_lowercase();
    let lower = lower_raw.replace('\\', "/");

    // File name spesifik Windows / macOS yang sering jadi noise FIM
    let fname = lower.split('/').last().unwrap_or("");
    if fname == "desktop.ini" || fname == "thumbs.db" || fname == ".ds_store" {
        return true;
    }
    // File staging sementara Chromium di Linux (mis. .org.chromium.Chromium.2fzoj6)
    let orig_fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(suffix) = orig_fname.strip_prefix(".org.chromium.Chromium.") {
        if suffix.len() == 6 && suffix.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    const NOISY_EXT: &[&str] = &[
        ".ds_store",
        ".thumbs.db",
        // sqlite WAL/SHM (browser, IDE, dsb) churn tiap detik
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".tmp",
        ".log",
        ".swp",
        // download parsial browser
        ".part",
        ".crdownload",
        ".download",
        ".opdownload",
        ".filepart",
        ".partial",
    ];
    if NOISY_EXT.iter().any(|e| lower.ends_with(e)) {
        return true;
    }
    if lower.ends_with('~') {
        return true;
    }
    const NOISY_PREFIXES: &[&str] = &[
        "/tmp/",
        "/var/cache/",
        "/var/log/",
        "/tmp/runc-process",
        "/tmp/claude-",
        "/tmp/.vscode-",
        "/tmp/node-compile-cache",
        "/tmp/v8-compile-cache",
        "/tmp/.bun/",
        "/tmp/org.chromium",
        "/tmp/com.brave",
        "/tmp/mozilla-",
    ];
    NOISY_PREFIXES.iter().any(|p| lower.starts_with(p))
        || {
            // Hindari mirror Wine, repo git, node_modules, hidden .cache, dan Recycle Bin.
            // Substring generik "/cache/" tidak diblokir agar folder user bernama cache tidak menjadi blindspot.
            const NOISY_CONTAINS: &[&str] = &[
                "/dosdevices/",
                "/.git/",
                "/node_modules/",
                "/__pycache__/",
                "/.cache/",
                "/$recycle.bin/",
                "/system volume information/",
            ];
            NOISY_CONTAINS.iter().any(|p| lower.contains(p))
        }
}

/// File dianggap selesai ditulis kalau ukurannya stabil 2x poll berurutan.
/// Tunggu maksimal ~8 detik; lewat itu skip (event modify berikutnya retrigger).
///
/// ponytail: FP 18 Sep — browser/Telegram tulis file bertahap (chunk per
/// detik); sleep 300ms bikin tiap chunk di-hash + POST (duplikat, hash
/// parsial, bahkan hash file kosong e3b0c44...). Tunggu stabil dulu.
/// Upgrade path: coalescing event per-path kalau volume tinggi.
const SETTLE_POLL_MS: u64 = 500;
const SETTLE_STABLE_NEEDED: u32 = 2;
const SETTLE_MAX_POLLS: u32 = 16;

/// Debounce per path: chunk duplikat dalam 60 detik = satu file yang sama.
/// Rename (.part -> final) beda path jadi tetap lolos.
const DEBOUNCE_SECS: u64 = 60;

async fn wait_settled(path: &Path) -> bool {
    let mut last_len: Option<u64> = None;
    let mut stable = 0u32;
    for _ in 0..SETTLE_MAX_POLLS {
        let len = match std::fs::metadata(path) {
            Ok(m) => m.len(),
            Err(_) => return false, // hilang di tengah tulis (rename/unlink)
        };
        if Some(len) == last_len {
            stable += 1;
            if stable >= SETTLE_STABLE_NEEDED {
                return true;
            }
        } else {
            stable = 0;
            last_len = Some(len);
        }
        tokio::time::sleep(Duration::from_millis(SETTLE_POLL_MS)).await;
    }
    false
}

/// Hitung jumlah direktori di bawah root TANPA mengikuti symlink, berhenti
/// setelah `limit` (hemat: cuma butuh tahu "kegedean atau tidak").
///
/// ponytail: gotcha 16 Sep 2026 — notify RecursiveMode::Recursive masuk ke
/// symlink Wine (dosdevices/z: -> /) di disk /run/media, bikin 515 ribu
/// inotify watch + RSS 490MB + CPU 95%. Walk ini pakai symlink_metadata
/// (tidak follow) supaya symlink tidak dihitung dan tidak dimasuki.
/// Upgrade path: allowlist mount removable kalau batas kasar ini kepentok.
fn count_dirs_bounded(root: &Path, limit: usize) -> usize {
    let mut count = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            // symlink_metadata: symlink tidak di-follow, jadi dosdevices/z:
            // terhitung sebagai 1 file dan TIDAK dimasuki.
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_dir() {
                count += 1;
                if count >= limit {
                    return count;
                }
                stack.push(p);
            }
        }
    }
    count
}

/// Batas direktori per watch root. Flashdisk asli isinya ratusan direktori;
/// disk game/Wine (GamesRavi) ratusan ribu -> tolak dengan warn, bukan hang.
const MAX_WATCH_DIRS: usize = 5000;

/// Kandidat mount yang dipantau real-time (di luar watch path tetap).
/// Parity drive/watcher: Linux punya `/run/media/<user>` (flashdisk), Windows
/// tidak punya padanan sampai 15 Okt (Ramnit di G:\ lolos). Windows enumerasi
/// disk non-system (removable + HDD eksternal) via `sysinfo::Disks` (dependensi
/// yang sudah ada, tanpa crate baru).
#[cfg(unix)]
fn candidate_mounts() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(user) = std::env::var("USER") {
        let u = user.trim();
        if !u.is_empty() && u != "root" {
            roots.push(PathBuf::from(format!("/run/media/{}", u)));
            roots.push(PathBuf::from(format!("/media/{}", u)));
        }
    }
    // Saat agent jalan sebagai root (systemd service), enumerasi semua user di /run/media/* dan /media/*
    for base in ["/run/media", "/media"] {
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                let p = entry.path();
                if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_dir()).unwrap_or(false)
                    && !roots.contains(&p)
                {
                    roots.push(p);
                }
            }
        }
    }
    let mut out = Vec::new();
    for usb_root in roots {
        if let Ok(entries) = std::fs::read_dir(&usb_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                let is_real_dir = std::fs::symlink_metadata(&p)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false);
                if is_real_dir && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[cfg(windows)]
fn candidate_mounts() -> Vec<PathBuf> {
    use sysinfo::Disks;
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let system = system.to_ascii_uppercase();
    Disks::new_with_refreshed_list()
        .list()
        .iter()
        .filter(|d| {
            let mp = d.mount_point().to_string_lossy().to_ascii_uppercase();
            !mp.starts_with(&system) && d.is_removable()
        })
        .map(|d| d.mount_point().to_path_buf())
        .collect()
}

/// Root scan terjadwal: pakai `--scan-roots` kalau diisi, kalau tidak ikut
/// `--watch`. Dipisah jadi fungsi murni supaya bisa diuji tanpa spawn task.
fn resolve_scan_roots(scan_roots: &Option<Vec<String>>, watch: &[PathBuf]) -> Vec<String> {
    scan_roots
        .clone()
        .unwrap_or_else(|| watch.iter().map(|p| p.display().to_string()).collect())
}

fn command_target_allowed(target: &Path, roots: &[PathBuf], action: &str) -> bool {
    if action == "restore" || action == "unquarantine" {
        return target.is_absolute()
            && !target.components().any(|c| matches!(c, std::path::Component::ParentDir));
    }
    let Ok(metadata) = std::fs::symlink_metadata(target) else {
        return false;
    };
    if metadata.file_type().is_symlink() {
        return false;
    }
    if action == "quarantine" && !metadata.is_file() {
        return false;
    }
    if action == "scan" && !metadata.is_dir() {
        return false;
    }
    let Ok(resolved_target) = std::fs::canonicalize(target) else {
        return false;
    };
    // ponytail: scan boleh ke path absolut mana pun (termasuk drive root dan
    // folder spesifik di drive eksternal — bukti Ramnit 15 Okt: walk root G:\
    // berhenti di cap 2000 sebelum mencapai folder yang terinfeksi, jadi
    // analis butuh memindai subfolder langsung). Aman karena scan cuma
    // hash read-only + laporan ringkasan (tanpa karantina per-file), dibatasi
    // MAX_SCAN_FILES, dan server memvalidasi ulang absolut + tanpa `..`.
    // Quarantine TETAP harus di watch root (aksi destruktif).
    // Upgrade path: allowlist per-drive kalau batas ini kepentok.
    if action == "scan" {
        return target.is_absolute()
            && !target.components().any(|c| {
                matches!(c, std::path::Component::ParentDir)
            });
    }
    roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|resolved_root| resolved_target.starts_with(resolved_root))
            .unwrap_or(false)
    })
}

fn discover_default_watch_paths(home: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let s = p.to_string_lossy().to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    };

    push_unique(PathBuf::from(home).join("Downloads"));
    push_unique(PathBuf::from(home).join("Desktop"));

    #[cfg(unix)]
    let user_roots = ["/home", "/Users"];
    #[cfg(windows)]
    let user_roots = ["C:\\Users"];

    for root in user_roots {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                let is_dir = std::fs::symlink_metadata(&p)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false);
                if !is_dir {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(name.as_str(), "default" | "default user" | "all users" | "shared") {
                    continue;
                }
                push_unique(p.join("Downloads"));
                push_unique(p.join("Desktop"));
            }
        }
    }
    out
}

fn build_command_ack_payload(
    cmd_id: &str,
    agent_id: &str,
    ok: bool,
    output: &str,
) -> serde_json::Value {
    serde_json::json!({
        "id": cmd_id,
        "agent_id": agent_id,
        "status": if ok { "succeeded" } else { "failed" },
        "ok": ok,
        "output": output,
    })
}

fn should_retry_ack_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

async fn send_command_ack_with_retry(
    client: &reqwest::Client,
    base: &str,
    poll_token: &str,
    cmd_id: &str,
    agent_id: &str,
    ok: bool,
    output: &str,
    backoff_base: Duration,
) -> bool {
    let url = format!("{}/api/commands/ack", base.trim_end_matches('/'));
    let payload = build_command_ack_payload(cmd_id, agent_id, ok, output);
    const MAX_ATTEMPTS: usize = 3;
    for attempt in 1..=MAX_ATTEMPTS {
        match client
            .post(&url)
            .bearer_auth(poll_token)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    info!(cmd_id = %cmd_id, ok = ok, "ACK command terkirim");
                    return true;
                }
                let body = resp.text().await.unwrap_or_default();
                let body_preview: String = body.chars().take(200).collect();
                if should_retry_ack_status(status) && attempt < MAX_ATTEMPTS {
                    warn!(status = %status, cmd_id = %cmd_id, attempt, "ACK command sementara gagal, retry");
                } else {
                    warn!(status = %status, body = %body_preview, cmd_id = %cmd_id, "server menolak ACK command");
                    return false;
                }
            }
            Err(e) => {
                if attempt < MAX_ATTEMPTS {
                    warn!(error = %e, cmd_id = %cmd_id, attempt, "kirim ACK command gagal, retry");
                } else {
                    warn!(error = %e, cmd_id = %cmd_id, "kirim ACK command gagal");
                    return false;
                }
            }
        }
        tokio::time::sleep(backoff_base * attempt as u32).await;
    }
    false
}

async fn send_command_ack(
    client: &reqwest::Client,
    base: &str,
    poll_token: &str,
    cmd_id: &str,
    agent_id: &str,
    ok: bool,
    output: &str,
) {
    let _ = send_command_ack_with_retry(
        client,
        base,
        poll_token,
        cmd_id,
        agent_id,
        ok,
        output,
        Duration::from_secs(1),
    )
    .await;
}

fn init_pqc_tls_provider() {
    // Gunakan aws-lc-rs sebagai crypto provider rustls (mendukung hybrid PQC X25519MLKEM768).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn resolve_phishing_webhook(webhook: &str, explicit: &str) -> String {
    let exp = explicit.trim();
    if !exp.is_empty() {
        return exp.to_string();
    }
    let wh = webhook.trim().trim_end_matches('/');
    if let Some(prefix) = wh.strip_suffix("/webhook/wazuh-alert") {
        return format!("{prefix}/webhook/wazuh-phishing");
    }
    if let Some(prefix) = wh.strip_suffix("/api/agent/webhook/alert") {
        return format!("{prefix}/api/agent/webhook/phishing");
    }
    "http://127.0.0.1:5678/webhook/wazuh-phishing".to_string()
}

#[tokio::main]
async fn main() -> Result<()> {
    init_pqc_tls_provider();

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let mut args = Args::parse();
    if args.webhook_secret.is_empty() {
        args.webhook_secret = std::env::var("N8N_WEBHOOK_SECRET").unwrap_or_default();
    }
    args.phishing_webhook = resolve_phishing_webhook(&args.webhook, &args.phishing_webhook);

    // Watch paths default lintas-OS: USERPROFILE pada Windows, HOME pada Unix,
    // plus enumerasi user directories (/home/*, /Users/*, C:\Users\*) saat jalan sebagai service root/SYSTEM.
    #[cfg(windows)]
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Public".to_string());
    #[cfg(unix)]
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let default_watch = discover_default_watch_paths(&home);
    // USB path /run/media/<user> ditangani khusus non-recursive biar tidak hang autofs, lihat bawah
    let watch_paths: Vec<PathBuf> = args
        .watch
        .clone()
        .unwrap_or(default_watch)
        .into_iter()
        .map(PathBuf::from)
        .collect();

    // Filter hanya yang ada, tapi log yang tidak ada (USB belum colok itu normal)
    #[allow(unused_mut)]
    let (mut existing, missing): (Vec<PathBuf>, Vec<PathBuf>) =
        watch_paths.into_iter().partition(|p| p.exists());
    if !missing.is_empty() {
        warn!(?missing, "watch path tidak ada, skip (USB belum colok?)");
    }
    #[cfg(unix)]
    if existing.is_empty() && args.watch.is_none() && Path::new("/var/tmp").is_dir() {
        warn!("tidak ada folder Downloads/Desktop user ditemukan, fallback ke /var/tmp");
        existing.push(PathBuf::from("/var/tmp"));
    }
    let watch_paths = existing;
    if watch_paths.is_empty() {
        anyhow::bail!("tidak ada watch path yang ada: {:?}", args.watch);
    }

    info!(?watch_paths, webhook = %args.webhook, phishing_webhook = %args.phishing_webhook, agent = %args.agent_name, "soar-agent Rust start");

    // Debounce: jangan kirim dua kali untuk file yang sama dalam 60 detik
    let last_sent: Arc<Mutex<HashMap<PathBuf, std::time::Instant>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let in_flight: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let watcher = Arc::new(Mutex::new(notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        if let Ok(event) = res {
            let _ = tx.send(event);
        }
    })?));

    for p in &watch_paths {
        match watcher.lock().unwrap().watch(p, RecursiveMode::Recursive) {
            Ok(_) => info!(path = %p.display(), "watching"),
            Err(e) => warn!(path = %p.display(), error = %e, "gagal watch, skip"),
        }
    }

    let canaries = init_canaries(&watch_paths);

    // Drive/mount watcher (saran dospem: deteksi file malware dipindah dari
    // flashdisk). Parity lintas OS via `candidate_mounts()`: Linux `/run/media/
    // <user>`, Windows disk non-system. Mount baru otomatis di-watch RECURSIVE.
    // Ini nutup dua kelemahan lama: (1) flashdisk/drive colok belakangan tidak
    // ke-detect, (2) file di subfolder mount tidak ke-detect.
    // Upgrade path: udev/WM_DEVICECHANGE kalau polling 2s dirasa lambat.
    let watched_mounts: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    // Mount yang ditolak karena kegedean: ingat supaya tidak di-scan ulang
    // (dan tidak spam log) tiap poll 2 detik. Dibersihkan saat dicabut.
    let rejected_mounts: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let watcher = watcher.clone();
        let watched_mounts = watched_mounts.clone();
        let rejected_mounts = rejected_mounts.clone();
        tokio::spawn(async move {
            loop {
                for p in candidate_mounts() {
                    if watched_mounts.lock().unwrap().contains(&p)
                        || rejected_mounts.lock().unwrap().contains(&p)
                    {
                        continue;
                    }
                    // Tolak mount raksasa SEBELUM watch: disk game/Wine
                    // isinya ratusan ribu direktori (notify men-follow
                    // symlink dosdevices/z: -> /). Cek murah (<1 detik
                    // untuk flashdisk normal, berhenti di limit).
                    let n_dirs = count_dirs_bounded(&p, MAX_WATCH_DIRS + 1);
                    if n_dirs > MAX_WATCH_DIRS {
                        warn!(path = %p.display(), n_dirs, "mount terlalu besar, skip watch (bukan flashdisk?)");
                        rejected_mounts.lock().unwrap().push(p.clone());
                        continue;
                    }
                    match watcher.lock().unwrap().watch(&p, RecursiveMode::Recursive) {
                        Ok(_) => {
                            watched_mounts.lock().unwrap().push(p.clone());
                            info!(path = %p.display(), n_dirs, "drive mounted, watching (recursive)");
                        }
                        Err(e) => warn!(path = %p.display(), error = %e, "gagal watch mount"),
                    }
                }
                // Bersihkan mount yang sudah dicabut (unwatch beneran:
                // retain saja tidak melepas kernel watch = leak).
                let mounted = candidate_mounts();
                {
                    let mut wm = watched_mounts.lock().unwrap();
                    wm.retain(|p| {
                        if mounted.contains(p) {
                            true
                        } else {
                            info!(path = %p.display(), "drive dicabut, unwatch");
                            let _ = watcher.lock().unwrap().unwatch(p);
                            false
                        }
                    });
                }
                // Bersihkan juga daftar tolak untuk mount yang sudah pergi
                // (nama mount dipakai ulang oleh media lain).
                rejected_mounts.lock().unwrap().retain(|p| mounted.contains(p));
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    // Quarantine HTTP endpoint (alternatif Wazuh Active Response)
    // ponytail: minimal, tidak pakai axum dulu, pakai tokio mpsc sederhana
    // Untuk POC minggu ini cukup, nanti bisa ganti axum jika butuh.
    let fleet_poll_token_file = if args.fleet_poll_token_file.is_empty() {
        std::env::var("SOAR_FLEET_POLL_TOKEN_FILE")
            .map_err(|_| anyhow::anyhow!("SOAR_FLEET_POLL_TOKEN_FILE wajib diisi"))?
    } else {
        args.fleet_poll_token_file.clone()
    };
    let fleet_poll_token = std::fs::read_to_string(&fleet_poll_token_file)
        .map_err(|e| anyhow::anyhow!("gagal baca {}: {}", fleet_poll_token_file, e))?
        .trim()
        .to_string();
    if fleet_poll_token.len() < 32 {
        anyhow::bail!("SOAR_FLEET_POLL_TOKEN_FILE kosong atau terlalu pendek");
    }
    let quarantine_port = args.listen_port;
    let command_roots = watch_paths.clone();
    let command_mounts = watched_mounts.clone();
    let local_roots = command_roots.clone();
    let local_mounts = command_mounts.clone();
    let local_quarantine_token = fleet_poll_token.clone();
    tokio::spawn(async move {
        if let Err(e) = quarantine_server(
            quarantine_port,
            local_quarantine_token,
            local_roots,
            local_mounts,
        )
        .await
        {
            warn!(error = %e, "quarantine server gagal bind (port sudah dipakai?), agent tetap jalan tanpa quarantine HTTP");
        }
    });

    // Client khusus scan: hashing + POST laporan besar bisa lama, jadi timeout
    // jauh lebih panjang dari client heartbeat (5s).
    let scan_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;

    // Heartbeat metrik ke fleet-monitor (interval 60s, best-effort)
    let fleet_url = args.fleet_url.clone();
    let hb_id = args.agent_id.clone();
    let hb_name = args.agent_name.clone();
    let hb_interval = args.heartbeat_secs.max(5);
    let hb_poll_token = fleet_poll_token.clone();
    let args_hb_secret = args.webhook_secret.clone();
    let hb_watch_paths: Vec<String> = watch_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    tokio::spawn(async move {
        let poll_token = hb_poll_token;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build();
        let client = match client {
            Ok(c) => c,
            Err(_) => return,
        };
        let spool_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_else(|_| client.clone());
        let mut sys = System::new_all();
        loop {
            let os = if cfg!(target_os = "windows") {
                "windows"
            } else if cfg!(target_os = "macos") {
                "macos"
            } else {
                "linux"
            };

            sys.refresh_cpu();
            sys.refresh_memory();

            let cpu_pct = sys.global_cpu_info().cpu_usage();
            let ram_total_gb = sys.total_memory() as f64 / 1_073_741_824.0;
            let ram_used_gb = sys.used_memory() as f64 / 1_073_741_824.0;

            let qdir = get_quarantine_dir();
            let quarantined_files = collect_active_quarantine_records(&qdir);
            let payload = serde_json::json!({
                "id": hb_id,
                "name": hb_name,
                "version": env!("CARGO_PKG_VERSION"),
                "os": os,
                "ip": "",
                "watch_paths": hb_watch_paths,
                "quarantined_files": quarantined_files,
                "cpu_pct": (cpu_pct * 100.0).round() / 100.0,
                "ram_gb": {
                    "total": (ram_total_gb * 100.0).round() / 100.0,
                    "used": (ram_used_gb * 100.0).round() / 100.0,
                },
            });
            match client
                .post(&fleet_url)
                .bearer_auth(poll_token.as_str())
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    info!(fleet_url = %fleet_url, "heartbeat fleet ok");
                    let _ = replay_spool_from_path(
                        &event_spool_path(),
                        &spool_client,
                        &args_hb_secret,
                        poll_token.as_str(),
                        20,
                    )
                    .await;
                }
                Ok(resp) => warn!(status = %resp.status(), fleet_url = %fleet_url, "heartbeat fleet ditolak"),
                Err(e) => warn!(error = %e, fleet_url = %fleet_url, "heartbeat fleet gagal"),
            }
            tokio::time::sleep(Duration::from_secs(hb_interval)).await;
        }
    });

    // Polling command queue dipisah dari heartbeat (default 5s + wake-up instan
    // pasca-alert) agar perintah karantina dari n8n/dashboard cepat dieksekusi.
    let cmd_notify = Arc::new(Notify::new());
    {
        let cmd_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| scan_client.clone());
        let cmd_scan_client = scan_client.clone();
        let cmd_base = args
            .fleet_url
            .trim_end_matches("/api/heartbeat")
            .trim_end_matches('/')
            .to_string();
        let cmd_agent_id = args.agent_id.clone();
        let cmd_agent_name = args.agent_name.clone();
        let cmd_token = fleet_poll_token.clone();
        let cmd_roots = command_roots.clone();
        let cmd_mounts = command_mounts.clone();
        let poll_secs = args.command_poll_secs.max(1);
        let notify_rx = cmd_notify.clone();
        tokio::spawn(async move {
            loop {
                poll_and_execute_commands(
                    &cmd_client,
                    &cmd_scan_client,
                    &cmd_base,
                    &cmd_agent_id,
                    &cmd_agent_name,
                    &cmd_token,
                    &cmd_roots,
                    &cmd_mounts,
                )
                .await;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(poll_secs)) => {}
                    _ = notify_rx.notified() => {}
                }
            }
        });
    }

    // Scan terjadwal: menutup celah yang TIDAK bisa ditutup FIM, yaitu file
    // yang sudah ada di disk sebelum agent jalan, atau file yang masuk saat
    // agent mati (FIM hanya melihat event baru). Root default = watch path.
    // 0 = mati (default), supaya tidak mengagetkan agent existing.
    if args.scan_interval_secs > 0 {
        let roots = resolve_scan_roots(&args.scan_roots, &watch_paths);
        let base = args
            .fleet_url
            .trim_end_matches("/api/heartbeat")
            .trim_end_matches('/')
            .to_string();
        let id = args.agent_id.clone();
        let nm = args.agent_name.clone();
        let interval = args.scan_interval_secs;
        let client = scan_client.clone();
        let tok = fleet_poll_token.clone();
        info!(?roots, interval, "scan terjadwal aktif");
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(interval)).await;
                for root in &roots {
                    if !Path::new(root).is_dir() {
                        continue;
                    }
                    match do_scan(&client, &base, &tok, &id, &nm, root, "scheduled").await {
                        Ok(d) => info!(root = %root, detail = %d, "scan terjadwal OK"),
                        Err(e) => warn!(root = %root, error = %e, "scan terjadwal gagal"),
                    }
                    // Jeda antar-root: hindari spike CPU/panas saat hashing.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        });
    }

    // Satu HTTP client untuk semua POST jalur file (timeout > 15s upstream relay fleet-monitor).
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    // Sensor Process-Chain lokal (Sysmon Event ID 1 pada Windows, rule 110001..110044).
    process_chain::spawn_sysmon_monitor(
        http.clone(),
        args.webhook.clone(),
        args.webhook_secret.clone(),
        fleet_poll_token.clone(),
        args.agent_id.clone(),
        args.agent_name.clone(),
        args.process_chain_poll_secs,
    );

    if let Some(ref raw_logs) = args.phishing_log {
        let log_paths: Vec<PathBuf> = raw_logs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        if !log_paths.is_empty() {
            spawn_phishing_log_tailer(
                log_paths,
                http.clone(),
                args.clone(),
                fleet_poll_token.clone(),
            );
        }
    }
    let canaries = Arc::new(Mutex::new(canaries));
    let event_sem = Arc::new(tokio::sync::Semaphore::new(4));

    loop {
        let event = match rx.recv().await {
            Some(e) => e,
            None => break,
        };

        let is_remove = matches!(event.kind, EventKind::Remove(_));
        let is_create_or_modify = matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_));
        if !is_remove && !is_create_or_modify {
            continue;
        }

        for path in event.paths {
            // Prioritas tinggi: Deteksi dini Ransomware (Canary Decoy File Tampering - MITRE T1486),
            // termasuk jika ransomware menghapus/me-rename canary (EventKind::Remove).
            let canary_expected = canaries.lock().unwrap().get(&path).cloned();
            if let Some(expected_hash) = canary_expected {
                let tampered = if is_remove || !path.exists() {
                    true
                } else {
                    sha256_file(&path).map(|h| h != expected_hash).unwrap_or(true)
                };
                if tampered {
                    let current_hash = sha256_file(&path).unwrap_or_else(|_| "canary-removed".to_string());
                    error!(path = %path.display(), is_remove, "CANARY FILE TAMPERED! Indikasi serangan ransomware (MITRE T1486)");
                    let payload = build_canary_ransomware_payload(&args, &path, &current_hash);
                    let http_c = http.clone();
                    let wh = args.webhook.clone();
                    let sec = args.webhook_secret.clone();
                    let tok_c = fleet_poll_token.clone();
                    let p_clone = path.clone();
                    let notify_c = cmd_notify.clone();
                    tokio::spawn(async move {
                        if post_with_retry(&http_c, &wh, &sec, &tok_c, &payload, &p_clone).await {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            notify_c.notify_one();
                        }
                    });
                    // Pulihkan canary agar siap mendeteksi serangan lanjutan
                    let _ = std::fs::write(&path, CANARY_BYTES);
                    if let Ok(new_h) = sha256_file(&path) {
                        canaries.lock().unwrap().insert(path.clone(), new_h);
                    }
                }
                continue;
            }

            if is_remove || path.is_dir() || should_ignore(&path) {
                continue;
            }

            // Cek debounce & in-flight tanpa memblokir loop event (agar canary tidak pernah tertahan burst)
            let now = std::time::Instant::now();
            {
                let mut sent_map = last_sent.lock().unwrap();
                if let Some(last) = sent_map.get(&path) {
                    if now.duration_since(*last) < Duration::from_secs(DEBOUNCE_SECS) {
                        continue;
                    }
                }
                if sent_map.len() > 10_000 {
                    sent_map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(DEBOUNCE_SECS));
                    if sent_map.len() > 10_000 {
                        sent_map.clear();
                    }
                }
            }
            {
                let mut active = in_flight.lock().unwrap();
                if active.len() > 10_000 || !active.insert(path.clone()) {
                    continue;
                }
            }

            let sem_c = event_sem.clone();
            let http_c = http.clone();
            let args_c = args.clone();
            let tok_c = fleet_poll_token.clone();
            let notify_c = cmd_notify.clone();
            let last_sent_c = last_sent.clone();
            let in_flight_c = in_flight.clone();
            tokio::spawn(async move {
                struct InFlightGuard {
                    path: PathBuf,
                    set: Arc<Mutex<HashSet<PathBuf>>>,
                }
                impl Drop for InFlightGuard {
                    fn drop(&mut self) {
                        self.set.lock().unwrap().remove(&self.path);
                    }
                }
                let _guard = InFlightGuard {
                    path: path.clone(),
                    set: in_flight_c,
                };

                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return;
                };
                if !wait_settled(&path).await {
                    return;
                }
                if !path.exists() {
                    return;
                }
                if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) == 0 {
                    info!(path = %path.display(), "file kosong, skip (tunggu isi)");
                    return;
                }

                let lower = path.to_string_lossy().to_lowercase();
                let is_pure_url_file = lower.ends_with(".url") || lower.ends_with(".webloc");
                let is_desktop_file = lower.ends_with(".desktop");
                let is_phish_doc = lower.ends_with(".html")
                    || lower.ends_with(".htm")
                    || lower.ends_with(".eml")
                    || lower.ends_with(".svg");

                let mut phish_sent = false;
                if is_pure_url_file || is_desktop_file || is_phish_doc {
                    let urls = extract_urls(&path);
                    for url in &urls {
                        info!(url = %url, path = %path.display(), "URL -> webhook phishing");
                        let payload = build_phishing_payload(&args_c, &path, url);
                        if post_with_retry(&http_c, &args_c.phishing_webhook, &args_c.webhook_secret, &tok_c, &payload, &path).await {
                            phish_sent = true;
                        }
                    }
                    if is_pure_url_file && !urls.is_empty() {
                        if phish_sent {
                            last_sent_c.lock().unwrap().insert(path.clone(), std::time::Instant::now());
                        }
                        return;
                    }
                }

                let is_double_ext = has_deceptive_double_extension(&path);
                if is_double_ext {
                    warn!(path = %path.display(), "terdeteksi penyamaran ekstensi ganda (T1036.007)");
                }

                let hash = match sha256_file(&path) {
                    Ok(h) => h,
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "gagal hash, skip");
                        return;
                    }
                };

                let mut payload = build_payload(&args_c, &path, &hash);
                let mut pre_quarantined = false;

                // Local pre-containment untuk penyamaran ekstensi ganda (T1036.007):
                // amankan file di endpoint sebelum user sempat klik, tetap lapor ke n8n
                // agar Threat Intel + Telegram + opsi Restore tetap berjalan.
                if is_double_ext {
                    let path_str = path.to_string_lossy().to_string();
                    match do_quarantine(&path_str) {
                        Ok(dest) => {
                            pre_quarantined = true;
                            warn!(path = %path.display(), dest = %dest, "pre-containment karantina lokal ekstensi ganda");
                            if let Some(data_obj) = payload.get_mut("data").and_then(|v| v.as_object_mut()) {
                                data_obj.insert("pre_quarantined".to_string(), serde_json::json!(true));
                                data_obj.insert("quarantined_path".to_string(), serde_json::json!(dest));
                            }
                        }
                        Err(e) => {
                            warn!(path = %path.display(), error = %e, "pre-containment lokal gagal, lanjut alur normal");
                        }
                    }
                }

                info!(hash = %hash, path = %path.display(), pre_quarantined, "POST ke n8n");
                if post_with_retry(&http_c, &args_c.webhook, &args_c.webhook_secret, &tok_c, &payload, &path).await {
                    last_sent_c.lock().unwrap().insert(path.clone(), std::time::Instant::now());
                    if !pre_quarantined {
                        // Bangunkan command poller setelah n8n selesai TI lookup (~3s)
                        // agar auto-quarantine dieksekusi cepat tanpa menunggu siklus penuh.
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        notify_c.notify_one();
                    }
                }
            });
        }
    }

    Ok(())
}

async fn poll_and_execute_commands(
    client: &reqwest::Client,
    scan_client: &reqwest::Client,
    base: &str,
    agent_id: &str,
    agent_name: &str,
    poll_token: &str,
    command_roots: &[PathBuf],
    command_mounts: &Arc<Mutex<Vec<PathBuf>>>,
) {
    let commands_url = format!("{}/api/commands?agent_id={}", base, agent_id);
    match client
        .get(&commands_url)
        .bearer_auth(poll_token)
        .send()
        .await
    {
        Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
            warn!("poll commands ditolak: token agent tidak valid")
        }
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(v) => {
                if let Some(cmds) = v.get("commands").and_then(|c| c.as_array()) {
                    for cmd in cmds {
                        let cmd_id = cmd.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
                        let action = cmd.get("action").and_then(|a| a.as_str()).unwrap_or("");
                        let target = cmd.get("target").and_then(|t| t.as_str()).unwrap_or("");
                        if target.is_empty() {
                            send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, "target command kosong").await;
                            continue;
                        }
                        if action == "quarantine" {
                            let mut roots = command_roots.to_vec();
                            roots.extend(command_mounts.lock().unwrap().iter().cloned());
                            match execute_quarantine_idempotent(target, &roots) {
                                Ok(d) => {
                                    info!(action = "quarantine", target = %target, detail = %d, "perintah dashboard OK");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, true, &d).await;
                                }
                                Err(msg) => {
                                    warn!(action = "quarantine", target = %target, error = %msg, "perintah dashboard gagal");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, &msg).await;
                                }
                            }
                            continue;
                        }
                        if action == "scan" || action == "restore" || action == "unquarantine" {
                            let mut roots = command_roots.to_vec();
                            roots.extend(command_mounts.lock().unwrap().iter().cloned());
                            if !command_target_allowed(Path::new(target), &roots, action) {
                                let msg = "target command ditolak (bukan absolut / traversal / di luar watch root)";
                                warn!(action = %action, target = %target, "{msg}");
                                send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, msg).await;
                                continue;
                            }
                        }
                        match action {
                            "restore" | "unquarantine" => match do_restore(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, detail = %d, "perintah restore OK");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, true, &d).await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah restore gagal");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, &msg).await;
                                }
                            },
                            "sinkhole" => match do_sinkhole(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, dest = %d, "perintah dashboard OK");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, true, &d).await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah dashboard gagal");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, &msg).await;
                                }
                            },
                            "unsinkhole" => match do_unsinkhole(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, dest = %d, "perintah unsinkhole OK");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, true, &d).await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah unsinkhole gagal");
                                    send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, &msg).await;
                                }
                            },
                            "scan" => {
                                let c = scan_client.clone();
                                let b = base.to_string();
                                let id = agent_id.to_string();
                                let nm = agent_name.to_string();
                                let tgt = target.to_string();
                                let tok = poll_token.to_string();
                                let cid = cmd_id.clone();
                                tokio::spawn(async move {
                                    match do_scan(&c, &b, &tok, &id, &nm, &tgt, "on-demand").await {
                                        Ok(d) => {
                                            info!(action = "scan", target = %tgt, detail = %d, "perintah dashboard OK");
                                            send_command_ack(&c, &b, &tok, &cid, &id, true, &d).await;
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            warn!(action = "scan", target = %tgt, error = %msg, "perintah dashboard gagal");
                                            send_command_ack(&c, &b, &tok, &cid, &id, false, &msg).await;
                                        }
                                    }
                                });
                            }
                            _ => {
                                warn!(action = %action, "aksi queue tak dikenal, lewati");
                                send_command_ack(client, base, poll_token, &cmd_id, agent_id, false, "aksi queue tak dikenal").await;
                            }
                        }
                    }
                }
            }
            Err(e) => warn!(error = %e, "parse commands gagal"),
        },
        Ok(resp) => warn!(status = %resp.status(), "poll commands ditolak"),
        Err(e) => warn!(error = %e, "poll commands gagal"),
    }
}

async fn quarantine_server(
    port: u16,
    token: String,
    allowed_roots: Vec<PathBuf>,
    watched_mounts: Arc<Mutex<Vec<PathBuf>>>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    info!(addr = %addr, "quarantine HTTP listen");

    loop {
        let (mut socket, _) = listener.accept().await?;
        let request_token = token.clone();
        let request_roots = allowed_roots.clone();
        let request_mounts = watched_mounts.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(1024);
            let mut tmp = [0u8; 2048];
            let read_ok = tokio::time::timeout(Duration::from_secs(5), async {
                let mut expected_total: Option<usize> = None;
                while buf.len() < 16_384 {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => return false,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let header_str = String::from_utf8_lossy(&buf[..pos]);
                            let cl = header_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0)
                                .min(16_384);
                            expected_total = Some(pos + 4 + cl);
                        }
                    }
                    if let Some(total) = expected_total {
                        if buf.len() >= total {
                            break;
                        }
                    }
                }
                !buf.is_empty()
            })
            .await
            .unwrap_or(false);
            if !read_ok {
                return;
            }
            let req = String::from_utf8_lossy(&buf);
            let (status, body) = if !request_has_bearer(&req, &request_token) {
                (
                    "401 Unauthorized",
                    serde_json::json!({"error": "unauthorized"}).to_string(),
                )
            } else {
                let (action_opt, path_opt) = extract_action_and_path(&req);
                let action = action_opt.unwrap_or_else(|| "quarantine".to_string());
                match path_opt {
                    Some(p) => {
                        let mut roots = request_roots.clone();
                        roots.extend(request_mounts.lock().unwrap().iter().cloned());
                        if action == "restore" || action == "unquarantine" {
                            if !command_target_allowed(Path::new(&p), &roots, &action) {
                                (
                                    "400 Bad Request",
                                    serde_json::json!({"error": "target di luar watch root"}).to_string(),
                                )
                            } else {
                                match do_restore(&p) {
                                    Ok(detail) => (
                                        "200 OK",
                                        serde_json::json!({"status": "restored", "detail": detail}).to_string(),
                                    ),
                                    Err(e) => (
                                        "500 Internal Server Error",
                                        serde_json::json!({"error": e.to_string()}).to_string(),
                                    ),
                                }
                            }
                        } else if action == "quarantine" {
                            match execute_quarantine_idempotent(&p, &roots) {
                                Ok(dest) => (
                                    "200 OK",
                                    serde_json::json!({"status": "quarantined", "dest": dest}).to_string(),
                                ),
                                Err(msg) if msg.starts_with("target command ditolak") => (
                                    "400 Bad Request",
                                    serde_json::json!({"error": "target di luar watch root"}).to_string(),
                                ),
                                Err(msg) => (
                                    "500 Internal Server Error",
                                    serde_json::json!({"error": msg}).to_string(),
                                ),
                            }
                        } else {
                            (
                                "400 Bad Request",
                                serde_json::json!({"error": "aksi tidak dikenal"}).to_string(),
                            )
                        }
                    }
                    None => (
                        "400 Bad Request",
                        serde_json::json!({"error": "need {\"path\": \"...\"}"}).to_string(),
                    ),
                }
            };
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        });
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn request_has_bearer(request: &str, token: &str) -> bool {
    let expected = format!("Bearer {token}");
    let head = request.split("\r\n\r\n").next().unwrap_or(request);
    head.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.eq_ignore_ascii_case("authorization")
            && constant_time_eq(value.trim().as_bytes(), expected.as_bytes())
    })
}

fn extract_action_and_path(req: &str) -> (Option<String>, Option<String>) {
    let body_start = match req.find("\r\n\r\n").map(|i| i + 4) {
        Some(s) => s,
        None => return (None, None),
    };
    let body = &req[body_start..];
    let v: serde_json::Value = match serde_json::from_str(body.trim()) {
        Ok(val) => val,
        Err(_) => return (None, None),
    };
    let action = v.get("action").and_then(|a| a.as_str()).map(ToString::to_string);
    let path = v.get("path").and_then(|p| p.as_str()).map(ToString::to_string);
    (action, path)
}

#[allow(dead_code)]
fn extract_path(req: &str) -> Option<String> {
    extract_action_and_path(req).1
}

fn is_protected_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    const PROTECTED: &[&str] = &[
        "localhost",
        "localdomain",
        "local",
        "internal",
        "lan",
        "wazuh.com",
        "tailscale.com",
        "cloudflare.com",
        "github.com",
        "googleapis.com",
        "google.com",
        "virustotal.com",
        "abuse.ch",
        "telegram.org",
        "ubuntu.com",
        "debian.org",
        "nixos.org",
        "microsoft.com",
        "windowsupdate.com",
        "apple.com",
    ];
    PROTECTED
        .iter()
        .any(|p| d == *p || d.ends_with(&format!(".{p}")))
}

fn validate_sinkhole_domain(domain: &str) -> Result<String> {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty()
        || dom.len() > 253
        || dom.starts_with('.')
        || dom.starts_with('-')
        || dom.contains("..")
        || dom.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        || dom.parse::<std::net::IpAddr>().is_ok()
        || !dom.contains('.')
    {
        anyhow::bail!("domain tidak valid: {}", domain);
    }
    if is_protected_domain(&dom) {
        anyhow::bail!("domain kritis dilindungi: {}", dom);
    }
    Ok(dom)
}

fn sinkhole_hosts_file(hosts_path: &Path, domain: &str) -> Result<String> {
    let dom = validate_sinkhole_domain(domain)?;
    let entry = format!("0.0.0.0 {} # soar-sinkhole", dom);
    let www_entry = (!dom.starts_with("www.")).then(|| format!("0.0.0.0 www.{} # soar-sinkhole", dom));
    let content = std::fs::read_to_string(hosts_path).unwrap_or_default();
    let has_dom = content.lines().any(|l| l.trim() == entry);
    let has_www = www_entry
        .as_ref()
        .map(|w| content.lines().any(|l| l.trim() == w))
        .unwrap_or(true);
    if has_dom && has_www {
        info!(domain = %dom, "sinkhole sudah ada, lewati");
        return Ok(entry);
    }
    let backup = format!("{}.soar-bak", hosts_path.display());
    if hosts_path.exists() && !Path::new(&backup).exists() {
        let _ = std::fs::copy(hosts_path, &backup);
    }
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(hosts_path)?;
    if !content.is_empty() && !content.ends_with('\n') {
        writeln!(f)?;
    }
    if !has_dom {
        writeln!(f, "{}", entry)?;
    }
    if let Some(ref w) = www_entry {
        if !has_www {
            writeln!(f, "{}", w)?;
        }
    }
    info!(domain = %dom, "sinkholed via hosts");
    Ok(entry)
}

/// Sinkhole domain ke 0.0.0.0 di hosts file (perintah dashboard via queue).
/// Idempoten: entry ganda tidak ditulis ulang. Butuh privilege tulis hosts.
fn do_sinkhole(domain: &str) -> Result<String> {
    #[cfg(unix)]
    let hosts_path = Path::new("/etc/hosts");
    #[cfg(windows)]
    let hosts_path = Path::new("C:\\Windows\\System32\\drivers\\etc\\hosts");
    sinkhole_hosts_file(hosts_path, domain)
}

fn unsinkhole_hosts_file(hosts_path: &Path, domain: &str) -> Result<String> {
    let dom = validate_sinkhole_domain(domain)?;
    let content = std::fs::read_to_string(hosts_path)?;
    let www_dom = format!("www.{}", dom);
    let mut removed = 0usize;
    let mut kept: Vec<&str> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let is_soar_mark = trimmed.contains("# soar-sinkhole") || trimmed.contains("# WAZUH-SOAR-SINKHOLE");
        let mut parts = trimmed.split_whitespace();
        let ip = parts.next().unwrap_or("");
        let host = parts.next().unwrap_or("");
        if is_soar_mark && ip == "0.0.0.0" && (host.eq_ignore_ascii_case(&dom) || host.eq_ignore_ascii_case(&www_dom)) {
            removed += 1;
            continue;
        }
        kept.push(line);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    std::fs::write(hosts_path, out)?;
    info!(domain = %dom, removed, "unsinkholed via hosts");
    Ok(format!("unsinkholed {} ({} entries removed)", dom, removed))
}

/// Hapus entri sinkhole milik SOAR untuk domain tertentu dari hosts file.
fn do_unsinkhole(domain: &str) -> Result<String> {
    #[cfg(unix)]
    let hosts_path = Path::new("/etc/hosts");
    #[cfg(windows)]
    let hosts_path = Path::new("C:\\Windows\\System32\\drivers\\etc\\hosts");
    unsinkhole_hosts_file(hosts_path, domain)
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct QuarantineRecord {
    quarantined: String,
    original: String,
    timestamp: i64,
}

fn is_writable_dir(p: &Path) -> bool {
    if std::fs::create_dir_all(p).is_err() {
        return false;
    }
    let probe = p.join(format!(".write-probe-{}", std::process::id()));
    if std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(probe);
        true
    } else {
        false
    }
}

fn get_quarantine_dir() -> PathBuf {
    #[cfg(unix)]
    let candidates = {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/var/lib".to_string());
        let fallback = format!("{}/.soar-quarantine", home);
        vec![
            PathBuf::from("/var/ossec/quarantine"),
            PathBuf::from("/var/lib/soar-agent/quarantine"),
            PathBuf::from(&fallback),
        ]
    };
    #[cfg(windows)]
    let candidates = {
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\ProgramData".to_string());
        let fallback = format!("{}\\AppData\\Local\\soar-quarantine", home);
        vec![
            PathBuf::from("C:\\ProgramData\\soar-quarantine"),
            PathBuf::from(&fallback),
        ]
    };
    let chosen = candidates
        .into_iter()
        .find(|p| is_writable_dir(p))
        .unwrap_or_else(|| {
            #[cfg(unix)]
            {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/var/lib".to_string());
                PathBuf::from(format!("{}/.soar-quarantine", home))
            }
            #[cfg(windows)]
            {
                PathBuf::from("C:\\ProgramData\\soar-quarantine")
            }
        });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o700));
    }
    chosen
}

fn is_cross_device_error(e: &std::io::Error) -> bool {
    // Unix EXDEV = 18; Windows ERROR_NOT_SAME_DEVICE = 17
    matches!(e.raw_os_error(), Some(18) | Some(17))
}

fn move_file_cross_device(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::rename(src, dst).or_else(|e| {
        if !is_cross_device_error(&e) {
            return Err(e);
        }
        std::fs::copy(src, dst)?;
        if let Err(rm_err) = std::fs::remove_file(src) {
            let _ = std::fs::remove_file(dst);
            return Err(rm_err);
        }
        Ok(())
    })
}

fn read_quarantine_manifest(qdir: &Path) -> Vec<QuarantineRecord> {
    let mpath = qdir.join("manifest.json");
    if let Ok(content) = std::fs::read_to_string(&mpath) {
        serde_json::from_str(&content).unwrap_or_default()
    } else {
        vec![]
    }
}

/// Ambil daftar berkas karantina aktif (tercatat di manifest dan filenya masih ada di disk), max 100 terbaru.
fn collect_active_quarantine_records(qdir: &Path) -> Vec<QuarantineRecord> {
    let records = read_quarantine_manifest(qdir);
    let mut active: Vec<QuarantineRecord> = records
        .into_iter()
        .filter(|r| !r.original.trim().is_empty() && Path::new(&r.quarantined).is_file())
        .collect();
    if active.len() > 100 {
        let start = active.len() - 100;
        active = active.split_off(start);
    }
    active
}

fn write_quarantine_manifest(qdir: &Path, records: &[QuarantineRecord]) -> Result<()> {
    let mpath = qdir.join("manifest.json");
    let tmp = qdir.join(format!(".manifest.{}.tmp", std::process::id()));
    let content = serde_json::to_string_pretty(records)?;
    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &mpath)?;
    Ok(())
}

fn quarantine_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn is_safe_absolute_path(target: &Path) -> bool {
    target.is_absolute()
        && !target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_already_quarantined_inner(target: &str) -> Option<String> {
    let quarantine_dir = get_quarantine_dir();
    let canon_qdir = std::fs::canonicalize(&quarantine_dir).ok()?;
    let records = read_quarantine_manifest(&quarantine_dir);
    for r in records.iter().rev() {
        if r.original == target {
            let qpath = Path::new(&r.quarantined);
            if let Ok(qmeta) = std::fs::symlink_metadata(qpath) {
                if !qmeta.file_type().is_symlink() && qmeta.is_file() {
                    if let Ok(canon_qpath) = std::fs::canonicalize(qpath) {
                        if canon_qpath.starts_with(&canon_qdir) {
                            return Some(r.quarantined.clone());
                        }
                    }
                }
            }
        }
    }
    None
}

fn execute_quarantine_idempotent(target: &str, roots: &[PathBuf]) -> std::result::Result<String, String> {
    let target_path = Path::new(target);
    if !is_safe_absolute_path(target_path) {
        return Err("target command ditolak (bukan absolut / traversal / di luar watch root)".to_string());
    }
    let _guard = quarantine_lock().lock().unwrap();
    if let Some(dest) = is_already_quarantined_inner(target) {
        return Ok(format!("already quarantined at {}", dest));
    }
    if !command_target_allowed(target_path, roots, "quarantine") {
        return Err("target command ditolak (bukan absolut / traversal / di luar watch root)".to_string());
    }
    do_quarantine_inner(target).map_err(|e| e.to_string())
}

fn do_quarantine(path: &str) -> Result<String> {
    let _guard = quarantine_lock().lock().unwrap();
    do_quarantine_inner(path)
}

fn do_quarantine_inner(path: &str) -> Result<String> {
    let src = Path::new(path);
    let meta = std::fs::symlink_metadata(src)
        .map_err(|_| anyhow::anyhow!("file tidak ada: {}", path))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        anyhow::bail!("target bukan file reguler atau berupa symlink: {}", path);
    }
    let quarantine_dir = get_quarantine_dir();
    std::fs::create_dir_all(&quarantine_dir)?;
    let filename = src.file_name().unwrap_or_default().to_string_lossy();
    let ts = chrono::Utc::now().timestamp();
    let nanos = chrono::Utc::now().timestamp_subsec_nanos();
    let dest = quarantine_dir.join(format!("{}.{}.{}.quarantined", filename, ts, nanos));
    move_file_cross_device(src, &dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o000));
    }
    #[cfg(windows)]
    {
        // Kunci ACL file karantina pada Windows agar tidak dapat dieksekusi oleh user standar
        let _ = std::process::Command::new("icacls")
            .arg(&dest)
            .args(["/inheritance:r", "/grant:r", "SYSTEM:(R,W)", "/deny", "*S-1-1-0:(X)"])
            .output();
    }

    // Catat ke manifest untuk mendukung pemulihan (unquarantine / restore)
    let mut records = read_quarantine_manifest(&quarantine_dir);
    records.retain(|r| r.original != path);
    records.push(QuarantineRecord {
        quarantined: dest.to_string_lossy().to_string(),
        original: path.to_string(),
        timestamp: ts,
    });
    let _ = write_quarantine_manifest(&quarantine_dir, &records);

    info!(src = %path, dest = %dest.display(), "quarantined");
    Ok(dest.to_string_lossy().to_string())
}

/// Memulihkan berkas dari karantina kembali ke lokasi aslinya.
/// HANYA mengizinkan berkas yang tercatat resmi di manifest.json dan berada
/// di dalam quarantine_dir (mencegah rename file arbitrer di luar karantina).
fn do_restore(target: &str) -> Result<String> {
    let _guard = quarantine_lock().lock().unwrap();
    do_restore_inner(target)
}

fn do_restore_inner(target: &str) -> Result<String> {
    let quarantine_dir = get_quarantine_dir();
    do_restore_from_dir(target, &quarantine_dir)
}

fn do_restore_from_dir(target: &str, quarantine_dir: &Path) -> Result<String> {
    let canon_qdir = std::fs::canonicalize(quarantine_dir).unwrap_or_else(|_| quarantine_dir.to_path_buf());
    let mut records = read_quarantine_manifest(quarantine_dir);

    let record_idx = records
        .iter()
        .position(|r| r.original == target || r.quarantined == target)
        .ok_or_else(|| anyhow::anyhow!("tidak ditemukan catatan karantina di manifest untuk target: {}", target))?;

    let record = records.remove(record_idx);
    let qpath = Path::new(&record.quarantined);
    let orig_path = Path::new(&record.original);

    let qmeta = std::fs::symlink_metadata(qpath)
        .map_err(|_| anyhow::anyhow!("berkas karantina tidak ditemukan: {}", record.quarantined))?;
    if qmeta.file_type().is_symlink() || !qmeta.is_file() {
        anyhow::bail!("berkas karantina tidak valid / symlink: {}", record.quarantined);
    }
    let canon_qpath = std::fs::canonicalize(qpath)?;
    if !canon_qpath.starts_with(&canon_qdir) {
        anyhow::bail!("berkas karantina berada di luar direktori karantina: {}", record.quarantined);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(qpath, std::fs::Permissions::from_mode(0o644));
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("icacls")
            .arg(qpath)
            .args(["/reset"])
            .output();
    }

    if let Some(parent) = orig_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if std::fs::symlink_metadata(orig_path).is_ok() {
        anyhow::bail!(
            "berkas tujuan sudah ada, restore dibatalkan agar tidak menimpa: {}",
            record.original
        );
    }

    move_file_cross_device(qpath, orig_path)?;
    let _ = write_quarantine_manifest(quarantine_dir, &records);
    info!(quarantined = %record.quarantined, original = %record.original, "restored");
    Ok(format!("restored {} to {}", record.quarantined, record.original))
}

/// Batas file per scan on-demand. Folder pilihan (bukan full disk): cukup besar
/// untuk Downloads/USB, tetap kecil biar waktu hash + payload tidak meledak.
const MAX_SCAN_FILES: usize = 2000;

/// Satu scan pada satu waktu (on-demand vs terjadwal). Serialisasi ini
/// mencegah dua walk hashing bareng yang bikin CPU/laptop panas.
static SCAN_BUSY: AtomicBool = AtomicBool::new(false);

struct ScanGuard;
impl Drop for ScanGuard {
    fn drop(&mut self) {
        SCAN_BUSY.store(false, Ordering::SeqCst);
    }
}

/// Kumpulkan file target scan di bawah `root` (rekursif, TANPA follow symlink).
/// Melewati file yang di-ignore sensor, file 0-byte, dan non-file. Bounded:
/// berhenti setelah `max` file -> (paths, truncated).
fn collect_scan_targets(root: &Path, max: usize) -> (Vec<PathBuf>, bool) {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut truncated = false;
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            // symlink_metadata: symlink tidak di-follow (gotcha Wine dosdevices/z:).
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            if !ft.is_file() || meta.len() == 0 || should_ignore(&p) {
                continue;
            }
            if out.len() >= max {
                truncated = true;
                break;
            }
            out.push(p);
        }
        if truncated {
            break;
        }
    }
    (out, truncated)
}

/// Scan on-demand: hash semua file di folder pilihan lalu kirim SATU laporan
/// ringkasan ke fleet (`POST /api/scan-result`) — bukan alert per-file, biar
/// Telegram & dedup tidak kebanjiran. Cache-first: fleet yang menandai hash
/// baru vs sudah dikenal.
async fn do_scan(
    client: &reqwest::Client,
    base: &str,
    poll_token: &str,
    agent_id: &str,
    agent_name: &str,
    path: &str,
    trigger: &str,
) -> Result<String> {
    let root = Path::new(path);
    if !root.is_dir() {
        anyhow::bail!("folder tidak ada atau bukan direktori: {}", path);
    }
    if SCAN_BUSY.swap(true, Ordering::SeqCst) {
        anyhow::bail!("scan lain sedang berjalan, lewati");
    }
    let _guard = ScanGuard;
    let started = std::time::Instant::now();
    let scan_path = path.to_string();
    let (files, total_bytes, truncated) = tokio::task::spawn_blocking(move || {
        let (targets, truncated) = collect_scan_targets(Path::new(&scan_path), MAX_SCAN_FILES);
        let mut files = Vec::with_capacity(targets.len());
        let mut total_bytes: u64 = 0;
        for p in &targets {
            let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            match sha256_file(p) {
                Ok(h) => {
                    total_bytes += size;
                    files.push(serde_json::json!({
                        "path": p.to_string_lossy(),
                        "size": size,
                        "sha256": h,
                    }));
                }
                Err(e) => warn!(path = %p.display(), error = %e, "scan: gagal hash, skip"),
            }
        }
        (files, total_bytes, truncated)
    })
    .await
    .map_err(|e| anyhow::anyhow!("scan task panic: {}", e))?;
    let n = files.len();
    let report = serde_json::json!({
        "agent_id": agent_id,
        "agent_name": agent_name,
        "path": path,
        "trigger": trigger,
        "started": chrono::Utc::now().to_rfc3339(),
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "scanned": n,
        "truncated": truncated,
        "total_bytes": total_bytes,
        "files": files,
    });
    let url = format!("{}/api/scan-result", base);
    let resp = client
        .post(&url)
        .bearer_auth(poll_token)
        .json(&report)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("fleet {} -> {}", url, resp.status());
    }
    info!(path = %path, files = n, truncated, trigger = %trigger, "scan terkirim");
    Ok(format!(
        "{} file, {} byte{}",
        n,
        total_bytes,
        if truncated { ", dipotong di batas" } else { "" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn ignore_fp_noise_14sep() {
        // FP nyata: mirror Wine + git objects + sqlite WAL + hidden .cache
        for p in [
            "/run/media/user/Games/anime-game-launcher/prefix/dosdevices/z:/home/user/.local/share/opencode/opencode-stable.db-wal",
            "/run/media/user/X/prefix/dosdevices/c:/Cols distribution/setup.exe",
            "/home/user/Projects/soar-project/.git/objects/39/5b802d685e32b69fbfca5202df78c907366d53",
            "/home/user/x/node_modules/.bin/jest",
            "/home/user/x/__pycache__/a.pyc",
            "/home/user/.cache/mozilla/firefox/1.cache",
            "/tmp/.vscode-server/x",
            "/home/user/doc.txt~",
            "/home/user/a.db-shm",
            r"I:\$RECYCLE.BIN\S-1-5-21-2998944698-2190097625-1310765221-1001\desktop.ini",
            r"C:\$Recycle.Bin\desktop.ini",
            r"C:\Users\Bapak\Downloads\desktop.ini",
            r"C:\Users\Bapak\Downloads\thumbs.db",
            r"D:\System Volume Information\WPSettings.dat",
        ] {
            assert!(should_ignore(Path::new(p)), "harus diabaikan: {p}");
        }
        // Vektor asli tetap lolos: exe/zip/script/iso/dmg/svg dan folder user bernama cache
        for p in [
            "/home/user/Downloads/invoice.exe",
            "/home/user/Downloads/invoice.iso",
            "/home/user/Downloads/dropper.dmg",
            "/home/user/Downloads/cache/payload.exe",
            "/var/tmp/stage2.sh",
            "/home/user/Desktop/update.zip",
            "/run/media/user/FLASHDISK/crack.bat",
            "C:\\Users\\Bapak\\Downloads\\doc.pdf.exe",
        ] {
            assert!(!should_ignore(Path::new(p)), "jangan diabaikan: {p}");
        }
    }

    #[test]
    fn ignore_benign_export_media_preserve_threats() {
        // Media pasif di subfolder media Telegram ekspor harus diabaikan (cegah banjir event)
        for p in [
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/photo_1.jpg",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/photo_1_thumb.jpg",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/video_files/video_30.mp4",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/stickers/sticker (1).webp",
            r"C:\Users\User\Downloads\Telegram Desktop\ChatExport_2026-11-09\photos\photo_2.png",
        ] {
            assert!(should_ignore(Path::new(p)), "media pasif harus diabaikan: {p}");
        }

        // TAPI file berbahaya / executable / arsip / di folder files/ di ChatExport TETAP WAJIB LOLOS
        for p in [
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/files/malware.exe",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/files/payload.zip",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/files/script.bat",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/foto.jpg.exe",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/video_files/video.mp4.scr",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/trojan.exe",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/messages.html",
        ] {
            assert!(!should_ignore(Path::new(p)), "ancaman di ChatExport jangan diabaikan: {p}");
        }
    }

    #[test]
    fn ignore_partial_download_18sep() {
        // FP 18 Sep: download belum lengkap (hash parsial/duplikat di Events).
        for p in [
            "C:\\Users\\Toshiba L735\\Downloads\\qHzgjWFa.zip.part",
            "/home/ravi/Downloads/file.crdownload",
            "/home/ravi/Downloads/video.download",
            "/home/ravi/Downloads/a.opdownload",
            "/home/ravi/Downloads/b.filepart",
            "/home/ravi/Downloads/.org.chromium.Chromium.2fzoj6",
        ] {
            assert!(should_ignore(Path::new(p)), "harus diabaikan: {p}");
        }
        // File final (hasil rename) maupun nama mirip dengan ekstensi tetap lolos.
        for p in [
            "C:\\Users\\Toshiba L735\\Downloads\\qHzgjWFa.zip",
            "/home/ravi/Downloads/garuda.jpg",
            "/home/ravi/Downloads/laporan.xlsx",
            "/home/ravi/Downloads/.org.chromium.Chromium.sh",
            "/home/ravi/Downloads/.org.chromium.Chromium.payload.exe",
        ] {
            assert!(!should_ignore(Path::new(p)), "jangan diabaikan: {p}");
        }
    }

    #[tokio::test]
    async fn wait_settled_stabil_dan_hilang() {
        let dir = std::env::temp_dir().join("soar-test-settled");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("lengkap.bin");
        std::fs::write(&f, vec![7u8; 1024]).unwrap();
        assert!(wait_settled(&f).await); // stabil -> true (~1 detik)
        assert!(!wait_settled(&dir.join("tidak-ada.bin")).await); // hilang -> false
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn count_dirs_tidak_follow_symlink_dan_berhenti_di_limit() {
        let dir = std::env::temp_dir().join("soar-test-countdirs");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::create_dir_all(dir.join("c")).unwrap();
        // Symlink ke / (tiruan dosdevices/z:): tidak boleh dimasuki.
        #[cfg(unix)]
        std::os::unix::fs::symlink("/", dir.join("z")).ok();
        assert_eq!(count_dirs_bounded(&dir, 100), 3); // a, a/b, c (z bukan dir)
        assert_eq!(count_dirs_bounded(&dir, 2), 2); // berhenti di limit
        // Root tidak ada = 0, bukan panic.
        assert_eq!(count_dirs_bounded(Path::new("/tidak-ada-xyz"), 100), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn extract_urls_dari_shortcut_dan_html() {
        let dir = std::env::temp_dir();
        let url_path = dir.join("soar-test-invoice.url");
        std::fs::write(
            &url_path,
            "[InternetShortcut]\nURL=https://phish.example.com/login?u=1\nIconFile=x\n",
        )
        .unwrap();
        assert_eq!(
            extract_urls(&url_path),
            vec!["https://phish.example.com/login?u=1".to_string()]
        );

        let html_path = dir.join("soar-test-faktur.html");
        std::fs::write(
            &html_path,
            "<html><a href=\"http://a.example/x\">klik</a> dan http://a.example/x lagi, lalu https://b.example/y.</html>",
        )
        .unwrap();
        // Duplikat dibuang, trailing titik dibuang
        assert_eq!(
            extract_urls(&html_path),
            vec!["http://a.example/x".to_string(), "https://b.example/y".to_string()]
        );

        let kosong = dir.join("soar-test-kosong.html");
        std::fs::write(&kosong, "<html>tidak ada link</html>").unwrap();
        assert!(extract_urls(&kosong).is_empty());

        std::fs::remove_file(&url_path).ok();
        std::fs::remove_file(&html_path).ok();
        std::fs::remove_file(&kosong).ok();
    }

    #[test]
    fn collect_scan_targets_skip_noise_dan_batas() {
        // Simpan di target/ (BUKAN /tmp): should_ignore memfilter prefix /tmp/.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-scanwalk");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.bin"), b"x").unwrap();
        std::fs::write(dir.join("sub/b.exe"), b"y").unwrap();
        std::fs::write(dir.join("noise.log"), b"z").unwrap(); // NOISY_EXT
        std::fs::write(dir.join("empty.txt"), b"").unwrap(); // 0-byte
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a.bin"), dir.join("link.bin")).ok();

        let (files, truncated) = collect_scan_targets(&dir, 100);
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"a.bin".to_string()), "file normal harus ikut");
        assert!(names.contains(&"b.exe".to_string()), "file di subfolder harus ikut");
        assert!(!names.contains(&"noise.log".to_string()), "ekstensi noise harus diabaikan");
        assert!(!names.contains(&"empty.txt".to_string()), "file 0-byte harus diabaikan");
        assert!(!names.contains(&"link.bin".to_string()), "symlink tidak di-follow");
        assert!(!truncated, "di bawah batas -> tidak terpotong");

        // Batas: minta 1 file -> tepat 1 + truncated.
        let (one, trunc1) = collect_scan_targets(&dir, 1);
        assert_eq!(one.len(), 1);
        assert!(trunc1, "melewati batas -> truncated true");

        // Root tidak ada = kosong, bukan panic.
        let (none, _) = collect_scan_targets(Path::new("/tidak-ada-xyz-scan"), 100);
        assert!(none.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn local_quarantine_request_memerlukan_bearer() {
        let request = "POST /quarantine HTTP/1.1\r\nAuthorization: Bearer token-123\r\n\r\n{}";
        assert!(request_has_bearer(request, "token-123"));
        assert!(!request_has_bearer(request, "token-456"));
        assert!(!request_has_bearer("POST /quarantine HTTP/1.1\r\n\r\n{}", "token-123"));
    }

    #[test]
    fn command_target_hanya_boleh_di_watch_root() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-command-root");
        let outside = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-command-outside");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("sample.bin");
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("x.bin"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&file, root.join("link.bin")).ok();

        let roots = vec![root.clone()];
        assert!(command_target_allowed(&file, &roots, "quarantine"));
        assert!(command_target_allowed(&root, &roots, "scan"));
        assert!(!command_target_allowed(&outside, &roots, "quarantine"));
        assert!(!command_target_allowed(&root, &roots, "quarantine"));
        // Scan boleh ke path absolut mana pun (bukti Ramnit 15 Okt: subfolder
        // drive eksternal), quarantine tetap tidak boleh.
        // Traversal `..` selalu ditolak (server memvalidasi ulang juga).
        #[cfg(unix)]
        {
            assert!(command_target_allowed(Path::new("/"), &roots, "scan"));
            assert!(!command_target_allowed(Path::new("/"), &roots, "quarantine"));
            assert!(command_target_allowed(&outside, &roots, "scan"));
            assert!(!command_target_allowed(
                Path::new("/tmp/../etc"),
                &roots,
                "scan"
            ));
        }
        #[cfg(unix)]
        assert!(!command_target_allowed(&root.join("link.bin"), &roots, "quarantine"));

        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn resolve_scan_roots_default_ikut_watch_dan_override() {
        let watch = vec![PathBuf::from("/home/ravi/Downloads")];
        // Tanpa --scan-roots: ikut watch path.
        assert_eq!(
            resolve_scan_roots(&None, &watch),
            vec!["/home/ravi/Downloads".to_string()]
        );
        // Dengan --scan-roots: pakai itu, watch diabaikan.
        let explicit = Some(vec!["C:\\".to_string(), "D:\\data".to_string()]);
        assert_eq!(
            resolve_scan_roots(&explicit, &watch),
            vec!["C:\\".to_string(), "D:\\data".to_string()]
        );
    }

    #[test]
    fn extract_urls_dari_desktop_dan_webloc() {
        let dir = std::env::temp_dir();

        // 1. Linux .desktop shortcut
        let desktop_path = dir.join("soar-test-login.desktop");
        std::fs::write(
            &desktop_path,
            "[Desktop Entry]\nEncoding=UTF-8\nType=Link\nName=HRD Portal\nURL=https://phish-portal.example.com/hrd\n",
        )
        .unwrap();
        assert_eq!(
            extract_urls(&desktop_path),
            vec!["https://phish-portal.example.com/hrd".to_string()]
        );

        // 2. macOS .webloc XML plist
        let webloc_path = dir.join("soar-test-doc.webloc");
        std::fs::write(
            &webloc_path,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>URL</key><string>https://verify.appleid-phish.net/login</string></dict></plist>",
        )
        .unwrap();
        assert_eq!(
            extract_urls(&webloc_path),
            vec!["https://verify.appleid-phish.net/login".to_string()]
        );

        std::fs::remove_file(&desktop_path).ok();
        std::fs::remove_file(&webloc_path).ok();
    }

    #[test]
    fn deceptive_double_extension_detection() {
        // Positif terdeteksi (T1036.007 Masquerading)
        for p in [
            "invoice.pdf.exe",
            "pembayaran.docx.vbs",
            "foto_karyawan.jpg.bat",
            "daftar_gaji.xlsx.scr",
            "tagihan.pdf.cmd",
            "faktur.png.pif",
            "C:\\Users\\User\\Downloads\\surat.doc.exe",
            "/home/user/Downloads/slip.pdf.js",
        ] {
            assert!(
                has_deceptive_double_extension(Path::new(p)),
                "harus terdeteksi ekstensi ganda: {p}"
            );
        }

        // Negatif / bersih (bukan penyamaran berbahaya)
        for p in [
            "dokumen.pdf",
            "laporan.docx",
            "program.exe",
            "arsip.tar.gz",
            "catatan.doc.txt",
            "style.min.js",
            "/usr/bin/python3",
            "C:\\Windows\\notepad.exe",
        ] {
            assert!(
                !has_deceptive_double_extension(Path::new(p)),
                "jangan terdeteksi sebagai ekstensi ganda berbahaya: {p}"
            );
        }

        // Verifikasi integrasi build_payload
        let args = Args {
            agent_id: "009".to_string(),
            agent_name: "test-agent".to_string(),
            webhook: "http://127.0.0.1:5678/webhook/test".to_string(),
            phishing_webhook: "http://127.0.0.1:5678/webhook/phish".to_string(),
            webhook_secret: "".to_string(),
            fleet_url: "http://127.0.0.1:8080/api/heartbeat".to_string(),
            watch: None,
            listen_port: 8787,
            fleet_poll_token_file: "".to_string(),
            heartbeat_secs: 60,
            command_poll_secs: 5,
            scan_interval_secs: 0,
            scan_roots: None,
            process_chain_poll_secs: 5,
            phishing_log: None,
        };

        let normal_payload = build_payload(&args, Path::new("/tmp/test.exe"), "abc123hash");
        assert_eq!(normal_payload["rule"]["id"], "554");
        assert_eq!(normal_payload["rule"]["level"], 5);
        assert_eq!(normal_payload["data"]["is_double_extension"], false);

        let deceptive_payload = build_payload(&args, Path::new("/tmp/invoice.pdf.exe"), "bad123hash");
        assert_eq!(deceptive_payload["rule"]["id"], "100005");
        assert_eq!(deceptive_payload["rule"]["level"], 8);
        assert_eq!(deceptive_payload["data"]["is_double_extension"], true);
    }

    #[test]
    fn quarantine_manifest_and_restore_cycle() {
        let dir = std::env::temp_dir().join("soar-test-quar-restore");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sample_file = dir.join("malicious_test.exe");
        std::fs::write(&sample_file, b"DUMMY_MALWARE_PAYLOAD").unwrap();
        assert!(sample_file.exists());

        // Jalankan karantina
        let q_dest = do_quarantine(&sample_file.to_string_lossy()).unwrap();
        assert!(!sample_file.exists(), "file sumber harus dipindahkan");
        assert!(Path::new(&q_dest).exists(), "file tujuan karantina harus ada");

        // Periksa manifest karantina
        let qdir = get_quarantine_dir();
        let records = read_quarantine_manifest(&qdir);
        let found = records.iter().any(|r| r.original == sample_file.to_string_lossy());
        assert!(found, "manifest harus mencatat path asal");

        // Jalankan pemulihan (restore) via original path
        let restore_res = do_restore(&sample_file.to_string_lossy()).unwrap();
        assert!(restore_res.contains("restored"));
        assert!(sample_file.exists(), "file harus kembali ke lokasi asal");
        assert!(!Path::new(&q_dest).exists(), "file karantina harus sudah dipindahkan");

        // Entri harus terhapus dari manifest setelah restore
        let records_after = read_quarantine_manifest(&qdir);
        assert!(!records_after.iter().any(|r| r.original == sample_file.to_string_lossy()));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn canary_ransomware_tampering() {
        let dir = std::env::temp_dir().join("soar-test-canary");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let canaries = init_canaries(&[dir.clone()]);
        let canary_path = dir.join(".soar-canary.docx");
        assert!(canary_path.exists());
        assert!(canaries.contains_key(&canary_path));

        let initial_hash = canaries.get(&canary_path).unwrap();
        assert_eq!(sha256_file(&canary_path).unwrap(), *initial_hash);

        // Simulasi ransomware: modifikasi/enkripsi file canary
        std::fs::write(&canary_path, b"ENCRYPTED_BY_RANSOMWARE_LOCKED").unwrap();
        let tampered_hash = sha256_file(&canary_path).unwrap();
        assert_ne!(tampered_hash, *initial_hash);

        let args = Args {
            agent_id: "009".to_string(),
            agent_name: "test-agent".to_string(),
            webhook: "http://127.0.0.1:5678/webhook/test".to_string(),
            phishing_webhook: "http://127.0.0.1:5678/webhook/phish".to_string(),
            webhook_secret: "".to_string(),
            fleet_url: "http://127.0.0.1:8080/api/heartbeat".to_string(),
            watch: None,
            listen_port: 8787,
            fleet_poll_token_file: "".to_string(),
            heartbeat_secs: 60,
            command_poll_secs: 5,
            scan_interval_secs: 0,
            scan_roots: None,
            process_chain_poll_secs: 5,
            phishing_log: None,
        };

        let canary_payload = build_canary_ransomware_payload(&args, &canary_path, &tampered_hash);
        assert_eq!(canary_payload["rule"]["id"], "100004");
        assert_eq!(canary_payload["rule"]["level"], 12);
        assert_eq!(canary_payload["data"]["is_canary_tampered"], true);
        assert_eq!(canary_payload["data"]["attack_technique"], "T1486");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sinkhole_rejects_protected_and_invalid_domains() {
        for bad in [
            "github.com",
            "api.virustotal.com",
            "sub.cloudflare.com",
            "localhost",
            "127.0.0.1",
            "evil domain.com",
            "",
        ] {
            assert!(validate_sinkhole_domain(bad).is_err(), "harus tolak: {bad}");
        }
        assert_eq!(
            validate_sinkhole_domain("Phish-Login.Example.TEST.").unwrap(),
            "phish-login.example.test"
        );
    }

    #[test]
    fn sinkhole_and_unsinkhole_hosts_roundtrip_handles_www_and_idempotency() {
        let dir = std::env::temp_dir().join("soar-test-hosts-roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();

        sinkhole_hosts_file(&hosts, "phish-login.example.test").unwrap();
        sinkhole_hosts_file(&hosts, "phish-login.example.test").unwrap();
        let after_add = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(after_add.matches("0.0.0.0 phish-login.example.test # soar-sinkhole").count(), 1);
        assert_eq!(after_add.matches("0.0.0.0 www.phish-login.example.test # soar-sinkhole").count(), 1);

        unsinkhole_hosts_file(&hosts, "phish-login.example.test").unwrap();
        let after_del = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(after_del, "127.0.0.1 localhost\n");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_rejects_unmanifested_quarantined_file() {
        let dir = std::env::temp_dir().join("soar-test-restore-unmanifested");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("arbitrary.txt.12345.quarantined");
        std::fs::write(&fake, b"data").unwrap();
        assert!(do_restore(&fake.to_string_lossy()).is_err());
        assert!(fake.exists(), "file tak terdaftar di manifest tidak boleh dipindah");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cross_device_error_handles_linux_and_windows_codes() {
        assert!(is_cross_device_error(&std::io::Error::from_raw_os_error(18)));
        assert!(is_cross_device_error(&std::io::Error::from_raw_os_error(17)));
        assert!(!is_cross_device_error(&std::io::Error::from_raw_os_error(2)));
    }

    #[test]
    fn command_ack_payload_includes_status_and_output() {
        let p = build_command_ack_payload("cmd_abc123", "009", true, "quarantined ok");
        assert_eq!(p["id"], "cmd_abc123");
        assert_eq!(p["agent_id"], "009");
        assert_eq!(p["status"], "succeeded");
        assert_eq!(p["ok"], true);
        assert_eq!(p["output"], "quarantined ok");

        let p_fail = build_command_ack_payload("cmd_abc124", "009", false, "permission denied");
        assert_eq!(p_fail["status"], "failed");
        assert_eq!(p_fail["ok"], false);
    }

    #[test]
    fn discover_default_watch_paths_includes_home_and_deduplicates() {
        let paths = discover_default_watch_paths("/root");
        assert!(paths.iter().any(|p| p.ends_with("Downloads")));
        assert!(paths.iter().any(|p| p.ends_with("Desktop")));
    }

    #[tokio::test]
    async fn send_command_ack_retries_transient_error_and_checks_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                captured.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = if idx == 0 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            captured
        });

        let client = reqwest::Client::new();
        let ok = send_command_ack_with_retry(
            &client,
            &format!("http://{addr}"),
            "poll-tok-009",
            "cmd_retry123",
            "009",
            true,
            "quarantined",
            Duration::from_millis(10),
        )
        .await;
        assert!(ok, "ACK harus berhasil setelah retry 503 -> 200");
        let reqs = server.await.unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[1].contains("POST /api/commands/ack HTTP/1.1"));
        assert!(reqs[1].contains("authorization: Bearer poll-tok-009") || reqs[1].contains("Authorization: Bearer poll-tok-009"));
        assert!(reqs[1].contains("\"cmd_retry123\""));
    }

    #[test]
    fn idempotent_quarantine_returns_existing_when_already_quarantined() {
        let dir = std::env::temp_dir().join("soar-test-idempotent-quar");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sample = dir.join("invoice.png.exe");
        std::fs::write(&sample, b"DOUBLE_EXT_PAYLOAD").unwrap();
        let roots = vec![dir.clone()];

        // 1. Pre-containment lokal memindahkan file ke karantina
        let dest = do_quarantine(&sample.to_string_lossy()).unwrap();
        assert!(!sample.exists());

        // 2. Perintah quarantine kedua (dari Fleet/n8n) harus tetap sukses idempoten
        let second = execute_quarantine_idempotent(&sample.to_string_lossy(), &roots).unwrap();
        assert!(second.starts_with("already quarantined at "));
        assert!(second.contains(&dest));

        // 3. Path traversal tetap ditolak
        assert!(execute_quarantine_idempotent("/tmp/../etc/passwd", &roots).is_err());
        assert!(execute_quarantine_idempotent("relative/file.exe", &roots).is_err());

        // Bersihkan file karantina test via restore lalu hapus dir
        let _ = do_restore(&sample.to_string_lossy());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn active_quarantine_records_filters_missing_files_and_caps() {
        let dir = std::env::temp_dir().join("soar-test-active-qmanifest");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let existing_q = dir.join("malware.bin.1700000000.1.quarantined");
        std::fs::write(&existing_q, b"MALWARE").unwrap();

        let records = vec![
            QuarantineRecord {
                quarantined: existing_q.to_string_lossy().to_string(),
                original: "/home/ravi/Downloads/malware.bin".to_string(),
                timestamp: 1700000000,
            },
            QuarantineRecord {
                quarantined: dir.join("already-deleted.quarantined").to_string_lossy().to_string(),
                original: "/home/ravi/Downloads/gone.bin".to_string(),
                timestamp: 1700000001,
            },
        ];
        write_quarantine_manifest(&dir, &records).unwrap();

        let active = collect_active_quarantine_records(&dir);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].original, "/home/ravi/Downloads/malware.bin");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pqc_tls_provider_prefers_x25519_mlkem768() {
        init_pqc_tls_provider();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("default crypto provider harus terpasang oleh init_pqc_tls_provider");
        assert!(
            !provider.kx_groups.is_empty(),
            "kx_groups tidak boleh kosong"
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "hybrid PQC X25519MLKEM768 harus menjadi key exchange prioritas pertama"
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519),
            "fallback klasik X25519 harus tetap tersedia"
        );
        assert!(reqwest::Client::builder().build().is_ok());
    }

    #[test]
    fn parse_phishing_log_line_handles_json_and_squid_and_ignores_non_url() {
        let json_line = r#"{"event_type":"phishing_url","url":"https://fake-bca.example.test/login","srcip":"192.168.1.50","source":"dns_pihole"}"#;
        assert_eq!(
            parse_phishing_log_line(json_line),
            Some((
                "https://fake-bca.example.test/login".to_string(),
                "192.168.1.50".to_string(),
                "dns_pihole".to_string()
            ))
        );

        let squid_line = "1733400000.123 142 10.10.0.25 TCP_MISS/200 1842 GET https://phish-sso.example.test/auth - HIER_DIRECT/1.2.3.4 text/html";
        assert_eq!(
            parse_phishing_log_line(squid_line),
            Some((
                "https://phish-sso.example.test/auth".to_string(),
                "10.10.0.25".to_string(),
                "proxy_squid".to_string()
            ))
        );

        assert_eq!(
            parse_phishing_log_line(r#"{"event_type":"other","url":"https://ok.example.test"}"#),
            None
        );
        assert_eq!(parse_phishing_log_line("plain log line without url"), None);
    }

    #[test]
    fn resolve_phishing_webhook_derives_from_webhook_or_uses_explicit() {
        assert_eq!(
            resolve_phishing_webhook("http://100.73.91.17:5678/webhook/wazuh-alert", ""),
            "http://100.73.91.17:5678/webhook/wazuh-phishing"
        );
        assert_eq!(
            resolve_phishing_webhook("https://soar.example.com/api/agent/webhook/alert", ""),
            "https://soar.example.com/api/agent/webhook/phishing"
        );
        assert_eq!(
            resolve_phishing_webhook(
                "http://100.73.91.17:5678/webhook/wazuh-alert",
                "http://custom:5678/webhook/phishing"
            ),
            "http://custom:5678/webhook/phishing"
        );
    }

    #[test]
    fn spool_event_to_path_caps_at_max_spool_items() {
        let dir = std::env::temp_dir().join(format!("soar-spool-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spool = dir.join("event-spool.jsonl");
        for i in 0..(MAX_SPOOL_ITEMS + 15) {
            spool_event_to_path(&spool, "http://127.0.0.1:8080/api/agent/webhook/alert", &serde_json::json!({ "seq": i }));
        }
        let content = std::fs::read_to_string(&spool).unwrap();
        let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), MAX_SPOOL_ITEMS);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["payload"]["seq"], 15);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn do_restore_from_dir_refuses_to_overwrite_existing_destination() {
        let dir = std::env::temp_dir().join(format!("soar-restore-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&qdir).unwrap();
        let orig = dir.join("target.bin");
        let qfile = qdir.join("target.bin.quar");
        std::fs::write(&orig, b"newer-file").unwrap();
        std::fs::write(&qfile, b"old-quarantined").unwrap();

        let rec = QuarantineRecord {
            original: orig.to_string_lossy().to_string(),
            quarantined: qfile.to_string_lossy().to_string(),
            timestamp: 1760000000,
        };
        write_quarantine_manifest(&qdir, &[rec]).unwrap();

        let res = do_restore_from_dir(&orig.to_string_lossy(), &qdir);
        assert!(res.is_err());
        assert_eq!(std::fs::read(&orig).unwrap(), b"newer-file");
        assert!(qfile.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
