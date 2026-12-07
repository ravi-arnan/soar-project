"""Enrichment Threat Intel & klasifikasi risiko file untuk On-demand scan."""

import json
import os
import posixpath
import re
import urllib.error
import urllib.parse
import urllib.request

RISKY_EXTENSIONS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".msi", ".msp", ".com", ".pif",
    ".hta", ".cpl", ".jar", ".sh", ".bash", ".zsh", ".elf", ".bin",
    ".run", ".appimage", ".deb", ".rpm", ".apk", ".dmg", ".pkg",
    ".iso", ".img", ".lnk", ".py", ".pl", ".rb",
})

BENIGN_OUTER_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
    ".csv", ".md", ".mp4", ".mp3", ".avi", ".mov", ".zip", ".rar",
})

EXECUTABLE_TRIGGER_EXTENSIONS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".msi", ".com", ".pif", ".hta", ".jar",
    ".sh", ".elf", ".bin", ".run", ".apk", ".lnk",
})


def extract_filename(path: str) -> str:
    """Ambil basename dari path Linux atau Windows."""
    clean = str(path or "").strip()
    if "\\" in clean and "/" not in clean:
        return clean.rsplit("\\", 1)[-1]
    return posixpath.basename(clean.replace("\\", "/"))


def classify_file_risk(path: str) -> dict:
    """Klasifikasi ekstensi berisiko, double-extension, dan status karantina dari path file."""
    name = extract_filename(path).lower()
    if not name or name.endswith(".quarantined") or "/.soar-quarantine/" in str(path).replace("\\", "/"):
        return {"ext": "", "risky_ext": False, "double_ext": False, "quarantined": True}

    _, ext = os.path.splitext(name)
    risky = ext in RISKY_EXTENSIONS
    double_ext = False
    if ext in EXECUTABLE_TRIGGER_EXTENSIONS:
        stem, _ = os.path.splitext(name)
        _, inner_ext = os.path.splitext(stem)
        if inner_ext in BENIGN_OUTER_EXTENSIONS:
            double_ext = True
    return {
        "ext": ext,
        "risky_ext": risky,
        "double_ext": double_ext,
        "quarantined": False,
    }


def compute_threat_level(file_entry: dict) -> str:
    """Tentukan level ancaman file hasil scan berdasarkan intel dan heuristik ekstensi."""
    if file_entry.get("quarantined"):
        return "quarantined"
    if (
        file_entry.get("malicious")
        or int(file_entry.get("vt_malicious", 0) or 0) >= 1
        or file_entry.get("misp_hit")
        or file_entry.get("mb_hit")
    ):
        return "malicious"
    if file_entry.get("double_ext") or file_entry.get("risky_ext"):
        return "suspicious"
    if file_entry.get("vt_status") == "clean":
        return "clean"
    return "normal"


def file_sort_key(file_entry: dict) -> tuple:
    """Prioritaskan temuan malicious, suspicious, lalu file baru di awal tabel."""
    lvl = file_entry.get("threat_level") or compute_threat_level(file_entry)
    rank = {
        "malicious": 0,
        "suspicious": 1,
        "normal": 2 if file_entry.get("new") else 3,
        "clean": 4,
        "quarantined": 5,
    }.get(lvl, 3)
    return (
        rank,
        0 if file_entry.get("double_ext") else 1,
        0 if file_entry.get("new") else 1,
        str(file_entry.get("path", "")).lower(),
    )


def _is_loopback_or_trusted_misp(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1", "host.docker.internal"):
            return True
        configured = os.environ.get("MISP_INDEX_URL", "").strip()
        if configured:
            cfg_parsed = urllib.parse.urlparse(configured)
            return (
                parsed.scheme == cfg_parsed.scheme
                and (parsed.hostname or "").lower() == (cfg_parsed.hostname or "").lower()
                and parsed.port == cfg_parsed.port
            )
    except Exception:
        pass
    return False


def lookup_misp_hash(
    sha256: str,
    misp_lookup_url: str,
    timeout: float = 0.8,
    api_token: str | None = None,
) -> dict:
    """Lookup 1 hash ke service misp-index lokal (fail-open)."""
    if not sha256 or not misp_lookup_url:
        return {"hit": False}
    try:
        sep = "&" if "?" in misp_lookup_url else "?"
        url = f"{misp_lookup_url}{sep}value={urllib.parse.quote(sha256)}"
        headers = {"Accept": "application/json"}
        tok = (api_token or "").strip()
        if not tok and _is_loopback_or_trusted_misp(misp_lookup_url):
            tok = (
                os.environ.get("MISP_API_TOKEN", "").strip()
                or os.environ.get("MISP_INDEX_TOKEN", "").strip()
            )
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and (data.get("found") or data.get("hit")):
            matches = data.get("matches") or []
            first = matches[0] if matches and isinstance(matches[0], dict) else {}
            return {
                "hit": True,
                "event_info": str(first.get("event_info") or first.get("info") or "MISP OSINT IOC")[:120],
            }
    except Exception:
        pass
    return {"hit": False}


def lookup_malwarebazaar_hash(sha256: str, api_key: str, timeout: float = 4.0) -> dict:
    """Query MalwareBazaar API untuk 1 SHA-256 (fail-open)."""
    if not sha256 or not api_key:
        return {"hit": False, "error": "no_key"}
    try:
        body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
        req = urllib.request.Request(
            "https://mb-api.abuse.ch/api/v1/",
            data=body,
            headers={
                "Auth-Key": api_key.strip(),
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "soar-fleet-monitor/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and data.get("query_status") == "ok":
            items = data.get("data") or []
            first = items[0] if items and isinstance(items[0], dict) else {}
            sig = str(first.get("signature") or first.get("file_type") or "MalwareBazaar IOC")[:80]
            return {"hit": True, "signature": sig}
        return {"hit": False}
    except Exception as e:
        return {"hit": False, "error": type(e).__name__}


def lookup_virustotal_hash(sha256: str, api_key: str, timeout: float = 5.0) -> dict:
    """Query VirusTotal v3 API untuk 1 SHA-256 (fail-open)."""
    if not sha256 or not api_key:
        return {"ok": False, "error": "no_key"}
    try:
        url = f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(sha256)}"
        req = urllib.request.Request(
            url,
            headers={"x-apikey": api_key.strip(), "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        mal = int(stats.get("malicious", 0) or 0)
        susp = int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values()) if isinstance(stats, dict) else 0
        return {
            "ok": True,
            "found": True,
            "malicious": mal,
            "suspicious": susp,
            "total": total,
            "status": "malicious" if mal >= 1 else "clean",
        }
    except urllib.error.HTTPError as he:
        if he.code == 404:
            return {"ok": True, "found": False, "malicious": 0, "total": 0, "status": "unknown"}
        return {"ok": False, "error": f"HTTP {he.code}"}
    except Exception as e:
        return {"ok": False, "error": type(e).__name__}


def parse_ai_triage_json(raw_text: str) -> dict:
    """Ekstrak objek JSON triase dari respons AI dengan fallback aman."""
    text = str(raw_text or "").strip()
    if not text:
        return {}
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    m = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if m:
        try:
            parsed = json.loads(m.group(0))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {
        "verdict": "REVIEW",
        "risk_level": "MEDIUM",
        "summary": text[:600],
        "highlights": [],
        "recommendations": [],
    }
