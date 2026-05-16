"""Safe password blocklist and pattern intelligence services.

This module stores only SHA-1 prefix/suffix fingerprints and metadata. Raw
passwords are accepted only as in-memory inputs for checks and imports.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from backend.jobs.job_models import JobContext


DATA_DIR = Path(__file__).resolve().parents[2] / "data"
BLOCKLIST_DIR = DATA_DIR / "blocklists"
DB_PATH = BLOCKLIST_DIR / "blocklist_intelligence.sqlite3"

BUILTIN_SOURCE_ID = "builtin_common_passwords"
HIBP_ONLINE_SOURCE_ID = "hibp_online_k_anonymity"
HIBP_OFFLINE_SOURCE_ID = "hibp_offline_shards"

BUILTIN_COMMON_PASSWORDS = [
    ("password", 1, ["password", "top_1k"]),
    ("123456", 2, ["digits", "top_1k"]),
    ("123456789", 3, ["digits", "top_1k"]),
    ("qwerty", 4, ["keyboard", "top_1k"]),
    ("password123", 5, ["password", "digits", "top_1k"]),
    ("admin", 6, ["admin", "top_1k"]),
    ("admin123", 7, ["admin", "digits", "top_1k"]),
    ("qwerty123", 8, ["keyboard", "digits", "top_1k"]),
    ("letmein", 9, ["word", "top_1k"]),
    ("welcome", 10, ["word", "top_1k"]),
    ("furkan123", 2500, ["name+number", "education_context"]),
    ("galatasaray1905", 4200, ["team+year", "education_context"]),
    ("fenerbahce1907", 4201, ["team+year", "education_context"]),
    ("besiktas1903", 4202, ["team+year", "education_context"]),
]

PATTERN_SEEDS = [
    ("name+number", 12000, 0.92, 3200, "builtin_pattern_seed"),
    ("word+year", 10000, 0.88, 4500, "builtin_pattern_seed"),
    ("keyboard+digits", 9000, 0.95, 1200, "builtin_pattern_seed"),
    ("lowercase+digits", 8000, 0.78, 7000, "builtin_pattern_seed"),
    ("capitalized+suffix", 6500, 0.74, 9000, "builtin_pattern_seed"),
    ("leetspeak", 5200, 0.7, 12000, "builtin_pattern_seed"),
    ("repeated chars", 4100, 0.82, 5000, "builtin_pattern_seed"),
    ("passphrase", 1500, 0.28, 25000, "builtin_pattern_seed"),
]


def _connect() -> sqlite3.Connection:
    BLOCKLIST_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS blocklist_sources (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            privacy_mode TEXT NOT NULL,
            contains_raw_passwords INTEGER NOT NULL DEFAULT 0,
            storage_path TEXT,
            record_count INTEGER NOT NULL DEFAULT 0,
            last_updated TEXT,
            status TEXT NOT NULL,
            description TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS blocklist_entries (
            source_id TEXT NOT NULL,
            hash_prefix TEXT NOT NULL,
            hash_suffix TEXT NOT NULL,
            rank INTEGER,
            tags TEXT,
            count INTEGER,
            PRIMARY KEY (source_id, hash_prefix, hash_suffix)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS blocklist_config (
            key TEXT PRIMARY KEY,
            value TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pattern_stats (
            pattern TEXT PRIMARY KEY,
            count INTEGER NOT NULL,
            risk_weight REAL NOT NULL,
            avg_rank REAL,
            source TEXT,
            last_updated TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS token_frequency (
            token_hash TEXT PRIMARY KEY,
            token_type TEXT,
            count INTEGER,
            language TEXT,
            risk_weight REAL
        )
        """
    )
    conn.commit()
    _ensure_seed_data(conn)
    return conn


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def sha1_parts(password: str) -> tuple[str, str]:
    digest = hashlib.sha1((password or "").encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def _upsert_source(
    conn: sqlite3.Connection,
    *,
    source_id: str,
    name: str,
    source_type: str,
    enabled: bool,
    privacy_mode: str,
    status: str,
    description: str,
    record_count: int = 0,
    storage_path: str = "",
) -> None:
    existing = conn.execute("SELECT enabled FROM blocklist_sources WHERE id = ?", (source_id,)).fetchone()
    enabled_value = int(enabled if existing is None else existing["enabled"])
    status_value = status if existing is None else ("ready" if enabled_value and status != "missing" else ("disabled" if not enabled_value and status != "missing" else status))
    conn.execute(
        """
        INSERT INTO blocklist_sources (
            id, name, type, enabled, privacy_mode, contains_raw_passwords, storage_path,
            record_count, last_updated, status, description
        ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            name=excluded.name,
            type=excluded.type,
            privacy_mode=excluded.privacy_mode,
            contains_raw_passwords=0,
            storage_path=excluded.storage_path,
            record_count=excluded.record_count,
            status=excluded.status,
            description=excluded.description
        """,
        (source_id, name, source_type, enabled_value, privacy_mode, storage_path, record_count, _now(), status_value, description),
    )


def _ensure_seed_data(conn: sqlite3.Connection) -> None:
    _upsert_source(
        conn,
        source_id=BUILTIN_SOURCE_ID,
        name="Built-in Weak Password Blocklist",
        source_type="builtin_common_passwords",
        enabled=True,
        privacy_mode="local_only",
        status="ready",
        description="Small built-in list of known weak passwords and Turkish-context weak examples.",
        record_count=len(BUILTIN_COMMON_PASSWORDS),
    )
    _upsert_source(
        conn,
        source_id=HIBP_ONLINE_SOURCE_ID,
        name="HIBP Online k-Anonymity",
        source_type="hibp_online_k_anonymity",
        enabled=False,
        privacy_mode="k_anonymity",
        status="disabled",
        description="Optional online lookup. Only the first five SHA-1 characters are sent.",
    )
    offline_path = _get_config(conn, "hibp_offline_path", "")
    _upsert_source(
        conn,
        source_id=HIBP_OFFLINE_SOURCE_ID,
        name="Offline HIBP Shards",
        source_type="hibp_offline_shards",
        enabled=bool(offline_path),
        privacy_mode="offline_hash_lookup",
        status="ready" if offline_path and Path(offline_path).exists() else "missing",
        description="Optional local Pwned Passwords shard folder. Dataset is not bundled.",
        storage_path=offline_path,
        record_count=_count_shards(Path(offline_path)) if offline_path else 0,
    )
    for password, rank, tags in BUILTIN_COMMON_PASSWORDS:
        prefix, suffix = sha1_parts(password)
        conn.execute(
            """
            INSERT OR IGNORE INTO blocklist_entries (source_id, hash_prefix, hash_suffix, rank, tags, count)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (BUILTIN_SOURCE_ID, prefix, suffix, rank, json.dumps(tags), max(1, 100000 - rank)),
        )
    for pattern, count, risk_weight, avg_rank, source in PATTERN_SEEDS:
        conn.execute(
            """
            INSERT OR IGNORE INTO pattern_stats (pattern, count, risk_weight, avg_rank, source, last_updated)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (pattern, count, risk_weight, avg_rank, source, _now()),
        )
    conn.commit()


def _get_config(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM blocklist_config WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else default


def _set_config(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO blocklist_config (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
    conn.commit()


def _source_enabled(conn: sqlite3.Connection, source_id: str) -> bool:
    row = conn.execute("SELECT enabled FROM blocklist_sources WHERE id = ?", (source_id,)).fetchone()
    return bool(row and row["enabled"])


def list_sources() -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM blocklist_sources ORDER BY type, name").fetchall()
    return [_source_row(row) for row in rows]


def _source_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "type": row["type"],
        "enabled": bool(row["enabled"]),
        "privacy_mode": row["privacy_mode"],
        "contains_raw_passwords": bool(row["contains_raw_passwords"]),
        "storage_path": row["storage_path"] or "",
        "record_count": int(row["record_count"] or 0),
        "last_updated": row["last_updated"],
        "status": row["status"],
        "description": row["description"] or "",
    }


def toggle_source(source_id: str, enabled: bool) -> dict[str, Any]:
    with _connect() as conn:
        row = conn.execute("SELECT id FROM blocklist_sources WHERE id = ?", (source_id,)).fetchone()
        if not row:
            raise ValueError("Veri kaynağı bulunamadı.")
        status = "ready" if enabled else "disabled"
        conn.execute("UPDATE blocklist_sources SET enabled = ?, status = ?, last_updated = ? WHERE id = ?", (int(enabled), status, _now(), source_id))
        conn.commit()
    return {"success": True, "source_id": source_id, "enabled": enabled}


def check_blocklist_intelligence(password: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
    options = options or {}
    prefix, suffix = sha1_parts(password)
    sources_used: list[str] = []
    messages: list[str] = []
    compromised = False
    seen_count = 0
    common_rank_bucket = "unknown"
    hibp_result = {"checked": False, "found": False, "raw_password_sent": False}
    offline_result = {"checked": False, "found": False, "status": "not_configured"}
    built_in = {"checked": False, "found": False}

    with _connect() as conn:
        if options.get("use_builtin", True) and _source_enabled(conn, BUILTIN_SOURCE_ID):
            built_in = _check_indexed_source(conn, BUILTIN_SOURCE_ID, prefix, suffix)
            built_in["source"] = BUILTIN_SOURCE_ID
            sources_used.append("builtin_common_passwords")
            if built_in["found"]:
                compromised = True
                common_rank_bucket = _rank_bucket(built_in.get("rank"))
                messages.append("Bu parola yaygın zayıf parola listelerinde bulunuyor olabilir.")

        if options.get("use_hibp_offline", True) and _source_enabled(conn, HIBP_OFFLINE_SOURCE_ID):
            offline_result = check_hibp_offline(prefix, suffix, conn)
            sources_used.append("hibp_offline_shards")
            if offline_result.get("found"):
                compromised = True
                seen_count = max(seen_count, int(offline_result.get("count") or 0))
                messages.append("Bu parola offline HIBP shard verilerinde eşleşti.")

        if options.get("use_pattern_intelligence", True):
            pattern_result = pattern_risk_for_password(password)
        else:
            pattern_result = {"pattern_risk": "unknown", "matches": []}

        if options.get("use_hibp_online", False) and _source_enabled(conn, HIBP_ONLINE_SOURCE_ID):
            hibp_result = check_hibp_online(prefix, suffix, timeout=float(options.get("timeout_seconds") or 3))
            sources_used.append("hibp_online")
            if hibp_result.get("found"):
                compromised = True
                seen_count = max(seen_count, int(hibp_result.get("count") or 0))
                messages.append("Bu parola daha önce veri sızıntılarında görülmüş olabilir.")

        custom_result = _check_enabled_custom_sources(conn, prefix, suffix)
        if custom_result["found"]:
            compromised = True
            sources_used.extend(custom_result["sources"])
            messages.append("Bu parola seçili custom/organization blocklist kaynaklarında bulundu.")

    if not messages:
        messages.append("Bu parola seçili blocklist kaynaklarında bulunamadı. Bu, parolanın kesin güvenli olduğu anlamına gelmez.")

    return {
        "checked": True,
        "privacy_mode": "local_only" if "hibp_online" not in sources_used else "k_anonymity",
        "sources_used": sorted(set(sources_used)),
        "compromised": compromised,
        "seen_count": seen_count,
        "seen_count_bucket": seen_count_bucket(seen_count),
        "common_password_rank_bucket": common_rank_bucket,
        "pattern_risk": pattern_result.get("pattern_risk", "unknown"),
        "pattern_matches": pattern_result.get("matches", []),
        "builtin": built_in,
        "hibp": hibp_result,
        "hibp_offline": offline_result,
        "messages": messages,
        "safe_handling": {
            "raw_password_stored": False,
            "raw_password_sent": False,
            "full_sha1_exported": False,
        },
    }


def _check_indexed_source(conn: sqlite3.Connection, source_id: str, prefix: str, suffix: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT rank, tags, count FROM blocklist_entries WHERE source_id = ? AND hash_prefix = ? AND hash_suffix = ?",
        (source_id, prefix, suffix),
    ).fetchone()
    if not row:
        return {"checked": True, "found": False}
    tags = json.loads(row["tags"] or "[]")
    return {"checked": True, "found": True, "rank": row["rank"], "rank_bucket": _rank_bucket(row["rank"]), "tags": tags, "count": row["count"]}


def _check_enabled_custom_sources(conn: sqlite3.Connection, prefix: str, suffix: str) -> dict[str, Any]:
    rows = conn.execute(
        """
        SELECT e.source_id, s.type, e.rank, e.tags, e.count
        FROM blocklist_entries e
        JOIN blocklist_sources s ON s.id = e.source_id
        WHERE s.enabled = 1 AND e.source_id != ? AND e.hash_prefix = ? AND e.hash_suffix = ?
        """,
        (BUILTIN_SOURCE_ID, prefix, suffix),
    ).fetchall()
    sources = [row["type"] for row in rows if row["source_id"] not in {HIBP_ONLINE_SOURCE_ID, HIBP_OFFLINE_SOURCE_ID}]
    return {"found": bool(sources), "sources": sources, "matches": len(sources)}


def _rank_bucket(rank: Any) -> str:
    try:
        value = int(rank or 0)
    except (TypeError, ValueError):
        return "unknown"
    if value <= 1000:
        return "top_1k"
    if value <= 10000:
        return "top_10k"
    if value <= 100000:
        return "top_100k"
    return "unknown"


def seen_count_bucket(count: int) -> str:
    if count <= 0:
        return "none"
    if count < 100:
        return "low"
    if count < 10_000:
        return "medium"
    if count < 1_000_000:
        return "high"
    return "very_high"


def check_hibp_online(prefix: str, suffix: str, timeout: float = 3) -> dict[str, Any]:
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "PasswordSecurityLab-Education"})
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - k-anonymity prefix lookup only
            body = response.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "checked": False,
            "found": False,
            "prefix_sent": prefix,
            "raw_password_sent": False,
            "error": "Online sızıntı kontrolü yapılamadı. Offline kaynaklar kullanıldı.",
            "detail": exc.__class__.__name__,
        }
    for line in body.splitlines():
        if ":" not in line:
            continue
        returned_suffix, count_text = line.split(":", 1)
        if returned_suffix.strip().upper() == suffix:
            return {
                "checked": True,
                "found": True,
                "prefix_sent": prefix,
                "raw_password_sent": False,
                "count": int(count_text.strip() or 0),
            }
    return {"checked": True, "found": False, "prefix_sent": prefix, "raw_password_sent": False, "count": 0}


def check_hibp_offline(prefix: str, suffix: str, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
    owns_conn = conn is None
    conn = conn or _connect()
    try:
        folder = _get_config(conn, "hibp_offline_path", "")
    finally:
        if owns_conn:
            conn.close()
    if not folder:
        return {"checked": False, "found": False, "status": "not_configured"}
    shard = Path(folder) / f"{prefix}.txt"
    if not shard.exists() or not shard.is_file():
        return {"checked": True, "found": False, "status": "shard_missing", "prefix": prefix}
    try:
        with shard.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if ":" not in line:
                    continue
                returned_suffix, count_text = line.strip().split(":", 1)
                if returned_suffix.upper() == suffix:
                    return {"checked": True, "found": True, "status": "ready", "prefix": prefix, "count": int(count_text or 0)}
    except OSError as exc:
        return {"checked": False, "found": False, "status": "error", "error": exc.__class__.__name__}
    return {"checked": True, "found": False, "status": "ready", "prefix": prefix}


def configure_hibp_offline(folder_path: str) -> dict[str, Any]:
    path = Path(folder_path).expanduser()
    if not path.exists() or not path.is_dir():
        raise ValueError("Offline HIBP klasörü bulunamadı.")
    with _connect() as conn:
        _set_config(conn, "hibp_offline_path", str(path))
        count = _count_shards(path)
        conn.execute(
            "UPDATE blocklist_sources SET enabled = 1, status = ?, storage_path = ?, record_count = ?, last_updated = ? WHERE id = ?",
            ("ready" if count else "missing", str(path), count, _now(), HIBP_OFFLINE_SOURCE_ID),
        )
        conn.commit()
    return {"success": True, "folder_path": str(path), "shard_count": count, "status": "ready" if count else "missing"}


def hibp_offline_status() -> dict[str, Any]:
    with _connect() as conn:
        folder = _get_config(conn, "hibp_offline_path", "")
    if not folder:
        return {"configured": False, "status": "missing", "message": "Offline HIBP database yüklü değil."}
    path = Path(folder)
    return {
        "configured": path.exists(),
        "folder_path": str(path),
        "status": "ready" if path.exists() else "missing",
        "shard_count": _count_shards(path) if path.exists() else 0,
        "message": "Offline HIBP shard klasörü hazır." if path.exists() else "Offline HIBP klasörü bulunamadı.",
    }


def _count_shards(path: Path) -> int:
    if not path.exists() or not path.is_dir():
        return 0
    return sum(1 for item in path.iterdir() if item.is_file() and item.suffix.lower() == ".txt" and len(item.stem) == 5)


def pattern_risk_for_password(password: str) -> dict[str, Any]:
    lowered = (password or "").lower()
    matches = []
    if any(token in lowered for token in ["qwerty", "asdf", "123456", "1q2w3e"]):
        matches.append("keyboard+digits")
    if any(str(year) in lowered for year in range(1990, 2027)):
        matches.append("word+year")
    if any(suffix in lowered for suffix in ["123", "1234", "1907", "2024", "2025", "2026", "01", "07", "111", "999"]):
        matches.append("common_suffix")
    if len(set(lowered)) <= max(2, len(lowered) // 3) and len(lowered) >= 4:
        matches.append("repeated chars")
    if any(ch in lowered for ch in ["@", "0", "$", "!", "3", "7"]) and any(ch.isalpha() for ch in lowered):
        matches.append("leetspeak")
    pattern_risk = "low"
    if matches:
        pattern_risk = "medium"
    if {"keyboard+digits", "common_suffix"} & set(matches):
        pattern_risk = "high"
    return {"pattern_risk": pattern_risk, "matches": matches}


def pattern_intelligence_stats() -> dict[str, Any]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM pattern_stats ORDER BY risk_weight DESC, count DESC").fetchall()
    return {
        "patterns": [
            {
                "pattern": row["pattern"],
                "count": row["count"],
                "risk_weight": row["risk_weight"],
                "avg_rank": row["avg_rank"],
                "source": row["source"],
                "last_updated": row["last_updated"],
            }
            for row in rows
        ],
        "privacy": "Pattern intelligence raw parola saklamaz; yalnızca pattern istatistiği ve hashlenmiş token metadata tutar.",
    }


def reset_pattern_intelligence() -> dict[str, Any]:
    with _connect() as conn:
        conn.execute("DELETE FROM pattern_stats WHERE source != 'builtin_pattern_seed'")
        conn.execute("DELETE FROM token_frequency")
        conn.commit()
    return {"success": True, "message": "Local pattern intelligence verileri temizlendi. Built-in eğitim seedleri korundu."}


def import_blocklist_job(payload: dict[str, Any], context: JobContext) -> None:
    file_path = Path(str(payload.get("file_path") or "")).expanduser()
    if not file_path.exists() or not file_path.is_file():
        raise ValueError("Import dosyası bulunamadı.")
    source_type = str(payload.get("source_type") or "custom_blocklist")
    if source_type not in {"seclists_import", "custom_blocklist", "organization_blocklist", "classroom_safe_examples"}:
        raise ValueError("Desteklenmeyen blocklist kaynak tipi.")
    max_records = min(int(payload.get("max_records") or 100_000), 1_000_000)
    reject_combo_lists = bool(payload.get("reject_combo_lists", True))
    source_id = hashlib.sha256(f"{source_type}:{file_path}:{time.time()}".encode("utf-8")).hexdigest()[:16]
    source_name = str(payload.get("name") or file_path.stem)[:120]
    imported = 0
    duplicates = 0
    rejected = 0
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()
    context.update(stage="importing_blocklist", max_attempts=max_records)
    with _connect() as conn:
        _upsert_source(
            conn,
            source_id=source_id,
            name=source_name,
            source_type=source_type,
            enabled=True,
            privacy_mode="offline_hash_lookup",
            status="indexing",
            description="Imported safe blocklist index. Raw lines are not stored.",
            storage_path="hashed_index",
        )
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                if context.is_cancelled():
                    context.update(stage="import_cancelled")
                    break
                if imported >= max_records:
                    warnings.append("Maksimum import kaydı sınırına ulaşıldı.")
                    break
                value = raw_line.strip()
                if not value or value.startswith("#"):
                    continue
                if _looks_like_combo(value):
                    rejected += 1
                    if reject_combo_lists:
                        if rejected == 1:
                            warnings.append("Email:password formatındaki satırlar reddedildi.")
                        continue
                    value = value.split(":", 1)[-1].strip()
                if len(value) > 256:
                    rejected += 1
                    continue
                prefix, suffix = sha1_parts(value)
                key = (prefix, suffix)
                if key in seen:
                    duplicates += 1
                    continue
                seen.add(key)
                try:
                    conn.execute(
                        """
                        INSERT INTO blocklist_entries (source_id, hash_prefix, hash_suffix, rank, tags, count)
                        VALUES (?, ?, ?, ?, ?, 1)
                        """,
                        (source_id, prefix, suffix, imported + 1, json.dumps([source_type])),
                    )
                    imported += 1
                except sqlite3.IntegrityError:
                    duplicates += 1
                if imported % 500 == 0:
                    conn.commit()
                    context.update(tested=imported, current_candidate_sample=f"line:{line_no}")
        conn.execute(
            "UPDATE blocklist_sources SET status = ?, record_count = ?, last_updated = ? WHERE id = ?",
            ("ready" if not context.is_cancelled() else "disabled", imported, _now(), source_id),
        )
        conn.commit()
    context.update(
        tested=imported,
        result={
            "success": not context.is_cancelled(),
            "source_id": source_id,
            "imported_count": imported,
            "duplicates_removed": duplicates,
            "rejected_lines": rejected,
            "warnings": warnings,
            "raw_passwords_stored": False,
        },
    )


def _looks_like_combo(value: str) -> bool:
    if ":" not in value:
        return False
    left, _right = value.split(":", 1)
    return "@" in left and "." in left
