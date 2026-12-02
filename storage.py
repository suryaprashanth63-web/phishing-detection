"""Multi-backend persistence: MongoDB (MONGODB_URI), PostgreSQL (DATABASE_URL), or local SQLite."""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sqlite3
import threading
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote, urlsplit

from werkzeug.security import check_password_hash, generate_password_hash

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

try:
    import certifi
except ImportError:
    certifi = None  # type: ignore[assignment]

try:
    import pymongo
    from pymongo import ReturnDocument
    from pymongo.errors import DuplicateKeyError
except ImportError:
    pymongo = None  # type: ignore[assignment]
    ReturnDocument = None  # type: ignore[assignment]
    DuplicateKeyError = None  # type: ignore[assignment,misc]

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "scans.db"
DEFAULT_MONGO_DB_NAME = "phishing_detection"
_logger = logging.getLogger("phishing_detector.storage")

_MONGO_LOCK = threading.Lock()
_MONGO_CLIENTS: dict[str, Any] = {}


def _mongo_uri_diagnostics(uri: str) -> str:
    """Return non-secret URI structure metadata for safe troubleshooting logs."""
    try:
        parsed = urlsplit(uri)
        user = unquote(parsed.username or "")
        pw = unquote(parsed.password or "")
        return (
            f"user={user!r} pass_len={len(pw)} "
            f"has_angle_brackets={('<' in pw or '>' in pw)} "
            f"has_space={any(c.isspace() for c in pw)} "
            f"host={parsed.hostname!r} path={parsed.path!r}"
        )
    except Exception:
        return "unparseable_uri"


def normalize_mongodb_uri(raw_uri: str | None) -> str | None:
    """Validate and normalize a MongoDB connection URI."""
    if not raw_uri:
        return None
    cleaned = raw_uri.strip()
    if not cleaned:
        return None
    if not cleaned.startswith(("mongodb://", "mongodb+srv://")):
        return None
    if ".mongodb.net" in cleaned and "authSource=" not in cleaned:
        sep = "&" if "?" in cleaned else "?"
        cleaned = f"{cleaned}{sep}authSource=admin"
    return cleaned


def is_mongo_uri(mongodb_uri: str | None) -> bool:
    return normalize_mongodb_uri(mongodb_uri) is not None


def normalize_database_url(raw_url: str | None) -> str | None:
    """Normalize Postgres connection URIs and enforce SSL for remote hosts."""
    if not raw_url:
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    if cleaned.startswith("postgres://"):
        cleaned = "postgresql://" + cleaned[len("postgres://"):]
    if cleaned.startswith("postgresql://") and "sslmode=" not in cleaned:
        if "localhost" not in cleaned and "127.0.0.1" not in cleaned:
            sep = "&" if "?" in cleaned else "?"
            cleaned = f"{cleaned}{sep}sslmode=require"
    return cleaned


def is_postgres_url(database_url: str | None) -> bool:
    norm = normalize_database_url(database_url)
    return bool(norm and norm.startswith("postgresql://"))


def active_backend_name(database_url: str | None = None, mongodb_uri: str | None = None) -> str:
    if is_mongo_uri(mongodb_uri):
        return "mongodb"
    if is_postgres_url(database_url):
        return "postgres"
    return "sqlite"


def _adapt_sql(sql: str, use_pg: bool) -> str:
    return sql.replace("?", "%s") if use_pg else sql


def _row_has(row: Any, key: str) -> bool:
    if isinstance(row, dict):
        return key in row
    return key in row.keys()


def _get_mongo_client(mongodb_uri: str) -> Any:
    if pymongo is None:
        raise RuntimeError(
            "MONGODB_URI is set, but 'pymongo' is not installed. Run: pip install 'pymongo>=4.10.0'"
        )
    norm_uri = normalize_mongodb_uri(mongodb_uri)
    if not norm_uri:
        raise ValueError("Invalid MONGODB_URI.")
    with _MONGO_LOCK:
        client = _MONGO_CLIENTS.get(norm_uri)
        if client is None:
            kwargs: dict[str, Any] = {"serverSelectionTimeoutMS": 10000}
            if certifi is not None:
                kwargs["tlsCAFile"] = certifi.where()
            client = pymongo.MongoClient(norm_uri, **kwargs)
            _MONGO_CLIENTS[norm_uri] = client
        return client


def _get_mongo_db(mongodb_uri: str) -> Any:
    client = _get_mongo_client(mongodb_uri)
    default_name = os.environ.get("MONGODB_DB_NAME", DEFAULT_MONGO_DB_NAME).strip() or DEFAULT_MONGO_DB_NAME
    return client.get_default_database(default=default_name)


def _next_mongo_seq(db: Any, name: str) -> int:
    doc = db["counters"].find_one_and_update(
        {"_id": name},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(doc["seq"])


@contextmanager
def _connect(db_path: Path, database_url: str | None = None) -> Iterator[tuple[Any, bool]]:
    norm_url = normalize_database_url(database_url)
    if norm_url and norm_url.startswith("postgresql://"):
        if psycopg is None:
            raise RuntimeError(
                "DATABASE_URL is set for PostgreSQL, but 'psycopg' is not installed. "
                "Run: pip install 'psycopg[binary]>=3.2.3'"
            )
        conn = psycopg.connect(norm_url, row_factory=dict_row, connect_timeout=10)
        with closing(conn):
            yield conn, True
        return

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    with closing(conn):
        yield conn, False


def is_db_ready(
    db_path: Path = DEFAULT_DB_PATH,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> bool:
    """Return True if the active database backend responds cleanly."""
    if is_mongo_uri(mongodb_uri):
        try:
            client = _get_mongo_client(mongodb_uri or "")
            client.admin.command("ping")
            return True
        except Exception:
            return False
    if is_postgres_url(database_url):
        try:
            with _connect(db_path, database_url) as (conn, _):
                conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False
    return db_path.exists()


def init_db(
    db_path: Path = DEFAULT_DB_PATH,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> None:
    """Create or migrate users and scans storage for MongoDB, PostgreSQL, or SQLite."""
    if is_mongo_uri(mongodb_uri):
        norm_uri = normalize_mongodb_uri(mongodb_uri) or ""
        try:
            db = _get_mongo_db(norm_uri)
            db["users"].create_index("id", unique=True)
            db["users"].create_index("email", unique=True)
            db["users"].create_index("api_key", unique=True)
            db["scans"].create_index("id", unique=True)
            db["scans"].create_index([("id", -1)])
            db["scans"].create_index("created_at")
            db["scans"].create_index("is_phishing")
            db["scans"].create_index("source")
            db["scans"].create_index("user_id")
            return
        except Exception as exc:
            _logger.error("MongoDB init failed (%s): %s", _mongo_uri_diagnostics(norm_uri), exc)
            raise

    with _connect(db_path, database_url) as (conn, use_pg):
        id_col = "BIGSERIAL PRIMARY KEY" if use_pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
        user_id_type = "BIGINT" if use_pg else "INTEGER"
        prob_type = "DOUBLE PRECISION" if use_pg else "REAL"

        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS users (
                id {id_col},
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                api_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS scans (
                id {id_col},
                user_id {user_id_type},
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                url TEXT NOT NULL,
                host TEXT NOT NULL,
                registrable_domain TEXT NOT NULL,
                scheme TEXT NOT NULL,
                brand TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT '-',
                hosting_provider TEXT NOT NULL DEFAULT 'Unknown',
                takedown_status TEXT NOT NULL DEFAULT '-',
                probability {prob_type} NOT NULL,
                is_phishing INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators_json TEXT NOT NULL
            )
            """
        )

        if use_pg:
            for col_name, col_def in [
                ("user_id", "BIGINT"),
                ("brand", "TEXT NOT NULL DEFAULT ''"),
                ("ip_address", "TEXT NOT NULL DEFAULT '-'"),
                ("hosting_provider", "TEXT NOT NULL DEFAULT 'Unknown'"),
                ("takedown_status", "TEXT NOT NULL DEFAULT '-'"),
            ]:
                conn.execute(
                    f"ALTER TABLE scans ADD COLUMN IF NOT EXISTS {col_name} {col_def}"
                )
        else:
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
            for col_name, col_def in [
                ("user_id", "INTEGER"),
                ("brand", "TEXT NOT NULL DEFAULT ''"),
                ("ip_address", "TEXT NOT NULL DEFAULT '-'"),
                ("hosting_provider", "TEXT NOT NULL DEFAULT 'Unknown'"),
                ("takedown_status", "TEXT NOT NULL DEFAULT '-'"),
            ]:
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans (is_phishing)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_source ON scans (source)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user ON scans (user_id)")
        conn.commit()


# --- User Authentication & API Keys ---


def _user_row_to_dict(row: Any) -> dict[str, Any]:
    name = row["full_name"].strip()
    parts = [p for p in name.split() if p]
    initials = (parts[0][0] + parts[-1][0]).upper() if len(parts) >= 2 else (name[:2].upper() or "PD")
    return {
        "id": int(row["id"]),
        "full_name": name,
        "initials": initials,
        "email": row["email"],
        "api_key": row["api_key"],
        "created_at": row["created_at"],
    }


def create_user(
    db_path: Path,
    *,
    full_name: str,
    email: str,
    password: str,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Create a new user account with salted password hash and API key."""
    clean_name = full_name.strip()
    clean_email = email.strip().lower()
    if len(clean_name) < 2:
        return None, "Full name must be at least 2 characters."
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        return None, "Enter a valid email address."
    if len(password) < 6:
        return None, "Password must be at least 6 characters."

    now = datetime.now(timezone.utc).isoformat()
    pw_hash = generate_password_hash(password)
    api_key = "pd_" + secrets.token_hex(20)

    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        if db["users"].find_one({"email": clean_email}):
            return None, "An account with that email already exists."
        user_id = _next_mongo_seq(db, "users")
        doc = {
            "id": user_id,
            "full_name": clean_name,
            "email": clean_email,
            "password_hash": pw_hash,
            "api_key": api_key,
            "created_at": now,
        }
        try:
            db["users"].insert_one(doc)
        except Exception as exc:
            if DuplicateKeyError is not None and isinstance(exc, DuplicateKeyError):
                return None, "An account with that email already exists."
            raise
        return _user_row_to_dict(doc), None

    integrity_errors: tuple[type[Exception], ...] = (sqlite3.IntegrityError,)
    if psycopg is not None:
        integrity_errors = (sqlite3.IntegrityError, psycopg.IntegrityError)

    try:
        with _connect(db_path, database_url) as (conn, use_pg):
            sql = """
                INSERT INTO users (full_name, email, password_hash, api_key, created_at)
                VALUES (?, ?, ?, ?, ?)
            """
            params = (clean_name, clean_email, pw_hash, api_key, now)
            if use_pg:
                row = conn.execute(
                    _adapt_sql(sql + " RETURNING *", True), params
                ).fetchone()
            else:
                cursor = conn.execute(sql, params)
                user_id = int(cursor.lastrowid or 0)
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            conn.commit()
            return (_user_row_to_dict(row), None) if row else (None, "Failed to create user.")
    except integrity_errors:
        return None, "An account with that email already exists."


def authenticate_user(
    db_path: Path,
    *,
    email: str,
    password: str,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> dict[str, Any] | None:
    """Verify email and password and return user dict or None."""
    clean_email = email.strip().lower()
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        row = db["users"].find_one({"email": clean_email})
    else:
        with _connect(db_path, database_url) as (conn, use_pg):
            row = conn.execute(
                _adapt_sql("SELECT * FROM users WHERE email = ?", use_pg),
                (clean_email,),
            ).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        return None
    return _user_row_to_dict(row)


def get_user_by_id(
    db_path: Path,
    user_id: int,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> dict[str, Any] | None:
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        row = db["users"].find_one({"id": int(user_id)})
    else:
        with _connect(db_path, database_url) as (conn, use_pg):
            row = conn.execute(
                _adapt_sql("SELECT * FROM users WHERE id = ?", use_pg),
                (user_id,),
            ).fetchone()
    return _user_row_to_dict(row) if row else None


def get_user_by_api_key(
    db_path: Path,
    api_key: str,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> dict[str, Any] | None:
    if not api_key:
        return None
    clean_key = api_key.strip()
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        row = db["users"].find_one({"api_key": clean_key})
    else:
        with _connect(db_path, database_url) as (conn, use_pg):
            row = conn.execute(
                _adapt_sql("SELECT * FROM users WHERE api_key = ?", use_pg),
                (clean_key,),
            ).fetchone()
    return _user_row_to_dict(row) if row else None


def regenerate_api_key(
    db_path: Path,
    user_id: int,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> str:
    new_key = "pd_" + secrets.token_hex(20)
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        db["users"].update_one({"id": int(user_id)}, {"$set": {"api_key": new_key}})
        return new_key
    with _connect(db_path, database_url) as (conn, use_pg):
        conn.execute(
            _adapt_sql("UPDATE users SET api_key = ? WHERE id = ?", use_pg),
            (new_key, user_id),
        )
        conn.commit()
    return new_key


# --- Scan Storage & Telemetry ---


def _row_to_dict(row: Any) -> dict[str, Any]:
    if _row_has(row, "indicators") and isinstance(row["indicators"], list):
        indicators = row["indicators"]
    else:
        try:
            indicators = json.loads(row.get("indicators_json", "[]") if isinstance(row, dict) else row["indicators_json"])
        except (TypeError, json.JSONDecodeError):
            indicators = []
    return {
        "id": int(row["id"]),
        "user_id": row["user_id"] if _row_has(row, "user_id") else None,
        "created_at": row["created_at"],
        "source": row["source"],
        "url": row["url"],
        "host": row["host"],
        "registrable_domain": row["registrable_domain"],
        "scheme": row["scheme"],
        "brand": row["brand"] if _row_has(row, "brand") else "",
        "ip_address": row["ip_address"] if _row_has(row, "ip_address") else "-",
        "hosting_provider": row["hosting_provider"] if _row_has(row, "hosting_provider") else "Unknown",
        "takedown_status": row["takedown_status"] if _row_has(row, "takedown_status") else "-",
        "probability": float(row["probability"]),
        "is_phishing": bool(row["is_phishing"]),
        "risk_level": row["risk_level"],
        "indicators": indicators,
    }


def record_scan(
    db_path: Path,
    *,
    user_id: int | None = None,
    source: str,
    url: str,
    host: str,
    registrable_domain: str,
    scheme: str,
    brand: str = "",
    ip_address: str = "-",
    hosting_provider: str = "Unknown",
    takedown_status: str = "-",
    probability: float,
    is_phishing: bool,
    risk_level: str,
    indicators: list[dict[str, Any]],
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> tuple[int, str]:
    """Insert a single scan record and return (id, created_at)."""
    created_at = datetime.now(timezone.utc).isoformat()
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        scan_id = _next_mongo_seq(db, "scans")
        db["scans"].insert_one({
            "id": scan_id,
            "user_id": user_id,
            "created_at": created_at,
            "source": source,
            "url": url,
            "host": host,
            "registrable_domain": registrable_domain,
            "scheme": scheme,
            "brand": brand,
            "ip_address": ip_address,
            "hosting_provider": hosting_provider,
            "takedown_status": takedown_status,
            "probability": float(probability),
            "is_phishing": 1 if is_phishing else 0,
            "risk_level": risk_level,
            "indicators": indicators,
        })
        return scan_id, created_at

    sql = """
        INSERT INTO scans (
            user_id, created_at, source, url, host, registrable_domain,
            scheme, brand, ip_address, hosting_provider, takedown_status,
            probability, is_phishing, risk_level, indicators_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        user_id,
        created_at,
        source,
        url,
        host,
        registrable_domain,
        scheme,
        brand,
        ip_address,
        hosting_provider,
        takedown_status,
        float(probability),
        1 if is_phishing else 0,
        risk_level,
        json.dumps(indicators),
    )
    with _connect(db_path, database_url) as (conn, use_pg):
        if use_pg:
            row = conn.execute(_adapt_sql(sql + " RETURNING id", True), params).fetchone()
            scan_id = int(row["id"]) if row else 0
        else:
            cursor = conn.execute(sql, params)
            scan_id = int(cursor.lastrowid or 0)
        conn.commit()
        return scan_id, created_at


def record_scans_batch(
    db_path: Path,
    entries: list[dict[str, Any]],
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> None:
    """Insert multiple scan records in a single batch."""
    if not entries:
        return
    now = datetime.now(timezone.utc).isoformat()
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        docs = []
        for entry in entries:
            scan_id = _next_mongo_seq(db, "scans")
            docs.append({
                "id": scan_id,
                "user_id": entry.get("user_id"),
                "created_at": entry.get("created_at") or now,
                "source": entry["source"],
                "url": entry["url"],
                "host": entry["host"],
                "registrable_domain": entry["registrable_domain"],
                "scheme": entry["scheme"],
                "brand": entry.get("brand", ""),
                "ip_address": entry.get("ip_address", "-"),
                "hosting_provider": entry.get("hosting_provider", "Unknown"),
                "takedown_status": entry.get("takedown_status", "-"),
                "probability": float(entry["probability"]),
                "is_phishing": 1 if entry["is_phishing"] else 0,
                "risk_level": entry["risk_level"],
                "indicators": entry.get("indicators", []),
            })
        db["scans"].insert_many(docs)
        return

    params = [
        (
            entry.get("user_id"),
            entry.get("created_at") or now,
            entry["source"],
            entry["url"],
            entry["host"],
            entry["registrable_domain"],
            entry["scheme"],
            entry.get("brand", ""),
            entry.get("ip_address", "-"),
            entry.get("hosting_provider", "Unknown"),
            entry.get("takedown_status", "-"),
            float(entry["probability"]),
            1 if entry["is_phishing"] else 0,
            entry["risk_level"],
            json.dumps(entry.get("indicators", [])),
        )
        for entry in entries
    ]
    sql = """
        INSERT INTO scans (
            user_id, created_at, source, url, host, registrable_domain,
            scheme, brand, ip_address, hosting_provider, takedown_status,
            probability, is_phishing, risk_level, indicators_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    with _connect(db_path, database_url) as (conn, use_pg):
        adapted = _adapt_sql(sql, use_pg)
        if use_pg:
            with conn.cursor() as cur:
                cur.executemany(adapted, params)
        else:
            conn.executemany(adapted, params)
        conn.commit()


def _cutoff_iso(days: int | None) -> str | None:
    if days is None or days <= 0:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def _build_mongo_scan_filter(
    *,
    user_id: int | None = None,
    query: str = "",
    verdict: str = "",
    risk: str = "",
    source: str = "",
    days: int | None = None,
) -> dict[str, Any]:
    and_clauses: list[dict[str, Any]] = []
    if user_id is not None:
        and_clauses.append({"$or": [{"user_id": user_id}, {"user_id": None}]})

    q = query.strip()
    if q:
        safe_regex = {"$regex": re.escape(q), "$options": "i"}
        and_clauses.append({
            "$or": [
                {"url": safe_regex},
                {"host": safe_regex},
                {"registrable_domain": safe_regex},
                {"brand": safe_regex},
                {"hosting_provider": safe_regex},
            ]
        })

    v = verdict.strip().lower()
    if v == "phishing":
        and_clauses.append({"is_phishing": 1})
    elif v == "safe":
        and_clauses.append({"is_phishing": 0})

    r = risk.strip().upper()
    if r in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL"}:
        and_clauses.append({"risk_level": r})

    s = source.strip().lower()
    if s in {"single", "bulk", "email", "typosquat", "api"}:
        and_clauses.append({"source": s})

    cutoff = _cutoff_iso(days)
    if cutoff:
        and_clauses.append({"created_at": {"$gte": cutoff}})

    if not and_clauses:
        return {}
    if len(and_clauses) == 1:
        return and_clauses[0]
    return {"$and": and_clauses}


def list_scans(
    db_path: Path,
    *,
    user_id: int | None = None,
    query: str = "",
    verdict: str = "",
    risk: str = "",
    source: str = "",
    days: int | None = None,
    limit: int = 100,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> list[dict[str, Any]]:
    """Query scan history with safe parameterized filters."""
    safe_limit = max(1, min(int(limit), 500))
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        filt = _build_mongo_scan_filter(
            user_id=user_id, query=query, verdict=verdict, risk=risk, source=source, days=days
        )
        docs = db["scans"].find(filt, {"_id": 0}).sort("id", -1).limit(safe_limit)
        return [_row_to_dict(doc) for doc in docs]

    clauses: list[str] = []
    params: list[Any] = []

    if user_id is not None:
        clauses.append("(user_id = ? OR user_id IS NULL)")
        params.append(user_id)

    q = query.strip()
    if q:
        clauses.append(
            "(LOWER(url) LIKE LOWER(?) OR LOWER(host) LIKE LOWER(?) "
            "OR LOWER(registrable_domain) LIKE LOWER(?) OR LOWER(brand) LIKE LOWER(?) "
            "OR LOWER(hosting_provider) LIKE LOWER(?))"
        )
        like = f"%{q}%"
        params.extend([like, like, like, like, like])

    v = verdict.strip().lower()
    if v == "phishing":
        clauses.append("is_phishing = 1")
    elif v == "safe":
        clauses.append("is_phishing = 0")

    r = risk.strip().upper()
    if r in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL"}:
        clauses.append("risk_level = ?")
        params.append(r)

    s = source.strip().lower()
    if s in {"single", "bulk", "email", "typosquat", "api"}:
        clauses.append("source = ?")
        params.append(s)

    cutoff = _cutoff_iso(days)
    if cutoff:
        clauses.append("created_at >= ?")
        params.append(cutoff)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(safe_limit)

    sql = f"SELECT * FROM scans {where_sql} ORDER BY id DESC LIMIT ?"
    with _connect(db_path, database_url) as (conn, use_pg):
        rows = conn.execute(_adapt_sql(sql, use_pg), tuple(params)).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_scan(
    db_path: Path,
    scan_id: int,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> dict[str, Any] | None:
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        doc = db["scans"].find_one({"id": int(scan_id)}, {"_id": 0})
        return _row_to_dict(doc) if doc else None

    with _connect(db_path, database_url) as (conn, use_pg):
        row = conn.execute(
            _adapt_sql("SELECT * FROM scans WHERE id = ?", use_pg),
            (scan_id,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def update_takedown_status(
    db_path: Path,
    scan_id: int,
    status: str,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> bool:
    allowed = {"-", "Reported", "Contacted", "Resolved"}
    if status not in allowed:
        return False
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        res = db["scans"].update_one({"id": int(scan_id)}, {"$set": {"takedown_status": status}})
        return int(res.matched_count) > 0

    with _connect(db_path, database_url) as (conn, use_pg):
        cursor = conn.execute(
            _adapt_sql("UPDATE scans SET takedown_status = ? WHERE id = ?", use_pg),
            (status, scan_id),
        )
        conn.commit()
        return int(cursor.rowcount or 0) > 0


def clear_scans(
    db_path: Path,
    *,
    user_id: int | None = None,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> int:
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        filt = {"$or": [{"user_id": user_id}, {"user_id": None}]} if user_id is not None else {}
        res = db["scans"].delete_many(filt)
        return int(res.deleted_count)

    with _connect(db_path, database_url) as (conn, use_pg):
        if user_id is not None:
            cursor = conn.execute(
                _adapt_sql("DELETE FROM scans WHERE user_id = ? OR user_id IS NULL", use_pg),
                (user_id,),
            )
        else:
            cursor = conn.execute("DELETE FROM scans")
        conn.commit()
        return int(cursor.rowcount or 0)


def get_telemetry_summary(
    db_path: Path,
    *,
    user_id: int | None = None,
    days: int | None = None,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> dict[str, Any]:
    """Compute live scan telemetry directly from the active database."""
    if is_mongo_uri(mongodb_uri):
        db = _get_mongo_db(mongodb_uri or "")
        filt = _build_mongo_scan_filter(user_id=user_id, days=days)
        docs = list(db["scans"].find(filt, {"_id": 0}).sort("id", -1).limit(500))
        total = len(docs)
        phishing = sum(1 for d in docs if d.get("is_phishing"))
        safe = total - phishing
        avg_prob = (sum(float(d.get("probability", 0.0)) for d in docs) / total) if total else 0.0

        risk_breakdown = {tier: 0 for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL")}
        source_breakdown = {src: 0 for src in ("single", "bulk", "email", "typosquat", "api")}
        indicator_counts: Counter[str] = Counter()
        flagged_hosts: Counter[str] = Counter()
        targeted_brands: Counter[str] = Counter()
        hosting_counts: Counter[str] = Counter()

        for d in docs:
            rl = d.get("risk_level")
            if rl in risk_breakdown:
                risk_breakdown[rl] += 1
            src = d.get("source")
            if src:
                source_breakdown[src] = source_breakdown.get(src, 0) + 1
            if d.get("is_phishing"):
                flagged_hosts[d.get("registrable_domain") or d.get("host") or ""] += 1
                prov = d.get("hosting_provider") or "Unknown"
                if prov and prov != "-":
                    hosting_counts[prov] += 1
                if d.get("brand"):
                    for b in str(d["brand"]).split(","):
                        b_clean = b.strip()
                        if b_clean:
                            targeted_brands[b_clean] += 1
            for ind in (d.get("indicators") or []):
                if ind.get("severity") in ("high", "medium", "low"):
                    title = ind.get("title") or ind.get("id") or ""
                    if title:
                        indicator_counts[title] += 1

        return {
            "total_scans": total,
            "phishing_count": phishing,
            "safe_count": safe,
            "phishing_rate": round((phishing / total) * 100, 1) if total else 0.0,
            "avg_probability": round(avg_prob, 4),
            "targeted_brands_count": len(targeted_brands),
            "risk_breakdown": risk_breakdown,
            "source_breakdown": source_breakdown,
            "top_indicators": [
                {"title": title, "count": count}
                for title, count in indicator_counts.most_common(8)
            ],
            "top_flagged_hosts": [
                {"host": host, "count": count}
                for host, count in flagged_hosts.most_common(6)
            ],
            "top_hosting_providers": [
                {"provider": prov, "count": count}
                for prov, count in hosting_counts.most_common(10)
            ],
            "top_targeted_brands": [
                {"brand": brand, "count": count}
                for brand, count in targeted_brands.most_common(6)
            ],
        }

    clauses: list[str] = []
    params: list[Any] = []
    if user_id is not None:
        clauses.append("(user_id = ? OR user_id IS NULL)")
        params.append(user_id)
    cutoff = _cutoff_iso(days)
    if cutoff:
        clauses.append("created_at >= ?")
        params.append(cutoff)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    param_tuple = tuple(params)

    with _connect(db_path, database_url) as (conn, use_pg):
        agg = conn.execute(
            _adapt_sql(
                f"""
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN is_phishing = 1 THEN 1 ELSE 0 END), 0) AS phishing_count,
                    COALESCE(SUM(CASE WHEN is_phishing = 0 THEN 1 ELSE 0 END), 0) AS safe_count,
                    COALESCE(AVG(probability), 0.0) AS avg_probability
                FROM scans {where_sql}
                """,
                use_pg,
            ),
            param_tuple,
        ).fetchone()

        risk_rows = conn.execute(
            _adapt_sql(
                f"SELECT risk_level, COUNT(*) AS cnt FROM scans {where_sql} GROUP BY risk_level",
                use_pg,
            ),
            param_tuple,
        ).fetchall()
        source_rows = conn.execute(
            _adapt_sql(
                f"SELECT source, COUNT(*) AS cnt FROM scans {where_sql} GROUP BY source",
                use_pg,
            ),
            param_tuple,
        ).fetchall()
        recent_rows = conn.execute(
            _adapt_sql(
                f"""
                SELECT host, registrable_domain, brand, hosting_provider, is_phishing, indicators_json
                FROM scans {where_sql} ORDER BY id DESC LIMIT 500
                """,
                use_pg,
            ),
            param_tuple,
        ).fetchall()

    risk_breakdown = {tier: 0 for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL")}
    for row in risk_rows:
        if row["risk_level"] in risk_breakdown:
            risk_breakdown[row["risk_level"]] = int(row["cnt"])

    source_breakdown = {src: 0 for src in ("single", "bulk", "email", "typosquat", "api")}
    for row in source_rows:
        source_breakdown[row["source"]] = int(row["cnt"])

    indicator_counts = Counter()
    flagged_hosts = Counter()
    targeted_brands = Counter()
    hosting_counts = Counter()

    for row in recent_rows:
        if row["is_phishing"]:
            flagged_hosts[row["registrable_domain"] or row["host"]] += 1
            prov = row["hosting_provider"] or "Unknown"
            if prov and prov != "-":
                hosting_counts[prov] += 1
            if row["brand"]:
                for b in str(row["brand"]).split(","):
                    b_clean = b.strip()
                    if b_clean:
                        targeted_brands[b_clean] += 1
        try:
            indicators = json.loads(row["indicators_json"])
        except (TypeError, json.JSONDecodeError):
            indicators = []
        for ind in indicators:
            if ind.get("severity") in ("high", "medium", "low"):
                title = ind.get("title") or ind.get("id") or ""
                if title:
                    indicator_counts[title] += 1

    total = int(agg["total_scans"])
    phishing = int(agg["phishing_count"])
    return {
        "total_scans": total,
        "phishing_count": phishing,
        "safe_count": int(agg["safe_count"]),
        "phishing_rate": round((phishing / total) * 100, 1) if total else 0.0,
        "avg_probability": round(float(agg["avg_probability"]), 4),
        "targeted_brands_count": len(targeted_brands),
        "risk_breakdown": risk_breakdown,
        "source_breakdown": source_breakdown,
        "top_indicators": [
            {"title": title, "count": count}
            for title, count in indicator_counts.most_common(8)
        ],
        "top_flagged_hosts": [
            {"host": host, "count": count}
            for host, count in flagged_hosts.most_common(6)
        ],
        "top_hosting_providers": [
            {"provider": prov, "count": count}
            for prov, count in hosting_counts.most_common(10)
        ],
        "top_targeted_brands": [
            {"brand": brand, "count": count}
            for brand, count in targeted_brands.most_common(6)
        ],
    }
