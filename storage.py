"""Local SQLite persistence for users, URL scan history, and live SOC telemetry."""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from werkzeug.security import check_password_hash, generate_password_hash

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "scans.db"


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    with closing(conn):
        yield conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    """Create or migrate users and scans tables."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                api_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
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
                probability REAL NOT NULL,
                is_phishing INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators_json TEXT NOT NULL
            )
            """
        )
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        migrations = [
            ("user_id", "INTEGER"),
            ("brand", "TEXT NOT NULL DEFAULT ''"),
            ("ip_address", "TEXT NOT NULL DEFAULT '-'"),
            ("hosting_provider", "TEXT NOT NULL DEFAULT 'Unknown'"),
            ("takedown_status", "TEXT NOT NULL DEFAULT '-'"),
        ]
        for col_name, col_def in migrations:
            if col_name not in cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans (is_phishing)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_source ON scans (source)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user ON scans (user_id)")
        conn.commit()


# --- User Authentication & API Keys ---


def _user_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    name = row["full_name"].strip()
    parts = [p for p in name.split() if p]
    initials = (parts[0][0] + parts[-1][0]).upper() if len(parts) >= 2 else (name[:2].upper() or "PD")
    return {
        "id": row["id"],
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
) -> tuple[dict[str, Any] | None, str | None]:
    """Create a new local user account with salted password hash and API key."""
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

    try:
        with _connect(db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, api_key, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (clean_name, clean_email, pw_hash, api_key, now),
            )
            conn.commit()
            user_id = int(cursor.lastrowid or 0)
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return (_user_row_to_dict(row), None) if row else (None, "Failed to create user.")
    except sqlite3.IntegrityError:
        return None, "An account with that email already exists."


def authenticate_user(db_path: Path, *, email: str, password: str) -> dict[str, Any] | None:
    """Verify email and password and return user dict or None."""
    clean_email = email.strip().lower()
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        return None
    return _user_row_to_dict(row)


def get_user_by_id(db_path: Path, user_id: int) -> dict[str, Any] | None:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _user_row_to_dict(row) if row else None


def get_user_by_api_key(db_path: Path, api_key: str) -> dict[str, Any] | None:
    if not api_key:
        return None
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE api_key = ?", (api_key.strip(),)).fetchone()
    return _user_row_to_dict(row) if row else None


def regenerate_api_key(db_path: Path, user_id: int) -> str:
    new_key = "pd_" + secrets.token_hex(20)
    with _connect(db_path) as conn:
        conn.execute("UPDATE users SET api_key = ? WHERE id = ?", (new_key, user_id))
        conn.commit()
    return new_key


# --- Scan Storage & Telemetry ---


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    try:
        indicators = json.loads(row["indicators_json"])
    except (TypeError, json.JSONDecodeError):
        indicators = []
    keys = set(row.keys())
    return {
        "id": row["id"],
        "user_id": row["user_id"] if "user_id" in keys else None,
        "created_at": row["created_at"],
        "source": row["source"],
        "url": row["url"],
        "host": row["host"],
        "registrable_domain": row["registrable_domain"],
        "scheme": row["scheme"],
        "brand": row["brand"] if "brand" in keys else "",
        "ip_address": row["ip_address"] if "ip_address" in keys else "-",
        "hosting_provider": row["hosting_provider"] if "hosting_provider" in keys else "Unknown",
        "takedown_status": row["takedown_status"] if "takedown_status" in keys else "-",
        "probability": row["probability"],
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
) -> tuple[int, str]:
    """Insert a single scan record and return (id, created_at)."""
    created_at = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                user_id, created_at, source, url, host, registrable_domain,
                scheme, brand, ip_address, hosting_provider, takedown_status,
                probability, is_phishing, risk_level, indicators_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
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
            ),
        )
        conn.commit()
        return int(cursor.lastrowid or 0), created_at


def record_scans_batch(db_path: Path, entries: list[dict[str, Any]]) -> None:
    """Insert multiple scan records in a single transaction."""
    if not entries:
        return
    now = datetime.now(timezone.utc).isoformat()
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
    with _connect(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO scans (
                user_id, created_at, source, url, host, registrable_domain,
                scheme, brand, ip_address, hosting_provider, takedown_status,
                probability, is_phishing, risk_level, indicators_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            params,
        )
        conn.commit()


def _cutoff_iso(days: int | None) -> str | None:
    if days is None or days <= 0:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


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
) -> list[dict[str, Any]]:
    """Query scan history with safe parameterized filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if user_id is not None:
        clauses.append("(user_id = ? OR user_id IS NULL)")
        params.append(user_id)

    q = query.strip()
    if q:
        clauses.append(
            "(url LIKE ? OR host LIKE ? OR registrable_domain LIKE ? OR brand LIKE ? OR hosting_provider LIKE ?)"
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
    safe_limit = max(1, min(int(limit), 500))
    params.append(safe_limit)

    with _connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM scans {where_sql} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_scan(db_path: Path, scan_id: int) -> dict[str, Any] | None:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def update_takedown_status(db_path: Path, scan_id: int, status: str) -> bool:
    allowed = {"-", "Reported", "Contacted", "Resolved"}
    if status not in allowed:
        return False
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "UPDATE scans SET takedown_status = ? WHERE id = ?",
            (status, scan_id),
        )
        conn.commit()
        return int(cursor.rowcount or 0) > 0


def clear_scans(db_path: Path, *, user_id: int | None = None) -> int:
    with _connect(db_path) as conn:
        if user_id is not None:
            cursor = conn.execute(
                "DELETE FROM scans WHERE user_id = ? OR user_id IS NULL",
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
) -> dict[str, Any]:
    """Compute live scan telemetry directly from the SQLite database."""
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

    with _connect(db_path) as conn:
        agg = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN is_phishing = 1 THEN 1 ELSE 0 END), 0) AS phishing_count,
                COALESCE(SUM(CASE WHEN is_phishing = 0 THEN 1 ELSE 0 END), 0) AS safe_count,
                COALESCE(AVG(probability), 0.0) AS avg_probability
            FROM scans {where_sql}
            """,
            params,
        ).fetchone()

        risk_rows = conn.execute(
            f"SELECT risk_level, COUNT(*) AS cnt FROM scans {where_sql} GROUP BY risk_level",
            params,
        ).fetchall()
        source_rows = conn.execute(
            f"SELECT source, COUNT(*) AS cnt FROM scans {where_sql} GROUP BY source",
            params,
        ).fetchall()
        recent_rows = conn.execute(
            f"""
            SELECT host, registrable_domain, brand, hosting_provider, is_phishing, indicators_json
            FROM scans {where_sql} ORDER BY id DESC LIMIT 500
            """,
            params,
        ).fetchall()

    risk_breakdown = {tier: 0 for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL")}
    for row in risk_rows:
        if row["risk_level"] in risk_breakdown:
            risk_breakdown[row["risk_level"]] = int(row["cnt"])

    source_breakdown = {src: 0 for src in ("single", "bulk", "email", "typosquat", "api")}
    for row in source_rows:
        source_breakdown[row["source"]] = int(row["cnt"])

    indicator_counts: Counter[str] = Counter()
    flagged_hosts: Counter[str] = Counter()
    targeted_brands: Counter[str] = Counter()
    hosting_counts: Counter[str] = Counter()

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
