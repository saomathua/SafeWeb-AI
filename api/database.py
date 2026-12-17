"""SQLite persistence layer for SafeWeb AI scan history.

Security guarantees:
- Strictly uses parameterized SQL queries (`?` bindings) to prevent SQL injection.
- Escapes LIKE wildcards safely for substring search filters.
- Wraps low-level sqlite3 errors into `DatabaseError` without leaking filesystem paths.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from src.utils.config import DB_PATH


class DatabaseError(RuntimeError):
    """Sanitized database exception raised on persistence failures."""


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcard characters safely."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class ScanHistoryRepository:
    """SQLite repository for storing and querying URL scan history."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            conn.row_factory = sqlite3.Row
            return conn
        except sqlite3.Error as exc:
            raise DatabaseError("Unable to open scan history database.") from exc

    def init_db(self) -> None:
        """Create scan_history table and indexes if they do not exist."""
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        url TEXT NOT NULL,
                        canonical_url TEXT NOT NULL,
                        prediction_label TEXT NOT NULL,
                        probability REAL NOT NULL,
                        risk_level TEXT NOT NULL,
                        model_name TEXT NOT NULL,
                        model_version TEXT NOT NULL,
                        explanation_json TEXT NOT NULL,
                        features_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scan_created_at ON scan_history(created_at DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scan_label ON scan_history(prediction_label)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scan_risk ON scan_history(risk_level)"
                )
                columns = {r["name"] for r in conn.execute("PRAGMA table_info(scan_history)")}
                if "expires_at" not in columns:
                    conn.execute("ALTER TABLE scan_history ADD COLUMN expires_at INTEGER")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_expiry ON scan_history(expires_at)")
                self._expire(conn)
                conn.commit()
        except sqlite3.Error as exc:
            raise DatabaseError("Failed to initialize scan history schema.") from exc

    def health_check(self) -> bool:
        """Verify database connectivity and table availability."""
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='scan_history'"
                )
                return cur.fetchone() is not None
        except (sqlite3.Error, DatabaseError):
            return False

    @staticmethod
    def _expire(conn: sqlite3.Connection) -> None:
        conn.execute("DELETE FROM scan_history WHERE expires_at <= unixepoch()")

    def delete_history(self, scan_id: int | None = None) -> int:
        try:
            with self._connect() as conn:
                if scan_id is None:
                    return conn.execute("DELETE FROM scan_history").rowcount
                return conn.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,)).rowcount
        except sqlite3.Error as exc:
            raise DatabaseError("Failed to delete history.") from exc

    def insert_scan(self, result: dict[str, Any], *, retention_days: int | None = None) -> int:
        """Insert a single scan prediction record and return its integer ID."""
        try:
            with self._connect() as conn:
                self._expire(conn)
                cur = conn.execute(
                    """
                    INSERT INTO scan_history (
                        url,
                        canonical_url,
                        prediction_label,
                        probability,
                        risk_level,
                        model_name,
                        model_version,
                        explanation_json,
                        features_json,
                        created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, unixepoch() + ? * 86400)
                    """,
                    (
                        str(result["url"]),
                        str(result.get("canonical_url", result["url"])),
                        str(result["prediction_label"]),
                        float(result["probability"]),
                        str(result["risk_level"]),
                        str(result["model_name"]),
                        str(result["model_version"]),
                        json.dumps(result["feature_explanation"], ensure_ascii=False),
                        json.dumps(result["extracted_features"], ensure_ascii=False),
                        str(result["analysis_timestamp"]),
                        retention_days,
                    ),
                )
                conn.commit()
                return int(cur.lastrowid)
        except sqlite3.Error as exc:
            raise DatabaseError("Failed to persist scan result.") from exc

    def list_history(
        self,
        limit: int = 50,
        offset: int = 0,
        label: str | None = None,
        risk_level: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Query scan history with optional safe filtering and pagination."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))

        where_clauses: list[str] = []
        params: list[Any] = []

        if label in ("Benign", "Phishing"):
            where_clauses.append("prediction_label = ?")
            params.append(label)
        if risk_level in ("Low", "Medium", "High"):
            where_clauses.append("risk_level = ?")
            params.append(risk_level)
        if search and search.strip():
            escaped = _escape_like(search.strip()[:200])
            where_clauses.append("url LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped}%")

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        try:
            with self._connect() as conn:
                self._expire(conn)
                total_row = conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM scan_history {where_sql}", params
                ).fetchone()
                total = int(total_row["cnt"]) if total_row else 0

                rows = conn.execute(
                    f"""
                    SELECT
                        id,
                        url,
                        canonical_url,
                        prediction_label,
                        probability,
                        risk_level,
                        model_name,
                        model_version,
                        explanation_json,
                        features_json,
                        created_at
                    FROM scan_history
                    {where_sql}
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?
                    """,
                    [*params, limit, offset],
                ).fetchall()

            items: list[dict[str, Any]] = []
            for r in rows:
                items.append(
                    {
                        "id": int(r["id"]),
                        "url": str(r["url"]),
                        "canonical_url": str(r["canonical_url"]),
                        "prediction_label": str(r["prediction_label"]),
                        "probability": float(r["probability"]),
                        "risk_level": str(r["risk_level"]),
                        "model_name": str(r["model_name"]),
                        "model_version": str(r["model_version"]),
                        "feature_explanation": json.loads(r["explanation_json"]),
                        "extracted_features": json.loads(r["features_json"]),
                        "analysis_timestamp": str(r["created_at"]),
                    }
                )
            return {
                "total": total,
                "limit": limit,
                "offset": offset,
                "items": items,
            }
        except sqlite3.Error as exc:
            raise DatabaseError("Failed to query scan history.") from exc
