import json
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "investigations.db"


def initialize_database(db_path=DB_PATH):
    """Create or upgrade the local investigation database."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                severity TEXT NOT NULL,
                alert_json TEXT NOT NULL,
                report_json TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                timeline_json TEXT NOT NULL,
                investigation_mode TEXT NOT NULL
                    DEFAULT 'assisted',
                audit_json TEXT NOT NULL DEFAULT '[]'
            )
        """)

        # Upgrade databases created in Milestone 3B.
        columns = {
            row[1] for row in conn.execute(
                "PRAGMA table_info(investigations)"
            )
        }

        if "investigation_mode" not in columns:
            conn.execute("""
                ALTER TABLE investigations
                ADD COLUMN investigation_mode TEXT NOT NULL
                DEFAULT 'assisted'
            """)

        if "audit_json" not in columns:
            conn.execute("""
                ALTER TABLE investigations
                ADD COLUMN audit_json TEXT NOT NULL DEFAULT '[]'
            """)

        conn.commit()


def save_investigation(alert, result, db_path=DB_PATH):
    """Save an investigation and its audit trail."""
    initialize_database(db_path)

    created_at = datetime.now(timezone.utc).isoformat()

    with closing(sqlite3.connect(db_path)) as conn:
        cursor = conn.execute("""
            INSERT INTO investigations (
                created_at,
                username,
                source_ip,
                severity,
                alert_json,
                report_json,
                evidence_json,
                timeline_json,
                investigation_mode,
                audit_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            created_at,
            alert["username"],
            alert["source_ip"],
            alert["severity"],
            json.dumps(alert),
            json.dumps(result["ai_report"]),
            json.dumps(result["evidence"]),
            json.dumps(result["timeline"]),
            result.get("mode", "assisted"),
            json.dumps(result.get("audit_log", [])),
        ))

        conn.commit()
        return cursor.lastrowid


def list_investigations(db_path=DB_PATH):
    """Return saved investigation summaries."""
    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT
                id,
                created_at,
                username,
                source_ip,
                severity,
                investigation_mode
            FROM investigations
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]


def get_investigation(investigation_id, db_path=DB_PATH):
    """Retrieve a complete investigation."""
    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row

        row = conn.execute(
            "SELECT * FROM investigations WHERE id = ?",
            (investigation_id,)
        ).fetchone()

    if row is None:
        return None

    record = dict(row)

    return {
        "id": record["id"],
        "created_at": record["created_at"],
        "username": record["username"],
        "source_ip": record["source_ip"],
        "severity": record["severity"],
        "mode": record["investigation_mode"],
        "alert": json.loads(record["alert_json"]),
        "report": json.loads(record["report_json"]),
        "evidence": json.loads(record["evidence_json"]),
        "timeline": json.loads(record["timeline_json"]),
        "audit_log": json.loads(record["audit_json"]),
    }
