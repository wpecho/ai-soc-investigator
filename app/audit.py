import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from uuid import uuid4

from app.database import DB_PATH
from pathlib import Path


ALLOWED_STATUSES = {
    "info", "approved", "rejected", "error"
}


def new_investigation_id():
    """Generate an identifier before an investigation begins."""
    return str(uuid4())


def initialize_audit_table(db_path=DB_PATH):
    """Create an independent, persistent agent event log."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                tool_name TEXT,
                status TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_investigation
            ON agent_audit_events (investigation_id, id)
        """)
        conn.commit()


def record_audit_event(
    investigation_id,
    event_type,
    status,
    tool_name=None,
    details=None,
    db_path=DB_PATH,
):
    """Persist one approved audit-event structure."""
    if status not in ALLOWED_STATUSES:
        raise ValueError("Invalid audit status")

    if not investigation_id or not event_type:
        raise ValueError("Missing audit event identifiers")

    if not isinstance(details, (dict, type(None))):
        raise ValueError("Audit details must be a dictionary")

    initialize_audit_table(db_path)

    timestamp = datetime.now(timezone.utc).isoformat()

    with closing(sqlite3.connect(db_path)) as conn:
        cursor = conn.execute("""
            INSERT INTO agent_audit_events (
                investigation_id,
                timestamp,
                event_type,
                tool_name,
                status,
                details_json
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            investigation_id,
            timestamp,
            event_type,
            tool_name,
            status,
            json.dumps(details or {}),
        ))
        conn.commit()
        return cursor.lastrowid


def get_audit_events(investigation_id, db_path=DB_PATH):
    """Retrieve previously recorded events for one run."""
    initialize_audit_table(db_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT *
            FROM agent_audit_events
            WHERE investigation_id = ?
            ORDER BY id ASC
        """, (investigation_id,)).fetchall()

    return [
        {
            **dict(row),
            "details": json.loads(row["details_json"]),
        }
        for row in rows
    ]
