from app.database import (
    initialize_database,
    save_investigation,
    list_investigations,
    get_investigation,
)


def sample_investigation():
    alert = {
        "username": "jsmith",
        "source_ip": "192.0.2.45",
        "severity": "HIGH",
        "alert_type": "Possible Brute Force Login",
    }

    result = {
        "ai_report": {
            "summary": "Suspicious authentication activity",
            "assessment": "Possible brute-force attempt",
            "recommendations": ["Review account activity"],
            "evidence_ids": ["EVT-001"],
        },
        "evidence": [
            {"evidence_id": "EVT-001", "event_id": 4625}
        ],
        "timeline": [
            {"evidence_id": "EVT-001", "activity": "FAILED_LOGIN"}
        ],
    }

    return alert, result


def test_database_initialization(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path)

    assert db_path.exists()


def test_save_and_retrieve_investigation(tmp_path):
    db_path = tmp_path / "test.db"
    alert, result = sample_investigation()

    investigation_id = save_investigation(
        alert, result, db_path
    )

    saved = get_investigation(investigation_id, db_path)

    assert saved["username"] == "jsmith"
    assert saved["severity"] == "HIGH"
    assert saved["report"] == result["ai_report"]
    assert saved["evidence"] == result["evidence"]


def test_investigation_history(tmp_path):
    db_path = tmp_path / "test.db"
    alert, result = sample_investigation()

    save_investigation(alert, result, db_path)
    save_investigation(alert, result, db_path)

    history = list_investigations(db_path)

    assert len(history) == 2
    assert history[0]["id"] > history[1]["id"]


def test_missing_investigation(tmp_path):
    db_path = tmp_path / "test.db"

    result = get_investigation(999, db_path)

    assert result is None


def test_tool_audit_persistence(tmp_path):
    db_path = tmp_path / "audit_test.db"
    alert, result = sample_investigation()

    result["mode"] = "agent"
    result["audit_log"] = [
        {
            "tool": "search_by_username",
            "arguments": {"username": "jsmith"},
            "status": "approved",
            "result_count": 7,
        }
    ]

    investigation_id = save_investigation(
        alert, result, db_path
    )

    saved = get_investigation(investigation_id, db_path)

    assert saved["mode"] == "agent"
    assert saved["audit_log"] == result["audit_log"]


def test_existing_database_migration(tmp_path):
    import sqlite3

    db_path = tmp_path / "legacy.db"

    # Simulate the Milestone 3B database structure.
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                severity TEXT NOT NULL,
                alert_json TEXT NOT NULL,
                report_json TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                timeline_json TEXT NOT NULL
            )
        """)

    initialize_database(db_path)

    alert, result = sample_investigation()
    record_id = save_investigation(alert, result, db_path)
    saved = get_investigation(record_id, db_path)

    assert saved["mode"] == "assisted"
    assert saved["audit_log"] == []
