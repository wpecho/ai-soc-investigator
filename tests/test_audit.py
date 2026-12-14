import pytest

from app.audit import (
    new_investigation_id,
    record_audit_event,
    get_audit_events,
)


def test_unique_run_identifiers():
    assert new_investigation_id() != new_investigation_id()


def test_audit_event_persists(tmp_path):
    db_path = tmp_path / "audit.db"
    run_id = new_investigation_id()

    record_audit_event(
        run_id,
        "tool_executed",
        "approved",
        tool_name="search_by_username",
        details={"result_count": 7},
        db_path=db_path,
    )

    events = get_audit_events(run_id, db_path)

    assert len(events) == 1
    assert events[0]["status"] == "approved"
    assert events[0]["details"]["result_count"] == 7


def test_rejected_action_is_recorded(tmp_path):
    db_path = tmp_path / "audit.db"
    run_id = new_investigation_id()

    record_audit_event(
        run_id,
        "tool_rejected",
        "rejected",
        tool_name="delete_user",
        details={"reason": "Unapproved tool"},
        db_path=db_path,
    )

    events = get_audit_events(run_id, db_path)

    assert events[0]["status"] == "rejected"
    assert events[0]["tool_name"] == "delete_user"


def test_invalid_status_rejected(tmp_path):
    with pytest.raises(ValueError):
        record_audit_event(
            "test-run",
            "tool_executed",
            "unknown_status",
            db_path=tmp_path / "audit.db",
        )


def test_investigation_isolation(tmp_path):
    db_path = tmp_path / "audit.db"
    first_id = new_investigation_id()
    second_id = new_investigation_id()

    record_audit_event(
        first_id, "started", "info", db_path=db_path
    )
    record_audit_event(
        second_id, "started", "info", db_path=db_path
    )

    assert len(get_audit_events(first_id, db_path)) == 1
    assert len(get_audit_events(second_id, db_path)) == 1
