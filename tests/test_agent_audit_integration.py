import json
from pathlib import Path

import pytest

from app.audit import get_audit_events
from app.detector import detect_brute_force
from app.tool_agent import run_agent


def sample_case():
    root = Path(__file__).resolve().parent.parent
    events = json.loads(
        (root / "data" / "sample_events.json").read_text(
            encoding="utf-8"
        )
    )
    return detect_brute_force(events)[0], events


def tool_call(name, arguments):
    return {
        "function": {
            "name": name,
            "arguments": arguments,
        }
    }


def valid_report():
    return {
        "summary": "Suspicious authentication sequence",
        "assessment": "Possible brute-force activity",
        "recommendations": ["Review account activity"],
        "evidence_ids": ["EVT-001", "EVT-007"],
    }


def test_successful_investigation_audited(tmp_path):
    alert, events = sample_case()
    db_path = tmp_path / "audit.db"
    run_id = "successful-test-run"

    responses = iter([
        {
            "tool_calls": [
                tool_call(
                    "search_by_username",
                    {"username": "jsmith"},
                )
            ]
        },
        {"content": "Evidence collected"},
        {"content": json.dumps(valid_report())},
    ])

    result = run_agent(
        alert,
        events,
        chat_fn=lambda messages, tools: next(responses),
        audit_db_path=db_path,
        run_id=run_id,
    )

    stored = get_audit_events(run_id, db_path)
    event_types = [event["event_type"] for event in stored]

    assert result["run_id"] == run_id
    assert "investigation_started" in event_types
    assert "tool_requested" in event_types
    assert "tool_executed" in event_types
    assert "investigation_completed" in event_types


def test_rejected_tool_survives_failure(tmp_path):
    alert, events = sample_case()
    db_path = tmp_path / "audit.db"
    run_id = "rejected-test-run"

    responses = iter([
        {
            "tool_calls": [
                tool_call(
                    "delete_user",
                    {"username": "jsmith"},
                )
            ]
        },
        {"content": "No evidence"},
    ])

    with pytest.raises(ValueError, match="No verified evidence"):
        run_agent(
            alert,
            events,
            chat_fn=lambda messages, tools: next(responses),
            audit_db_path=db_path,
            run_id=run_id,
        )

    stored = get_audit_events(run_id, db_path)
    event_types = [event["event_type"] for event in stored]

    assert "tool_requested" in event_types
    assert "tool_rejected" in event_types
    assert "investigation_failed" in event_types
    assert "investigation_completed" not in event_types

    rejected = next(
        event for event in stored
        if event["event_type"] == "tool_rejected"
    )

    assert rejected["details"]["reason"] == "unapproved_tool"


def test_invalid_report_failure_is_audited(tmp_path):
    alert, events = sample_case()
    db_path = tmp_path / "audit.db"
    run_id = "invalid-report-test-run"

    responses = iter([
        {
            "tool_calls": [
                tool_call(
                    "search_by_ip",
                    {"source_ip": "192.0.2.45"},
                )
            ]
        },
        {"content": "Evidence collected"},
        {"content": "This is not valid JSON"},
    ])

    with pytest.raises(ValueError, match="invalid JSON"):
        run_agent(
            alert,
            events,
            chat_fn=lambda messages, tools: next(responses),
            audit_db_path=db_path,
            run_id=run_id,
        )

    stored = get_audit_events(run_id, db_path)
    event_types = [event["event_type"] for event in stored]

    assert "tool_executed" in event_types
    assert "investigation_failed" in event_types
    assert "investigation_completed" not in event_types
