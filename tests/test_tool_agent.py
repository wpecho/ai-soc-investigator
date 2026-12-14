
import json
from pathlib import Path

import pytest

from app.detector import detect_brute_force
from app.tool_agent import run_agent


def sample_case():
    root = Path(__file__).resolve().parent.parent
    events = json.loads(
        (root / "data" / "sample_events.json").read_text()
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
        "summary": "Suspicious authentication activity",
        "assessment": "Possible brute-force attempt",
        "recommendations": ["Review account activity"],
        "evidence_ids": ["EVT-001", "EVT-007"],
    }


def test_approved_tool_runs(tmp_path):
    alert, events = sample_case()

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
        audit_db_path=tmp_path / "audit.db",
    )

    assert result["tool_calls"] == 1
    assert len(result["evidence"]) == 7
    assert result["audit_log"][0]["status"] == "approved"


def test_unknown_tool_is_rejected(tmp_path):
    alert, events = sample_case()

    responses = iter([
        {
            "tool_calls": [
                tool_call(
                    "delete_user",
                    {"username": "jsmith"},
                )
            ]
        },
        {"content": "Finished"},
    ])

    with pytest.raises(
        ValueError, match="No verified evidence"
    ):
        run_agent(
            alert,
            events,
            chat_fn=lambda messages, tools: next(responses),
            audit_db_path=tmp_path / "audit.db",
        )


def test_unrelated_account_is_rejected(tmp_path):
    alert, events = sample_case()

    responses = iter([
        {
            "tool_calls": [
                tool_call(
                    "search_by_username",
                    {"username": "adoe"},
                )
            ]
        },
        {"content": "Finished"},
    ])

    with pytest.raises(
        ValueError, match="No verified evidence"
    ):
        run_agent(
            alert,
            events,
            chat_fn=lambda messages, tools: next(responses),
            audit_db_path=tmp_path / "audit.db",
        )


def test_tool_limit_is_enforced(tmp_path):
    alert, events = sample_case()

    def fake_chat(messages, tools):
        if tools is None:
            return {"content": json.dumps(valid_report())}

        return {
            "tool_calls": [
                tool_call(
                    "search_by_username",
                    {"username": "jsmith"},
                )
                for _ in range(5)
            ]
        }

    result = run_agent(
    alert,
    events,
    chat_fn=fake_chat,
    audit_db_path=tmp_path / "audit.db",
)

    assert result["tool_calls"] == 3
    assert len(result["evidence"]) == 7
    assert sum(
        entry["status"] == "approved"
        for entry in result["audit_log"]
    ) == 3
    assert sum(
        entry["status"] == "rejected"
        for entry in result["audit_log"]
    ) == 2


def test_fabricated_evidence_is_rejected(tmp_path):
    alert, events = sample_case()

    fake_report = valid_report()
    fake_report["evidence_ids"] = ["EVT-999"]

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
        {"content": json.dumps(fake_report)},
    ])

    with pytest.raises(
        ValueError, match="evidence references"
    ):
        run_agent(
            alert,
            events,
            chat_fn=lambda messages, tools: next(responses),
            audit_db_path=tmp_path / "audit.db",
        )
