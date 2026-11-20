import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.agent import investigate_alert
from app.detector import detect_brute_force
from app.investigation_tools import get_related_events, build_timeline


def sample_case():
    path = (
        Path(__file__).resolve().parent.parent
        / "data" / "sample_events.json"
    )
    events = json.loads(path.read_text(encoding="utf-8"))
    alert = detect_brute_force(events)[0]
    return alert, events


def test_related_events():
    alert, events = sample_case()
    related = get_related_events(alert, events)

    assert len(related) == 7
    assert all(e["username"] == "jsmith" for e in related)
    assert all(e["source_ip"] == "192.0.2.45" for e in related)


def test_timeline_order():
    alert, events = sample_case()
    timeline = build_timeline(get_related_events(alert, events))

    assert len(timeline) == 7
    assert timeline[0]["activity"] == "FAILED_LOGIN"
    assert timeline[-1]["activity"] == "SUCCESSFUL_LOGIN"


def test_rejects_fabricated_evidence():
    alert, events = sample_case()

    fake_report = {
        "summary": "Suspicious login",
        "assessment": "Possible brute-force attempt",
        "recommendations": ["Review account activity"],
        "evidence_ids": ["EVT-999"]
    }

    mocked_response = MagicMock()
    mocked_response.read.return_value = json.dumps({
        "message": {"content": json.dumps(fake_report)}
    }).encode("utf-8")

    mocked_response.__enter__.return_value = mocked_response

    with patch(
        "app.agent.request.urlopen",
        return_value=mocked_response
    ):
        with pytest.raises(ValueError, match="evidence"):
            investigate_alert(alert, events)