
import json
from pathlib import Path

import pytest

from app.detector import detect_brute_force
from app.agent_tools import search_by_username, search_by_ip


def sample_case():
    root = Path(__file__).resolve().parent.parent
    data_file = root / "data" / "sample_events.json"

    events = json.loads(data_file.read_text(encoding="utf-8"))
    alert = detect_brute_force(events)[0]

    return alert, events


def test_username_search():
    alert, events = sample_case()

    results = search_by_username(events, alert, "jsmith")

    assert len(results) == 7
    assert all(e["username"] == "jsmith" for e in results)


def test_ip_search():
    alert, events = sample_case()

    results = search_by_ip(events, alert, "192.0.2.45")

    assert len(results) == 7
    assert all(e["source_ip"] == "192.0.2.45" for e in results)


def test_unauthorized_username():
    alert, events = sample_case()

    with pytest.raises(PermissionError):
        search_by_username(events, alert, "adoe")


def test_unauthorized_ip():
    alert, events = sample_case()

    with pytest.raises(PermissionError):
        search_by_ip(events, alert, "198.51.100.20")
