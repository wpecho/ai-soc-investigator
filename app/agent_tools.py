
from datetime import datetime, timedelta

# Search the ten minutes preceding an alert.
LOOKBACK = timedelta(minutes=10)


def _search_events(events, alert, field, value):
    """Retrieve matching authentication events within the time window."""
    end_time = datetime.fromisoformat(alert["successful_login"])
    start_time = end_time - LOOKBACK

    results = []

    for index, event in enumerate(events):
        if event["event_id"] not in (4624, 4625):
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])

        if (
            start_time <= timestamp <= end_time
            and event[field] == value
        ):
            results.append({
                **event,
                "evidence_id": f"EVT-{index + 1:03d}",
            })

    return sorted(results, key=lambda event: event["timestamp"])


def search_by_username(events, alert, username):
    """Search for authentication activity associated with an account."""
    if username != alert["username"]:
        raise PermissionError(
            "Account is outside the permitted investigation scope."
        )

    return _search_events(events, alert, "username", username)


def search_by_ip(events, alert, source_ip):
    """Search for authentication activity from a source IP address."""
    if source_ip != alert["source_ip"]:
        raise PermissionError(
            "IP address is outside the permitted investigation scope."
        )

    return _search_events(events, alert, "source_ip", source_ip)
