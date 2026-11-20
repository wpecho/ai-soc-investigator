from datetime import datetime, timedelta


def get_related_events(alert, events):
    """Retrieve authentication events related to one alert."""
    success_time = datetime.fromisoformat(alert["successful_login"])
    window_start = success_time - timedelta(minutes=5)

    related = []

    for index, event in enumerate(events):
        if event["event_id"] not in (4624, 4625):
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])

        if (
            event["username"] == alert["username"]
            and event["source_ip"] == alert["source_ip"]
            and window_start <= timestamp <= success_time
        ):
            related.append({
                "evidence_id": f"EVT-{index + 1:03d}",
                **event
            })

    return sorted(related, key=lambda e: e["timestamp"])


def build_timeline(related_events):
    """Create a chronological summary of retrieved events."""
    timeline = []

    for event in related_events:
        event_type = (
            "FAILED_LOGIN" if event["event_id"] == 4625
            else "SUCCESSFUL_LOGIN"
        )

        timeline.append({
            "evidence_id": event["evidence_id"],
            "timestamp": event["timestamp"],
            "activity": event_type
        })

    return timeline