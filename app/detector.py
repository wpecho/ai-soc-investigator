from collections import defaultdict, deque
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=5)
MIN_FAILURES = 5


def detect_brute_force(events):
    """Detect repeated failed logins followed by a successful login."""
    alerts = []
    login_history = defaultdict(deque)

    sorted_events = sorted(
        events,
        key=lambda event: datetime.fromisoformat(event["timestamp"])
    )

    for event in sorted_events:
        event_id = event["event_id"]

        if event_id not in (4624, 4625):
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])
        username = event["username"]
        source_ip = event["source_ip"]

        key = (username, source_ip)
        failures = login_history[key]

        while failures and timestamp - failures[0] > WINDOW:
            failures.popleft()

        if event_id == 4625:
            failures.append(timestamp)

        elif event_id == 4624:
            if len(failures) >= MIN_FAILURES:
                alerts.append({
                    "alert_type": "Possible Brute Force Login",
                    "severity": "HIGH",
                    "username": username,
                    "source_ip": source_ip,
                    "failed_attempts": len(failures),
                    "successful_login": timestamp.isoformat(),
                    "description": (
                        "Multiple failed logins followed by "
                        "a successful authentication."
                    )
                })

            failures.clear()

    return alerts