from datetime import datetime, timedelta

# A new account added to a privileged group within 10 minutes.
WINDOW = timedelta(minutes=10)

# Monitor specific high-value groups by SID.
# Avoid relying on group names, which can be renamed.
PRIVILEGED_GROUP_SIDS = {
    "S-1-5-32-544",              # Built-in Administrators
    "S-1-5-21-111-222-333-512",  # Demo domain's Domain Admins
}


def detect_suspicious_account_creation(events):
    """Find new accounts rapidly added to monitored privileged groups."""
    alerts = []

    ordered = sorted(
        enumerate(events),
        key=lambda item: datetime.fromisoformat(
            item[1]["timestamp"]
        ),
    )

    # Store recently created accounts by SID.
    created_accounts = {}

    for index, event in ordered:
        event_id = event.get("event_id")

        if event_id not in (4720, 4728, 4732):
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])

        if event_id == 4720:
            sid = event["target_sid"]

            created_accounts[sid] = {
                "event": event,
                "evidence_id": f"EVT-{index + 1:03d}",
                "timestamp": timestamp,
            }
            continue

        # The remaining event IDs represent group additions.
        member_sid = event["member_sid"]
        group_sid = event["group_sid"]

        if group_sid not in PRIVILEGED_GROUP_SIDS:
            continue

        creation = created_accounts.get(member_sid)

        if creation is None:
            continue

        elapsed = timestamp - creation["timestamp"]

        if not timedelta(0) <= elapsed <= WINDOW:
            continue

        alerts.append({
            "alert_type": "New Account Added to Privileged Group",
            "severity": "HIGH",
            "username": creation["event"]["target_username"],
            "account_sid": member_sid,
            "group_name": event["group_name"],
            "group_sid": group_sid,
            "created_at": creation["event"]["timestamp"],
            "privilege_added_at": event["timestamp"],
            "elapsed_seconds": int(elapsed.total_seconds()),
            "actor_username": event["actor_username"],
            "evidence_ids": [
                creation["evidence_id"],
                f"EVT-{index + 1:03d}",
            ],
            "description": (
                "A newly created account was added to a "
                "monitored privileged security group."
            ),
        })

    return alerts
