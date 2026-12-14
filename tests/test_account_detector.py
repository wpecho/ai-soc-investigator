from datetime import datetime, timedelta, timezone

from app.account_detector import detect_suspicious_account_creation


BASE = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
ACCOUNT_SID = "S-1-5-21-111-222-333-1001"
ADMIN_GROUP = "S-1-5-32-544"
DOMAIN_ADMINS = "S-1-5-21-111-222-333-512"


def event(seconds, event_id, **fields):
    return {
        "event_id": event_id,
        "timestamp": (
            BASE + timedelta(seconds=seconds)
        ).isoformat(),
        **fields,
    }


def creation(seconds=0):
    return event(
        seconds, 4720,
        target_username="svc_backup",
        target_sid=ACCOUNT_SID,
        actor_username="admin01",
    )


def addition(seconds=120, group_sid=ADMIN_GROUP,
             member_sid=ACCOUNT_SID, event_id=4732):
    return event(
        seconds, event_id,
        member_sid=member_sid,
        group_sid=group_sid,
        group_name="Administrators",
        actor_username="admin01",
    )


def test_detects_privileged_account_creation():
    alerts = detect_suspicious_account_creation([
        creation(), addition(),
    ])

    assert len(alerts) == 1
    assert alerts[0]["username"] == "svc_backup"
    assert alerts[0]["elapsed_seconds"] == 120
    assert alerts[0]["evidence_ids"] == [
        "EVT-001", "EVT-002"
    ]


def test_ignores_nonprivileged_group():
    alerts = detect_suspicious_account_creation([
        creation(),
        addition(
            group_sid="S-1-5-21-111-222-333-513",
            event_id=4728,
        ),
    ])

    assert alerts == []


def test_rejects_unrelated_account():
    alerts = detect_suspicious_account_creation([
        creation(),
        addition(member_sid="S-1-5-21-111-222-333-9999"),
    ])

    assert alerts == []


def test_rejects_old_group_addition():
    alerts = detect_suspicious_account_creation([
        creation(), addition(seconds=900),
    ])

    assert alerts == []


def test_detects_domain_admin_membership():
    alerts = detect_suspicious_account_creation([
        creation(),
        addition(
            group_sid=DOMAIN_ADMINS,
            event_id=4728,
        ),
    ])

    assert len(alerts) == 1


def test_handles_unsorted_events():
    alerts = detect_suspicious_account_creation([
        addition(), creation(),
    ])

    assert len(alerts) == 1
    assert alerts[0]["evidence_ids"] == [
        "EVT-002", "EVT-001"
    ]


def test_rejects_group_addition_before_creation():
    alerts = detect_suspicious_account_creation([
        addition(seconds=-60),
        creation(),
    ])

    assert alerts == []
