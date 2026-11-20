from app.detector import detect_brute_force


def make_event(second, event_id, username="jsmith", ip="192.0.2.45"):
    minute, second = divmod(second, 60)
    return {
        "timestamp": f"2026-11-20T09:{minute:02d}:{second:02d}",
        "event_id": event_id,
        "username": username,
        "source_ip": ip
    }


def test_detects_brute_force():
    events = [make_event(i * 30, 4625) for i in range(6)]
    events.append(make_event(180, 4624))

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 6


def test_ignores_normal_login():
    events = [
        make_event(0, 4625),
        make_event(30, 4624)
    ]

    assert detect_brute_force(events) == []


def test_different_ips_not_combined():
    events = [
        make_event(i * 30, 4625, ip=f"192.0.2.{i + 1}")
        for i in range(5)
    ]
    events.append(make_event(180, 4624))

    assert detect_brute_force(events) == []


def test_old_failures_expire():
    events = [make_event(i * 30, 4625) for i in range(5)]
    events.append(make_event(600, 4624))

    assert detect_brute_force(events) == []