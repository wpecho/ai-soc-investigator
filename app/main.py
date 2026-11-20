import json
from pathlib import Path

from app.detector import detect_brute_force


def main():
    project_root = Path(__file__).resolve().parent.parent
    data_file = project_root / "data" / "sample_events.json"

    with data_file.open("r", encoding="utf-8") as file:
        events = json.load(file)

    print(f"Loaded {len(events)} security events.")

    alerts = detect_brute_force(events)

    print(f"Detected {len(alerts)} alert(s).")

    for alert in alerts:
        print("\n--- SECURITY ALERT ---")
        print(json.dumps(alert, indent=2))


if __name__ == "__main__":
    main()