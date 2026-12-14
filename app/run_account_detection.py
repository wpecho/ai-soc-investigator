import json
from pathlib import Path

from app.account_detector import detect_suspicious_account_creation


def main():
    root = Path(__file__).resolve().parent.parent
    data_file = root / "data" / "account_events.json"

    with data_file.open("r", encoding="utf-8") as file:
        events = json.load(file)

    alerts = detect_suspicious_account_creation(events)

    print(f"Loaded {len(events)} account events.")
    print(f"Detected {len(alerts)} suspicious alert(s).")

    for alert in alerts:
        print("\n=== SECURITY ALERT ===")
        print(json.dumps(alert, indent=2))


if __name__ == "__main__":
    main()
