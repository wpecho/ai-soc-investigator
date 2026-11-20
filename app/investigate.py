import json
from pathlib import Path

from app.detector import detect_brute_force
from app.agent import investigate_alert


def main():
    root = Path(__file__).resolve().parent.parent
    data_file = root / "data" / "sample_events.json"

    with data_file.open("r", encoding="utf-8") as file:
        events = json.load(file)

    alerts = detect_brute_force(events)

    print(f"Loaded {len(events)} events.")
    print(f"Detected {len(alerts)} suspicious alert(s).")

    for alert in alerts:
        print("\nInvestigating alert...")
        result = investigate_alert(alert, events)

        print("\n=== AI SOC INVESTIGATION ===")
        print(json.dumps(result["ai_report"], indent=2))
        print("\n=== VERIFIED EVENT EVIDENCE ===")
        print(json.dumps(result["timeline"], indent=2))


if __name__ == "__main__":
    main()