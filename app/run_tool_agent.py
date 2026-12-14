
import json
import sys
from pathlib import Path

from app.detector import detect_brute_force
from app.tool_agent import run_agent


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = PROJECT_ROOT / "data" / "sample_events.json"


def main():
    # Step 1: Load our synthetic security events.
    with DATA_FILE.open("r", encoding="utf-8") as file:
        events = json.load(file)

    print(f"Loaded {len(events)} security events.", flush=True)

    # Step 2: Run our existing detection engine.
    alerts = detect_brute_force(events)

    print(f"Detected {len(alerts)} alert(s).", flush=True)

    if not alerts:
        print("No suspicious authentication activity found.")
        return

    # Step 3: Investigate each detected alert.
    for index, alert in enumerate(alerts, start=1):
        print(f"\n=== INVESTIGATION {index:03d} ===", flush=True)
        print(f"Account: {alert['username']}", flush=True)
        print(f"Source IP: {alert['source_ip']}", flush=True)
        print(f"Severity: {alert['severity']}", flush=True)

        print("\nStarting AI tool investigation...", flush=True)

        try:
            result = run_agent(alert, events)
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            print(
                f"\nInvestigation failed: {type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            continue

        # Step 4: Display the investigation report.
        print("\n=== AI INVESTIGATION REPORT ===")
        print(json.dumps(result["report"], indent=2))

        # Step 5: Show which tools were requested.
        print("\n=== TOOL AUDIT TRAIL ===")
        print(json.dumps(result["audit_log"], indent=2))

        # Step 6: Show the evidence actually retrieved.
        print("\n=== RETRIEVED EVIDENCE ===")
        print(json.dumps(result["evidence"], indent=2))

        print("\n=== INVESTIGATION SUMMARY ===")
        print(f"Tool executions: {result['tool_calls']}")
        print(f"Evidence records: {len(result['evidence'])}")
        print(f"Cited evidence: {len(result['report']['evidence_ids'])}")
        print("Investigation completed.")


if __name__ == "__main__":
    main()
