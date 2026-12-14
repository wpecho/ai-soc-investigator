from app.agent import investigate_alert
from app.tool_agent import run_agent


def run_investigation(alert, events, mode="assisted"):
    """Run either investigator and normalize its output."""

    if mode == "assisted":
        result = investigate_alert(alert, events)

        return {
            "mode": "assisted",
            "ai_report": result["ai_report"],
            "evidence": result["evidence"],
            "timeline": result["timeline"],
            "audit_log": [],
            "tool_calls": 0,
        }

    if mode == "agent":
        result = run_agent(alert, events)

        evidence = result["evidence"]

        timeline = [
            {
                "evidence_id": event["evidence_id"],
                "timestamp": event["timestamp"],
                "activity": (
                    "FAILED_LOGIN"
                    if event["event_id"] == 4625
                    else "SUCCESSFUL_LOGIN"
                ),
            }
            for event in evidence
        ]

        timeline.sort(
            key=lambda event: (
                event["timestamp"],
                event["evidence_id"],
            )
        )

        return {
            "mode": "agent",
            "ai_report": result["report"],
            "evidence": evidence,
            "timeline": timeline,
            "audit_log": result["audit_log"],
            "tool_calls": result["tool_calls"],
        }

    raise ValueError(f"Unknown investigation mode: {mode}")
