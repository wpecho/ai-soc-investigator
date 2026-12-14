import json
from pathlib import Path

import streamlit as st

from app.detector import detect_brute_force
from app.investigation_service import run_investigation
from app.database import (
    initialize_database,
    save_investigation,
    list_investigations,
    get_investigation,
)


ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "sample_events.json"

st.set_page_config(
    page_title="AI SOC Investigator",
    page_icon="🛡️",
    layout="wide",
)

initialize_database()

with DATA_FILE.open("r", encoding="utf-8") as file:
    events = json.load(file)

alerts = detect_brute_force(events)

if "investigations" not in st.session_state:
    st.session_state.investigations = {}


# Sidebar
with st.sidebar:
    st.title("🛡️ AI SOC Investigator")
    st.caption("Local Security Operations Lab")
    st.divider()

    st.success("Demo Environment")
    st.write("**Model:** Qwen3 via Ollama")
    st.write("**Database:** SQLite")
    st.write("**Security:** Read-only tools")

    st.divider()
    st.warning("Prototype using synthetic security logs.")


# Dashboard header
st.title("Security Operations Center")
st.caption("AI-assisted detection and agentic investigation")

col1, col2, col3 = st.columns(3)

col1.metric("Security Events", len(events))
col2.metric("Detected Alerts", len(alerts))
col3.metric(
    "High Severity",
    sum(a["severity"] == "HIGH" for a in alerts),
)

st.divider()
st.subheader("Security Alerts")


if not alerts:
    st.success("No suspicious activity detected.")

else:
    selected_index = st.selectbox(
        "Select an alert",
        options=range(len(alerts)),
        format_func=lambda i: (
            f"Alert {i + 1:03d} | "
            f"{alerts[i]['alert_type']} | "
            f"{alerts[i]['username']}"
        ),
    )

    alert = alerts[selected_index]

    left, right = st.columns(2)

    with left:
        st.write("**Type:**", alert["alert_type"])
        st.write("**Severity:**", alert["severity"])
        st.write("**Account:**", alert["username"])

    with right:
        st.write("**Source IP:**", alert["source_ip"])
        st.write("**Failed Attempts:**", alert["failed_attempts"])
        st.write("**Successful Login:**", alert["successful_login"])

    st.divider()

    # Select the investigation engine.
    mode_label = st.selectbox(
        "Investigation Mode",
        [
            "AI-Assisted Investigation",
            "Autonomous Tool-Using Agent",
        ],
    )

    mode = (
        "agent"
        if mode_label == "Autonomous Tool-Using Agent"
        else "assisted"
    )

    st.caption(
        "The autonomous agent selects approved read-only tools. "
        "The assisted investigator uses predetermined evidence."
    )

    alert_key = (
        mode,
        alert["username"],
        alert["source_ip"],
        alert["successful_login"],
    )

    # Analyst-triggered investigation.
    if st.button("Run AI Investigation", type="primary"):
        with st.spinner("Investigating security alert..."):
            try:
                result = run_investigation(alert, events, mode)
            except Exception as exc:
                st.error("Investigation failed.")
                st.code(
                    f"{type(exc).__name__}: {exc}",
                    language="text",
                )
            else:
                try:
                    saved_id = save_investigation(alert, result)
                except Exception as exc:
                    st.warning(
                        "Investigation completed but could not be saved."
                    )
                    st.code(
                        f"{type(exc).__name__}: {exc}",
                        language="text",
                    )
                else:
                    st.success(
                        f"Investigation #{saved_id} saved to SQLite."
                    )

                st.session_state.investigations[alert_key] = result

    # Current investigation
    if alert_key in st.session_state.investigations:
        result = st.session_state.investigations[alert_key]
        report = result["ai_report"]

        st.divider()
        st.subheader("AI Investigation Report")

        st.write("**Summary**")
        st.write(report["summary"])

        st.write("**Assessment**")
        st.write(report["assessment"])

        st.write("**Recommendations**")
        for recommendation in report["recommendations"]:
            st.write(f"- {recommendation}")

        st.write("**Evidence References**")
        st.write(", ".join(report["evidence_ids"]))

        st.caption(
            f"Investigation mode: {result['mode']} | "
            f"Tool executions: {result['tool_calls']}"
        )

        evidence_tab, timeline_tab, audit_tab = st.tabs([
            "Retrieved Evidence",
            "Event Timeline",
            "Tool Audit Trail",
        ])

        with evidence_tab:
            st.dataframe(
                result["evidence"],
                use_container_width=True,
                hide_index=True,
            )

        with timeline_tab:
            st.dataframe(
                result["timeline"],
                use_container_width=True,
                hide_index=True,
            )

        with audit_tab:
            if result["audit_log"]:
                st.dataframe(
                    result["audit_log"],
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info(
                    "No model-selected tools were executed "
                    "for this investigation."
                )

        export = {
            "mode": result["mode"],
            "alert": alert,
            "report": report,
            "evidence": result["evidence"],
            "timeline": result["timeline"],
            "audit_log": result["audit_log"],
        }

        st.download_button(
            "Download Investigation Report",
            data=json.dumps(export, indent=2),
            file_name="soc_investigation.json",
            mime="application/json",
        )


# Historical investigations
st.divider()
st.subheader("Investigation History")

history = list_investigations()

if not history:
    st.info("No saved investigations yet.")

else:
    st.dataframe(
        history,
        use_container_width=True,
        hide_index=True,
    )

    selected_id = st.selectbox(
        "View a previous investigation",
        options=[row["id"] for row in history],
        format_func=lambda i: f"Investigation #{i}",
    )

    saved = get_investigation(selected_id)

    if saved:
        with st.expander("Saved Investigation", expanded=True):
            st.write("**Date:**", saved["created_at"])
            st.write("**Mode:**", saved["mode"])
            st.write("**Account:**", saved["username"])
            st.write("**Source IP:**", saved["source_ip"])
            st.write("**Severity:**", saved["severity"])

            st.markdown("### Summary")
            st.write(saved["report"]["summary"])

            st.markdown("### Assessment")
            st.write(saved["report"]["assessment"])

            st.markdown("### Recommendations")
            for recommendation in saved["report"]["recommendations"]:
                st.write(f"- {recommendation}")

            history_evidence, history_timeline, history_audit = (
                st.tabs([
                    "Evidence",
                    "Timeline",
                    "Audit Trail",
                ])
            )

            with history_evidence:
                st.dataframe(
                    saved["evidence"],
                    use_container_width=True,
                    hide_index=True,
                )

            with history_timeline:
                st.dataframe(
                    saved["timeline"],
                    use_container_width=True,
                    hide_index=True,
                )

            with history_audit:
                if saved["audit_log"]:
                    st.dataframe(
                        saved["audit_log"],
                        use_container_width=True,
                        hide_index=True,
                    )
                else:
                    st.info("No tool audit records for this report.")


# Raw security events
st.divider()

with st.expander("View Raw Security Events"):
    st.dataframe(
        events,
        use_container_width=True,
        hide_index=True,
    )

st.caption(
    "AI SOC Investigator | Local prototype | Synthetic data"
)
