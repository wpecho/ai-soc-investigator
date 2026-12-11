
import json
from pathlib import Path

import streamlit as st

from app.detector import detect_brute_force
from app.agent import investigate_alert
from app.database import (
    initialize_database,
    save_investigation,
    list_investigations,
    get_investigation,
)

# Locate the existing security dataset.
ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "sample_events.json"


# Configure the browser page.
st.set_page_config(
    page_title="AI SOC Investigator",
    page_icon="🛡️",
    layout="wide",
)


# Load the synthetic security events.
with DATA_FILE.open("r", encoding="utf-8") as file:
    events = json.load(file)

alerts = detect_brute_force(events)
initialize_database()


# Preserve investigation results across Streamlit reruns.
if "investigations" not in st.session_state:
    st.session_state.investigations = {}


# Sidebar.
with st.sidebar:
    st.title("🛡️ AI SOC Investigator")
    st.caption("Security Operations Lab")
    st.divider()
    st.success("Demo Environment")
    st.write("**AI model:** Local Ollama")
    st.write("**Data:** Synthetic security logs")
    st.write("**Access:** Read-only investigations")


# Dashboard title and metrics.
st.title("Security Operations Center")
st.caption("AI-powered security alert investigation")

col1, col2, col3 = st.columns(3)

col1.metric("Security Events", len(events))
col2.metric("Detected Alerts", len(alerts))
col3.metric(
    "High Severity",
    sum(a["severity"] == "HIGH" for a in alerts),
)

st.divider()


# Alert investigation section.
st.subheader("Security Alerts")

if not alerts:
    st.success("No suspicious activity detected in the dataset.")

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
    alert_key = (
        alert["username"],
        alert["source_ip"],
        alert["successful_login"],
    )

    st.write("**Alert Type:**", alert["alert_type"])
    st.write("**Severity:**", alert["severity"])
    st.write("**Username:**", alert["username"])
    st.write("**Source IP:**", alert["source_ip"])
    st.write("**Failed Attempts:**", alert["failed_attempts"])
    st.write("**Successful Login:**", alert["successful_login"])

    st.divider()

    if st.button("Run AI Investigation", type="primary"):
        with st.spinner("Investigating alert with local AI..."):
            try:
                result = investigate_alert(alert, events)
            except Exception as exc:
                st.error(
                    "The investigation failed. "
                    "Check the Ollama connection and agent logs."
                )
                st.code(
                    f"{type(exc).__name__}: {exc}",
                    language="text",
                )
            else:
                try:
                    investigation_id = save_investigation(alert, result)
                except Exception as exc:
                    st.warning(
                        "The investigation completed, but saving failed."
                    )
                    st.code(f"{type(exc).__name__}: {exc}")
                else:
                    st.success(
                        f"Investigation #{investigation_id} saved."
                    )

                st.session_state.investigations[alert_key] = result

    if alert_key in st.session_state.investigations:
        result = st.session_state.investigations[alert_key]
        report = result["ai_report"]

        st.subheader("AI Investigation Report")

        st.markdown("**Summary**")
        st.write(report["summary"])

        st.markdown("**Assessment**")
        st.write(report["assessment"])

        st.markdown("**Recommendations**")
        for item in report["recommendations"]:
            st.write(f"- {item}")

        st.markdown("**Evidence References**")
        st.write(", ".join(report["evidence_ids"]))

        evidence_tab, timeline_tab = st.tabs([
            "Retrieved Evidence",
            "Event Timeline",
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

        download_data = {
            "alert": alert,
            "report": report,
            "evidence": result["evidence"],
            "timeline": result["timeline"],
        }

        st.download_button(
            "Download Investigation Report",
            data=json.dumps(download_data, indent=2),
            file_name="soc_investigation.json",
            mime="application/json",
        )


# Raw event viewer.
st.divider()

with st.expander("View Raw Security Events"):
    st.dataframe(
        events,
        use_container_width=True,
        hide_index=True,
    )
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
        options=[item["id"] for item in history],
        format_func=lambda i: f"Investigation #{i}",
    )

    saved = get_investigation(selected_id)

    if saved:
        st.write("### Saved Investigation")
        st.write("**Created:**", saved["created_at"])
        st.write("**Account:**", saved["username"])
        st.write("**Source IP:**", saved["source_ip"])

        st.write("**AI Summary**")
        st.write(saved["report"]["summary"])

        st.write("**Assessment**")
        st.write(saved["report"]["assessment"])

        st.write("**Recommendations**")
        for recommendation in saved["report"]["recommendations"]:
            st.write(f"- {recommendation}")

        with st.expander("Saved Evidence"):
            st.dataframe(
                saved["evidence"],
                use_container_width=True,
                hide_index=True,
            )

        with st.expander("Saved Timeline"):
            st.dataframe(
                saved["timeline"],
                use_container_width=True,
                hide_index=True,
            )
            
st.caption(
    "AI SOC Investigator | Local prototype | Synthetic data"
)
