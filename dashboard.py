
import json
from pathlib import Path
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

from src.parser import parse_log_line
from src.correlation import correlate_events
from src.risk_scoring import calculate_risk_score
from src.mitre_mapping import map_mitre_techniques
from src.investigation_scenarios import INVESTIGATION_SCENARIOS
from src.scenario_engine import (
    match_scenarios,
    validate_scenario_evidence,
)
from src.verdict_engine import generate_investigation_verdict
from src.ioc_extractor import extract_iocs
from src.ioc_enrichment import enrich_iocs

# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="SOC Investigation Copilot",
    page_icon="🛡️",
    layout="wide",
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_FILE = BASE_DIR / "data" / "security_logs.txt"

# ==================================================
# THEMES
# ==================================================

THEMES = {
    "Dark SOC": {
        "bg": "#0B1220",
        "sidebar": "#111C30",
        "card": "#17243A",
        "text": "#E6EDF7",
        "muted": "#9BAEC5",
        "accent": "#38BDF8",
        "border": "#293B55",
    },
    "Light Professional": {
        "bg": "#F4F7FB",
        "sidebar": "#E8EEF6",
        "card": "#FFFFFF",
        "text": "#172B4D",
        "muted": "#64748B",
        "accent": "#2563EB",
        "border": "#D5DFEB",
    },
    "Hacker Inspired": {
        "bg": "#080D08",
        "sidebar": "#101A10",
        "card": "#142014",
        "text": "#B7F7B7",
        "muted": "#85B985",
        "accent": "#39FF14",
        "border": "#28552A",
    },
}

# ==================================================
# SIDEBAR
# ==================================================

st.sidebar.title("🛡️ SOC Controls")
st.sidebar.subheader("🎨 Dashboard Appearance")

selected_theme = st.sidebar.selectbox(
    "Choose dashboard theme",
    list(THEMES.keys()),
    index=0,
)

theme = THEMES[selected_theme]

st.sidebar.divider()
st.sidebar.subheader("📂 Investigation Input")

uploaded_file = st.sidebar.file_uploader(
    "Upload security log file",
    type=["txt"],
    help="Upload a pipe-delimited security log file.",
)

if uploaded_file is not None:

    log_text = uploaded_file.getvalue().decode(
        "utf-8-sig",
        errors="replace",
    )

    log_source = uploaded_file.name

else:

    if DEFAULT_LOG_FILE.exists():

        log_text = DEFAULT_LOG_FILE.read_text(
            encoding="utf-8-sig",
            errors="replace",
        )

        log_source = "data/security_logs.txt"

    else:

        log_text = ""
        log_source = "No log file found"

st.sidebar.caption("200MB per file • TXT")
st.sidebar.write("Current log source:")
st.sidebar.code(log_source)

if uploaded_file is not None:
    st.sidebar.success(
        "File uploaded; parser validation runs when you start the investigation"
    )
elif log_text.strip():
    st.sidebar.info(
        "Default log file available; parser validation runs when you start the investigation"
    )
else:
    st.sidebar.error("No log file available")

# ==================================================
# THEME CSS
# ==================================================

st.markdown(
    f"""
    <style>
    .stApp {{
        background-color: {theme["bg"]};
        color: {theme["text"]};
    }}

    [data-testid="stSidebar"] {{
        background-color: {theme["sidebar"]};
    }}

    [data-testid="stMetric"] {{
        background-color: {theme["card"]};
        border: 1px solid {theme["border"]};
        padding: 18px;
        border-radius: 10px;
    }}

    [data-testid="stMetricLabel"] {{
        color: {theme["muted"]};
    }}

    [data-testid="stMetricValue"] {{
        color: {theme["text"]};
    }}

    h1, h2, h3, h4, p, label {{
        color: {theme["text"]};
    }}

    [data-testid="stExpander"] {{
        border: 1px solid {theme["border"]};
        border-radius: 8px;
    }}

    .dashboard-header {{
        background-color: {theme["card"]};
        border: 1px solid {theme["border"]};
        border-radius: 12px;
        padding: 20px;
        margin-bottom: 18px;
    }}

    div.stButton > button {{
        border-radius: 8px;
    }}
    </style>
    """,
    unsafe_allow_html=True,
)

# ==================================================
# VERDICT HELPERS
# ==================================================

def get_verdict_label(verdict_result):

    if isinstance(verdict_result, dict):

        verdict = verdict_result.get("verdict")

        if isinstance(verdict, str):
            return verdict

    elif isinstance(verdict_result, str):

        return verdict_result

    return "Insufficient Evidence"

def get_verdict_reason(verdict_result):

    if isinstance(verdict_result, dict):

        reason = verdict_result.get("verdict_reason")

        if isinstance(reason, str):
            return reason

    return "No investigation explanation was provided."

# ==================================================
# SCENARIO SUMMARY HELPER
# ==================================================

def get_scenario_classifications(verdict_result):

    if not isinstance(verdict_result, dict):
        verdict_result = {}

    return {
        "Supporting": verdict_result.get(
            "supporting_scenarios", 0
        ),
        "Insufficient Evidence": verdict_result.get(
            "insufficient_scenarios", 0
        ),
        "Not Supported": verdict_result.get(
            "not_supported_scenarios", 0
        ),
        "Candidate Only": verdict_result.get(
            "candidate_only_scenarios", 0
        ),
    }

# ==================================================
# FIVE-LEVEL SEVERITY MODEL
# ==================================================

def get_risk_level(score):
    """
    Project-defined five-level severity classification.
    """

    if score < 10:
        return "Informational"

    elif score < 30:
        return "Low"

    elif score < 50:
        return "Medium"

    elif score < 75:
        return "High"

    return "Critical"

def get_severity_value(severity):
    """
    Convert severity into a numeric graph value.
    """

    severity_mapping = {
        "Informational": 1,
        "Low": 2,
        "Medium": 3,
        "High": 4,
        "Critical": 5,
    }

    return severity_mapping.get(severity, 1)

SEVERITY_ORDER = [
    "Informational",
    "Low",
    "Medium",
    "High",
    "Critical",
]

# ==================================================
# INTEGER CHART AXIS
# ==================================================

def get_integer_axis(maximum):

    maximum = max(1, int(maximum))

    return alt.Axis(
        title="Number of Incidents",
        format="d",
        values=list(range(0, maximum + 1)),
        tickMinStep=1,
    )

# ==================================================
# BACKEND INVESTIGATION
# ==================================================

def run_investigation(log_content):
    """Parse, validate, correlate and investigate the supplied log text.

    Blank lines are counted separately. Every non-empty line is counted as
    either an accepted event or a rejected record.
    """

    normalized_events = []
    total_lines = 0
    blank_lines = 0
    rejected_lines = 0

    # ----------------------------------------------
    # PARSE LOGS AND TRACK VALIDATION COUNTS
    # ----------------------------------------------

    for line in log_content.splitlines():
        if not line.strip():
            blank_lines += 1
            continue

        total_lines += 1
        event = parse_log_line(line)

        if event is not None:
            normalized_events.append(event)
        else:
            rejected_lines += 1

    validation_summary = {
        "total_lines": total_lines,
        "accepted_events": len(normalized_events),
        "rejected_lines": rejected_lines,
        "blank_lines": blank_lines,
    }

    # ----------------------------------------------
    # EVENT CORRELATION
    # ----------------------------------------------

    incidents = correlate_events(normalized_events)
    investigation_results = []

    # ----------------------------------------------
    # INVESTIGATE EACH INCIDENT
    # ----------------------------------------------

    for incident_id, events in incidents.items():
        risk_score, risk_findings = calculate_risk_score(events)
        risk_level = get_risk_level(risk_score)
        severity_value = get_severity_value(risk_level)

        mitre_results = map_mitre_techniques(events)

        matched_scenarios = match_scenarios(
            events,
            INVESTIGATION_SCENARIOS,
        )

        evidence_results = []
        for scenario in matched_scenarios:
            evidence = validate_scenario_evidence(scenario, events)
            evidence_results.append(evidence)

        verdict_result = generate_investigation_verdict(
            matched_scenarios,
            evidence_results,
            INVESTIGATION_SCENARIOS,
            risk_score,
        )

        verdict = get_verdict_label(verdict_result)
        verdict_reason = get_verdict_reason(verdict_result)
        scenario_classifications = get_scenario_classifications(
            verdict_result
        )

        supporting_categories = []
        if isinstance(verdict_result, dict):
            categories = verdict_result.get(
                "supporting_categories", []
            )
            if isinstance(categories, list):
                supporting_categories = categories

        extracted_iocs = extract_iocs(events)
        enriched_iocs = enrich_iocs(extracted_iocs, events)

        investigation_results.append({
            "incident_id": incident_id,
            "events": events,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "severity_value": severity_value,
            "risk_findings": risk_findings,
            "mitre_results": mitre_results,
            "matched_scenarios": matched_scenarios,
            "evidence_results": evidence_results,
            "verdict_result": verdict_result,
            "verdict": verdict,
            "verdict_reason": verdict_reason,
            "scenario_classifications": scenario_classifications,
            "supporting_categories": supporting_categories,
            "iocs": extracted_iocs,
            "enriched_iocs": enriched_iocs,
        })

    return normalized_events, investigation_results, validation_summary

# ==================================================
# HEADER
# ==================================================

st.markdown(
    """
    <div class="dashboard-header">
        <h1>🛡️ SOC Investigation Copilot</h1>
        <p>
            Security investigation platform for event correlation,
            explainable risk scoring, IOC analysis and MITRE ATT&CK mapping.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

st.caption(f"Active theme: {selected_theme}")


# ==================================================
# RUN INVESTIGATION
# ==================================================

if "investigation_data" not in st.session_state:
    st.session_state.investigation_data = None


if st.button(
    "🚀 Run Security Investigation",
    type="primary",
    use_container_width=True,
):

    if log_source == "No log file found":

        st.error(
            "Please upload a security log file before starting the investigation."
        )

    else:

        try:

            (
                normalized_events,
                investigation_results,
                validation_summary,
            ) = run_investigation(log_text)

            st.session_state.investigation_data = {
                "source": log_source,
                "normalized_events": normalized_events,
                "investigation_results": investigation_results,
                "validation_summary": validation_summary,
                "generated_at": datetime.now().isoformat(),
            }

            if validation_summary["accepted_events"] == 0:

                st.warning(
                    "Investigation completed, but no valid security events "
                    "were found. Review the rejected log records."
                )

            elif validation_summary["rejected_lines"] > 0:

                st.warning(
                    "Investigation completed with "
                    f"{validation_summary['rejected_lines']} rejected log records."
                )

            else:

                st.success(
                    "Investigation completed successfully. "
                    "All non-empty log records were accepted."
                )

        except Exception as error:

            st.error("Investigation failed.")
            st.exception(error)


# ==================================================
# HELPER: FLATTEN IOC DATA
# ==================================================

def collect_ioc_rows(investigation_results):

    rows = []

    for incident in investigation_results:

        enriched = incident.get("enriched_iocs", {})

        if not isinstance(enriched, dict):
            continue

        for category, indicators in enriched.items():

            if not isinstance(indicators, list):
                continue

            for indicator in indicators:

                if not isinstance(indicator, dict):
                    continue

                rows.append({

                    "Incident ID": incident["incident_id"],

                    "Indicator": indicator.get(
                        "indicator", "Unknown"
                    ),

                    "Category": (
                        "IP Addresses"
                        if category == "ip_addresses"
                        else category.replace("_", " ").title()
                    ),

                    "Classification": indicator.get(
                        "classification", "Not classified"
                    ),

                    "Reputation": indicator.get(
                        "reputation_status", "Not checked"
                    ),

                    "Source Events": ", ".join(
                        indicator.get(
                            "source_event_types", []
                        )
                    ),

                    "Analyst Guidance": indicator.get(
                        "analyst_guidance", ""
                    ),

                })

    return rows


# ==================================================
# HELPER: CREATE INCIDENT REPORT
# ==================================================

def create_incident_report(
    incident,
    generated_at,
    source,
    validation_summary=None,
):

    return {

        "project": "SOC Investigation Copilot",

        "generated_at": generated_at,

        "source": source,

        "incident_id": incident["incident_id"],

        "risk_score": incident["risk_score"],

        "severity": incident["risk_level"],

        "severity_value": incident["severity_value"],

        "verdict": incident["verdict"],

        "verdict_reason": incident["verdict_reason"],

        "total_events": len(incident["events"]),

        "events": incident["events"],

        "risk_findings": incident["risk_findings"],

        "mitre_mapping": incident["mitre_results"],

        "matched_scenarios": incident["matched_scenarios"],

        "scenario_classifications": (
            incident["scenario_classifications"]
        ),

        "supporting_categories": (
            incident["supporting_categories"]
        ),

        "evidence_validation": incident["evidence_results"],

        "iocs": incident["iocs"],

        "ioc_enrichment": incident["enriched_iocs"],

        "input_validation": validation_summary or {},

        "disclaimer": (
            "This report supports analyst investigation. "
            "Risk scores and verdicts do not independently "
            "confirm malicious activity."
        ),

    }


# ==================================================
# DISPLAY RESULTS
# ==================================================

data = st.session_state.investigation_data


# ==================================================
# APPLICATION NAVIGATION
# ==================================================

st.sidebar.divider()
st.sidebar.subheader("🧭 Navigation")

selected_page = st.sidebar.radio(

    "Select a section",

    [
        "Overview",
        "Incident Investigation",
        "IOC Analysis",
        "Reports & Exports",
    ],

    label_visibility="collapsed",

)


# ==================================================
# NO INVESTIGATION STATE
# ==================================================

if data is None:

    st.info(
        "Upload a security log file or use the synthetic "
        "sample logs, then click Run Security Investigation."
    )

    st.stop()


# ==================================================
# LOAD INVESTIGATION DATA
# ==================================================

normalized_events = data["normalized_events"]

investigation_results = data["investigation_results"]

validation_summary = data.get(
    "validation_summary",
    {
        "total_lines": 0,
        "accepted_events": len(normalized_events),
        "rejected_lines": 0,
        "blank_lines": 0,
    },
)

total_events = len(normalized_events)

total_incidents = len(investigation_results)

high_critical = sum(

    1

    for item in investigation_results

    if item["risk_level"] in ["High", "Critical"]

)

suspicious_incidents = sum(

    1

    for item in investigation_results

    if item["verdict"] in [

        "Suspicious",
        "Potentially Malicious",
        "Confirmed Malicious",

    ]

)


# ==================================================
# PAGE 1: OVERVIEW
# ==================================================

if selected_page == "Overview":

    st.header("📊 Security Overview")

    st.caption(
        "High-level summary of the security investigation."
    )

    # Overview metrics and charts continue in Part 3.

    # ----------------------------------------------
    # LOG INGESTION AND VALIDATION
    # ----------------------------------------------

    st.subheader("📥 Log Ingestion & Validation")

    validation = data.get(
        "validation_summary",
        {
            "total_lines": total_events,
            "accepted_events": total_events,
            "rejected_lines": 0,
            "blank_lines": 0,
        },
    )

    validation_col1, validation_col2, validation_col3, validation_col4 = (
        st.columns(4)
    )

    validation_col1.metric(
        "Total Log Records",
        validation["total_lines"],
    )

    validation_col2.metric(
        "Accepted Events",
        validation["accepted_events"],
    )

    validation_col3.metric(
        "Rejected Records",
        validation["rejected_lines"],
    )

    validation_col4.metric(
        "Blank Lines",
        validation["blank_lines"],
    )

    st.caption(
        "Total log records counts non-empty lines. "
        "Blank lines are tracked separately."
    )

    if validation["rejected_lines"] > 0:

        st.warning(
            f"{validation['rejected_lines']} non-empty log record(s) "
            "were rejected during parsing. Check timestamp and "
            "pipe-delimited field formatting."
        )

    elif validation["accepted_events"] == 0:

        st.error("No valid security events were found in this file.")

    else:

        st.success(
            "All non-empty log records passed parser validation."
        )

    # ----------------------------------------------
    # KPI METRICS
    # ----------------------------------------------

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Events",
        total_events,
    )

    col2.metric(
        "Total Incidents",
        total_incidents,
    )

    col3.metric(
        "High/Critical Incidents",
        high_critical,
    )

    col4.metric(
        "Suspicious Incidents",
        suspicious_incidents,
    )

    # ----------------------------------------------
    # SEVERITY DISTRIBUTION
    # ----------------------------------------------

    st.divider()

    st.subheader("📊 Incident Severity Distribution")

    severity_counts = {
        severity: 0
        for severity in SEVERITY_ORDER
    }

    for item in investigation_results:

        severity_counts[item["risk_level"]] += 1

    severity_df = pd.DataFrame({

        "Severity": SEVERITY_ORDER,

        "Incidents": [
            severity_counts[severity]
            for severity in SEVERITY_ORDER
        ],

    })

    max_count = max(
        severity_counts.values(),
        default=0,
    )

    severity_chart = (

        alt.Chart(severity_df)

        .mark_bar()

        .encode(

            x=alt.X(
                "Incidents:Q",
                title="Number of Incidents",
                scale=alt.Scale(
                    domain=[0, max(1, max_count)],
                    nice=False,
                ),
                axis=get_integer_axis(max_count),
            ),

            y=alt.Y(
                "Severity:N",
                title="Severity Level",
                sort=SEVERITY_ORDER,
            ),

            tooltip=[
                alt.Tooltip("Severity:N"),
                alt.Tooltip("Incidents:Q", format="d"),
            ],

        )

        .properties(
            height=220,
            title="Number of Incidents by Severity",
        )

    )

    st.altair_chart(
        severity_chart,
        use_container_width=True,
    )

    st.caption(
        "Project-defined thresholds: Informational 0–9 | "
        "Low 10–29 | Medium 30–49 | High 50–74 | Critical 75–100."
    )

    # ----------------------------------------------
    # INDIVIDUAL INCIDENT SEVERITY
    # ----------------------------------------------

    st.divider()

    st.subheader("🎯 Incident Severity Score")

    if investigation_results:

        severity_chart_data = [

            {
                "Incident": item["incident_id"],
                "Risk Score": item["risk_score"],
                "Severity": item["risk_level"],
            }

            for item in investigation_results

        ]

        severity_score_df = pd.DataFrame(
            severity_chart_data
        )

        score_chart = (

            alt.Chart(severity_score_df)

            .mark_bar()

            .encode(

                x=alt.X(
                    "Incident:N",
                    title="Incident ID",
                    sort="-y",
                    axis=alt.Axis(labelAngle=-30),
                ),

                y=alt.Y(
                    "Risk Score:Q",
                    title="Risk Score",
                    scale=alt.Scale(
                        domain=[0, 100],
                        nice=False,
                    ),
                ),

                tooltip=[
                    alt.Tooltip("Incident:N"),
                    alt.Tooltip("Risk Score:Q"),
                    alt.Tooltip("Severity:N"),
                ],

            )

            .properties(
                height=300,
                title="Risk Score by Incident",
            )

        )

        st.altair_chart(
            score_chart,
            use_container_width=True,
        )

    else:

        st.info(
            "No incidents are available for severity score visualization."
        )

    # ----------------------------------------------
    # VERDICT DISTRIBUTION
    # ----------------------------------------------

    st.divider()

    st.subheader("⚖️ Investigation Verdict Distribution")

    verdict_counts = {}

    for item in investigation_results:

        verdict = item["verdict"]

        verdict_counts[verdict] = (
            verdict_counts.get(verdict, 0) + 1
        )

    if verdict_counts:

        verdict_df = pd.DataFrame({

            "Verdict": list(verdict_counts.keys()),

            "Incidents": list(verdict_counts.values()),

        })

        verdict_chart = (

            alt.Chart(verdict_df)

            .mark_arc(
                outerRadius=120,
                innerRadius=55,
            )

            .encode(

                theta=alt.Theta(
                    field="Incidents",
                    type="quantitative",
                ),

                color=alt.Color(
                    field="Verdict",
                    type="nominal",
                    title="Investigation Verdict",
                ),

                tooltip=[
                    alt.Tooltip("Verdict:N"),
                    alt.Tooltip("Incidents:Q"),
                ],

            )

            .properties(
                height=300,
                title="Incident Verdict Breakdown",
            )

        )

        st.altair_chart(
            verdict_chart,
            use_container_width=True,
        )

    else:

        st.info("No verdict data is available.")

    # ----------------------------------------------
    # INCIDENT SUMMARY TABLE
    # ----------------------------------------------

    st.divider()

    st.subheader("📋 Incident Summary")

    if investigation_results:

        summary_rows = []

        for item in investigation_results:

            summary_rows.append({

                "Incident ID": item["incident_id"],

                "Events": len(item["events"]),

                "Risk Score": item["risk_score"],

                "Severity": item["risk_level"],

                "Verdict": item["verdict"],

                "Supporting Scenarios": (
                    item["scenario_classifications"].get(
                        "Supporting", 0
                    )
                ),

            })

        summary_df = pd.DataFrame(summary_rows)

        st.dataframe(
            summary_df,
            use_container_width=True,
            hide_index=True,
            height=220,
        )

    else:

        st.info(
            "No incidents were generated from the uploaded log file."
        )

    # ----------------------------------------------
    # NORMALIZED EVENT TABLE
    # ----------------------------------------------

    st.divider()

    st.subheader("📝 Normalized Security Events")

    if normalized_events:

        normalized_df = pd.DataFrame(
            normalized_events
        )

        st.dataframe(
            normalized_df,
            use_container_width=True,
            hide_index=True,
            height=280,
        )

    else:

        st.info(
            "No valid security events are available to display."
        )

    # ----------------------------------------------
    # INVESTIGATION INFORMATION
    # ----------------------------------------------

    st.divider()

    st.subheader("ℹ️ Investigation Information")

    info_col1, info_col2 = st.columns(2)

    with info_col1:

        st.write("**Log Source**")

        st.code(data["source"])

        st.write("**Investigation Generated At**")

        st.code(data["generated_at"])

    with info_col2:

        st.write("**Investigation Status**")

        if total_events > 0:

            st.success("Investigation completed")

        else:

            st.warning("No valid events found")

        st.write("**Analysis Scope**")

        st.write(
            "Synthetic or uploaded security logs, "
            "event correlation, risk scoring, "
            "scenario validation and IOC analysis."
        )

# ==================================================
# PAGE 2: INCIDENT INVESTIGATION
# ==================================================

elif selected_page == "Incident Investigation":

    st.header("🔍 Incident Investigation")

    st.caption(
        "Detailed investigation of correlated security incidents."
    )

    if not investigation_results:

        st.warning(
            "No incidents are available. Upload valid security logs "
            "and run the investigation."
        )

    else:

        # ------------------------------------------
        # INCIDENT SELECTION
        # ------------------------------------------

        incident_options = [
            item["incident_id"]
            for item in investigation_results
        ]

        selected_incident_id = st.selectbox(
            "Select an incident to investigate",
            incident_options,
        )

        incident = next(
            (
                item
                for item in investigation_results
                if item["incident_id"] == selected_incident_id
            ),
            None,
        )

        if incident is not None:

            st.divider()

            # --------------------------------------
            # INCIDENT OVERVIEW
            # --------------------------------------

            st.subheader(
                f"Incident: {incident['incident_id']}"
            )

            col1, col2, col3, col4 = st.columns(4)

            col1.metric(
                "Risk Score",
                incident["risk_score"],
            )

            col2.metric(
                "Severity",
                incident["risk_level"],
            )

            col3.metric(
                "Total Events",
                len(incident["events"]),
            )

            col4.metric(
                "Verdict",
                incident["verdict"],
            )

            # --------------------------------------
            # VERDICT EXPLANATION
            # --------------------------------------

            st.subheader("⚖️ Investigation Verdict")

            verdict = incident["verdict"]

            if verdict == "Confirmed Malicious":

                st.error(verdict)

            elif verdict in [
                "Suspicious",
                "Potentially Malicious",
            ]:

                st.warning(verdict)

            elif verdict == "Insufficient Evidence":

                st.info(verdict)

            else:

                st.success(verdict)

            st.write(
                incident["verdict_reason"]
            )

            st.caption(
                "A suspicious verdict indicates investigation evidence, "
                "not automatic confirmation of compromise."
            )

            # --------------------------------------
            # RISK FINDINGS
            # --------------------------------------

            st.divider()

            st.subheader("🚨 Risk Findings")

            findings = incident.get(
                "risk_findings",
                [],
            )

            if findings:

                if isinstance(findings, dict):

                    findings = [
                        {
                            "Finding": key,
                            "Details": value,
                        }
                        for key, value in findings.items()
                    ]

                for finding in findings:

                    if isinstance(finding, dict):

                        finding_name = (
                            finding.get("finding")
                            or finding.get("rule")
                            or finding.get("name")
                            or finding.get("description")
                            or "Risk finding"
                        )

                        finding_details = (
                            finding.get("description")
                            or finding.get("details")
                            or finding.get("reason")
                            or ""
                        )

                        st.markdown(
                            f"**• {finding_name}**"
                        )

                        if finding_details:

                            st.write(finding_details)

                    else:

                        st.write(f"• {finding}")

            else:

                st.info(
                    "No risk findings were generated for this incident."
                )

            # --------------------------------------
            # EVENT TIMELINE
            # --------------------------------------

            st.divider()

            st.subheader("🕒 Event Timeline")

            incident_events = incident.get(
                "events",
                [],
            )

            if incident_events:

                timeline_rows = []

                for event in incident_events:

                    if not isinstance(event, dict):
                        continue

                    timeline_rows.append({

                        "Timestamp": (
                            event.get("timestamp")
                            or event.get("time")
                            or "Unknown"
                        ),

                        "Event Type": (
                            event.get("event_type")
                            or event.get("event")
                            or "Unknown"
                        ),

                        "User": event.get(
                            "user",
                            "Unknown",
                        ),

                        "Host": event.get(
                            "host",
                            "Unknown",
                        ),

                        "Source IP": event.get(
                            "source_ip",
                            event.get("src_ip", "Unknown"),
                        ),

                        "Details": event.get(
                            "details",
                            event.get("message", ""),
                        ),

                    })

                timeline_df = pd.DataFrame(
                    timeline_rows
                )

                st.dataframe(
                    timeline_df,
                    use_container_width=True,
                    hide_index=True,
                )

            else:

                st.info(
                    "No event timeline is available."
                )

            # --------------------------------------
            # MITRE ATT&CK MAPPING
            # --------------------------------------

            st.divider()

            st.subheader("🎯 MITRE ATT&CK Mapping")

            mitre_results = incident.get(
                "mitre_results",
                [],
            )

            if mitre_results:

                if isinstance(mitre_results, list):

                    mitre_df = pd.DataFrame(
                        mitre_results
                    )

                    st.dataframe(
                        mitre_df,
                        use_container_width=True,
                        hide_index=True,
                    )

                elif isinstance(mitre_results, dict):

                    st.json(mitre_results)

                else:

                    st.write(mitre_results)

            else:

                st.info(
                    "No MITRE ATT&CK techniques were mapped "
                    "to the available incident events."
                )

            # --------------------------------------
            # SCENARIO CLASSIFICATION SUMMARY
            # --------------------------------------

            st.divider()

            st.subheader("🧭 Scenario Evidence Summary")

            classifications = incident.get(
                "scenario_classifications",
                {},
            )

            scenario_col1, scenario_col2, scenario_col3, scenario_col4 = (
                st.columns(4)
            )

            scenario_col1.metric(
                "Supporting",
                classifications.get("Supporting", 0),
            )

            scenario_col2.metric(
                "Insufficient Evidence",
                classifications.get("Insufficient Evidence", 0),
            )

            scenario_col3.metric(
                "Not Supported",
                classifications.get("Not Supported", 0),
            )

            scenario_col4.metric(
                "Candidate Only",
                classifications.get("Candidate Only", 0),
            )

            # --------------------------------------
            # SCENARIO EVIDENCE DETAILS
            # --------------------------------------

            st.divider()

            st.subheader("🔬 Scenario Evidence Validation")

            evidence_results = incident.get(
                "evidence_results",
                [],
            )

            if evidence_results:

                for index, evidence in enumerate(
                    evidence_results,
                    start=1,
                ):

                    if not isinstance(evidence, dict):

                        with st.expander(
                            f"Scenario {index}"
                        ):

                            st.write(evidence)

                        continue

                    scenario_name = (
                        evidence.get("scenario_name")
                        or evidence.get("name")
                        or evidence.get("scenario_id")
                        or f"Scenario {index}"
                    )

                    status = (
                        evidence.get("status")
                        or evidence.get("validation_status")
                        or "Unknown"
                    )

                    explanation = (
                        evidence.get("explanation")
                        or evidence.get("reason")
                        or evidence.get("details")
                        or "No explanation provided."
                    )

                    with st.expander(
                        f"{scenario_name} — {status}"
                    ):

                        st.write(
                            f"**Validation Status:** {status}"
                        )

                        st.write(
                            f"**Explanation:** {explanation}"
                        )

                        st.json(evidence)

            else:

                st.info(
                    "No scenario evidence validation results "
                    "are available for this incident."
                )

            # --------------------------------------
            # MATCHED SCENARIOS
            # --------------------------------------

            st.divider()

            st.subheader("🧩 Matched Investigation Scenarios")

            matched_scenarios = incident.get(
                "matched_scenarios",
                [],
            )

            if matched_scenarios:

                for index, scenario in enumerate(
                    matched_scenarios,
                    start=1,
                ):

                    with st.expander(
                        f"Matched Scenario {index}"
                    ):

                        if isinstance(scenario, dict):

                            st.json(scenario)

                        else:

                            st.write(scenario)

            else:

                st.info(
                    "No investigation scenarios matched this incident."
                )

            # --------------------------------------
            # SUPPORTING CATEGORIES
            # --------------------------------------

            st.divider()

            st.subheader("📂 Supporting Evidence Categories")

            supporting_categories = incident.get(
                "supporting_categories",
                [],
            )

            if supporting_categories:

                for category in supporting_categories:

                    st.markdown(
                        f"- **{category}**"
                    )

            else:

                st.info(
                    "No supporting evidence categories were identified."
                )

            # --------------------------------------
            # ANALYST GUIDANCE
            # --------------------------------------

            st.divider()

            st.subheader("🧑‍💻 Analyst Guidance")

            st.markdown(
                """
                Recommended investigation steps:

                1. Review the event timeline and identify unusual activity.
                2. Verify the affected user and endpoint with trusted records.
                3. Investigate related authentication and process events.
                4. Review external network connections and IOC reputation.
                5. Correlate findings with endpoint and SIEM telemetry.
                6. Escalate when sufficient evidence supports further action.

                **Important:** Risk scores and scenario matches are
                investigation aids. They do not independently prove
                compromise. Containment decisions require analyst approval.
                """
            )


# ==================================================
# PAGE 3: IOC ANALYSIS
# ==================================================

elif selected_page == "IOC Analysis":

    st.header("🌐 IOC Analysis")

    st.caption(
        "Extracted indicators of compromise and available enrichment details."
    )

    ioc_rows = collect_ioc_rows(
        investigation_results
    )

    # ----------------------------------------------
    # IOC CATEGORY SUMMARY
    # ----------------------------------------------

    st.subheader("📊 IOC Summary")

    if ioc_rows:

        ioc_df = pd.DataFrame(ioc_rows)

        category_counts = (
            ioc_df["Category"]
            .value_counts()
            .reset_index()
        )

        category_counts.columns = [
            "IOC Category",
            "Count",
        ]

        ioc_col1, ioc_col2 = st.columns(2)

        with ioc_col1:

            st.metric(
                "Total Indicators",
                len(ioc_df),
            )

        with ioc_col2:

            st.metric(
                "IOC Categories",
                ioc_df["Category"].nunique(),
            )

        # ------------------------------------------
        # IOC CATEGORY CHART
        # ------------------------------------------

        ioc_chart = (

            alt.Chart(category_counts)

            .mark_bar()

            .encode(

                x=alt.X(
                    "Count:Q",
                    title="Number of Indicators",
                    axis=alt.Axis(format="d"),
                ),

                y=alt.Y(
                    "IOC Category:N",
                    title="Category",
                    sort="-x",
                ),

                tooltip=[
                    alt.Tooltip("IOC Category:N"),
                    alt.Tooltip("Count:Q"),
                ],

            )

            .properties(
                height=250,
                title="Extracted IOC Categories",
            )

        )

        st.altair_chart(
            ioc_chart,
            use_container_width=True,
        )

        # ------------------------------------------
        # IOC INVENTORY
        # ------------------------------------------

        st.divider()

        st.subheader("📋 IOC Inventory")

        st.dataframe(
            ioc_df[
                [
                    "Incident ID",
                    "Indicator",
                    "Category",
                    "Classification",
                    "Reputation",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )

        # ------------------------------------------
        # IOC FILTER
        # ------------------------------------------

        st.divider()

        st.subheader("🔎 Filter Indicators")

        available_categories = sorted(
            ioc_df["Category"].dropna().unique().tolist()
        )

        selected_categories = st.multiselect(
            "Select IOC categories",
            available_categories,
            default=available_categories,
        )

        filtered_ioc_df = ioc_df[
            ioc_df["Category"].isin(selected_categories)
        ]

        st.dataframe(
            filtered_ioc_df,
            use_container_width=True,
            hide_index=True,
        )

        # ------------------------------------------
        # IOC ANALYST GUIDANCE
        # ------------------------------------------

        st.divider()

        st.subheader("🧑‍💻 IOC Analyst Notes")

        for _, row in filtered_ioc_df.iterrows():

            with st.expander(
                str(row["Indicator"])
            ):

                st.write(
                    f"**Incident:** {row['Incident ID']}"
                )

                st.write(
                    f"**Category:** {row['Category']}"
                )

                st.write(
                    f"**Classification:** {row['Classification']}"
                )

                st.write(
                    f"**Reputation:** {row['Reputation']}"
                )

                st.write(
                    f"**Source Events:** {row['Source Events']}"
                )

                st.write(
                    f"**Analyst Guidance:** {row['Analyst Guidance']}"
                )

    else:

        st.info(
            "No indicators were extracted from the current investigation."
        )

        st.caption(
            "IOC extraction depends on the available log fields and event content."
        )

# ==================================================
# PAGE 4: REPORTS & EXPORTS
# ==================================================

elif selected_page == "Reports & Exports":

    st.header("📑 Reports & Exports")

    st.caption(
        "Generate and download investigation reports and normalized security data."
    )

    # ----------------------------------------------
    # REPORT GENERATION INFORMATION
    # ----------------------------------------------

    st.subheader("📊 Investigation Report Summary")

    report_col1, report_col2, report_col3, report_col4 = (
        st.columns(4)
    )

    report_col1.metric(
        "Total Events",
        total_events,
    )

    report_col2.metric(
        "Total Incidents",
        total_incidents,
    )

    report_col3.metric(
        "Rejected Records",
        validation_summary["rejected_lines"],
    )

    report_col4.metric(
        "Suspicious Incidents",
        suspicious_incidents,
    )

    # ----------------------------------------------
    # COMPLETE INVESTIGATION JSON
    # ----------------------------------------------

    st.divider()

    st.subheader("📥 Complete Investigation Report")

    complete_report = {

        "project": "SOC Investigation Copilot",

        "generated_at": data["generated_at"],

        "source": data["source"],

        "total_events": total_events,

        "total_incidents": total_incidents,

        "input_validation": validation_summary,

        "incidents": [

            create_incident_report(
                incident,
                data["generated_at"],
                data["source"],
                validation_summary,
            )

            for incident in investigation_results

        ],

        "disclaimer": (
            "This report supports security analyst investigation. "
            "Automated findings and risk scores do not independently "
            "confirm malicious activity."
        ),

    }

    complete_json = json.dumps(
        complete_report,
        indent=4,
        default=str,
    )

    with st.expander("Preview Complete JSON Report"):

        st.json(complete_report)

    st.download_button(

        label="⬇️ Download Complete JSON Report",

        data=complete_json,

        file_name="soc_investigation_report.json",

        mime="application/json",

        use_container_width=True,

    )

    # ----------------------------------------------
    # INDIVIDUAL INCIDENT REPORT
    # ----------------------------------------------

    st.divider()

    st.subheader("📄 Individual Incident Report")

    if investigation_results:

        incident_options = [
            item["incident_id"]
            for item in investigation_results
        ]

        selected_report_id = st.selectbox(
            "Select incident for report",
            incident_options,
            key="individual_report_selector",
        )

        selected_report_incident = next(
            (
                item
                for item in investigation_results
                if item["incident_id"] == selected_report_id
            ),
            None,
        )

        if selected_report_incident is not None:

            individual_report = create_incident_report(
                selected_report_incident,
                data["generated_at"],
                data["source"],
                validation_summary,
            )

            individual_json = json.dumps(
                individual_report,
                indent=4,
                default=str,
            )

            with st.expander("Preview Individual Incident Report"):

                st.json(individual_report)

            st.download_button(

                label="⬇️ Download Incident JSON",

                data=individual_json,

                file_name=f"{selected_report_id}_report.json",

                mime="application/json",

                use_container_width=True,

            )

    else:

        st.info(
            "No incident reports are available because no incidents were generated."
        )

    # ----------------------------------------------
    # NORMALIZED EVENTS CSV
    # ----------------------------------------------

    st.divider()

    st.subheader("📊 Normalized Events Export")

    if normalized_events:

        normalized_df = pd.DataFrame(
            normalized_events
        )

        normalized_csv = normalized_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(

            label="⬇️ Download Normalized Events CSV",

            data=normalized_csv,

            file_name="normalized_security_events.csv",

            mime="text/csv",

            use_container_width=True,

        )

    else:

        st.info(
            "No normalized events are available for CSV export."
        )

    # ----------------------------------------------
    # IOC CSV EXPORT
    # ----------------------------------------------

    st.divider()

    st.subheader("🌐 IOC Export")

    ioc_export_rows = collect_ioc_rows(
        investigation_results
    )

    if ioc_export_rows:

        ioc_export_df = pd.DataFrame(
            ioc_export_rows
        )

        ioc_csv = ioc_export_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(

            label="⬇️ Download IOC Inventory CSV",

            data=ioc_csv,

            file_name="ioc_inventory.csv",

            mime="text/csv",

            use_container_width=True,

        )

    else:

        st.info(
            "No IOC data is available for CSV export."
        )

    # ----------------------------------------------
    # REPORT DISCLAIMER
    # ----------------------------------------------

    st.divider()

    st.subheader("⚠️ Report Disclaimer")

    st.info(
        """
        This project is an analyst-assistance platform.

        - Risk scores represent project-defined risk indicators.
        - Scenario matches require evidence validation.
        - IOC extraction does not automatically establish maliciousness.
        - External reputation is not guaranteed to be live or verified.
        - Automated verdicts do not independently confirm compromise.
        - Containment and remediation actions require analyst approval.
        """
    )


# ==================================================
# APPLICATION FOOTER
# ==================================================

st.divider()

st.caption(
    "🛡️ SOC Investigation Copilot | "
    "Security Analyst Assistance Platform | "
    "Synthetic Security Telemetry"
)
