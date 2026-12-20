
import streamlit as st

# Page configuration
st.set_page_config(
    page_title="SOC Investigation Copilot",
    page_icon="🛡️",
    layout="wide"
)

# Dashboard title
st.title("🛡️ SOC Investigation Copilot")

st.caption(
    "A lightweight security investigation platform "
    "for event correlation, explainable risk scoring, "
    "IOC analysis and MITRE ATT&CK mapping."
)

st.divider()

# Welcome section
st.header("Security Investigation Dashboard")

st.write(
    """
    Welcome to SOC Investigation Copilot.

    This platform helps security analysts:
    - Investigate security events.
    - Correlate related activities.
    - Assess incident risk.
    - Extract and analyse Indicators of Compromise.
    - Map observed behaviours to MITRE ATT&CK.
    - Review investigation evidence and verdicts.
    """
)

st.info(
    "Dashboard setup successful. Investigation modules "
    "will be connected in the next development tasks."
)

st.success("SOC Investigation Copilot dashboard is running!")
