# SOC Investigation Copilot

A Python-based security investigation platform designed to help SOC analysts investigate security events through log parsing, event correlation, explainable risk scoring, IOC analysis, scenario evidence validation, and MITRE ATT&CK mapping.

## Project Overview

SOC Investigation Copilot is an analyst-assistance tool that processes security logs and organizes related events into incidents.

It provides investigation insights through rule-based analysis and a Streamlit dashboard. The platform helps analysts understand suspicious activity, review supporting evidence, and generate investigation reports.

**Note:** This project uses synthetic security telemetry for demonstration and testing. It is not connected to any production SIEM or EDR environment.

## Key Features

### 1. Security Log Ingestion and Validation
- Upload security log files in TXT format.
- Parse pipe-delimited security events.
- Validate timestamps and event fields.
- Track accepted records, rejected records, and blank lines.
- Handle malformed and empty log files safely.

### 2. Event Correlation
- Group related security events into incidents.
- Correlate events using user and host information.
- Maintain chronological event order.
- Separate unrelated activities into different incidents.

### 3. Explainable Risk Scoring
- Calculate project-defined risk scores.
- Display risk findings and their score contributions.
- Assign incident severity levels.
- Provide transparent reasons behind risk assessments.

### 4. Investigation Scenario Validation
- Match security events against predefined investigation scenarios.
- Validate available evidence.
- Categorize scenario results as:
  - Supporting Evidence
  - Insufficient Evidence
  - Not Supported
  - Candidate Only

### 5. IOC Analysis
- Extract IP addresses, domains, and file hashes.
- Classify indicators using available enrichment logic.
- Display IOC details and associated events.
- Provide analyst guidance for further validation.

### 6. MITRE ATT&CK Mapping
- Map relevant observed activities to MITRE ATT&CK techniques.
- Display technique identifiers and descriptions.
- Support investigation context and reporting.

### 7. Interactive Streamlit Dashboard
- Dark SOC theme
- Light Professional theme
- Hacker Inspired theme
- Security overview
- Incident investigation
- IOC analysis
- Reports and exports

### 8. Investigation Reports
- Export complete investigation reports in JSON.
- Export individual incident reports in JSON.
- Export normalized security events in CSV.
- Export IOC inventory in CSV.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Streamlit | Interactive dashboard |
| Pandas | Data processing |
| Altair | Data visualization |
| JSON | Investigation report generation |
| CSV | Data exports |
| Unittest | Automated testing |
| MITRE ATT&CK | Threat technique mapping |

## Project Structure

```text

SOC-Investigation-Copilot/
│
├── data/
│   └── security_logs.txt
│
├── src/
│   ├── parser.py
│   ├── correlation.py
│   ├── risk_scoring.py
│   ├── mitre_mapping.py
│   ├── investigation_scenarios.py
│   ├── scenario_rules.py
│   ├── scenario_engine.py
│   ├── evidence_engine.py
│   ├── verdict_engine.py
│   ├── ioc_extractor.py
│   ├── ioc_enrichment.py
│   └── main.py
│
├── tests/
├── reports/
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SETUP.md
│   ├── TESTING.md
│   ├── SAMPLE_INVESTIGATION.md
│   └── LIMITATIONS.md
│
├── screenshots/
│   ├── overview.png
│   ├── incident-investigation.png
│   ├── ioc-analysis.png
│   └── reports-exports.png
│
├── dashboard.py
├── README.md
└── .gitignore
```

## Installation and Setup

### Prerequisites

- Python 3.x
- pip
- Visual Studio Code (recommended)

### Step 1: Clone the Repository

```bash
git clone https://github.com/Architha21/SOC-Investigation-Copilot.git
cd SOC-Investigation-Copilot
```

### Step 2: Install Dependencies

```bash
pip install streamlit pandas altair
```

### Step 3: Run the Backend Investigation

```bash
python src/main.py
```

### Step 4: Launch the Dashboard

```bash
streamlit run dashboard.py
```

Open the local URL displayed in the terminal to access the dashboard.

## Running Tests

Run the automated test suite from the project root:

```bash
python -m unittest discover -s tests -v
```

The test suite covers important areas including:

- Log parsing and validation
- Event correlation
- Risk scoring
- Scenario matching and evidence validation
- IOC extraction and classification
- Investigation logic

## Investigation Workflow

```text
Security Log Input
       |
       v
Log Parsing and Validation
       |
       v
Event Normalization
       |
       v
Event Correlation
       |
       v
Incident Creation
       |
       v
Risk Scoring
       |
       v
Scenario Evidence Validation
       |
       v
IOC Analysis
       |
       v
MITRE ATT&CK Mapping
       |
       v
Investigation Results
       |
       v
Dashboard and Report Exports
```

## Limitations

- The project uses synthetic or user-uploaded security logs.
- Risk scoring is based on predefined project rules.
- IOC enrichment does not guarantee live threat-intelligence verification.
- Scenario matches require evidence validation.
- An automated verdict does not independently confirm a security compromise.
- The platform does not perform automatic containment or remediation.
- Analyst review is required before taking security response actions.

## Future Enhancements

- Integration with real SIEM platforms.
- Integration with external threat-intelligence services.
- Advanced behavioral analytics.
- Machine learning-based anomaly detection.
- Additional investigation scenarios.
- Analyst-approved response workflow.
- Improved incident visualization and reporting.

## Project Benefits

SOC Investigation Copilot aims to support security analysts by:

- Reducing manual effort involved in reviewing and correlating security logs.
- Bringing related security events, risk indicators, IOCs and MITRE ATT&CK mappings into a centralized investigation dashboard.
- Helping analysts identify suspicious activity and prioritize incidents for further investigation.
- Streamlining investigation workflows through structured findings and downloadable reports.
- Potentially reducing the time required for initial investigation and evidence review.

## Disclaimer

SOC Investigation Copilot is an educational and portfolio project developed to demonstrate cybersecurity investigation concepts and Python development skills.

It is designed to assist security analysts with security event analysis and investigation workflows. It does not replace professional SOC investigation, threat intelligence validation, or established incident response procedures.

The project uses sample security logs. Its risk scores, verdicts and findings are decision-support indicators and must be reviewed by a human analyst before taking security action.

## Author

Developed as a cybersecurity portfolio project to demonstrate practical SOC investigation, security log analysis, incident correlation, and Python automation skills.

## 📸 Dashboard Screenshots

The SOC Investigation Copilot provides an interactive dashboard for security event investigation, incident analysis, IOC enrichment, and report generation.

### 1. Security Overview
![Security Overview](screenshots/overview.png)

### 2. Incident Investigation
![Incident Investigation](screenshots/incident-investigation.png)

### 3. IOC Analysis
![IOC Analysis](screenshots/ioc-analysis.png)

### 4. Reports and Exports
![Reports and Exports](screenshots/reports-exports.png)