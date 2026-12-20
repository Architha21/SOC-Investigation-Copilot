# SOC Investigation Copilot – System Architecture

## 1. Introduction

SOC Investigation Copilot is a Python-based security investigation platform designed to assist Security Operations Center (SOC) analysts in analyzing security logs and investigating correlated security events.

The application follows a modular architecture. Each module performs a specific investigation task, making the platform easier to maintain, test, and extend.

The application uses rule-based analysis and a Streamlit dashboard to present investigation results.

## 2. High-Level Architecture

The system consists of the following major components:

1. Log Ingestion
2. Log Parsing and Validation
3. Event Correlation
4. Incident Risk Scoring
5. Investigation Scenario Matching
6. Evidence Validation
7. IOC Extraction and Enrichment
8. MITRE ATT&CK Mapping
9. Verdict Generation
10. Dashboard and Report Generation

## 3. Architecture Diagram

```text
              SECURITY LOG INPUT
                      |
                      v
             LOG INGESTION
                      |
                      v
          LOG PARSING AND VALIDATION
                      |
                      v
             EVENT NORMALIZATION
                      |
                      v
              EVENT CORRELATION
                      |
                      v
              INCIDENT CREATION
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
      RISK         SCENARIO       IOC
     SCORING       MATCHING    EXTRACTION
          |           |           |
          |           v           v
          |      EVIDENCE      IOC ENRICHMENT
          |      VALIDATION         |
          |           |             |
          +-----------+-------------+
                      |
                      v
             MITRE ATT&CK MAPPING
                      |
                      v
              VERDICT GENERATION
                      |
                      v
            INVESTIGATION RESULTS
                      |
              +-------+-------+
              |               |
              v               v
          STREAMLIT       REPORT EXPORTS
          DASHBOARD       JSON / CSV
```

## 4. Component Description

### 4.1 Log Ingestion and Validation

**Module:** `parser.py`

Responsibilities:

- Read security log records.
- Validate timestamps and record structure.
- Parse pipe-delimited fields.
- Extract event attributes.
- Track accepted and rejected records.
- Handle malformed and empty input safely.

### 4.2 Event Correlation

**Module:** `correlation.py`

Responsibilities:

- Group related events.
- Use user and host information for correlation.
- Maintain chronological event order.
- Separate unrelated security activities.
- Generate incident-level records.

### 4.3 Risk Scoring

**Module:** `risk_scoring.py`

Responsibilities:

- Evaluate predefined security indicators.
- Calculate an explainable risk score.
- Record individual risk contributions.
- Assign incident severity.

Risk scores are generated using project-defined rules and should be reviewed by an analyst.

### 4.4 Investigation Scenario Matching

**Modules:**
- `investigation_scenarios.py`
- `scenario_rules.py`
- `scenario_engine.py`

Responsibilities:

- Define investigation scenarios.
- Match incident events against scenario rules.
- Identify relevant event combinations.
- Categorize scenario matches.

### 4.5 Evidence Validation

**Module:** `evidence_engine.py`

Responsibilities:

- Evaluate whether matched events provide sufficient evidence.
- Distinguish supporting evidence from incomplete evidence.
- Identify unsupported scenarios.
- Avoid treating a scenario match as confirmation of malicious activity.

### 4.6 Verdict Generation

**Module:** `verdict_engine.py`

Responsibilities:

- Evaluate investigation evidence.
- Generate an investigation verdict.
- Provide an explanation for the result.
- Summarize evidence categories.

A verdict is an investigation aid, not a definitive confirmation of compromise.

### 4.7 IOC Extraction and Enrichment

**Modules:**
- `ioc_extractor.py`
- `ioc_enrichment.py`

Responsibilities:

- Extract IP addresses.
- Identify domain names.
- Extract supported file hashes.
- Classify indicators.
- Display available enrichment information.

IOC classification alone does not establish maliciousness.

### 4.8 MITRE ATT&CK Mapping

**Module:** `mitre_mapping.py`

Responsibilities:

- Map relevant observed activity to MITRE ATT&CK techniques.
- Display technique identifiers.
- Provide investigation context.

Mappings are based on observed events and implemented rules.

### 4.9 Dashboard and Reporting

**Module:** `dashboard.py`

The Streamlit dashboard provides:

- Security overview
- Incident investigation
- IOC analysis
- Reports and exports
- Theme selection

Supported exports include JSON investigation reports and CSV data exports.

## 5. Investigation Data Flow

The application processes security logs through the following stages:

1. The analyst uploads a TXT log file.
2. The parser validates and normalizes the records.
3. Valid events are passed to the correlation engine.
4. Related events are grouped into incidents.
5. Each incident is evaluated by the risk-scoring engine.
6. Investigation scenarios are matched against available events.
7. Evidence validation evaluates scenario support.
8. IOC extraction and enrichment process available indicators.
9. Relevant activities are mapped to MITRE ATT&CK.
10. The verdict engine generates an investigation summary.
11. Results are displayed in the dashboard and can be exported.

## 6. Technology Architecture

| Layer | Technology |
|---|---|
| Programming | Python |
| Dashboard | Streamlit |
| Data Processing | Pandas |
| Visualization | Altair |
| Report Format | JSON |
| Export Format | CSV |
| Testing | Python Unittest |
| Threat Framework | MITRE ATT&CK |

## 7. Design Principles

The project follows these design principles:

- **Modularity:** Each investigation function is separated into dedicated modules.
- **Explainability:** Risk scores and verdicts provide supporting explanations.
- **Validation:** Invalid input records are rejected rather than treated as valid events.
- **Separation of concerns:** Parsing, correlation, scoring, and reporting are handled independently.
- **Analyst oversight:** Automated results support investigation but do not replace analyst decisions.
- **Testability:** Individual components are covered by automated tests.

## 8. Security Considerations

- Use synthetic or authorized security logs only.
- Avoid uploading confidential production or client data.
- Do not treat every external IP address or suspicious-looking event as malicious.
- Validate threat intelligence before making security decisions.
- Require analyst approval before containment or remediation.

## 9. Current Scope and Future Improvements

Current implementation:

- TXT log ingestion
- Log validation and normalization
- Event correlation
- Explainable risk scoring
- Scenario evidence validation
- IOC extraction and classification
- MITRE ATT&CK mapping
- Streamlit dashboard
- JSON and CSV exports

Potential future improvements:

- SIEM platform integration
- External threat-intelligence integration
- Advanced behavioral analytics
- Machine learning-based anomaly detection
- Additional investigation scenarios
- Analyst-approved response workflows

## 10. Conclusion

SOC Investigation Copilot demonstrates a modular approach to security log analysis and incident investigation.

It combines event correlation, explainable risk scoring, evidence validation, IOC analysis, and MITRE ATT&CK mapping into a single analyst-assistance platform.