# SOC Investigation Copilot – Limitations and Future Enhancements

## 1. Introduction

SOC Investigation Copilot is a Python-based security analyst assistance platform.

This document describes the current implementation boundaries, known limitations, and potential future improvements.

## 2. Current Capabilities

The project currently supports:

- TXT security log ingestion.
- Log parsing and validation.
- Event normalization.
- Event correlation.
- Explainable risk scoring.
- Incident severity classification.
- Investigation scenario matching.
- Evidence validation.
- IOC extraction and classification.
- MITRE ATT&CK technique mapping.
- Streamlit dashboard visualization.
- JSON and CSV report exports.

## 3. Current Limitations

### 3.1 Log Source Integration

- The application currently processes uploaded or configured local security log files.
- Direct integration with enterprise SIEM platforms is not implemented.
- Log formats outside the implemented parser's supported structure may require additional parsing logic.

### 3.2 Risk Scoring

- Risk scores use predefined project rules.
- The scoring model does not use machine learning.
- Risk scores depend on the events and rules available to the application.

### 3.3 Investigation Scenarios

- Scenario detection depends on predefined rules.
- New attack patterns require additional scenario definitions and validation.
- A matched scenario does not automatically establish malicious activity.

### 3.4 IOC Enrichment

- IOC extraction and classification are implemented.
- Live threat-intelligence reputation verification is not guaranteed.
- Indicator classification does not independently establish whether an indicator is malicious.

### 3.5 MITRE ATT&CK Mapping

- Technique mapping is based on implemented investigation rules.
- Not every observed security event has a corresponding technique mapping.
- Mapping results require analyst interpretation.

### 3.6 Automated Response

- Automatic containment and remediation are not implemented.
- The platform does not automatically disable accounts, isolate endpoints, or block network indicators.
- Security response decisions remain with the analyst.

### 3.7 Production Readiness

- The project is designed as a portfolio and demonstration application.
- It has not been validated as a production-grade enterprise security platform.
- Production deployment would require additional security controls, scalability testing, access control, monitoring, and operational validation.

## 4. Future Enhancements

### 4.1 SIEM Integration

Potential integrations:
- Splunk
- Microsoft Sentinel
- Other supported SIEM platforms

### 4.2 Threat Intelligence Integration

Potential improvements:
- External threat-intelligence API integration.
- Automated reputation lookups.
- Enrichment with additional indicator context.

### 4.3 Advanced Detection

Potential improvements:
- Behavioral analytics.
- Anomaly detection.
- Machine learning-based security event analysis.
- Improved correlation across multiple telemetry sources.

### 4.4 Expanded Investigation Scenarios

- Add more authentication attack scenarios.
- Expand endpoint detection scenarios.
- Improve lateral movement investigation.
- Expand network and data exfiltration scenarios.

### 4.5 Analyst Workflow Improvements

- Analyst comments and investigation notes.
- Incident status tracking.
- Investigation history.
- Analyst-approved response workflows.

### 4.6 Dashboard Improvements

- Advanced incident visualizations.
- Search and filtering.
- Improved reporting.
- Investigation comparison.

## 5. Security and Responsible Usage

- Use synthetic or authorized security telemetry.
- Do not upload confidential client or production information.
- Validate indicators before treating them as malicious.
- Review automated findings before escalation.
- Require analyst approval before response actions.

## 6. Conclusion

SOC Investigation Copilot demonstrates core SOC investigation concepts through a modular Python application.

The documented limitations provide a clear boundary between implemented functionality and planned enhancements.

Future development can extend the platform toward broader security integrations, advanced detection, and improved analyst workflows.

---

**Project:** SOC Investigation Copilot  
**Current Stage:** Portfolio Demonstration  
**Focus:** Security Investigation and Analyst Assistance