# SOC Investigation Copilot – Sample Investigation

## 1. Overview

This document demonstrates a sample security investigation performed using SOC Investigation Copilot.

The example uses synthetic security telemetry to demonstrate event parsing, correlation, risk scoring, scenario validation, IOC analysis, and investigation reporting.

## 2. Investigation Details

| Attribute | Value |
|---|---|
| Incident ID | alex_WIN-001 |
| User | alex |
| Host | WIN-001 |
| Risk Score | 45/100 |
| Severity | Medium |
| Investigation Verdict | Suspicious |
| Events Analyzed | 7 |

## 3. Observed Security Events

The sample investigation contains the following event sequence:

| Event | Description |
|---|---|
| AUTH_FAILED | Failed authentication attempts |
| AUTH_SUCCESS | Successful authentication |
| POWERSHELL_EXEC | PowerShell execution |
| NETWORK_CONNECTION | Network connection activity |
| EDR_BLOCK | Endpoint detection and response block |

The events are correlated into an incident for investigation.

## 4. Risk Assessment

The project calculates an explainable risk score based on predefined rules.

| Risk Indicator | Score Contribution |
|---|---:|
| Three or more failed logins | +15 |
| Successful login after failures | +15 |
| PowerShell execution | +5 |
| Network connection | +0 |
| EDR blocked payload | +10 |
| **Total** | **45** |

**Risk Score:** 45/100

**Severity:** Medium

The score represents project-defined risk indicators. It does not independently prove that the account or endpoint was compromised.

## 5. MITRE ATT&CK Mapping

The investigation includes the following technique mappings:

| Technique ID | Technique |
|---|---|
| T1059.001 | PowerShell |
| T1078 | Valid Accounts |

These mappings provide context for the observed activity and support further investigation.

## 6. IOC Analysis

The sample investigation includes IP indicators.

| Indicator | Classification |
|---|---|
| 192.168.1.25 | Private IP address |
| 203.0.113.50 | Documentation IP address |

These classifications describe the address ranges. They do not establish malicious activity.

Further validation using approved threat-intelligence sources is recommended when investigating real indicators.

## 7. Investigation Verdict

**Verdict:** Suspicious

**Explanation:**

Supporting evidence was found. Further investigation is required before confirming a compromise.

The application presents the verdict as an investigation aid and does not automatically confirm a security incident.

## 8. Analyst Recommendations

A SOC analyst reviewing this incident should:

1. Review authentication activity and determine whether the successful login was expected.
2. Validate the account owner's activity and login context.
3. Examine the PowerShell execution details.
4. Review associated endpoint telemetry.
5. Investigate the network connection using approved threat-intelligence sources.
6. Review the EDR block details to understand what was prevented.
7. Escalate the incident if additional supporting evidence is identified.

## 9. Report Generation

SOC Investigation Copilot supports exporting:

- Complete investigation report in JSON.
- Individual incident report in JSON.
- Normalized security events in CSV.
- IOC inventory in CSV.

These exports allow analysts to retain and review investigation results.

## 10. Investigation Conclusion

This sample demonstrates how SOC Investigation Copilot correlates multiple security events and produces an explainable investigation result.

The platform combines risk scoring, MITRE ATT&CK mapping, IOC analysis, and analyst recommendations to support structured security investigations.

The final assessment requires analyst validation before confirming compromise or taking containment actions.

---

**Project:** SOC Investigation Copilot  
**Data Source:** Synthetic Security Telemetry  
**Purpose:** SOC Investigation and Analyst Assistance