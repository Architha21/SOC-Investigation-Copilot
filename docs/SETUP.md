# SOC Investigation Copilot – Setup and Execution Guide

## 1. Overview

This document explains how to install, configure, and run SOC Investigation Copilot locally.

## 2. Prerequisites

Make sure the following are installed:

- Python 3.x
- pip (Python package installer)
- Visual Studio Code (recommended)
- Git (for repository management)

Verify Python:

```powershell
python --version
```

Verify pip:

```powershell
python -m pip --version
```

## 3. Project Setup

Open PowerShell and navigate to the project directory.

```powershell
cd "C:\Users\Tejas\Downloads\Sweety\SOC-Investigation-Copilot"
```

If you are cloning the project from GitHub, use:

```powershell
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd SOC-Investigation-Copilot
```

## 4. Install Dependencies

Install the required Python packages:

```powershell
python -m pip install streamlit pandas altair
```

Verify Streamlit:

```powershell
streamlit --version
```

## 5. Run the Backend Investigation

Execute:

```powershell
python src/main.py
```

This runs the backend investigation using the configured default security log input.

The backend processes the logs and displays investigation results in the terminal.

## 6. Launch the Dashboard

Execute:

```powershell
streamlit run dashboard.py
```

Streamlit starts a local web server.

Open the local URL displayed in PowerShell, usually:

```text
http://localhost:8501
```

## 7. Using the Dashboard

The dashboard provides four main sections:

### Security Overview
- Log ingestion statistics
- Accepted and rejected records
- Incident summary
- Severity distribution
- Investigation verdict distribution

### Incident Investigation
- Correlated incident details
- Risk scores
- Risk findings
- Scenario evidence validation
- MITRE ATT&CK mapping

### IOC Analysis
- Extracted IP addresses
- Domain indicators
- File hashes
- Available classification and enrichment information

### Reports and Exports
- Complete investigation JSON
- Individual incident JSON
- Normalized events CSV
- IOC inventory CSV

## 8. Run Automated Tests

From the project root, execute:

```powershell
python -m unittest discover -s tests -v
```

This runs the automated test suite.

The tests cover the implemented parsing, correlation, scoring, scenario, evidence, and IOC functionality.

## 9. Supported Input

The dashboard accepts TXT files containing security log records in the format expected by the parser.

Example:

```text
2026-12-20 10:15:00|AUTH_FAILED|user=alex|host=WIN-001|src_ip=192.168.1.25
2026-12-20 10:16:00|AUTH_SUCCESS|user=alex|host=WIN-001|src_ip=192.168.1.25
2026-12-20 10:17:00|POWERSHELL_EXEC|user=alex|host=WIN-001
```

The actual accepted fields and event types depend on the parser and investigation rules implemented in the project.

## 10. Troubleshooting

### Python command not recognized

Verify that Python is installed and added to the system PATH.

### Streamlit command not recognized

Run:

```powershell
python -m streamlit run dashboard.py
```

### Module not found

Install the missing dependency using:

```powershell
python -m pip install <PACKAGE_NAME>
```

### Dashboard does not open

Check the PowerShell terminal for errors and confirm that the local Streamlit server has started.

### No incidents generated

Check:
- Whether the uploaded file contains valid records.
- Whether timestamps follow the expected format.
- Whether pipe-delimited fields are correctly formatted.
- Whether the input contains supported event types.

## 11. Stopping the Dashboard

To stop the Streamlit server, return to PowerShell and press:

```text
Ctrl + C
```

## 12. Important Notes

- Use synthetic or authorized security logs.
- Risk scores are based on project-defined rules.
- IOC enrichment does not guarantee live threat-intelligence verification.
- Automated verdicts do not independently confirm compromise.
- Analyst review is required before security response actions.

---

**Project:** SOC Investigation Copilot  
**Purpose:** Security Analyst Assistance and Investigation  
**Dashboard:** Streamlit  
**Language:** Python