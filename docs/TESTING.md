# SOC Investigation Copilot – Testing Documentation

## 1. Introduction

This document describes the testing approach used to validate SOC Investigation Copilot.

The project uses Python's built-in `unittest` framework to verify individual components and investigation logic.

Testing focuses on correctness, input validation, evidence handling, and reliable processing of security events.

## 2. Testing Framework

| Tool | Purpose |
|---|---|
| Python unittest | Automated unit testing |
| Python | Test execution |
| Streamlit | Dashboard functional verification |
| Manual testing | End-to-end workflow validation |

## 3. Automated Test Execution

Run the following command from the project root:

```powershell
python -m unittest discover -s tests -v
```

The command discovers and executes the test cases inside the `tests` directory.

## 4. Testing Areas

### 4.1 Log Parser Testing

Validates:
- Correct parsing of security log records.
- Timestamp validation.
- Pipe-delimited field extraction.
- Handling of malformed records.
- Handling of missing and empty fields.
- Rejection of invalid input.

### 4.2 Event Correlation Testing

Validates:
- Grouping events by user and host.
- Separation of unrelated incidents.
- Chronological event ordering.
- Handling of missing identity information.
- Handling of invalid timestamps.

### 4.3 Risk Scoring Testing

Validates:
- Risk score calculation.
- Individual risk contributions.
- Severity classification.
- Expected score boundaries.

### 4.4 Investigation Scenario Testing

Validates:
- Scenario matching.
- Scenario rule evaluation.
- Supporting evidence classification.
- Insufficient evidence classification.
- Not Supported classification.
- Candidate Only classification.

### 4.5 Evidence and Verdict Testing

Validates:
- Evidence evaluation.
- Verdict generation.
- Investigation explanation.
- Separation between scenario matching and evidence validation.

### 4.6 IOC Testing

Validates:
- IP address extraction.
- Domain extraction.
- File hash extraction.
- IP classification.
- IOC enrichment logic.

## 5. Dashboard Functional Testing

The Streamlit dashboard was manually tested using different input conditions.

| Test Scenario | Expected Behaviour | Result |
|---|---|---|
| Valid security logs | Valid events are processed | Passed |
| Sample security logs | Events are correlated and investigated | Passed |
| Malformed log file | Invalid records are rejected | Passed |
| Empty log file | No events or incidents are generated | Passed |
| Original security logs | Investigation completes successfully | Passed |
| Report generation | JSON and CSV exports work when data is available | Passed |
| Dashboard navigation | All four pages are accessible | Passed |
| Theme selection | All three themes display correctly | Passed |

## 6. Input Validation Results

The dashboard reports:

- Total log records
- Accepted events
- Rejected records
- Blank lines

Malformed records are not treated as valid security events.

Empty files are handled without generating artificial incidents.

## 7. Test Results

The project automated test suite previously completed with:

**124 tests passed.**

This is the last recorded automated test result. Run the test command again before publishing to confirm the current code still passes.

## 8. Testing Limitations

- Tests use synthetic security log data.
- Passing unit tests do not guarantee detection of every real-world attack.
- Scenario validation depends on implemented rules.
- IOC enrichment may not include live external reputation data.
- Dashboard manual testing does not replace production security testing.

## 9. Conclusion

Testing helps verify the reliability of the project's parsing, correlation, risk scoring, evidence validation, IOC analysis, and reporting functionality.

Both automated unit tests and manual dashboard tests are used to validate the implemented investigation workflow.

---

**Project:** SOC Investigation Copilot  
**Testing Framework:** Python unittest  
**Testing Approach:** Unit Testing and Manual Functional Testing