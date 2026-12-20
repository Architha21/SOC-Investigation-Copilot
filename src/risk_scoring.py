
def calculate_risk_score(events):
    """
    Calculate an illustrative investigation-priority score.

    This score is not a probability of compromise.
    Event observations and risk contributions are kept explainable.

    Returns:
        tuple: (risk_score, findings)
    """

    score = 0
    findings = []

    event_types = [
        event.get("event_type", "")
        for event in events
        if isinstance(event, dict)
    ]

    # Count authentication events.
    failed_logins = event_types.count("AUTH_FAILED")
    successful_logins = event_types.count("AUTH_SUCCESS")

    # Rule 1: Multiple failed login attempts.
    if failed_logins >= 3:
        score += 15
        findings.append(
            "[+15] Multiple failed login attempts detected"
        )

    # Rule 2: A successful login after failed attempts.
    # Event order is used because the correlation engine provides
    # events in chronological order.
    failed_seen = False
    success_after_failure = False

    for event_type in event_types:
        if event_type == "AUTH_FAILED":
            failed_seen = True

        elif event_type == "AUTH_SUCCESS" and failed_seen:
            success_after_failure = True
            break

    if failed_logins >= 3 and successful_logins >= 1:
        if success_after_failure:
            score += 15
            findings.append(
                "[+15] Successful login observed after repeated failures"
            )

    # Rule 3: PowerShell execution.
    # PowerShell is a legitimate administrative tool too.
    if "POWERSHELL_EXEC" in event_types:
        score += 5
        findings.append(
            "[+5] PowerShell execution observed; command context requires review"
        )

    # Rule 4: Network connection.
    # A network connection alone is not suspicious, so it adds no points.
    if "NETWORK_CONNECTION" in event_types:
        findings.append(
            "[+0] Network connection observed; destination and process require review"
        )

    # Rule 5: EDR blocked a payload.
    # A block does not prove that the payload executed successfully.
    if "EDR_BLOCK" in event_types:
        score += 10
        findings.append(
            "[+10] EDR reported a blocked payload; verify execution and containment"
        )

    # Keep the score within the documented range.
    score = min(score, 100)

    return score, findings
