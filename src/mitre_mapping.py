
def map_mitre_techniques(events):

    techniques = []

    event_types = [
        event["event_type"] for event in events
    ]

    # PowerShell execution
    if "POWERSHELL_EXEC" in event_types:
        techniques.append({
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "reason": "PowerShell execution was observed"
        })

    # Authentication activity requiring investigation
    if "AUTH_FAILED" in event_types and "AUTH_SUCCESS" in event_types:
        techniques.append({
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "reason": "Potential account misuse: successful login followed failed attempts. Further validation is required."
        })

    return techniques