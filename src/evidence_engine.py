
def build_evidence_summary(matched_scenarios, scenarios, evidence_results):
    """
    Build a summary that keeps evidence statuses separate.

    Supporting evidence found:
        Required validation conditions were satisfied.

    Insufficient evidence:
        Required data or reference information is missing.

    Not supported:
        Available evidence did not satisfy the validation conditions.

    Candidate only:
        Scenario matched event types, but evidence validation
        was not completed.
    """

    supporting_scenarios = []
    insufficient_scenarios = []
    not_supported_scenarios = []
    candidate_only_scenarios = []

    evidence_to_collect = []

    scenario_lookup = {
        scenario["scenario_id"]: scenario
        for scenario in scenarios
    }

    for matched, status in zip(matched_scenarios, evidence_results):

        scenario_id = matched["scenario_id"]
        scenario = scenario_lookup.get(scenario_id)

        if scenario is None:
            continue

        scenario_info = {
            "scenario_id": scenario_id,
            "scenario_name": scenario["name"]
        }

        if status == "Supporting evidence found":
            supporting_scenarios.append(scenario_info)

        elif status == "Insufficient evidence":
            insufficient_scenarios.append(scenario_info)
            evidence_to_collect.extend(
                scenario.get("missing_evidence", [])
            )

        elif status == "Not supported":
            not_supported_scenarios.append(scenario_info)

        elif status == "Candidate only":
            candidate_only_scenarios.append(scenario_info)
            evidence_to_collect.extend(
                scenario.get("missing_evidence", [])
            )

        else:
            # Preserve unexpected statuses rather than silently
            # treating them as supporting evidence.
            candidate_only_scenarios.append(scenario_info)

    # Remove duplicate evidence items while preserving order.
    evidence_to_collect = list(dict.fromkeys(evidence_to_collect))

    return {
        "supporting_scenarios": supporting_scenarios,
        "insufficient_scenarios": insufficient_scenarios,
        "not_supported_scenarios": not_supported_scenarios,
        "candidate_only_scenarios": candidate_only_scenarios,
        "evidence_to_collect": evidence_to_collect
    }
