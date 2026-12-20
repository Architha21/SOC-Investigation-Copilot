
def generate_investigation_verdict(
    matched_scenarios,
    evidence_results,
    scenarios,
    risk_score
):
    """
    Generate a conservative investigation verdict.

    The verdict is based on evidence validation, not risk score alone.
    Supporting evidence indicates suspicious activity but does not
    independently prove a security compromise.
    """

    supporting_scenarios = []
    insufficient_scenarios = []
    not_supported_scenarios = []
    candidate_only_scenarios = []

    scenario_lookup = {
        scenario["scenario_id"]: scenario
        for scenario in scenarios
        if "scenario_id" in scenario
    }

    # Associate each matched scenario with its validation result.
    for index, matched in enumerate(matched_scenarios):

        scenario = scenario_lookup.get(matched.get("scenario_id"))

        if scenario is None:
            continue

        # Missing validation results must not be treated as supporting.
        if index >= len(evidence_results):
            status = "Insufficient Evidence"
        else:
            status = evidence_results[index]

        if status == "Supporting evidence found":
            supporting_scenarios.append(scenario)

        elif status == "Not supported":
            not_supported_scenarios.append(scenario)

        elif status == "Candidate only":
            candidate_only_scenarios.append(scenario)

        else:
            insufficient_scenarios.append(scenario)

    supporting_categories = {
        scenario.get("category", "Uncategorized")
        for scenario in supporting_scenarios
    }

    # Determine the verdict using evidence validation.
    if not matched_scenarios:
        verdict = "Insufficient Evidence"
        verdict_reason = (
            "No investigation scenarios matched the observed events."
        )

    elif not supporting_scenarios:
        verdict = "Insufficient Evidence"
        verdict_reason = (
            "No matched scenarios currently have supporting evidence."
        )

    else:
        verdict = "Suspicious"
        verdict_reason = (
            "Supporting evidence was found. Further investigation is "
            "required before confirming a compromise."
        )

    return {
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "risk_score": risk_score,

        "supporting_scenarios": len(supporting_scenarios),
        "insufficient_scenarios": len(insufficient_scenarios),
        "not_supported_scenarios": len(not_supported_scenarios),
        "candidate_only_scenarios": len(candidate_only_scenarios),

        "supporting_categories": sorted(supporting_categories),
        "distinct_category_count": len(supporting_categories)
    }
