
import json
from pathlib import Path

from parser import parse_log_line
from correlation import correlate_events
from risk_scoring import calculate_risk_score
from mitre_mapping import map_mitre_techniques
from investigation_scenarios import INVESTIGATION_SCENARIOS
from scenario_engine import match_scenarios, validate_scenario_evidence
from verdict_engine import generate_investigation_verdict
from evidence_engine import build_evidence_summary
from ioc_extractor import extract_iocs
from ioc_enrichment import enrich_iocs


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

project_root = Path(__file__).resolve().parent.parent

log_file = project_root / "data" / "security_logs.txt"
reports_folder = project_root / "reports"

reports_folder.mkdir(exist_ok=True)

if not log_file.exists():
    raise FileNotFoundError(f"Log file not found: {log_file}")


# --------------------------------------------------
# STEP 1: LOG PARSING
# --------------------------------------------------

normalized_events = []

with log_file.open("r", encoding="utf-8") as file:

    for line in file:
        event = parse_log_line(line)

        if event:
            normalized_events.append(event)

print(f"Total normalized events: {len(normalized_events)}")


# --------------------------------------------------
# STEP 2: EVENT CORRELATION
# --------------------------------------------------

incidents = correlate_events(normalized_events)


# --------------------------------------------------
# STEP 3: INVESTIGATE EACH INCIDENT
# --------------------------------------------------

all_ioc_reports = {}
all_enrichment_reports = {}

for incident_key, events in incidents.items():

    print("\n" + "=" * 60)
    print("INVESTIGATING INCIDENT:", incident_key)
    print("=" * 60)

    # ----------------------------------------------
    # RISK ASSESSMENT
    # ----------------------------------------------

    score, findings = calculate_risk_score(events)

    print("\nRISK ASSESSMENT:")
    print(f"Risk Score: {score}/100")

    print("\nInvestigation Findings:")

    for finding in findings:
        print(f"- {finding}")

    # ----------------------------------------------
    # MITRE ATT&CK MAPPING
    # ----------------------------------------------

    techniques = map_mitre_techniques(events)

    print("\nMITRE ATT&CK MAPPING:")

    if techniques:

        for technique in techniques:
            print(
                technique["technique_id"],
                "|",
                technique["technique_name"],
                "|",
                technique["reason"]
            )

    else:
        print("No techniques mapped.")

    # ----------------------------------------------
    # IOC EXTRACTION AND ENRICHMENT
    # ----------------------------------------------

    iocs = extract_iocs(events)

    enriched_iocs = enrich_iocs(iocs, events)

    all_ioc_reports[incident_key] = iocs
    all_enrichment_reports[incident_key] = enriched_iocs

    print("\nINDICATORS OF COMPROMISE (IOC)")

    print("\nIP Addresses:")

    if iocs["ip_addresses"]:
        for ip in iocs["ip_addresses"]:
            print("-", ip)
    else:
        print("- None found")

    print("\nDomains:")

    if iocs["domains"]:
        for domain in iocs["domains"]:
            print("-", domain)
    else:
        print("- None found")

    print("\nURLs:")

    if iocs["urls"]:
        for url in iocs["urls"]:
            print("-", url)
    else:
        print("- None found")

    print("\nFile Hashes:")

    if iocs["file_hashes"]:
        for file_hash in iocs["file_hashes"]:
            print("-", file_hash)
    else:
        print("- None found")

    print(
        "\nNote: Extracted indicators are not automatically "
        "malicious. Threat-intelligence validation is required."
    )

    # ----------------------------------------------
    # IOC ENRICHMENT SUMMARY
    # ----------------------------------------------

    print("\nIOC ENRICHMENT SUMMARY:")

    for category, records in enriched_iocs.items():

        print(f"\n{category.replace('_', ' ').title()}:")

        if not records:
            print("- None found")
            continue

        for record in records:
            print(
                "-",
                record["indicator"],
                "|",
                record["classification"],
                "| Reputation:",
                record["reputation_status"]
            )

    # ----------------------------------------------
    # SCENARIO MATCHING AND EVIDENCE VALIDATION
    # ----------------------------------------------

    matched_scenarios = match_scenarios(
        events,
        INVESTIGATION_SCENARIOS
    )

    evidence_results = []

    print("\nINVESTIGATION SCENARIO ANALYSIS:")

    if matched_scenarios:

        for matched in matched_scenarios:

            scenario = next(
                item for item in INVESTIGATION_SCENARIOS
                if item["scenario_id"] == matched["scenario_id"]
            )

            evidence_status = validate_scenario_evidence(
                scenario,
                events
            )

            evidence_results.append(evidence_status)

            print("\nScenario:", matched["scenario_id"])
            print("Name:", matched["scenario_name"])
            print("Trigger events:", matched["matched_events"])
            print("Evidence status:", evidence_status)

            if evidence_status == "Supporting evidence found":
                print("Analyst guidance: Continue investigation")

            elif evidence_status == "Not supported":
                print(
                    "Analyst guidance: Current evidence "
                    "does not support this scenario"
                )

            else:
                print("Analyst guidance: Collect additional evidence")

            print("\nInvestigation Questions:")

            for question in scenario["investigation_questions"]:
                print("-", question)

            print("\nRecommended Actions:")

            for action in scenario["recommended_actions"]:
                print("-", action)

            print("\nEscalation Guidance:")
            print("-", scenario["escalation_guidance"])

    else:
        print("No investigation scenarios matched.")

    # ----------------------------------------------
    # OVERALL INVESTIGATION VERDICT
    # ----------------------------------------------

    verdict_result = generate_investigation_verdict(
        matched_scenarios,
        evidence_results,
        INVESTIGATION_SCENARIOS,
        score
    )

    print("\nOVERALL INVESTIGATION VERDICT:")

    print("Verdict:", verdict_result["verdict"])
    print("Verdict Reason:", verdict_result["verdict_reason"])
    print("Risk Score:", verdict_result["risk_score"])

    print(
        "Supporting Scenarios:",
        verdict_result["supporting_scenarios"]
    )

    print(
        "Insufficient Evidence Scenarios:",
        verdict_result["insufficient_scenarios"]
    )

    print(
        "Distinct Supporting Categories:",
        verdict_result["distinct_category_count"]
    )

    print(
        "Categories:",
        verdict_result["supporting_categories"]
    )

    # ----------------------------------------------
    # EVIDENCE SUMMARY
    # ----------------------------------------------

    evidence_summary = build_evidence_summary(
        matched_scenarios,
        INVESTIGATION_SCENARIOS,
        evidence_results
    )

    print("\nEVIDENCE SUMMARY:")

    print("\nScenarios with Supporting Evidence:")

    for item in evidence_summary["supporting_scenarios"]:
        print("-", item["scenario_id"], "|", item["scenario_name"])

    print("\nScenarios with Insufficient Evidence:")

    for item in evidence_summary["insufficient_scenarios"]:
        print("-", item["scenario_id"], "|", item["scenario_name"])

    print("\nScenarios Not Supported:")

    for item in evidence_summary["not_supported_scenarios"]:
        print("-", item["scenario_id"], "|", item["scenario_name"])

    print("\nCandidate-only Scenarios:")

    for item in evidence_summary["candidate_only_scenarios"]:
        print("-", item["scenario_id"], "|", item["scenario_name"])

    print("\nEvidence to Collect:")

    for item in evidence_summary["evidence_to_collect"]:
        print("-", item)


# --------------------------------------------------
# STEP 4: SAVE REPORTS
# --------------------------------------------------

normalized_events_file = reports_folder / "normalized_events.json"

with normalized_events_file.open("w", encoding="utf-8") as file:
    json.dump(normalized_events, file, indent=4)


ioc_report_file = reports_folder / "ioc_report.json"

with ioc_report_file.open("w", encoding="utf-8") as file:
    json.dump(all_ioc_reports, file, indent=4)


enrichment_report_file = reports_folder / "ioc_enrichment_report.json"

with enrichment_report_file.open("w", encoding="utf-8") as file:
    json.dump(all_enrichment_reports, file, indent=4)


# ----------------------------------------------
# REPORT SAVE CONFIRMATION
# ----------------------------------------------

print("\nREPORT GENERATION:")

print("Normalized events saved successfully.")
print("IOC report saved successfully.")
print("IOC enrichment report saved successfully.")


# --------------------------------------------------
# STEP 5: DISPLAY INCIDENT TIMELINES
# --------------------------------------------------

print("\n" + "=" * 60)
print("CORRELATION RESULTS")
print("=" * 60)

for incident_key, events in incidents.items():

    print(f"\nIncident group: {incident_key}")
    print(f"Total events: {len(events)}")

    print("\nIncident Timeline:")

    sorted_events = sorted(
        events,
        key=lambda event: event["timestamp"]
    )

    for event in sorted_events:
        print(
            event["timestamp"],
            "|",
            event["event_type"]
        )


print("\nInvestigation completed.")
