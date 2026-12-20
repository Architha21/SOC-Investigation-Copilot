
import unittest

from src.verdict_engine import generate_investigation_verdict


class TestInvestigationVerdict(unittest.TestCase):

    def setUp(self):
        self.scenarios = [
            {
                "scenario_id": "AUTH-01",
                "name": "Authentication activity",
                "category": "Authentication"
            },
            {
                "scenario_id": "END-01",
                "name": "PowerShell activity",
                "category": "Endpoint"
            }
        ]

        self.matched = [
            {"scenario_id": "AUTH-01"},
            {"scenario_id": "END-01"}
        ]

    def test_no_matched_scenarios_returns_insufficient_evidence(self):
        result = generate_investigation_verdict(
            [], [], self.scenarios, 90
        )

        self.assertEqual(result["verdict"], "Insufficient Evidence")

    def test_high_score_alone_does_not_confirm_malicious_activity(self):
        result = generate_investigation_verdict(
            [], [], self.scenarios, 100
        )

        self.assertEqual(result["verdict"], "Insufficient Evidence")

    def test_no_supporting_evidence_returns_insufficient(self):
        result = generate_investigation_verdict(
            self.matched,
            ["Insufficient Evidence", "Not supported"],
            self.scenarios,
            80
        )

        self.assertEqual(result["verdict"], "Insufficient Evidence")

    def test_supporting_evidence_returns_suspicious(self):
        result = generate_investigation_verdict(
            self.matched,
            ["Supporting evidence found", "Insufficient Evidence"],
            self.scenarios,
            45
        )

        self.assertEqual(result["verdict"], "Suspicious")

    def test_not_supported_scenario_is_counted(self):
        result = generate_investigation_verdict(
            self.matched,
            ["Not supported", "Not supported"],
            self.scenarios,
            20
        )

        self.assertEqual(result["not_supported_scenarios"], 2)
        self.assertEqual(result["supporting_scenarios"], 0)

    def test_candidate_only_scenario_is_counted(self):
        result = generate_investigation_verdict(
            [self.matched[0]],
            ["Candidate only"],
            self.scenarios,
            10
        )

        self.assertEqual(result["candidate_only_scenarios"], 1)
        self.assertEqual(result["verdict"], "Insufficient Evidence")

    def test_missing_validation_result_is_insufficient(self):
        result = generate_investigation_verdict(
            self.matched,
            ["Supporting evidence found"],
            self.scenarios,
            40
        )

        self.assertEqual(result["supporting_scenarios"], 1)
        self.assertEqual(result["insufficient_scenarios"], 1)

    def test_unknown_scenario_is_ignored(self):
        result = generate_investigation_verdict(
            [{"scenario_id": "UNKNOWN"}],
            ["Supporting evidence found"],
            self.scenarios,
            30
        )

        self.assertEqual(result["supporting_scenarios"], 0)
        self.assertEqual(result["verdict"], "Insufficient Evidence")

    def test_supporting_categories_are_distinct(self):
        result = generate_investigation_verdict(
            self.matched,
            ["Supporting evidence found", "Supporting evidence found"],
            self.scenarios,
            45
        )

        self.assertEqual(result["distinct_category_count"], 2)
        self.assertEqual(
            result["supporting_categories"],
            ["Authentication", "Endpoint"]
        )

    def test_verdict_does_not_change_with_risk_score(self):
        low_score = generate_investigation_verdict(
            self.matched,
            ["Supporting evidence found", "Insufficient Evidence"],
            self.scenarios,
            10
        )

        high_score = generate_investigation_verdict(
            self.matched,
            ["Supporting evidence found", "Insufficient Evidence"],
            self.scenarios,
            100
        )

        self.assertEqual(low_score["verdict"], "Suspicious")
        self.assertEqual(high_score["verdict"], "Suspicious")


if __name__ == "__main__":
    unittest.main()
