
import unittest

from src.risk_scoring import calculate_risk_score


class TestRiskScoring(unittest.TestCase):

    def test_empty_events_return_zero(self):
        score, findings = calculate_risk_score([])

        self.assertEqual(score, 0)
        self.assertEqual(findings, [])

    def test_multiple_failed_logins_add_15_points(self):
        events = [
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 15)
        self.assertTrue(any("[+15]" in item for item in findings))

    def test_failed_logins_followed_by_success_add_30_points(self):
        events = [
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_SUCCESS"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 30)
        self.assertEqual(len(findings), 2)

    def test_success_before_failures_does_not_get_sequence_points(self):
        events = [
            {"event_type": "AUTH_SUCCESS"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 15)
        self.assertEqual(len(findings), 1)

    def test_powershell_adds_five_points(self):
        events = [
            {"event_type": "POWERSHELL_EXEC"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 5)
        self.assertEqual(len(findings), 1)

    def test_network_connection_alone_adds_zero_points(self):
        events = [
            {"event_type": "NETWORK_CONNECTION"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 0)
        self.assertEqual(len(findings), 1)
        self.assertIn("[+0]", findings[0])

    def test_edr_block_adds_ten_points(self):
        events = [
            {"event_type": "EDR_BLOCK"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 10)
        self.assertEqual(len(findings), 1)

    def test_sample_events_score_45(self):
        events = [
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_SUCCESS"},
            {"event_type": "POWERSHELL_EXEC"},
            {"event_type": "NETWORK_CONNECTION"},
            {"event_type": "EDR_BLOCK"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 45)
        self.assertEqual(len(findings), 5)

    def test_missing_event_type_does_not_crash(self):
        events = [
            {"user": "alex"},
            {"event_type": "AUTH_FAILED"}
        ]

        score, findings = calculate_risk_score(events)

        self.assertEqual(score, 0)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
