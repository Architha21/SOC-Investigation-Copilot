
import unittest

from src.correlation import correlate_events


class TestEventCorrelation(unittest.TestCase):

    def setUp(self):
        self.events = [
            {
                "timestamp": "2026-11-04 09:00:12",
                "event_type": "AUTH_FAILED",
                "user": "alex",
                "host": "WIN-001"
            },
            {
                "timestamp": "2026-11-04 09:03:20",
                "event_type": "AUTH_SUCCESS",
                "user": "alex",
                "host": "WIN-001"
            },
            {
                "timestamp": "2026-11-04 09:05:15",
                "event_type": "POWERSHELL_EXEC",
                "user": "alex",
                "host": "WIN-001"
            }
        ]

    def test_related_events_form_one_incident(self):
        incidents = correlate_events(self.events)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(len(next(iter(incidents.values()))), 3)

    def test_events_outside_time_window_are_separated(self):
        events = [
            self.events[0],
            {
                "timestamp": "2026-11-04 10:00:00",
                "event_type": "NETWORK_CONNECTION",
                "user": "alex",
                "host": "WIN-001"
            }
        ]

        incidents = correlate_events(events, window_minutes=30)

        self.assertEqual(len(incidents), 2)

    def test_different_hosts_are_separated(self):
        events = [
            self.events[0],
            {
                "timestamp": "2026-11-04 09:01:00",
                "event_type": "AUTH_SUCCESS",
                "user": "alex",
                "host": "WIN-002"
            }
        ]

        incidents = correlate_events(events)

        self.assertEqual(len(incidents), 2)

    def test_different_users_are_separated(self):
        events = [
            self.events[0],
            {
                "timestamp": "2026-11-04 09:01:00",
                "event_type": "AUTH_SUCCESS",
                "user": "sam",
                "host": "WIN-001"
            }
        ]

        incidents = correlate_events(events)

        self.assertEqual(len(incidents), 2)

    def test_events_are_sorted_chronologically(self):
        events = [
            self.events[2],
            self.events[0],
            self.events[1]
        ]

        incidents = correlate_events(events)
        grouped_events = next(iter(incidents.values()))

        timestamps = [
            event["timestamp"]
            for event in grouped_events
        ]

        self.assertEqual(timestamps, sorted(timestamps))

    def test_missing_identity_does_not_combine_events(self):
        events = [
            {
                "timestamp": "2026-11-04 09:00:00",
                "event_type": "UNKNOWN_EVENT"
            },
            {
                "timestamp": "2026-11-04 09:01:00",
                "event_type": "UNKNOWN_EVENT"
            }
        ]

        incidents = correlate_events(events)

        self.assertEqual(len(incidents), 2)

    def test_invalid_timestamp_is_isolated(self):
        events = [
            self.events[0],
            {
                "timestamp": "invalid timestamp",
                "event_type": "UNKNOWN_EVENT",
                "user": "alex",
                "host": "WIN-001"
            },
            self.events[1]
        ]

        incidents = correlate_events(events)

        self.assertEqual(len(incidents), 2)

    def test_empty_events(self):
        incidents = correlate_events([])

        self.assertEqual(incidents, {})

    def test_invalid_window_is_rejected(self):
        with self.assertRaises(ValueError):
            correlate_events(self.events, window_minutes=0)


if __name__ == "__main__":
    unittest.main()
