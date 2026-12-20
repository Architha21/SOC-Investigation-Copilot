
import unittest

from src.ioc_extractor import extract_iocs


class TestIOCExtractor(unittest.TestCase):

    def test_extract_ipv4_address(self):
        events = [
            {"event_type": "NETWORK_CONNECTION", "dest_ip": "8.8.8.8"}
        ]

        result = extract_iocs(events)

        self.assertEqual(result["ip_addresses"], ["8.8.8.8"])

    def test_invalid_ipv4_is_ignored(self):
        events = [
            {"event_type": "NETWORK_CONNECTION", "dest_ip": "999.1.1.1"}
        ]

        result = extract_iocs(events)

        self.assertEqual(result["ip_addresses"], [])

    def test_extract_domain(self):
        events = [
            {"event_type": "DNS_QUERY", "domain": "Example.COM"}
        ]

        result = extract_iocs(events)

        self.assertIn("example.com", result["domains"])

    def test_extract_url(self):
        events = [
            {"event_type": "WEB_ACCESS", "url": "https://example.com/login"}
        ]

        result = extract_iocs(events)

        self.assertIn(
            "https://example.com/login",
            result["urls"]
        )

    def test_extract_domain_from_url(self):
        events = [
            {"url": "https://example.com/login"}
        ]

        result = extract_iocs(events)

        self.assertIn("example.com", result["domains"])

    def test_extract_md5_sha1_and_sha256(self):
        md5 = "a" * 32
        sha1 = "b" * 40
        sha256 = "c" * 64

        events = [
            {
                "md5": md5,
                "sha1": sha1,
                "sha256": sha256
            }
        ]

        result = extract_iocs(events)

        self.assertEqual(
            result["file_hashes"],
            [md5, sha1, sha256]
        )

    def test_duplicate_indicators_are_removed(self):
        events = [
            {"dest_ip": "8.8.8.8"},
            {"src_ip": "8.8.8.8"},
            {"another_ip": "8.8.8.8"}
        ]

        result = extract_iocs(events)

        self.assertEqual(
            result["ip_addresses"],
            ["8.8.8.8"]
        )

    def test_nested_event_values_are_processed(self):
        events = [
            {
                "event_type": "NETWORK_CONNECTION",
                "details": {
                    "destination": {
                        "ip": "1.1.1.1"
                    }
                }
            }
        ]

        result = extract_iocs(events)

        self.assertIn("1.1.1.1", result["ip_addresses"])

    def test_executable_filename_is_not_domain(self):
        events = [
            {"process_name": "powershell.exe"},
            {"file_name": "payload.exe"}
        ]

        result = extract_iocs(events)

        self.assertEqual(result["domains"], [])

    def test_empty_events(self):
        result = extract_iocs([])

        self.assertEqual(
            result,
            {
                "ip_addresses": [],
                "domains": [],
                "urls": [],
                "file_hashes": []
            }
        )

    def test_non_dictionary_events_are_ignored(self):
        events = [
            None,
            "invalid event",
            {"dest_ip": "8.8.8.8"}
        ]

        result = extract_iocs(events)

        self.assertEqual(result["ip_addresses"], ["8.8.8.8"])


if __name__ == "__main__":
    unittest.main()
