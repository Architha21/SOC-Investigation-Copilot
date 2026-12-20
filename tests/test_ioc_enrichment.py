
import unittest

from src.ioc_enrichment import (
    classify_ip,
    classify_domain,
    classify_url,
    classify_hash,
    find_source_events,
    enrich_iocs,
)


class TestIOCEnrichment(unittest.TestCase):

    def test_private_ip(self):
        self.assertEqual(
            classify_ip("192.168.1.25"),
            "Private address"
        )

    def test_documentation_ip(self):
        self.assertEqual(
            classify_ip("203.0.113.50"),
            "Documentation address"
        )

    def test_loopback_ip(self):
        self.assertEqual(
            classify_ip("127.0.0.1"),
            "Loopback address"
        )

    def test_invalid_ip(self):
        self.assertEqual(
            classify_ip("999.999.999.999"),
            "Invalid IP address"
        )

    def test_global_ip(self):
        self.assertEqual(
            classify_ip("8.8.8.8"),
            "Global address"
        )

    def test_valid_domain(self):
        self.assertEqual(
            classify_domain("example.com"),
            "Syntactically valid domain"
        )

    def test_localhost_domain(self):
        self.assertEqual(
            classify_domain("localhost"),
            "Localhost domain"
        )

    def test_special_use_domain(self):
        self.assertEqual(
            classify_domain("sample.example"),
            "Special-use domain"
        )

    def test_invalid_domain(self):
        self.assertEqual(
            classify_domain("-invalid.com"),
            "Invalid domain"
        )

    def test_valid_url(self):
        self.assertEqual(
            classify_url("https://example.com/login"),
            "Structurally valid URL"
        )

    def test_unsupported_url_scheme(self):
        self.assertEqual(
            classify_url("ftp://example.com/file"),
            "Unsupported URL scheme"
        )

    def test_invalid_url(self):
        self.assertEqual(
            classify_url("https:///missing-host"),
            "Invalid URL"
        )

    def test_md5_hash(self):
        self.assertEqual(
            classify_hash("a" * 32),
            "MD5"
        )

    def test_sha1_hash(self):
        self.assertEqual(
            classify_hash("a" * 40),
            "SHA-1"
        )

    def test_sha256_hash(self):
        self.assertEqual(
            classify_hash("a" * 64),
            "SHA-256"
        )

    def test_invalid_hash(self):
        self.assertEqual(
            classify_hash("not-a-hash"),
            "Invalid hash"
        )

    def test_find_source_events(self):
        events = [
            {
                "event_type": "NETWORK_CONNECTION",
                "dest_ip": "203.0.113.50",
            },
            {
                "event_type": "AUTH_FAILED",
                "src_ip": "192.168.1.25",
            },
        ]

        result = find_source_events("203.0.113.50", events)

        self.assertEqual(result, ["NETWORK_CONNECTION"])

    def test_enrichment_output(self):
        iocs = {
            "ip_addresses": ["203.0.113.50"],
            "domains": [],
            "urls": [],
            "file_hashes": [],
        }

        events = [
            {
                "event_type": "NETWORK_CONNECTION",
                "dest_ip": "203.0.113.50",
            }
        ]

        result = enrich_iocs(iocs, events)

        record = result["ip_addresses"][0]

        self.assertEqual(
            record["classification"],
            "Documentation address"
        )

        self.assertEqual(
            record["reputation_status"],
            "Not checked"
        )

        self.assertEqual(
            record["source_event_types"],
            ["NETWORK_CONNECTION"]
        )

    def test_empty_iocs(self):
        result = enrich_iocs({})

        self.assertEqual(result["ip_addresses"], [])
        self.assertEqual(result["domains"], [])
        self.assertEqual(result["urls"], [])
        self.assertEqual(result["file_hashes"], [])

    def test_invalid_ioc_input(self):
        with self.assertRaises(TypeError):
            enrich_iocs(None)


if __name__ == "__main__":
    unittest.main()

