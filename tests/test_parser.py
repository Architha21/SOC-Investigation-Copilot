
import unittest

from src.parser import parse_log_line


class TestLogParser(unittest.TestCase):

    def test_basic_authentication_event(self):
        line = (
            "2026-11-04 09:00:12 | AUTH_FAILED | "
            "user=alex | src_ip=192.168.1.25 | host=WIN-001"
        )

        event = parse_log_line(line)

        self.assertEqual(event["event_type"], "AUTH_FAILED")
        self.assertEqual(event["user"], "alex")
        self.assertEqual(event["src_ip"], "192.168.1.25")
        self.assertEqual(event["host"], "WIN-001")

    def test_preserves_new_fields(self):
        line = (
            "2026-11-04 09:05:15 | PROCESS_CREATE | "
            "user=alex | host=WIN-001 | "
            "process_name=powershell.exe | "
            "parent_process=winword.exe | dest_port=443"
        )

        event = parse_log_line(line)

        self.assertEqual(event["process_name"], "powershell.exe")
        self.assertEqual(event["parent_process"], "winword.exe")
        self.assertEqual(event["dest_port"], "443")

    def test_preserves_values_containing_equals(self):
        line = (
            "2026-11-04 09:05:15 | SCRIPT_EXEC | "
            "command=encoded=value"
        )

        event = parse_log_line(line)

        self.assertEqual(event["command"], "encoded=value")

    def test_preserves_empty_field_value(self):
        line = (
            "2026-11-04 09:05:15 | PROCESS_CREATE | "
            "process_name="
        )

        event = parse_log_line(line)

        self.assertEqual(event["process_name"], "")

    def test_ignores_malformed_fields(self):
        line = (
            "2026-11-04 09:05:15 | NETWORK_CONNECTION | "
            "host=WIN-001 | invalid_field"
        )

        event = parse_log_line(line)

        self.assertEqual(event["host"], "WIN-001")
        self.assertNotIn("invalid_field", event)

    def test_empty_line_returns_none(self):
        self.assertIsNone(parse_log_line(""))

    def test_whitespace_line_returns_none(self):
        self.assertIsNone(parse_log_line("   "))

    def test_invalid_log_line_returns_none(self):
        self.assertIsNone(parse_log_line("invalid log entry"))

    def test_field_with_additional_equals_signs(self):
        line = (
            "2026-11-04 09:05:15 | PROCESS_CREATE | "
            "command=powershell -Command a=b=c"
        )

        event = parse_log_line(line)

        self.assertEqual(
            event["command"],
            "powershell -Command a=b=c"
        )


if __name__ == "__main__":
    unittest.main()
