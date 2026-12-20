
import unittest

from src.investigation_scenarios import INVESTIGATION_SCENARIOS
from src.scenario_rules import SCENARIO_RULES
from src.scenario_engine import (
    match_scenarios,
    validate_scenario_evidence,
    SUPPORTING,
    INSUFFICIENT,
    NOT_SUPPORTED,
    CANDIDATE_ONLY
)


class TestScenarioEngine(unittest.TestCase):

    def setUp(self):
        self.scenarios = {
            scenario["scenario_id"]: scenario
            for scenario in INVESTIGATION_SCENARIOS
        }

    def scenario(self, scenario_id):
        return self.scenarios[scenario_id]

    def validate(self, scenario_id, events, context=None):
        return validate_scenario_evidence(
            self.scenario(scenario_id),
            events,
            context
        )

    # -------------------------------------------------
    # 1. PROJECT STRUCTURE TESTS
    # -------------------------------------------------

    def test_exactly_40_scenarios_exist(self):
        self.assertEqual(len(INVESTIGATION_SCENARIOS), 40)

    def test_all_40_scenarios_have_rules(self):
        scenario_ids = set(self.scenarios.keys())
        rule_ids = set(SCENARIO_RULES.keys())

        self.assertEqual(scenario_ids, rule_ids)

    def test_all_rules_have_required_structure(self):
        for scenario_id, rule in SCENARIO_RULES.items():
            with self.subTest(scenario_id=scenario_id):
                self.assertIn("rule_type", rule)
                self.assertIn("required_events", rule)
                self.assertIn("required_fields", rule)
                self.assertIn("parameters", rule)

    def test_unknown_scenario_returns_candidate_only(self):
        result = validate_scenario_evidence(
            {"scenario_id": "UNKNOWN-99"},
            [{"event_type": "AUTH_FAILED"}]
        )
        self.assertEqual(result, CANDIDATE_ONLY)

    def test_empty_events_return_not_supported(self):
        result = self.validate("AUTH-01", [])
        self.assertEqual(result, NOT_SUPPORTED)

    def test_all_scenarios_validate_without_crashing(self):
        for scenario_id in self.scenarios:
            with self.subTest(scenario_id=scenario_id):
                result = self.validate(
                    scenario_id,
                    [{"event_type": "UNRELATED_EVENT"}]
                )
                self.assertIn(
                    result,
                    {SUPPORTING, INSUFFICIENT, NOT_SUPPORTED, CANDIDATE_ONLY}
                )

    # -------------------------------------------------
    # 2. SCENARIO MATCHING TESTS
    # -------------------------------------------------

    def test_match_scenarios_identifies_auth_candidates(self):
        events = [
            {"event_type": "AUTH_FAILED"},
            {"event_type": "AUTH_SUCCESS"}
        ]

        matched = match_scenarios(
            events, INVESTIGATION_SCENARIOS
        )

        ids = {item["scenario_id"] for item in matched}

        self.assertIn("AUTH-01", ids)
        self.assertIn("AUTH-02", ids)

    def test_unrelated_events_do_not_match_scenarios(self):
        events = [{"event_type": "UNKNOWN_EVENT"}]

        matched = match_scenarios(
            events, INVESTIGATION_SCENARIOS
        )

        self.assertEqual(matched, [])

    # -------------------------------------------------
    # 3. AUTHENTICATION TESTS
    # -------------------------------------------------

    def test_auth_01_supporting_evidence(self):
        events = [
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:01:00"},
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:02:00"},
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:03:00"}
        ]

        self.assertEqual(self.validate("AUTH-01", events), SUPPORTING)

    def test_auth_01_different_users_do_not_combine(self):
        events = [
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "AUTH_FAILED", "user": "bob",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:01:00"},
            {"event_type": "AUTH_FAILED", "user": "sam",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:02:00"},
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:03:00"}
        ]

        self.assertEqual(self.validate("AUTH-01", events), NOT_SUPPORTED)

    def test_auth_02_failed_login_threshold(self):
        events = [
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:01:00"},
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:02:00"}
        ]

        self.assertEqual(self.validate("AUTH-02", events), SUPPORTING)

    def test_auth_02_different_users_do_not_combine(self):
        events = [
            {"event_type": "AUTH_FAILED", "user": "alex",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "AUTH_FAILED", "user": "bob",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:01:00"},
            {"event_type": "AUTH_FAILED", "user": "sam",
             "src_ip": "10.0.0.1", "timestamp": "2026-12-01 09:02:00"}
        ]

        self.assertEqual(self.validate("AUTH-02", events), NOT_SUPPORTED)

    def test_auth_03_unusual_location(self):
        events = [
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "location": "London"}
        ]

        context = {
            "reference_data": {
                "historical_login_locations": {
                    "alex": ["Bengaluru", "Hyderabad"]
                }
            }
        }

        self.assertEqual(
            self.validate("AUTH-03", events, context),
            SUPPORTING
        )

    def test_auth_03_missing_baseline(self):
        events = [
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "location": "London"}
        ]

        self.assertEqual(
            self.validate("AUTH-03", events),
            INSUFFICIENT
        )

    def test_auth_04_mfa_request_threshold(self):
        events = [
            {"event_type": "MFA_REQUEST", "user": "alex",
             "timestamp": "2026-12-01 09:00:00", "action": "denied"},
            {"event_type": "MFA_REQUEST", "user": "alex",
             "timestamp": "2026-12-01 09:01:00", "action": "denied"},
            {"event_type": "MFA_REQUEST", "user": "alex",
             "timestamp": "2026-12-01 09:02:00", "action": "denied"}
        ]

        self.assertEqual(self.validate("AUTH-04", events), SUPPORTING)

    def test_auth_05_reset_before_success(self):
        events = [
            {"event_type": "PASSWORD_RESET", "user": "alex",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(self.validate("AUTH-05", events), SUPPORTING)

    def test_auth_05_wrong_sequence(self):
        events = [
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "PASSWORD_RESET", "user": "alex",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(self.validate("AUTH-05", events), NOT_SUPPORTED)

    def test_auth_06_multiple_devices_for_same_user(self):
        events = [
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "device_id": "DEVICE-01", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "AUTH_SUCCESS", "user": "alex",
             "device_id": "DEVICE-02", "timestamp": "2026-12-01 09:01:00"}
        ]

        self.assertEqual(self.validate("AUTH-06", events), SUPPORTING)

    # -------------------------------------------------
    # 4. ENDPOINT TESTS
    # -------------------------------------------------


    def test_end_01_normal_powershell_not_supported(self):
        events = [{
            "event_type": "POWERSHELL_EXEC",
            "user": "alex",
            "host": "WIN-001",
            "command": "powershell.exe"
        }]
        self.assertEqual(self.validate("END-01", events), NOT_SUPPORTED)

    def test_end_01_suspicious_powershell_command(self):
        events = [{
            "event_type": "POWERSHELL_EXEC",
            "user": "alex",
            "host": "WIN-001",
            "command": "powershell.exe -enc <base64_payload>"
        }]
        self.assertEqual(self.validate("END-01", events), SUPPORTING)

    def test_end_02_office_parent_process(self):
        events = [
            {"event_type": "PROCESS_CREATE", "host": "WIN-001",
             "parent_process": "winword.exe",
             "process_name": "powershell.exe"},
            {"event_type": "POWERSHELL_EXEC", "host": "WIN-001",
             "parent_process": "winword.exe",
             "process_name": "powershell.exe"}
        ]

        self.assertEqual(self.validate("END-02", events), SUPPORTING)

    def test_end_02_missing_powershell_event(self):
        events = [
            {
                "event_type": "PROCESS_CREATE",
                "host": "WIN-001",
                "parent_process": "winword.exe",
                "process_name": "powershell.exe"
            }
        ]

        self.assertEqual(
            self.validate("END-02", events),
            INSUFFICIENT
        )

    def test_end_03_script_execution(self):
        events = [
            {"event_type": "SCRIPT_EXEC", "host": "WIN-001",
             "process_name": "wscript.exe",
             "command": "script.vbs"}
        ]

        self.assertEqual(self.validate("END-03", events), SUPPORTING)

    def test_end_04_missing_reference(self):
        events = [
            {"event_type": "PROCESS_CREATE", "host": "WIN-001",
             "parent_process": "unknown.exe",
             "process_name": "child.exe"}
        ]

        self.assertEqual(
            self.validate("END-04", events),
            INSUFFICIENT
        )

    def test_end_05_scheduled_task(self):
        events = [
            {"event_type": "SCHEDULED_TASK_CREATE", "user": "alex",
             "host": "WIN-001", "command": "task.exe"}
        ]

        self.assertEqual(self.validate("END-05", events), SUPPORTING)

    def test_end_06_temp_path(self):
        events = [
            {"event_type": "PROCESS_CREATE", "host": "WIN-001",
             "process_name": r"C:\Users\alex\AppData\Temp\run.exe"}
        ]

        self.assertEqual(self.validate("END-06", events), SUPPORTING)

    # -------------------------------------------------
    # 5. NETWORK TESTS
    # -------------------------------------------------

    def test_net_01_threat_intelligence_match(self):
        events = [
            {"event_type": "NETWORK_CONNECTION",
             "dest_ip": "203.0.113.10"}
        ]

        context = {
            "reference_data": {
                "suspicious_ips": ["203.0.113.10"]
            }
        }

        self.assertEqual(
            self.validate("NET-01", events, context),
            SUPPORTING
        )

    def test_net_01_missing_threat_intelligence(self):
        events = [
            {"event_type": "NETWORK_CONNECTION",
             "dest_ip": "203.0.113.10"}
        ]

        self.assertEqual(
            self.validate("NET-01", events),
            INSUFFICIENT
        )

    def test_net_02_transfer_above_baseline(self):
        events = [
            {"event_type": "NETWORK_CONNECTION",
             "host": "WIN-001", "bytes_sent": 9000}
        ]

        context = {
            "reference_data": {
                "host_network_baseline": {
                    "WIN-001": {"max_bytes_sent": 5000}
                }
            }
        }

        self.assertEqual(
            self.validate("NET-02", events, context),
            SUPPORTING
        )

    def test_net_03_suspicious_dns_frequency(self):
        events = [
            {"event_type": "DNS_QUERY", "host": "WIN-001",
             "domain": "bad.example", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "DNS_QUERY", "host": "WIN-001",
             "domain": "bad.example", "timestamp": "2026-12-01 09:01:00"},
            {"event_type": "DNS_QUERY", "host": "WIN-001",
             "domain": "bad.example", "timestamp": "2026-12-01 09:02:00"}
        ]

        context = {
            "reference_data": {
                "suspicious_domains": ["bad.example"]
            }
        }

        self.assertEqual(
            self.validate("NET-03", events, context),
            SUPPORTING
        )

    def test_net_04_unusual_port(self):
        events = [
            {"event_type": "NETWORK_CONNECTION",
             "dest_port": 4444, "process_name": "unknown.exe"}
        ]

        context = {
            "reference_data": {
                "unusual_ports": [4444, 5555]
            }
        }

        self.assertEqual(
            self.validate("NET-04", events, context),
            SUPPORTING
        )

    def test_net_05_dns_connection_correlation(self):
        events = [
            {"event_type": "DNS_QUERY", "host": "WIN-001",
             "domain": "bad.example",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "NETWORK_CONNECTION", "host": "WIN-001",
             "dest_ip": "203.0.113.10",
             "timestamp": "2026-12-01 09:01:00"}
        ]

        context = {
            "reference_data": {
                "domain_ip_mapping": {
                    "bad.example": ["203.0.113.10"]
                }
            }
        }

        self.assertEqual(
            self.validate("NET-05", events, context),
            SUPPORTING
        )

    # -------------------------------------------------
    # 6. MALWARE AND EDR TESTS
    # -------------------------------------------------

    def test_mal_01_blocked_action(self):
        events = [
            {"event_type": "EDR_BLOCK", "host": "WIN-001",
             "file": "payload.exe", "action": "blocked"}
        ]

        self.assertEqual(self.validate("MAL-01", events), SUPPORTING)

    def test_mal_02_malicious_hash_match(self):
        events = [
            {"event_type": "PROCESS_CREATE", "host": "WIN-001",
             "process_name": "payload.exe",
             "file_hash": "abc123"}
        ]

        context = {
            "reference_data": {
                "malicious_file_hashes": ["abc123"]
            }
        }

        self.assertEqual(
            self.validate("MAL-02", events, context),
            SUPPORTING
        )

    def test_mal_03_file_download(self):
        events = [
            {"event_type": "FILE_DOWNLOAD", "host": "WIN-001",
             "file": "payload.exe", "domain": "example.com",
             "process_name": "browser.exe"}
        ]

        self.assertEqual(self.validate("MAL-03", events), SUPPORTING)

    def test_mal_04_file_hash_match(self):
        events = [
            {"event_type": "FILE_DETECTED",
             "file_hash": "abc123"}
        ]

        context = {
            "reference_data": {
                "malicious_file_hashes": ["abc123"]
            }
        }

        self.assertEqual(
            self.validate("MAL-04", events, context),
            SUPPORTING
        )

    def test_mal_05_file_modification_threshold(self):
        events = [
            {"event_type": "FILE_MODIFICATION",
             "host": "WIN-001", "user": "alex",
             "file": "important.doc",
             "timestamp": f"2026-12-01 09:00:{second:02d}"}
            for second in range(10)
        ]

        self.assertEqual(self.validate("MAL-05", events), SUPPORTING)

    # -------------------------------------------------
    # 7. PHISHING TESTS
    # -------------------------------------------------

    def test_phish_01_email_and_url_click(self):
        events = [
            {"event_type": "EMAIL_RECEIVED", "user": "alex",
             "email_id": "EMAIL-01", "url": "bad.example",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "URL_CLICKED", "user": "alex",
             "email_id": "EMAIL-01", "url": "bad.example",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(
            self.validate("PHISH-01", events), SUPPORTING
        )

    def test_phish_02_attachment_opened(self):
        events = [
            {"event_type": "EMAIL_ATTACHMENT", "user": "alex",
             "email_id": "EMAIL-01", "file": "invoice.doc",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "FILE_OPENED", "user": "alex",
             "email_id": "EMAIL-01", "file": "invoice.doc",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(
            self.validate("PHISH-02", events), SUPPORTING
        )

    def test_phish_03_credentials_submitted(self):
        events = [
            {"event_type": "URL_CLICKED", "user": "alex",
             "url": "bad.example", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "CREDENTIAL_SUBMITTED", "user": "alex",
             "url": "bad.example", "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(
            self.validate("PHISH-03", events), SUPPORTING
        )

    def test_phish_04_email_spoofing(self):
        events = [
            {"event_type": "EMAIL_RECEIVED", "sender": "fake@example.com",
             "spf_result": "fail", "dkim_result": "fail",
             "dmarc_result": "fail"},
            {"event_type": "SENDER_SPOOF_DETECTED",
             "sender": "fake@example.com"}
        ]

        self.assertEqual(
            self.validate("PHISH-04", events), SUPPORTING
        )

    def test_phish_05_external_forwarding(self):
        events = [
            {"event_type": "MAILBOX_RULE_CREATED", "user": "alex",
             "forwarding_destination": "external@example.com",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "EMAIL_FORWARDING_ENABLED", "user": "alex",
             "forwarding_destination": "external@example.com",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(
            self.validate("PHISH-05", events), SUPPORTING
        )

    # -------------------------------------------------
    # 8. PRIVILEGE AND LATERAL MOVEMENT TESTS
    # -------------------------------------------------

    def test_priv_01_unapproved_privilege_change(self):
        events = [
            {"event_type": "PRIVILEGE_ASSIGNED", "user": "admin",
             "target_user": "alex", "timestamp": "2026-12-01 09:00:00",
             "action": "admin"}
        ]

        context = {
            "reference_data": {
                "approved_privilege_changes": []
            }
        }

        self.assertEqual(
            self.validate("PRIV-01", events, context),
            SUPPORTING
        )

    def test_priv_02_unusual_admin_login(self):
        events = [
            {"event_type": "ADMIN_LOGIN", "user": "admin",
             "src_ip": "10.0.0.99", "device_id": "NEW-DEVICE"}
        ]

        context = {
            "reference_data": {
                "admin_login_baseline": {
                    "admin": {
                        "src_ip": ["10.0.0.1"],
                        "device_id": ["ADMIN-PC"]
                    }
                }
            }
        }

        self.assertEqual(
            self.validate("PRIV-02", events, context),
            SUPPORTING
        )

    def test_priv_03_correlated_configuration_changes(self):
        events = [
            {"event_type": "PERMISSION_CHANGE", "user": "admin",
             "host": "WIN-001", "action": "change",
             "old_value": "user", "new_value": "admin",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "SERVICE_CONFIG_CHANGE", "user": "admin",
             "host": "WIN-001", "action": "modify",
             "old_value": "disabled", "new_value": "enabled",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(
            self.validate("PRIV-03", events), SUPPORTING
        )

    def test_priv_04_multiple_remote_destinations(self):
        events = [
            {"event_type": "REMOTE_LOGIN", "user": "alex",
             "src_ip": "10.0.0.1", "dest_host": "SERVER-01",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "REMOTE_LOGIN", "user": "alex",
             "src_ip": "10.0.0.1", "dest_host": "SERVER-02",
             "timestamp": "2026-12-01 09:01:00"}
        ]

        self.assertEqual(
            self.validate("PRIV-04", events), SUPPORTING
        )

    def test_priv_05_suspicious_auth_and_remote_login(self):
        events = [
            {"event_type": "SUSPICIOUS_AUTH_PATTERN", "user": "alex",
             "host": "WIN-001", "auth_type": "NTLM",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "REMOTE_LOGIN", "user": "alex",
             "host": "WIN-001", "auth_type": "NTLM",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        self.assertEqual(
            self.validate("PRIV-05", events), SUPPORTING
        )

    # -------------------------------------------------
    # 9. CLOUD SECURITY TESTS
    # -------------------------------------------------

    def test_cloud_01_unusual_cloud_login(self):
        events = [
            {"event_type": "CLOUD_LOGIN", "user": "alex",
             "src_ip": "10.0.0.99", "location": "London",
             "device_id": "NEW-DEVICE"}
        ]

        context = {
            "reference_data": {
                "cloud_login_baseline": {
                    "alex": {
                        "src_ip": ["10.0.0.1"],
                        "location": ["Bengaluru"],
                        "device_id": ["LAPTOP-01"]
                    }
                }
            }
        }

        self.assertEqual(
            self.validate("CLOUD-01", events, context),
            SUPPORTING
        )

    def test_cloud_02_unapproved_configuration_change(self):
        events = [
            {"event_type": "CLOUD_CONFIG_CHANGE", "user": "alex",
             "resource": "storage-account", "action": "public_access",
             "old_value": "private", "new_value": "public"}
        ]

        context = {
            "reference_data": {
                "approved_cloud_changes": []
            }
        }

        self.assertEqual(
            self.validate("CLOUD-02", events, context),
            SUPPORTING
        )

    def test_cloud_03_unusual_access_key(self):
        events = [
            {"event_type": "CLOUD_API_AUTH", "user": "alex",
             "access_key_id": "NEW-KEY", "src_ip": "10.0.0.99"}
        ]

        context = {
            "reference_data": {
                "cloud_access_key_baseline": {
                    "alex": {
                        "access_key_id": ["KNOWN-KEY"],
                        "src_ip": ["10.0.0.1"]
                    }
                }
            }
        }

        self.assertEqual(
            self.validate("CLOUD-03", events, context),
            SUPPORTING
        )

    def test_cloud_04_activity_above_baseline(self):
        events = [
            {"event_type": "CLOUD_RESOURCE_ACTIVITY", "user": "alex",
             "resource": "storage", "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "CLOUD_RESOURCE_ACTIVITY", "user": "alex",
             "resource": "storage", "timestamp": "2026-12-01 09:01:00"},
            {"event_type": "CLOUD_RESOURCE_ACTIVITY", "user": "alex",
             "resource": "storage", "timestamp": "2026-12-01 09:02:00"}
        ]

        context = {
            "reference_data": {
                "cloud_activity_baseline": {
                    "alex": {
                        "storage": {"max_events": 2}
                    }
                }
            }
        }

        self.assertEqual(
            self.validate("CLOUD-04", events, context),
            SUPPORTING
        )

    # -------------------------------------------------
    # 10. DATA EXFILTRATION TESTS
    # -------------------------------------------------

    def test_exfil_01_large_transfer(self):
        events = [
            {"event_type": "LARGE_DATA_TRANSFER", "user": "alex",
             "host": "WIN-001", "bytes_sent": 900000,
             "dest_ip": "203.0.113.10"}
        ]

        context = {
            "reference_data": {
                "data_transfer_baseline": {
                    "alex": {"max_bytes_sent": 100000}
                }
            }
        }

        self.assertEqual(
            self.validate("EXFIL-01", events, context),
            SUPPORTING
        )

    def test_exfil_02_unapproved_external_upload(self):
        events = [
            {"event_type": "EXTERNAL_UPLOAD", "user": "alex",
             "domain": "unknown.example", "file": "data.zip",
             "bytes_sent": 50000}
        ]

        context = {
            "reference_data": {
                "approved_storage_services": [
                    "company-storage.example"
                ]
            }
        }

        self.assertEqual(
            self.validate("EXFIL-02", events, context),
            SUPPORTING
        )

    def test_exfil_03_sensitive_file_access_threshold(self):
        events = [
            {"event_type": "SENSITIVE_FILE_ACCESS", "user": "alex",
             "file": "payroll.xlsx",
             "timestamp": f"2026-12-01 09:00:{second:02d}"}
            for second in range(5)
        ]

        context = {
            "reference_data": {
                "sensitive_file_inventory": ["payroll.xlsx"]
            }
        }

        self.assertEqual(
            self.validate("EXFIL-03", events, context),
            SUPPORTING
        )

    def test_exfil_04_unauthorized_usb_copy(self):
        events = [
            {"event_type": "USB_DEVICE_CONNECTED", "user": "alex",
             "device_id": "USB-01",
             "timestamp": "2026-12-01 09:00:00"},
            {"event_type": "FILE_COPIED_TO_REMOVABLE_MEDIA",
             "user": "alex", "device_id": "USB-01",
             "file": "confidential.docx",
             "timestamp": "2026-12-01 09:05:00"}
        ]

        context = {
            "reference_data": {
                "authorized_usb_devices": ["USB-02"]
            }
        }

        self.assertEqual(
            self.validate("EXFIL-04", events, context),
            SUPPORTING
        )

    def test_exfil_04_copy_before_usb_connection(self):
        events = [
            {
                "event_type": "FILE_COPIED_TO_REMOVABLE_MEDIA",
                "user": "alex",
                "device_id": "USB-01",
                "file": "confidential.docx",
                "timestamp": "2026-12-01 09:00:00"
            },
            {
                "event_type": "USB_DEVICE_CONNECTED",
                "user": "alex",
                "device_id": "USB-01",
                "timestamp": "2026-12-01 09:05:00"
            }
        ]

        context = {
            "reference_data": {
                "authorized_usb_devices": ["USB-02"]
            }
        }

        self.assertEqual(
            self.validate("EXFIL-04", events, context),
            NOT_SUPPORTED
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
