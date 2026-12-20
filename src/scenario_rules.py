
"""
Machine-readable validation rules for the 40 SOC investigation scenarios.

These rules define the evidence required to validate a scenario.
A matching rule does not independently prove malicious activity.
"""


def rule(rule_type, required_events, required_fields, **parameters):
    return {
        "rule_type": rule_type,
        "required_events": required_events,
        "required_fields": required_fields,
        "parameters": parameters
    }


SCENARIO_RULES = {

    # =========================================================
    # AUTHENTICATION — 6 SCENARIOS
    # =========================================================

    "AUTH-01": rule(
        "failed_then_success",
        ["AUTH_FAILED", "AUTH_SUCCESS"],
        ["user", "src_ip", "timestamp"],
        minimum_failures=3,
        same_user=True,
        same_source_ip=True
    ),

    "AUTH-02": rule(
        "failed_login_count",
        ["AUTH_FAILED"],
        ["user", "src_ip", "timestamp"],
        minimum_failures=3
    ),

    "AUTH-03": rule(
        "location_baseline_comparison",
        ["AUTH_SUCCESS"],
        ["user", "location"],
        reference_data=["historical_login_locations"]
    ),

    "AUTH-04": rule(
        "event_count",
        ["MFA_REQUEST"],
        ["user", "timestamp", "action"],
        minimum_count=3
    ),

    "AUTH-05": rule(
        "event_sequence",
        ["PASSWORD_RESET", "AUTH_SUCCESS"],
        ["user", "timestamp"],
        sequence=["PASSWORD_RESET", "AUTH_SUCCESS"]
    ),

    "AUTH-06": rule(
        "distinct_value_count",
        ["AUTH_SUCCESS"],
        ["user", "device_id", "timestamp"],
        distinct_field="device_id",
        minimum_distinct=2
    ),

    # =========================================================
    # ENDPOINT — 6 SCENARIOS
    # =========================================================

    "END-01": rule(
        "field_present",
        ["POWERSHELL_EXEC"],
        ["user", "host", "command"],
        fields_to_validate=["command"]
    ),

    "END-02": rule(
        "parent_child_process",
        ["PROCESS_CREATE", "POWERSHELL_EXEC"],
        ["host", "parent_process", "process_name"],
        allowed_parent_processes=[
            "winword.exe",
            "excel.exe",
            "powerpnt.exe"
        ]
    ),

    "END-03": rule(
        "field_present",
        ["SCRIPT_EXEC"],
        ["host", "process_name", "command"],
        fields_to_validate=["process_name", "command"]
    ),

    "END-04": rule(
        "parent_child_process",
        ["PROCESS_CREATE"],
        ["host", "parent_process", "process_name"],
        reference_data=["unusual_parent_child_relationships"]
    ),

    "END-05": rule(
        "field_present",
        ["SCHEDULED_TASK_CREATE"],
        ["user", "host", "command"],
        fields_to_validate=["command"]
    ),

    "END-06": rule(
        "path_condition",
        ["PROCESS_CREATE"],
        ["host", "process_name"],
        path_field="process_name",
        path_contains=["\\temp\\", "\\tmp\\"]
    ),

    # =========================================================
    # NETWORK — 5 SCENARIOS
    # =========================================================

    "NET-01": rule(
        "threat_intelligence_match",
        ["NETWORK_CONNECTION"],
        ["dest_ip"],
        lookup_field="dest_ip",
        reference_data=["suspicious_ips"]
    ),

    "NET-02": rule(
        "baseline_threshold",
        ["NETWORK_CONNECTION"],
        ["host", "bytes_sent"],
        measured_field="bytes_sent",
        reference_data=["host_network_baseline"]
    ),

    "NET-03": rule(
        "dns_reputation_and_frequency",
        ["DNS_QUERY"],
        ["host", "domain", "timestamp"],
        reference_data=["suspicious_domains"],
        minimum_queries=3
    ),

    "NET-04": rule(
        "field_condition",
        ["NETWORK_CONNECTION"],
        ["dest_port", "process_name"],
        field="dest_port",
        reference_data=["unusual_ports"]
    ),

    "NET-05": rule(
        "dns_connection_correlation",
        ["DNS_QUERY", "NETWORK_CONNECTION"],
        ["host", "domain", "dest_ip", "timestamp"],
        reference_data=["domain_ip_mapping"]
    ),

    # =========================================================
    # MALWARE AND EDR — 5 SCENARIOS
    # =========================================================

    "MAL-01": rule(
        "edr_action_validation",
        ["EDR_BLOCK"],
        ["host", "file", "action"],
        accepted_actions=["blocked", "quarantined"]
    ),

    "MAL-02": rule(
        "malicious_process_intelligence",
        ["PROCESS_CREATE"],
        ["host", "process_name", "file_hash"],
        reference_data=["malicious_file_hashes"]
    ),

    "MAL-03": rule(
        "download_validation",
        ["FILE_DOWNLOAD"],
        ["host", "file", "domain", "process_name"]
    ),

    "MAL-04": rule(
        "threat_intelligence_match",
        ["FILE_DETECTED"],
        ["file_hash"],
        lookup_field="file_hash",
        reference_data=["malicious_file_hashes"]
    ),

    "MAL-05": rule(
        "file_modification_threshold",
        ["FILE_MODIFICATION"],
        ["host", "user", "file", "timestamp"],
        minimum_modifications=10,
        time_window_minutes=5
    ),

    # =========================================================
    # PHISHING — 5 SCENARIOS
    # =========================================================

    "PHISH-01": rule(
        "event_correlation",
        ["EMAIL_RECEIVED", "URL_CLICKED"],
        ["user", "email_id", "url", "timestamp"]
    ),

    "PHISH-02": rule(
        "event_correlation",
        ["EMAIL_ATTACHMENT", "FILE_OPENED"],
        ["user", "email_id", "file", "timestamp"]
    ),

    "PHISH-03": rule(
        "event_correlation",
        ["URL_CLICKED", "CREDENTIAL_SUBMITTED"],
        ["user", "url", "timestamp"]
    ),

    "PHISH-04": rule(
        "email_authentication_validation",
        ["EMAIL_RECEIVED", "SENDER_SPOOF_DETECTED"],
        ["sender", "spf_result", "dkim_result", "dmarc_result"]
    ),

    "PHISH-05": rule(
        "external_forwarding_validation",
        ["MAILBOX_RULE_CREATED", "EMAIL_FORWARDING_ENABLED"],
        ["user", "forwarding_destination", "timestamp"]
    ),

    # =========================================================
    # PRIVILEGE ESCALATION AND LATERAL MOVEMENT — 5 SCENARIOS
    # =========================================================

    "PRIV-01": rule(
        "privilege_change_validation",
        ["PRIVILEGE_ASSIGNED"],
        ["user", "target_user", "timestamp", "action"],
        reference_data=["approved_privilege_changes"]
    ),

    "PRIV-02": rule(
        "admin_login_baseline",
        ["ADMIN_LOGIN"],
        ["user", "src_ip", "device_id"],
        reference_data=["admin_login_baseline"]
    ),

    "PRIV-03": rule(
        "configuration_change",
        ["PERMISSION_CHANGE", "SERVICE_CONFIG_CHANGE"],
        ["user", "host", "action"],
        required_comparison=["old_value", "new_value"]
    ),

    "PRIV-04": rule(
        "distinct_destination_count",
        ["REMOTE_LOGIN"],
        ["user", "src_ip", "dest_host", "timestamp"],
        distinct_field="dest_host",
        minimum_distinct=2
    ),

    "PRIV-05": rule(
        "authentication_pattern",
        ["SUSPICIOUS_AUTH_PATTERN", "REMOTE_LOGIN"],
        ["user", "host", "auth_type", "timestamp"]
    ),

    # =========================================================
    # CLOUD SECURITY — 4 SCENARIOS
    # =========================================================

    "CLOUD-01": rule(
        "cloud_login_baseline",
        ["CLOUD_LOGIN"],
        ["user", "src_ip", "location", "device_id"],
        reference_data=["cloud_login_baseline"]
    ),

    "CLOUD-02": rule(
        "cloud_configuration_change",
        ["CLOUD_CONFIG_CHANGE"],
        ["user", "resource", "action"],
        required_comparison=["old_value", "new_value"],
        reference_data=["approved_cloud_changes"]
    ),

    "CLOUD-03": rule(
        "cloud_access_key_baseline",
        ["CLOUD_API_AUTH"],
        ["user", "access_key_id", "src_ip"],
        reference_data=["cloud_access_key_baseline"]
    ),

    "CLOUD-04": rule(
        "cloud_activity_threshold",
        ["CLOUD_RESOURCE_ACTIVITY"],
        ["user", "resource", "timestamp"],
        reference_data=["cloud_activity_baseline"]
    ),

    # =========================================================
    # DATA EXFILTRATION — 4 SCENARIOS
    # =========================================================

    "EXFIL-01": rule(
        "data_transfer_threshold",
        ["LARGE_DATA_TRANSFER"],
        ["user", "host", "bytes_sent", "dest_ip"],
        reference_data=["data_transfer_baseline"]
    ),

    "EXFIL-02": rule(
        "external_upload_validation",
        ["EXTERNAL_UPLOAD"],
        ["user", "domain", "file", "bytes_sent"],
        reference_data=["approved_storage_services"]
    ),

    "EXFIL-03": rule(
        "sensitive_file_access_threshold",
        ["SENSITIVE_FILE_ACCESS"],
        ["user", "file", "timestamp"],
        reference_data=["sensitive_file_inventory"],
        minimum_access_count=5
    ),

    "EXFIL-04": rule(
        "removable_media_copy",
        ["USB_DEVICE_CONNECTED", "FILE_COPIED_TO_REMOVABLE_MEDIA"],
        ["user", "device_id", "file", "timestamp"],
        reference_data=["authorized_usb_devices"]
    )
}


def get_scenario_rule(scenario_id):
    """Return the validation rule for a scenario ID."""
    return SCENARIO_RULES.get(scenario_id)


def get_all_scenario_rules():
    """Return all configured scenario validation rules."""
    return SCENARIO_RULES
