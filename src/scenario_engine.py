"""
SOC Investigation Copilot
Scenario validation engine for all 40 investigation scenarios.

Validation statuses:
- Supporting evidence found
- Insufficient evidence
- Not supported
- Candidate only

Reference data must be supplied through:
context = {
    "reference_data": {
        "suspicious_ips": ["203.0.113.10"],
        "historical_login_locations": {
            "alex": ["Bengaluru", "Hyderabad"]
        }
    }
}

A validation result is evidence for investigation, not proof of malicious activity.
"""

from datetime import datetime, timedelta

try:
    from .scenario_rules import SCENARIO_RULES
except ImportError:
    from scenario_rules import SCENARIO_RULES


SUPPORTING = "Supporting evidence found"
INSUFFICIENT = "Insufficient evidence"
NOT_SUPPORTED = "Not supported"
CANDIDATE_ONLY = "Candidate only"


# ---------------------------------------------------------
# COMMON HELPERS
# ---------------------------------------------------------

def get_event_types(events):
    return {
        event.get("event_type")
        for event in events
        if event.get("event_type")
    }


def get_events(events, event_type):
    return [
        event for event in events
        if event.get("event_type") == event_type
    ]


def has_field(event, field):
    value = event.get(field)
    return value is not None and str(value).strip() != ""


def get_timestamp(event):
    value = event.get("timestamp")

    if not value:
        return None

    if isinstance(value, datetime):
        return value

    value = str(value).strip()

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue

    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def get_reference(context, reference_name):
    if not context:
        return None

    reference_data = context.get("reference_data", {})
    return reference_data.get(reference_name)


def required_fields_present(events, fields):
    """
    Every required field must be present on the same event.
    Fields from unrelated events must not be combined.
    """
    return [
        event for event in events
        if all(has_field(event, field) for field in fields)
    ]


def normalized(value):
    return str(value).strip().lower() if value is not None else ""


def as_number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def as_list(value):
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def same_user_events(events):
    grouped = {}

    for event in events:
        user = event.get("user")
        if user:
            grouped.setdefault(normalized(user), []).append(event)

    return grouped


def same_host_events(events):
    grouped = {}

    for event in events:
        host = event.get("host")
        if host:
            grouped.setdefault(normalized(host), []).append(event)

    return grouped


def same_user_and_ip_events(events):
    grouped = {}

    for event in events:
        user = event.get("user")
        ip = event.get("src_ip")

        if user and ip:
            key = (normalized(user), normalized(ip))
            grouped.setdefault(key, []).append(event)

    return grouped


def valid_timestamp_events(events):
    return [
        event for event in events
        if get_timestamp(event) is not None
    ]


def event_is_within_window(first, second, minutes):
    first_time = get_timestamp(first)
    second_time = get_timestamp(second)

    if first_time is None or second_time is None:
        return False

    try:
        difference = abs(second_time - first_time)
        return difference <= timedelta(minutes=minutes)
    except TypeError:
        return False


def reference_contains(reference, value):
    if reference is None:
        return None

    if isinstance(reference, dict):
        return normalized(value) in {
            normalized(item) for item in reference.keys()
        }

    values = as_list(reference)

    return normalized(value) in {
        normalized(item) for item in values
    }


def user_reference(reference, user):
    if not isinstance(reference, dict):
        return None

    for key, value in reference.items():
        if normalized(key) == normalized(user):
            return value

    return None


def changed_value(event, fields):
    old_field, new_field = fields

    if not has_field(event, old_field):
        return None

    if not has_field(event, new_field):
        return None

    return normalized(event[old_field]) != normalized(event[new_field])


def candidate_result(events, required_events):
    """
    Distinguishes no relevant events from partial evidence.
    """
    present = get_event_types(events)
    expected = set(required_events)

    if not present.intersection(expected):
        return NOT_SUPPORTED

    if not expected.issubset(present):
        return INSUFFICIENT

    return None


# ---------------------------------------------------------
# AUTHENTICATION — AUTH-01 TO AUTH-06
# ---------------------------------------------------------

def validate_authentication(rule, events, context):
    rule_type = rule["rule_type"]
    params = rule["parameters"]

    if rule_type == "failed_then_success":
        failed = get_events(events, "AUTH_FAILED")
        successful = get_events(events, "AUTH_SUCCESS")

        if not failed or not successful:
            return candidate_result(events, rule["required_events"])

        if not all(
            has_field(e, field)
            for e in failed + successful
            for field in ("user", "src_ip", "timestamp")
        ):
            return INSUFFICIENT

        groups = same_user_and_ip_events(failed + successful)

        for group in groups.values():
            failures = [
                e for e in group
                if e["event_type"] == "AUTH_FAILED"
            ]
            successes = [
                e for e in group
                if e["event_type"] == "AUTH_SUCCESS"
            ]

            for success in successes:
                success_time = get_timestamp(success)

                if success_time is None:
                    continue

                earlier_failures = [
                    failure for failure in failures
                    if get_timestamp(failure) is not None
                    and get_timestamp(failure) < success_time
                ]

                if len(earlier_failures) >= params.get("minimum_failures", 3):
                    return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "failed_login_count":
        failed = get_events(events, "AUTH_FAILED")

        if not failed:
            return NOT_SUPPORTED

        valid = required_fields_present(
            failed, ["user", "src_ip", "timestamp"]
        )

        if len(valid) != len(failed):
            return INSUFFICIENT

        groups = same_user_and_ip_events(valid)
        minimum = params.get("minimum_failures", 3)

        for group in groups.values():
            if len(group) >= minimum:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "location_baseline_comparison":
        successes = get_events(events, "AUTH_SUCCESS")

        if not successes:
            return NOT_SUPPORTED

        if not all(
            has_field(e, "user") and has_field(e, "location")
            for e in successes
        ):
            return INSUFFICIENT

        reference = get_reference(context, "historical_login_locations")

        if reference is None:
            return INSUFFICIENT

        for event in successes:
            baseline = user_reference(reference, event["user"])

            if baseline is None:
                return INSUFFICIENT

            if reference_contains(baseline, event["location"]) is False:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "event_count":
        target_type = rule["required_events"][0]
        target_events = get_events(events, target_type)

        if not target_events:
            return NOT_SUPPORTED

        if not all(
            has_field(e, "user")
            and has_field(e, "timestamp")
            and has_field(e, "action")
            for e in target_events
        ):
            return INSUFFICIENT

        groups = same_user_events(target_events)
        minimum = params.get("minimum_count", 3)

        for group in groups.values():
            if len(group) >= minimum:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "event_sequence":
        first_type, second_type = params.get(
            "sequence", rule["required_events"]
        )

        first_events = get_events(events, first_type)
        second_events = get_events(events, second_type)

        if not first_events or not second_events:
            return candidate_result(events, [first_type, second_type])

        if not all(
            has_field(e, "user") and has_field(e, "timestamp")
            for e in first_events + second_events
        ):
            return INSUFFICIENT

        first_by_user = same_user_events(first_events)
        second_by_user = same_user_events(second_events)

        for user, first_group in first_by_user.items():
            for first in first_group:
                first_time = get_timestamp(first)

                for second in second_by_user.get(user, []):
                    second_time = get_timestamp(second)

                    if (
                        first_time is not None
                        and second_time is not None
                        and second_time > first_time
                    ):
                        return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "distinct_value_count":
        target_events = get_events(
            events, rule["required_events"][0]
        )

        if not target_events:
            return NOT_SUPPORTED

        field = params.get("distinct_field")

        if not field:
            return INSUFFICIENT

        if not all(
            has_field(e, "user")
            and has_field(e, field)
            and has_field(e, "timestamp")
            for e in target_events
        ):
            return INSUFFICIENT

        groups = same_user_events(target_events)
        minimum = params.get("minimum_distinct", 2)

        for group in groups.values():
            values = {normalized(e[field]) for e in group}

            if len(values) >= minimum:
                return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# ENDPOINT — END-01 TO END-06
# ---------------------------------------------------------

def validate_endpoint(rule, events, context):
    rule_type = rule["rule_type"]
    params = rule["parameters"]

    required_event_types = rule.get("required_events", [])

    if not required_event_types:
        return INSUFFICIENT

    target_type = required_event_types[0]
    target_events = get_events(events, target_type)

    # END-02 and END-04: validate parent-child process relationships.
    if rule_type == "parent_child_process":

        # END-04: one event type, validated against reference data.
        if len(required_event_types) == 1:
            if not target_events:
                return NOT_SUPPORTED

            required_fields = ["host", "parent_process", "process_name"]
            valid_events = required_fields_present(target_events, required_fields)

            if not valid_events:
                return INSUFFICIENT

            reference = get_reference(
                context,
                "unusual_parent_child_relationships"
            )

            if reference is None or not isinstance(reference, dict):
                return INSUFFICIENT

            for event in valid_events:
                parent = normalized(event["parent_process"])
                child = normalized(event["process_name"])

                children = reference.get(parent)
                if children is None:
                    children = next(
                        (
                            value
                            for key, value in reference.items()
                            if normalized(key) == parent
                        ),
                        None
                    )

                if children is not None and reference_contains(children, child):
                    return SUPPORTING

            return NOT_SUPPORTED

        # END-02: Office application spawning PowerShell.
        if len(required_event_types) == 2:
            present_event_types = get_event_types(events)

            if not present_event_types.intersection(required_event_types):
                return NOT_SUPPORTED

            if not set(required_event_types).issubset(present_event_types):
                return INSUFFICIENT

            first_type = required_event_types[0]
            second_type = required_event_types[1]
            process_events = get_events(events, first_type)
            powershell_events = get_events(events, second_type)

            required_fields = ["host", "parent_process", "process_name"]
            process_valid = required_fields_present(process_events, required_fields)
            powershell_valid = required_fields_present(powershell_events, required_fields)

            if not process_valid or not powershell_valid:
                return INSUFFICIENT

            matching_pairs = []
            for process_event in process_valid:
                for powershell_event in powershell_valid:
                    same_relationship = (
                        normalized(process_event["host"])
                        == normalized(powershell_event["host"])
                        and normalized(process_event["parent_process"])
                        == normalized(powershell_event["parent_process"])
                        and normalized(process_event["process_name"])
                        == normalized(powershell_event["process_name"])
                    )

                    if same_relationship:
                        matching_pairs.append((process_event, powershell_event))

            if not matching_pairs:
                return NOT_SUPPORTED

            window = params.get("time_window_minutes", 5)
            for process_event, powershell_event in matching_pairs:
                process_has_timestamp = has_field(process_event, "timestamp")
                powershell_has_timestamp = has_field(powershell_event, "timestamp")

                if process_has_timestamp or powershell_has_timestamp:
                    process_time = get_timestamp(process_event)
                    powershell_time = get_timestamp(powershell_event)

                    if process_time is None or powershell_time is None:
                        continue

                    try:
                        if powershell_time < process_time:
                            continue
                        if powershell_time - process_time > timedelta(minutes=window):
                            continue
                    except TypeError:
                        continue

                if "allowed_parent_processes" in params:
                    allowed = {
                        normalized(value)
                        for value in params["allowed_parent_processes"]
                    }

                    if normalized(process_event["parent_process"]) in allowed:
                        return SUPPORTING
                    continue

                reference = get_reference(
                    context,
                    "unusual_parent_child_relationships"
                )

                if reference is None:
                    return INSUFFICIENT

                parent = normalized(process_event["parent_process"])
                child = normalized(process_event["process_name"])

                if isinstance(reference, dict):
                    children = reference.get(parent)
                    if children is None:
                        children = next(
                            (
                                value
                                for key, value in reference.items()
                                if normalized(key) == parent
                            ),
                            None
                        )

                    if children is not None and reference_contains(children, child):
                        return SUPPORTING

            return NOT_SUPPORTED

        return INSUFFICIENT

    if not target_events:
        return NOT_SUPPORTED

    # END-01: PowerShell execution alone is not suspicious.
    # Supporting evidence requires a suspicious command-line indicator.
    if rule_type == "field_present" and target_type == "POWERSHELL_EXEC":
        valid_events = required_fields_present(target_events, ["command"])

        if not valid_events:
            return INSUFFICIENT

        suspicious_indicators = [
            "-encodedcommand",
            "-enc ",
            "frombase64string",
            "downloadstring",
            "downloadfile",
            "invoke-webrequest",
            "iwr ",
            "invoke-expression",
            "iex ",
            "-executionpolicy bypass",
            "-windowstyle hidden",
            "start-bitstransfer"
        ]

        for event in valid_events:
            command = normalized(event["command"])
            if any(indicator in command for indicator in suspicious_indicators):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "field_present":
        fields = params.get("fields_to_validate", [])
        if not fields:
            return INSUFFICIENT

        valid = required_fields_present(target_events, fields)
        return SUPPORTING if valid else INSUFFICIENT

    if rule_type == "path_condition":
        field = params.get("path_field")
        fragments = params.get("path_contains", [])

        if not field:
            return INSUFFICIENT

        valid = [event for event in target_events if has_field(event, field)]
        if not valid:
            return INSUFFICIENT

        for event in valid:
            path = normalized(event[field]).replace("/", "\\")
            if any(
                normalized(fragment).replace("/", "\\") in path
                for fragment in fragments
            ):
                return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY
# ---------------------------------------------------------
# NETWORK — NET-01 TO NET-05
# ---------------------------------------------------------

def validate_network(rule, events, context):
    rule_type = rule["rule_type"]
    params = rule["parameters"]

    if rule_type == "threat_intelligence_match":
        target_type = rule["required_events"][0]
        target_events = get_events(events, target_type)
        field = params.get("lookup_field")

        if not target_events:
            return NOT_SUPPORTED

        if not field:
            return INSUFFICIENT

        valid = [e for e in target_events if has_field(e, field)]

        if not valid:
            return INSUFFICIENT

        reference_name = params.get("reference_data", [None])[0]
        reference = get_reference(context, reference_name)

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            if reference_contains(reference, event[field]):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "baseline_threshold":
        target_events = get_events(events, "NETWORK_CONNECTION")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["host", "bytes_sent"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "host_network_baseline")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            baseline = user_reference(reference, event["host"])

            if baseline is None:
                return INSUFFICIENT

            measured = as_number(event["bytes_sent"])

            if isinstance(baseline, dict):
                threshold = as_number(
                    baseline.get("max_bytes_sent")
                    or baseline.get("bytes_sent")
                    or baseline.get("threshold")
                )
            else:
                threshold = as_number(baseline)

            if measured is None or threshold is None:
                return INSUFFICIENT

            if measured > threshold:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "dns_reputation_and_frequency":
        queries = get_events(events, "DNS_QUERY")

        if not queries:
            return NOT_SUPPORTED

        valid = required_fields_present(
            queries, ["host", "domain", "timestamp"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "suspicious_domains")

        if reference is None:
            return INSUFFICIENT

        groups = {}

        for event in valid:
            key = (
                normalized(event["host"]),
                normalized(event["domain"])
            )
            groups.setdefault(key, []).append(event)

        minimum = params.get("minimum_queries", 3)

        for (_, domain), group in groups.items():
            if (
                len(group) >= minimum
                and reference_contains(reference, domain)
            ):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "field_condition":
        connections = get_events(events, "NETWORK_CONNECTION")

        if not connections:
            return NOT_SUPPORTED

        field = params.get("field")

        valid = [
            e for e in connections
            if field and has_field(e, field)
        ]

        if not valid:
            return INSUFFICIENT

        reference_name = params.get("reference_data", [None])[0]
        reference = get_reference(context, reference_name)

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            if reference_contains(reference, event[field]):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "dns_connection_correlation":
        dns_events = get_events(events, "DNS_QUERY")
        connection_events = get_events(events, "NETWORK_CONNECTION")

        if not dns_events or not connection_events:
            return candidate_result(
                events, ["DNS_QUERY", "NETWORK_CONNECTION"]
            )

        dns_valid = required_fields_present(
            dns_events, ["host", "domain", "timestamp"]
        )

        conn_valid = required_fields_present(
            connection_events, ["host", "dest_ip", "timestamp"]
        )

        if not dns_valid or not conn_valid:
            return INSUFFICIENT

        mapping = get_reference(context, "domain_ip_mapping")

        if mapping is None:
            return INSUFFICIENT

        for dns in dns_valid:
            for connection in conn_valid:
                if normalized(dns["host"]) != normalized(connection["host"]):
                    continue

                if not event_is_within_window(dns, connection, 10):
                    continue

                mapped_ips = user_reference(mapping, dns["domain"])

                if mapped_ips is None:
                    continue

                if reference_contains(mapped_ips, connection["dest_ip"]):
                    return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# MALWARE AND EDR — MAL-01 TO MAL-05
# ---------------------------------------------------------

def validate_malware(rule, events, context):
    rule_type = rule["rule_type"]
    params = rule["parameters"]

    if rule_type == "edr_action_validation":
        target_events = get_events(events, "EDR_BLOCK")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["host", "file", "action"]
        )

        if not valid:
            return INSUFFICIENT

        accepted = {
            normalized(x)
            for x in params.get("accepted_actions", [])
        }

        for event in valid:
            if normalized(event["action"]) in accepted:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "malicious_process_intelligence":
        target_events = get_events(events, "PROCESS_CREATE")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["host", "process_name", "file_hash"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "malicious_file_hashes")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            if reference_contains(reference, event["file_hash"]):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "download_validation":
        target_events = get_events(events, "FILE_DOWNLOAD")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["host", "file", "domain", "process_name"]
        )

        return SUPPORTING if valid else INSUFFICIENT

    if rule_type == "threat_intelligence_match":
        target_type = rule["required_events"][0]
        target_events = get_events(events, target_type)

        if not target_events:
            return NOT_SUPPORTED

        field = params.get("lookup_field")

        valid = [
            e for e in target_events
            if field and has_field(e, field)
        ]

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "malicious_file_hashes")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            if reference_contains(reference, event[field]):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "file_modification_threshold":
        modifications = get_events(events, "FILE_MODIFICATION")

        if not modifications:
            return NOT_SUPPORTED

        valid = required_fields_present(
            modifications, ["host", "user", "file", "timestamp"]
        )

        if not valid:
            return INSUFFICIENT

        groups = {}

        for event in valid:
            key = (
                normalized(event["host"]),
                normalized(event["user"]),
                normalized(event["file"])
            )
            groups.setdefault(key, []).append(event)

        minimum = params.get("minimum_modifications", 10)
        window = params.get("time_window_minutes", 5)

        for group in groups.values():
            ordered = sorted(
                valid_timestamp_events(group),
                key=get_timestamp
            )

            for start_index, start_event in enumerate(ordered):
                start_time = get_timestamp(start_event)

                window_events = [
                    e for e in ordered[start_index:]
                    if event_is_within_window(start_event, e, window)
                    and get_timestamp(e) >= start_time
                ]

                if len(window_events) >= minimum:
                    return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# PHISHING — PHISH-01 TO PHISH-05
# ---------------------------------------------------------

def validate_phishing(rule, events, context):
    rule_type = rule["rule_type"]

    if rule_type == "event_correlation":
        first_type, second_type = rule["required_events"]
        first_events = get_events(events, first_type)
        second_events = get_events(events, second_type)

        if not first_events or not second_events:
            return candidate_result(events, [first_type, second_type])

        required = rule["required_fields"]

        first_valid = required_fields_present(first_events, required)
        second_valid = required_fields_present(second_events, required)

        if not first_valid or not second_valid:
            return INSUFFICIENT

        for first in first_valid:
            for second in second_valid:
                if normalized(first["user"]) != normalized(second["user"]):
                    continue

                if (
                    has_field(first, "email_id")
                    and has_field(second, "email_id")
                    and normalized(first["email_id"]) != normalized(second["email_id"])
                ):
                    continue

                if (
                    has_field(first, "url")
                    and has_field(second, "url")
                    and normalized(first["url"]) != normalized(second["url"])
                ):
                    continue

                if (
                    has_field(first, "file")
                    and has_field(second, "file")
                    and normalized(first["file"]) != normalized(second["file"])
                ):
                    continue

                if not event_is_within_window(first, second, 60):
                    continue

                first_time = get_timestamp(first)
                second_time = get_timestamp(second)

                if first_time is None or second_time is None:
                    continue

                if second_time >= first_time:
                    return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "email_authentication_validation":
        received = get_events(events, "EMAIL_RECEIVED")
        spoofed = get_events(events, "SENDER_SPOOF_DETECTED")

        if not received or not spoofed:
            return candidate_result(
                events, ["EMAIL_RECEIVED", "SENDER_SPOOF_DETECTED"]
            )

        required = ["sender", "spf_result", "dkim_result", "dmarc_result"]

        received_valid = required_fields_present(received, required)
        spoofed_valid = [
            e for e in spoofed if has_field(e, "sender")
        ]

        if not received_valid or not spoofed_valid:
            return INSUFFICIENT

        for email in received_valid:
            for detection in spoofed_valid:
                if normalized(email["sender"]) != normalized(detection["sender"]):
                    continue

                failed_values = {"fail", "failed", "none", "softfail"}

                results = [
                    normalized(email["spf_result"]),
                    normalized(email["dkim_result"]),
                    normalized(email["dmarc_result"])
                ]

                if any(value in failed_values for value in results):
                    return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "external_forwarding_validation":
        rules = get_events(events, "MAILBOX_RULE_CREATED")
        forwarding = get_events(events, "EMAIL_FORWARDING_ENABLED")

        if not rules or not forwarding:
            return candidate_result(
                events,
                ["MAILBOX_RULE_CREATED", "EMAIL_FORWARDING_ENABLED"]
            )

        required = ["user", "forwarding_destination", "timestamp"]

        rule_valid = required_fields_present(rules, required)
        forwarding_valid = required_fields_present(forwarding, required)

        if not rule_valid or not forwarding_valid:
            return INSUFFICIENT

        for first in rule_valid:
            for second in forwarding_valid:
                if (
                    normalized(first["user"]) == normalized(second["user"])
                    and normalized(first["forwarding_destination"])
                    == normalized(second["forwarding_destination"])
                    and event_is_within_window(first, second, 60)
                ):
                    return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# PRIVILEGE ESCALATION / LATERAL MOVEMENT — PRIV-01 TO PRIV-05
# ---------------------------------------------------------

def validate_privilege(rule, events, context):
    rule_type = rule["rule_type"]
    params = rule["parameters"]

    if rule_type == "privilege_change_validation":
        target_events = get_events(events, "PRIVILEGE_ASSIGNED")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "target_user", "timestamp", "action"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "approved_privilege_changes")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            approved = False

            for item in as_list(reference):
                if isinstance(item, dict):
                    if (
                        normalized(item.get("user")) == normalized(event["user"])
                        and normalized(item.get("target_user")) == normalized(event["target_user"])
                        and normalized(item.get("action")) == normalized(event["action"])
                    ):
                        approved = True
                        break

            if not approved:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "admin_login_baseline":
        target_events = get_events(events, "ADMIN_LOGIN")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "src_ip", "device_id"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "admin_login_baseline")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            baseline = user_reference(reference, event["user"])

            if baseline is None:
                return INSUFFICIENT

            if isinstance(baseline, dict):
                known_ips = baseline.get("src_ip", [])
                known_devices = baseline.get("device_id", [])

                ip_known = reference_contains(known_ips, event["src_ip"])
                device_known = reference_contains(known_devices, event["device_id"])

                if ip_known is False or device_known is False:
                    return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "configuration_change":
        permission_events = get_events(events, "PERMISSION_CHANGE")
        service_events = get_events(events, "SERVICE_CONFIG_CHANGE")

        if not permission_events or not service_events:
            return candidate_result(
                events, ["PERMISSION_CHANGE", "SERVICE_CONFIG_CHANGE"]
            )

        all_events = permission_events + service_events
        valid = required_fields_present(
            all_events,
            ["user", "host", "action", "old_value", "new_value"]
        )

        if not valid:
            return INSUFFICIENT

        for permission in valid:
            if permission["event_type"] != "PERMISSION_CHANGE":
                continue

            for service in valid:
                if service["event_type"] != "SERVICE_CONFIG_CHANGE":
                    continue

                if (
                    normalized(permission["user"]) == normalized(service["user"])
                    and normalized(permission["host"]) == normalized(service["host"])
                    and changed_value(permission, ["old_value", "new_value"])
                    and changed_value(service, ["old_value", "new_value"])
                    and event_is_within_window(permission, service, 30)
                ):
                    return SUPPORTING

        return NOT_SUPPORTED
    if rule_type == "distinct_destination_count":
        target_events = get_events(events, "REMOTE_LOGIN")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "src_ip", "dest_host", "timestamp"]
        )

        if not valid:
            return INSUFFICIENT

        groups = {}

        for event in valid:
            key = (
                normalized(event["user"]),
                normalized(event["src_ip"])
            )
            groups.setdefault(key, []).append(event)

        field = params.get("distinct_field", "dest_host")
        minimum = params.get("minimum_distinct", 2)

        for group in groups.values():
            destinations = {
                normalized(event[field]) for event in group
            }

            if len(destinations) >= minimum:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "authentication_pattern":
        suspicious = get_events(events, "SUSPICIOUS_AUTH_PATTERN")
        remote = get_events(events, "REMOTE_LOGIN")

        if not suspicious or not remote:
            return candidate_result(
                events,
                ["SUSPICIOUS_AUTH_PATTERN", "REMOTE_LOGIN"]
            )

        required = ["user", "host", "auth_type", "timestamp"]

        suspicious_valid = required_fields_present(suspicious, required)
        remote_valid = required_fields_present(remote, required)

        if not suspicious_valid or not remote_valid:
            return INSUFFICIENT

        for first in suspicious_valid:
            for second in remote_valid:
                if (
                    normalized(first["user"]) == normalized(second["user"])
                    and normalized(first["host"]) == normalized(second["host"])
                    and normalized(first["auth_type"]) == normalized(second["auth_type"])
                    and event_is_within_window(first, second, 30)
                ):
                    return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# CLOUD SECURITY — CLOUD-01 TO CLOUD-04
# ---------------------------------------------------------

def validate_cloud(rule, events, context):
    rule_type = rule["rule_type"]

    if rule_type == "cloud_login_baseline":
        target_events = get_events(events, "CLOUD_LOGIN")

        if not target_events:
            return NOT_SUPPORTED

        required = ["user", "src_ip", "location", "device_id"]
        valid = required_fields_present(target_events, required)

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "cloud_login_baseline")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            baseline = user_reference(reference, event["user"])

            if baseline is None or not isinstance(baseline, dict):
                return INSUFFICIENT

            for field in ("src_ip", "location", "device_id"):
                known_values = baseline.get(field)

                if known_values is None:
                    return INSUFFICIENT

                if not reference_contains(known_values, event[field]):
                    return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "cloud_configuration_change":
        target_events = get_events(events, "CLOUD_CONFIG_CHANGE")

        if not target_events:
            return NOT_SUPPORTED

        required = ["user", "resource", "action", "old_value", "new_value"]
        valid = required_fields_present(target_events, required)

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "approved_cloud_changes")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            if not changed_value(event, ["old_value", "new_value"]):
                continue

            approved = False

            for item in as_list(reference):
                if isinstance(item, dict):
                    if (
                        normalized(item.get("user")) == normalized(event["user"])
                        and normalized(item.get("resource")) == normalized(event["resource"])
                        and normalized(item.get("action")) == normalized(event["action"])
                    ):
                        approved = True
                        break

            if not approved:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "cloud_access_key_baseline":
        target_events = get_events(events, "CLOUD_API_AUTH")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "access_key_id", "src_ip"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "cloud_access_key_baseline")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            baseline = user_reference(reference, event["user"])

            if baseline is None or not isinstance(baseline, dict):
                return INSUFFICIENT

            known_keys = baseline.get("access_key_id", [])
            known_ips = baseline.get("src_ip", [])

            if (
                reference_contains(known_keys, event["access_key_id"]) is False
                or reference_contains(known_ips, event["src_ip"]) is False
            ):
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "cloud_activity_threshold":
        target_events = get_events(events, "CLOUD_RESOURCE_ACTIVITY")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "resource", "timestamp"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "cloud_activity_baseline")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            baseline = user_reference(reference, event["user"])

            if baseline is None or not isinstance(baseline, dict):
                return INSUFFICIENT

            resource_baseline = baseline.get(event["resource"])

            if resource_baseline is None:
                return INSUFFICIENT

            actual_count = sum(
                1 for item in valid
                if normalized(item["user"]) == normalized(event["user"])
                and normalized(item["resource"]) == normalized(event["resource"])
            )

            threshold = as_number(
                resource_baseline.get("max_events")
                if isinstance(resource_baseline, dict)
                else resource_baseline
            )

            if threshold is None:
                return INSUFFICIENT

            if actual_count > threshold:
                return SUPPORTING

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# DATA EXFILTRATION — EXFIL-01 TO EXFIL-04
# ---------------------------------------------------------

def validate_exfiltration(rule, events, context):
    rule_type = rule["rule_type"]

    if rule_type == "data_transfer_threshold":
        target_events = get_events(events, "LARGE_DATA_TRANSFER")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "host", "bytes_sent", "dest_ip"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "data_transfer_baseline")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            baseline = user_reference(reference, event["user"])

            if baseline is None:
                baseline = user_reference(reference, event["host"])

            if baseline is None:
                return INSUFFICIENT

            if isinstance(baseline, dict):
                threshold = as_number(
                    baseline.get("max_bytes_sent")
                    or baseline.get("bytes_sent")
                    or baseline.get("threshold")
                )
            else:
                threshold = as_number(baseline)

            actual = as_number(event["bytes_sent"])

            if threshold is None or actual is None:
                return INSUFFICIENT

            if actual > threshold:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "external_upload_validation":
        target_events = get_events(events, "EXTERNAL_UPLOAD")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "domain", "file", "bytes_sent"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "approved_storage_services")

        if reference is None:
            return INSUFFICIENT

        for event in valid:
            if reference_contains(reference, event["domain"]) is False:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "sensitive_file_access_threshold":
        target_events = get_events(events, "SENSITIVE_FILE_ACCESS")

        if not target_events:
            return NOT_SUPPORTED

        valid = required_fields_present(
            target_events, ["user", "file", "timestamp"]
        )

        if not valid:
            return INSUFFICIENT

        reference = get_reference(context, "sensitive_file_inventory")

        if reference is None:
            return INSUFFICIENT

        sensitive_files = {
            normalized(value) for value in as_list(reference)
        }

        minimum = rule["parameters"].get("minimum_access_count", 5)

        groups = {}

        for event in valid:
            if normalized(event["file"]) not in sensitive_files:
                continue

            key = (
                normalized(event["user"]),
                normalized(event["file"])
            )
            groups.setdefault(key, []).append(event)

        for group in groups.values():
            if len(group) >= minimum:
                return SUPPORTING

        return NOT_SUPPORTED

    if rule_type == "removable_media_copy":
        usb_events = get_events(events, "USB_DEVICE_CONNECTED")
        copy_events = get_events(events, "FILE_COPIED_TO_REMOVABLE_MEDIA")

        if not usb_events or not copy_events:
            return candidate_result(
                events,
                ["USB_DEVICE_CONNECTED", "FILE_COPIED_TO_REMOVABLE_MEDIA"]
            )

        required = ["user", "device_id", "timestamp"]

        usb_valid = required_fields_present(usb_events, required)
        copy_valid = required_fields_present(
            copy_events, required + ["file"]
        )

        if not usb_valid or not copy_valid:
            return INSUFFICIENT

        reference = get_reference(context, "authorized_usb_devices")

        if reference is None:
            return INSUFFICIENT

        matching_identity_found = False
        valid_ordered_pair_found = False

        for usb in usb_valid:
            for copied in copy_valid:

                same_identity = (
                    normalized(usb["user"]) == normalized(copied["user"])
                    and normalized(usb["device_id"]) == normalized(copied["device_id"])
                )

                if not same_identity:
                    continue

                matching_identity_found = True

                usb_time = get_timestamp(usb)
                copy_time = get_timestamp(copied)

                if usb_time is None or copy_time is None:
                    continue

                try:
                    difference = copy_time - usb_time
                except TypeError:
                    continue

                # USB connection must precede the file copy.
                if difference < timedelta(0):
                    continue

                # Copy must occur within 30 minutes.
                if difference > timedelta(minutes=30):
                    continue

                valid_ordered_pair_found = True

                if reference_contains(
                    reference, copied["device_id"]
                ) is False:
                    return SUPPORTING

        if matching_identity_found and not valid_ordered_pair_found:
            return NOT_SUPPORTED

        return NOT_SUPPORTED

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# MAIN VALIDATION DISPATCHER
# ---------------------------------------------------------

def validate_scenario_evidence(scenario, events, context=None):
    """
    Validate a candidate scenario against the supplied events.

    context is optional and contains reference datasets.
    """

    scenario_id = scenario.get("scenario_id")

    if not scenario_id:
        return CANDIDATE_ONLY

    rule = SCENARIO_RULES.get(scenario_id)

    if rule is None:
        return CANDIDATE_ONLY

    if not isinstance(events, list):
        return INSUFFICIENT

    if not events:
        return NOT_SUPPORTED

    rule_type = rule["rule_type"]

    if rule_type in {
        "failed_then_success",
        "failed_login_count",
        "location_baseline_comparison",
        "event_count",
        "event_sequence",
        "distinct_value_count",
    }:
        return validate_authentication(rule, events, context)

    if rule_type in {
        "field_present",
        "parent_child_process",
        "path_condition",
    }:
        return validate_endpoint(rule, events, context)

    if rule_type in {
        "threat_intelligence_match",
        "baseline_threshold",
        "dns_reputation_and_frequency",
        "field_condition",
        "dns_connection_correlation",
    }:
        # threat_intelligence_match is shared by NET-01 and MAL-04.
        if scenario_id.startswith("MAL-"):
            return validate_malware(rule, events, context)
        return validate_network(rule, events, context)

    if rule_type in {
        "edr_action_validation",
        "malicious_process_intelligence",
        "download_validation",
        "file_modification_threshold",
    }:
        return validate_malware(rule, events, context)

    if rule_type in {
        "event_correlation",
        "email_authentication_validation",
        "external_forwarding_validation",
    }:
        return validate_phishing(rule, events, context)

    if rule_type in {
        "privilege_change_validation",
        "admin_login_baseline",
        "configuration_change",
        "distinct_destination_count",
        "authentication_pattern",
    }:
        return validate_privilege(rule, events, context)

    if rule_type in {
        "cloud_login_baseline",
        "cloud_configuration_change",
        "cloud_access_key_baseline",
        "cloud_activity_threshold",
    }:
        return validate_cloud(rule, events, context)

    if rule_type in {
        "data_transfer_threshold",
        "external_upload_validation",
        "sensitive_file_access_threshold",
        "removable_media_copy",
    }:
        return validate_exfiltration(rule, events, context)

    return CANDIDATE_ONLY


# ---------------------------------------------------------
# SCENARIO CANDIDATE MATCHING
# ---------------------------------------------------------

def match_scenarios(events, scenarios):
    """
    Identify investigation scenario candidates based on event types.

    A candidate match only means that the observed event types overlap
    with the scenario triggers. It does not confirm malicious activity.
    """

    observed_event_types = {
        event.get("event_type")
        for event in events
        if event.get("event_type")
    }

    matched_scenarios = []

    for scenario in scenarios:
        trigger_events = set(scenario.get("trigger_events", []))

        matching_events = observed_event_types.intersection(trigger_events)

        if matching_events:
            matched_scenarios.append({
                "scenario_id": scenario["scenario_id"],
                "scenario_name": scenario["name"],
                "category": scenario["category"],
                "matched_events": sorted(matching_events)
            })

    return matched_scenarios