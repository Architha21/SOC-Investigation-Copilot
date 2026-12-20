
from datetime import datetime, timezone


DEFAULT_WINDOW_MINUTES = 30


def parse_timestamp(value):
    """
    Convert supported timestamp strings into datetime objects.

    Supports:
    - 2026-11-04 09:00:12
    - 2026-11-04T09:00:12
    - ISO timestamps with timezone offsets

    Returns None if the timestamp cannot be parsed.
    """

    if not value:
        return None

    try:
        timestamp = datetime.fromisoformat(str(value).strip())

        # Convert timezone-aware timestamps to UTC.
        if timestamp.tzinfo is not None:
            timestamp = timestamp.astimezone(timezone.utc)
            timestamp = timestamp.replace(tzinfo=None)

        return timestamp

    except (ValueError, TypeError):
        return None


def get_identity(event, index):
    """
    Identify related events using user and host.

    Events without either user or host are kept separate
    to avoid accidentally combining unrelated activity.
    """

    user = event.get("user")
    host = event.get("host")

    if user and host:
        return f"{user}_{host}"

    return f"unidentified_event_{index}"


def correlate_events(events, window_minutes=DEFAULT_WINDOW_MINUTES):
    """
    Group events by user and host using a time-based inactivity window.

    A new incident group is created when the time gap between
    consecutive events exceeds window_minutes.

    Events with missing or invalid timestamps are isolated.
    """

    if window_minutes <= 0:
        raise ValueError("window_minutes must be greater than zero")

    grouped_events = {}

    # First organize events by identity.
    for index, event in enumerate(events):

        identity = get_identity(event, index)
        timestamp = parse_timestamp(event.get("timestamp"))

        grouped_events.setdefault(identity, []).append({
            "event": event,
            "timestamp": timestamp,
            "original_index": index
        })

    incidents = {}

    # Split each identity group using the time window.
    for identity, records in grouped_events.items():

        # Keep records in chronological order.
        records.sort(
            key=lambda record: (
                record["timestamp"] is None,
                record["timestamp"] or datetime.max,
                record["original_index"]
            )
        )

        group_number = 1
        current_group = []
        previous_timestamp = None

        for record in records:

            timestamp = record["timestamp"]

            # Invalid timestamps are isolated.
            if timestamp is None:

                if current_group:
                    incident_key = (
                        identity if group_number == 1
                        else f"{identity}_{group_number}"
                    )

                    incidents[incident_key] = current_group
                    group_number += 1
                    current_group = []

                incident_key = f"{identity}_{group_number}"
                incidents[incident_key] = [record["event"]]

                group_number += 1
                previous_timestamp = None
                continue

            # Start a new group if the inactivity window is exceeded.
            if (
                previous_timestamp is not None
                and (timestamp - previous_timestamp).total_seconds()
                > window_minutes * 60
            ):

                incident_key = (
                    identity if group_number == 1
                    else f"{identity}_{group_number}"
                )

                incidents[incident_key] = current_group

                group_number += 1
                current_group = []

            current_group.append(record["event"])
            previous_timestamp = timestamp

        # Save the remaining events.
        if current_group:

            incident_key = (
                identity if group_number == 1
                else f"{identity}_{group_number}"
            )

            incidents[incident_key] = current_group

    return incidents
