
from datetime import datetime


def is_valid_timestamp(timestamp):
    """
    Validate timestamps that contain both a date and a time.
    Date-only values are rejected.
    """

    supported_formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%f",
    ]

    for timestamp_format in supported_formats:
        try:
            datetime.strptime(timestamp, timestamp_format)
            return True
        except ValueError:
            continue

    # Support ISO timestamps with timezone information,
    # but never accept date-only values.
    if "T" not in timestamp and " " not in timestamp:
        return False

    try:
        parsed_timestamp = datetime.fromisoformat(timestamp)
        return parsed_timestamp.time() != datetime.min.time() or (
            "T" in timestamp or " " in timestamp
        )
    except ValueError:
        return False



def parse_log_line(line):
    """
    Parse a pipe-delimited security log entry.

    Required:
    - Valid timestamp
    - Non-empty event type

    Optional key=value fields are preserved.
    Malformed optional fields are ignored.
    Empty optional values are preserved.
    """

    if not line or not line.strip():
        return None

    parts = line.strip().split(" | ")

    if len(parts) < 2:
        return None

    timestamp = parts[0].strip()
    event_type = parts[1].strip()

    if not timestamp or not event_type:
        return None

    if not is_valid_timestamp(timestamp):
        return None

    if not event_type.replace("_", "").isalnum():
        return None

    if not event_type[0].isalpha():
        return None

    event = {
        "timestamp": timestamp,
        "event_type": event_type
    }

    for item in parts[2:]:

        if "=" not in item:
            continue

        key, value = item.split("=", 1)

        key = key.strip()
        value = value.strip()

        if key:
            event[key] = value

    return event
