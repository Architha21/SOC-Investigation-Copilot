
import ipaddress
from urllib.parse import urlsplit


DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

SPECIAL_USE_DOMAINS = {
    "localhost",
    "local",
    "test",
    "example",
    "invalid",
}


def classify_ip(address):
    """Classify an IP address without making a threat verdict."""

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "Invalid IP address"

    if any(ip in network for network in DOCUMENTATION_NETWORKS):
        return "Documentation address"

    if ip.is_loopback:
        return "Loopback address"

    if ip.is_link_local:
        return "Link-local address"

    if ip.is_multicast:
        return "Multicast address"

    if ip.is_unspecified:
        return "Unspecified address"

    if ip.is_private:
        return "Private address"

    if ip.is_reserved:
        return "Reserved address"

    if ip.is_global:
        return "Global address"

    return "Special-purpose address"


def classify_domain(domain):
    """Perform basic domain syntax and special-use checks."""

    if not isinstance(domain, str):
        return "Invalid domain"

    domain = domain.strip().lower().rstrip(".")

    if not domain or len(domain) > 253:
        return "Invalid domain"

    if domain == "localhost" or domain.endswith(".localhost"):
        return "Localhost domain"

    labels = domain.split(".")

    if len(labels) < 2:
        return "Invalid domain"

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(
                character.isalnum() or character == "-"
                for character in label
            )
        ):
            return "Invalid domain"

    if labels[-1] in SPECIAL_USE_DOMAINS:
        return "Special-use domain"

    return "Syntactically valid domain"


def classify_url(url):
    """Check URL structure. Does not visit or verify the URL."""

    if not isinstance(url, str):
        return "Invalid URL"

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return "Unsupported URL scheme"

        if not parsed.hostname:
            return "Invalid URL"

        # Accessing port also validates its numeric range.
        _ = parsed.port

        return "Structurally valid URL"

    except ValueError:
        return "Invalid URL"


def classify_hash(file_hash):
    """Identify common cryptographic hash lengths."""

    if not isinstance(file_hash, str):
        return "Invalid hash"

    value = file_hash.strip().lower()

    if not value:
        return "Invalid hash"

    if not all(character in "0123456789abcdef" for character in value):
        return "Invalid hash"

    hash_types = {
        32: "MD5",
        40: "SHA-1",
        64: "SHA-256",
    }

    return hash_types.get(len(value), "Unknown hash format")


def find_source_events(indicator, events):
    """Find event types containing an exact indicator string."""

    source_types = set()

    for event in events:
        if not isinstance(event, dict):
            continue

        for value in event.values():
            if isinstance(value, str) and indicator.lower() in value.lower():
                event_type = event.get("event_type")

                if event_type:
                    source_types.add(event_type)

    return sorted(source_types)


def build_enrichment_record(
    indicator,
    indicator_type,
    classification,
    events
):
    """Build a consistent enrichment record."""

    return {
        "indicator": indicator,
        "type": indicator_type,
        "classification": classification,
        "reputation_status": "Not checked",
        "source_event_types": find_source_events(indicator, events),
        "analyst_guidance": (
            "Validate the indicator using approved threat-intelligence "
            "sources and investigate its surrounding activity."
        ),
    }


def enrich_iocs(iocs, events=None):
    """
    Enrich extracted IOCs with basic technical context.

    This function does not determine whether an indicator is malicious.
    """

    if not isinstance(iocs, dict):
        raise TypeError("iocs must be a dictionary")

    if events is None:
        events = []

    if not isinstance(events, list):
        raise TypeError("events must be a list")

    enriched = {
        "ip_addresses": [],
        "domains": [],
        "urls": [],
        "file_hashes": [],
    }

    for address in iocs.get("ip_addresses", []):
        enriched["ip_addresses"].append(
            build_enrichment_record(
                address,
                "IP address",
                classify_ip(address),
                events,
            )
        )

    for domain in iocs.get("domains", []):
        enriched["domains"].append(
            build_enrichment_record(
                domain,
                "Domain",
                classify_domain(domain),
                events,
            )
        )

    for url in iocs.get("urls", []):
        enriched["urls"].append(
            build_enrichment_record(
                url,
                "URL",
                classify_url(url),
                events,
            )
        )

    for file_hash in iocs.get("file_hashes", []):
        enriched["file_hashes"].append(
            build_enrichment_record(
                file_hash,
                "File hash",
                classify_hash(file_hash),
                events,
            )
        )

    return enriched
