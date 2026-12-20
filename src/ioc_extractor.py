
import ipaddress
import re
from urllib.parse import urlsplit


# Match HTTP and HTTPS URLs.
URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>]+",
    re.IGNORECASE
)

# Match possible IPv4 addresses.
IP_PATTERN = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
)

# Match MD5, SHA-1 and SHA-256 hexadecimal hashes.
HASH_PATTERN = re.compile(
    r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})(?![A-Fa-f0-9])"
)

# Match domain-like names.
DOMAIN_PATTERN = re.compile(
    r"(?<![\w@.-])"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
    r"(?![\w-])"
)

# These suffixes are commonly used by files rather than domains.
NON_DOMAIN_SUFFIXES = {
    "exe", "dll", "ps1", "bat", "cmd", "msi",
    "txt", "log", "json", "xml", "csv", "py",
    "java", "class", "doc", "docx", "xls", "xlsx",
    "ppt", "pptx", "pdf"
}


def _clean_url(value):
    """
    Remove punctuation that commonly appears after URLs in log text.
    """

    return value.rstrip(".,;:!?)]}>")


def _is_valid_ipv4(value):
    """
    Validate an IPv4 address.
    """

    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def _extract_text_values(value):
    """
    Recursively collect string values from event dictionaries.
    """

    values = []

    if isinstance(value, str):
        values.append(value)

    elif isinstance(value, dict):
        for nested_value in value.values():
            values.extend(_extract_text_values(nested_value))

    elif isinstance(value, (list, tuple, set)):
        for nested_value in value:
            values.extend(_extract_text_values(nested_value))

    return values


def extract_iocs(events):
    """
    Extract unique IPv4 addresses, domains, URLs and file hashes.

    Args:
        events: A list of normalized security event dictionaries.

    Returns:
        Dictionary containing four lists:
            ip_addresses
            domains
            urls
            file_hashes

    Important:
        Extracted indicators are not automatically malicious.
        Threat-intelligence validation is a separate process.
    """

    ip_addresses = set()
    domains = set()
    urls = set()
    file_hashes = set()

    for event in events:

        if not isinstance(event, dict):
            continue

        text_values = _extract_text_values(event)

        for text in text_values:

            # Extract URLs.
            for match in URL_PATTERN.findall(text):

                url = _clean_url(match)

                if not url:
                    continue

                urls.add(url)

                # Extract the hostname from the URL.
                try:
                    hostname = urlsplit(url).hostname

                    if hostname:
                        hostname = hostname.lower()

                        if not _is_valid_ipv4(hostname):
                            domains.add(hostname)

                except ValueError:
                    pass

            # Extract and validate IPv4 addresses.
            for match in IP_PATTERN.findall(text):

                if _is_valid_ipv4(match):
                    ip_addresses.add(
                        str(ipaddress.IPv4Address(match))
                    )

            # Extract possible domains.
            for match in DOMAIN_PATTERN.findall(text):

                domain = match.lower()
                suffix = domain.rsplit(".", 1)[-1]

                if suffix not in NON_DOMAIN_SUFFIXES:
                    domains.add(domain)

            # Extract file hashes.
            for match in HASH_PATTERN.findall(text):
                file_hashes.add(match.lower())

    return {
        "ip_addresses": sorted(ip_addresses),
        "domains": sorted(domains),
        "urls": sorted(urls),
        "file_hashes": sorted(file_hashes)
    }
