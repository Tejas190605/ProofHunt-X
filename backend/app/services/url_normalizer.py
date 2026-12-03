"""URL Normalization and Validation Services for ProofHunt X."""
import re
from typing import Optional, Tuple, Dict, Any
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode


TRACKING_QUERY_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "_ga",
    "_gl",
    "ref",
    "source",
}

HOSTNAME_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


class InvalidURLException(ValueError):
    """Raised when URL syntax or structure is malformed."""
    pass


def normalize_url(raw_url: str, strip_tracking: bool = True) -> Dict[str, Any]:
    """
    Validate, sanitize, and normalize a URL into canonical representation.
    Returns dictionary with:
    - normalized_url: Full clean canonical URL (e.g. 'https://example.com/')
    - domain: Canonical domain / FQDN (e.g. 'example.com')
    - scheme: Protocol ('http' or 'https')
    - path: Standardized path
    - origin: Origin root ('https://example.com')
    - port: Optional custom port
    """
    if not raw_url or not isinstance(raw_url, str):
        raise InvalidURLException("Target URL cannot be empty.")

    cleaned = raw_url.strip()
    # Strip quotes if copied from CSV or text
    if (cleaned.startswith('"') and cleaned.endswith('"')) or (cleaned.startswith("'") and cleaned.endswith("'")):
        cleaned = cleaned[1:-1].strip()

    if not cleaned:
        raise InvalidURLException("Target URL cannot be empty after trimming.")

    # Prepend https scheme if protocol missing
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidURLException(f"Invalid protocol scheme '{scheme}'. Only HTTP and HTTPS are permitted.")

    netloc = parsed.netloc.lower()
    if not netloc:
        raise InvalidURLException(f"Malformed URL '{raw_url}': Hostname is missing.")

    # Split host and port
    if "@" in netloc:
        # Strip user:pass info
        _, netloc = netloc.split("@", 1)

    port = None
    if ":" in netloc:
        parts = netloc.split(":")
        host_part = parts[0]
        try:
            port = int(parts[1])
            if port <= 0 or port > 65535:
                raise InvalidURLException(f"Port number {port} is out of valid range (1-65535).")
            # Strip standard ports
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                netloc = host_part
                port = None
            else:
                netloc = f"{host_part}:{port}"
        except ValueError:
            raise InvalidURLException(f"Invalid port component in '{raw_url}'.")
    else:
        host_part = netloc

    # Strip trailing dot from FQDN
    if host_part.endswith("."):
        host_part = host_part[:-1]
        netloc = f"{host_part}:{port}" if port else host_part

    # Validate hostname syntax
    if not host_part or ("." not in host_part and host_part != "localhost"):
        raise InvalidURLException(f"Invalid domain name '{host_part}'.")

    # Path normalization
    path = parsed.path
    if not path or path == "":
        path = "/"
    else:
        # Collapse multiple adjacent slashes
        path = re.sub(r"/{2,}", "/", path)

    # Query params normalization
    query_string = ""
    if parsed.query:
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if strip_tracking:
            query_pairs = [(k, v) for k, v in query_pairs if k.lower() not in TRACKING_QUERY_PARAMS]
        if query_pairs:
            # Sort query parameters for canonical consistency
            query_pairs.sort(key=lambda x: x[0])
            query_string = urlencode(query_pairs)

    # Reconstruct normalized URL (fragments are removed for base target URLs)
    reconstructed = urlunparse((
        scheme,
        netloc,
        path,
        "",  # params
        query_string,
        "",  # fragment stripped
    ))

    origin = f"{scheme}://{netloc}"

    return {
        "raw_url": raw_url,
        "normalized_url": reconstructed,
        "domain": host_part,
        "origin": origin,
        "scheme": scheme,
        "port": port,
        "path": path,
    }

