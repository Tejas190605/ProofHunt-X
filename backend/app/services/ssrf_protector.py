"""SSRF Protection and URL Safety Controls for ProofHunt X."""
import ipaddress
import socket
import logging
from typing import List, Tuple, Optional
from urllib.parse import urlparse, urljoin
import urllib.request
import http.client

logger = logging.getLogger(__name__)

# Reserved / Private IP Networks (IPv4 & IPv6)
BLOCKED_IP_NETWORKS = [
    # IPv4 Private / Loopback / Link-Local / Cloud Metadata
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),       # Carrier-Grade NAT
    ipaddress.ip_network("127.0.0.0/8"),         # Loopback
    ipaddress.ip_network("169.254.0.0/16"),       # Link-Local / Cloud Metadata (169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),       # Private RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),        # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),        # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),      # Private RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),       # Benchmark Testing
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),         # Multicast
    ipaddress.ip_network("240.0.0.0/4"),         # Reserved for Future Use
    ipaddress.ip_network("255.255.255.255/32"),  # Broadcast
    # IPv6
    ipaddress.ip_network("::1/128"),             # Loopback
    ipaddress.ip_network("::/128"),              # Unspecified
    ipaddress.ip_network("::ffff:0:0/96"),       # IPv4-mapped IPv6
    ipaddress.ip_network("64:ff9b::/96"),        # IPv4/IPv6 translation
    ipaddress.ip_network("100::/64"),            # Discard prefix
    ipaddress.ip_network("2001:db8::/32"),       # Documentation
    ipaddress.ip_network("fc00::/7"),            # Unique Local (ULA)
    ipaddress.ip_network("fe80::/10"),           # Link-Local
    ipaddress.ip_network("ff00::/8"),            # Multicast
]

# Explicitly blocked hostnames and TLDs
BLOCKED_HOSTNAMES = {
    "localhost",
    "loopback",
    "metadata.google.internal",
    "instance-data",
}

BLOCKED_HOSTNAME_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".localhost",
    ".intra",
)


class SSRFValidationError(ValueError):
    """Raised when a target URL fails SSRF safety validation."""
    pass


def is_ip_blocked(ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address belongs to any blocked/private/reserved range."""
    # Handle IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1)
    if isinstance(ip_addr, ipaddress.IPv6Address) and ip_addr.ipv4_mapped:
        ip_addr = ip_addr.ipv4_mapped

    if (
        ip_addr.is_private
        or ip_addr.is_loopback
        or ip_addr.is_link_local
        or ip_addr.is_multicast
        or ip_addr.is_reserved
        or ip_addr.is_unspecified
    ):
        return True

    for net in BLOCKED_IP_NETWORKS:
        try:
            if ip_addr in net:
                return True
        except TypeError:
            continue

    return False


def validate_hostname_ssrf(
    hostname: str,
    allow_private: bool = False,
    require_resolvable: bool = True,
) -> List[str]:
    """
    Resolve DNS for the given hostname and ensure NONE of the resolved IPs
    belong to private, loopback, or cloud metadata ranges.
    Returns list of resolved public IP addresses.
    """
    cleaned_host = hostname.strip().lower()
    if cleaned_host.startswith("[") and cleaned_host.endswith("]"):
        cleaned_host = cleaned_host[1:-1]

    # 1. Cloud metadata is ALWAYS permanently blocked, even if allow_private=True
    if cleaned_host in ("metadata.google.internal", "instance-data"):
        raise SSRFValidationError(f"Hostname '{hostname}' is a cloud metadata service (permanently blocked).")

    # 2. Check if hostname is already a raw IP literal
    raw_ip_obj = None
    try:
        raw_ip_obj = ipaddress.ip_address(cleaned_host)
    except ValueError:
        pass

    if raw_ip_obj is not None:
        if raw_ip_obj in ipaddress.ip_network("169.254.0.0/16"):
            raise SSRFValidationError(f"Cloud metadata IP '{cleaned_host}' is permanently blocked.")
        if not allow_private and is_ip_blocked(raw_ip_obj):
            raise SSRFValidationError(f"IP address '{cleaned_host}' is private/internal/reserved (SSRF blocked).")
        return [str(raw_ip_obj)]

    # 1b. Direct hostname blocklist for private environments
    if not allow_private:
        if cleaned_host in BLOCKED_HOSTNAMES:
            raise SSRFValidationError(f"Hostname '{hostname}' is a blocked loopback/internal alias.")

        for suffix in BLOCKED_HOSTNAME_SUFFIXES:
            if cleaned_host.endswith(suffix):
                raise SSRFValidationError(f"Hostname '{hostname}' uses private/internal domain suffix '{suffix}'.")

    # 2b. Check alternative integer/hex/octal encodings for IPv4
    alt_ip_obj = None
    try:
        if cleaned_host.isdigit():
            int_val = int(cleaned_host)
            if 0 <= int_val <= 0xFFFFFFFF:
                alt_ip_obj = ipaddress.IPv4Address(int_val)
        elif cleaned_host.lower().startswith("0x"):
            hex_val = int(cleaned_host, 16)
            if 0 <= hex_val <= 0xFFFFFFFF:
                alt_ip_obj = ipaddress.IPv4Address(hex_val)
        elif "." in cleaned_host:
            parts = cleaned_host.split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                int_parts = [int(p, 8) if p.startswith("0") and len(p) > 1 else int(p) for p in parts]
                if all(0 <= p <= 255 for p in int_parts):
                    constructed = f"{int_parts[0]}.{int_parts[1]}.{int_parts[2]}.{int_parts[3]}"
                    alt_ip_obj = ipaddress.ip_address(constructed)
    except (ValueError, OverflowError):
        pass

    if alt_ip_obj is not None:
        if alt_ip_obj in ipaddress.ip_network("169.254.0.0/16"):
            raise SSRFValidationError(f"Cloud metadata IP '{cleaned_host}' ({alt_ip_obj}) is permanently blocked.")
        if not allow_private and is_ip_blocked(alt_ip_obj):
            raise SSRFValidationError(f"Alternative/encoded IP '{cleaned_host}' ({alt_ip_obj}) is private/internal/reserved (SSRF blocked).")
        return [str(alt_ip_obj)]

    # 3. Resolve DNS
    try:
        addr_info = socket.getaddrinfo(cleaned_host, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except (socket.gaierror, socket.herror) as e:
        if not require_resolvable:
            # If not required to be immediately resolvable (e.g. scope registration or offline test), return empty
            return []
        raise SSRFValidationError(f"DNS resolution failed for '{hostname}': {str(e)}")
    except Exception as e:
        if not require_resolvable:
            return []
        raise SSRFValidationError(f"DNS lookup error for '{hostname}': {str(e)}")

    if not addr_info:
        if not require_resolvable:
            return []
        raise SSRFValidationError(f"No DNS records found for host '{hostname}'.")

    resolved_ips = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    # 4. Check each resolved IP
    if not allow_private:
        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if is_ip_blocked(ip_obj):
                    raise SSRFValidationError(
                        f"Host '{hostname}' resolved to blocked private/internal address {ip_str} (SSRF blocked)."
                    )
            except ValueError:
                raise SSRFValidationError(f"Invalid resolved IP '{ip_str}' for host '{hostname}'.")

    return resolved_ips


def validate_url_safety(
    url: str,
    allow_private: bool = False,
    require_resolvable: bool = True,
) -> Tuple[str, str, List[str]]:
    """
    Validate URL structure, protocol scheme, and DNS safety.
    Returns: (normalized_url, hostname, resolved_ips)
    """
    if not url or not isinstance(url, str):
        raise SSRFValidationError("URL must be a non-empty string.")

    cleaned_url = url.strip()
    if "\x00" in cleaned_url or "%00" in cleaned_url.lower():
        raise SSRFValidationError("URL contains null byte injection attempt.")
    if "\r" in cleaned_url or "\n" in cleaned_url or "%0d" in cleaned_url.lower() or "%0a" in cleaned_url.lower():
        raise SSRFValidationError("URL contains CRLF injection attempt.")

    if not cleaned_url.startswith(("http://", "https://")):
        cleaned_url = "https://" + cleaned_url

    parsed = urlparse(cleaned_url)
    if parsed.scheme not in ("http", "https"):
        raise SSRFValidationError(f"Unsupported protocol scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFValidationError("Invalid URL: Missing hostname.")

    resolved_ips = validate_hostname_ssrf(
        hostname,
        allow_private=allow_private,
        require_resolvable=require_resolvable,
    )
    return cleaned_url, hostname, resolved_ips


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Custom HTTP redirect handler that enforces SSRF checks on every redirect hop."""

    def __init__(self, max_redirects: int = 5, allow_private: bool = False):
        super().__init__()
        self.max_redirects = max_redirects
        self.allow_private = allow_private
        self.redirect_count = 0
        self.redirect_history: List[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_count += 1
        if self.redirect_count > self.max_redirects:
            raise SSRFValidationError(f"Exceeded maximum redirect limit of {self.max_redirects} hops.")

        # Re-resolve and validate new redirect URL
        resolved_newurl = urljoin(req.full_url, newurl)
        validate_url_safety(resolved_newurl, allow_private=self.allow_private)
        self.redirect_history.append(resolved_newurl)

        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_fetch_url(
    url: str,
    max_bytes: int = 2 * 1024 * 1024,  # Max 2 MB response body
    timeout: float = 8.0,
    allow_private: bool = False,
    custom_headers: Optional[dict] = None,
) -> dict:
    """
    Safely fetch a public URL with SSRF protection, strict timeouts, max redirect limits,
    and memory-safe chunked reading.
    Returns dictionary with status_code, final_url, headers, redirect_history, and html_text.
    """
    normalized_url, hostname, resolved_ips = validate_url_safety(url, allow_private=allow_private)

    headers = {
        "User-Agent": "ProofHuntX-AuditEngine/1.0 (+http://127.0.0.1; ethical security research)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    if custom_headers:
        headers.update(custom_headers)

    req = urllib.request.Request(normalized_url, headers=headers)
    redirect_handler = SafeRedirectHandler(max_redirects=5, allow_private=allow_private)
    opener = urllib.request.build_opener(redirect_handler)

    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = resp.status
            final_url = resp.geturl()
            resp_headers = dict(resp.headers)

            # Chunked read up to max_bytes
            content_chunks = []
            bytes_read = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > max_bytes:
                    logger.warning("Truncated response body for %s: exceeded %s bytes limit", normalized_url, max_bytes)
                    content_chunks.append(chunk[: max_bytes - (bytes_read - len(chunk))])
                    break
                content_chunks.append(chunk)

            raw_bytes = b"".join(content_chunks)
            charset = resp.headers.get_content_charset() or "utf-8"
            html_text = raw_bytes.decode(charset, errors="replace")

            return {
                "success": True,
                "status_code": status_code,
                "initial_url": normalized_url,
                "final_url": final_url,
                "redirects": redirect_handler.redirect_history,
                "headers": resp_headers,
                "body": html_text,
                "resolved_ips": resolved_ips,
            }
    except (SSRFValidationError, urllib.error.URLError) as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, SSRFValidationError) or "SSRF" in str(e) or "blocked" in str(e) or "redirect" in str(e):
            return {
                "success": False,
                "error_type": "SSRF_BLOCKED",
                "error": str(reason),
                "initial_url": normalized_url,
            }
        return {
            "success": False,
            "error_type": "FETCH_FAILED",
            "error": str(e),
            "initial_url": normalized_url,
        }
    except urllib.error.HTTPError as e:
        # HTTP errors like 401, 403, 404, 500 still contain useful header metadata
        return {
            "success": True,
            "status_code": e.code,
            "initial_url": normalized_url,
            "final_url": e.geturl() if hasattr(e, "geturl") else normalized_url,
            "redirects": redirect_handler.redirect_history,
            "headers": dict(e.headers) if hasattr(e, "headers") else {},
            "body": e.read(16384).decode("utf-8", errors="replace") if hasattr(e, "read") else "",
            "resolved_ips": resolved_ips,
        }
    except Exception as e:
        return {
            "success": False,
            "error_type": "FETCH_FAILED",
            "error": str(e),
            "initial_url": normalized_url,
        }
