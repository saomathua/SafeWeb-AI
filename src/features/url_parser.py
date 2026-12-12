"""Safe, offline URL validation, RFC-3986 canonicalization, and parsing module.

Security guarantees:
- Pure string/RFC parsing only; NEVER performs DNS lookups, HTTP requests,
  socket connections, or shell invocations.
- Uses `tldextract` in strict offline mode (`suffix_list_urls=()`, `cache_dir=False`)
  with its bundled Mozilla Public Suffix List snapshot.
- Applies consistent canonicalization across both training and inference:
  1. RFC 3986 Section 6.2.3 root empty-path equivalence (bare '/' -> '').
  2. Removal of redundant leading 'www.' host alias when `tldextract` confirms
     'www' is a subdomain rather than the registered domain, mitigating the
     100%-`www.` collection artifact observed in PhiUSIIL benign URLs (ADR-006).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

from src.features.config import DEFAULT_PORTS
from src.utils.config import (
    ALLOWED_SCHEMES,
    DISALLOWED_SCHEMES,
    MAX_URL_LENGTH,
    MIN_URL_LENGTH,
)

# Offline-only public suffix extractor (zero network calls)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=False)

_SCHEME_WITH_SLASHES_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://")
_BARE_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")
_HEX_IPV4_RE = re.compile(r"^(0x[0-9a-fA-F]{1,8})(\.0x[0-9a-fA-F]{1,8}){0,3}$")
_DECIMAL_IP_RE = re.compile(r"^\d{8,10}$")
_OCTAL_IPV4_RE = re.compile(r"^0[0-7]{1,3}(\.0?[0-7]{1,3}){3}$")


class URLValidationError(ValueError):
    """Raised when an input URL fails security or structural validation."""


@dataclass(frozen=True)
class ParsedURL:
    """Structured offline representation of a parsed and canonicalized URL."""

    raw_url: str
    canonical_url: str
    explicit_scheme: str
    effective_scheme: str
    raw_hostname: str
    hostname: str  # Lowercased ASCII/Punycode canonical hostname (redundant 'www.' removed)
    subdomain: str
    domain: str
    suffix: str
    registered_domain: str
    port: int | None
    has_invalid_port: bool
    has_custom_port: bool
    has_ip_address: bool
    has_punycode: bool
    has_userinfo: bool
    path: str
    query: str
    fragment: str


def _is_ip_host(host: str) -> bool:
    """Return True if host is an IPv4, IPv6, decimal 32-bit IP, hex IP, or octal IP."""
    if not host:
        return False
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass

    if _DECIMAL_IP_RE.match(clean):
        try:
            val = int(clean)
            if 0 <= val <= 0xFFFFFFFF:
                return True
        except ValueError:
            pass

    if _HEX_IPV4_RE.match(clean):
        return True

    if _OCTAL_IPV4_RE.match(clean):
        return True

    return False


def _to_punycode_hostname(raw_host: str) -> tuple[str, bool]:
    """Normalize a hostname to lowercase ASCII Punycode and detect IDN/Punycode usage."""
    if not raw_host:
        return "", False

    lower_raw = raw_host.lower().rstrip(".")
    has_non_ascii = any(ord(ch) > 127 for ch in lower_raw)
    has_ace_prefix = any(label.startswith("xn--") for label in lower_raw.split("."))
    has_punycode = has_non_ascii or has_ace_prefix

    if not has_non_ascii:
        return lower_raw, has_punycode

    encoded_labels: list[str] = []
    for label in lower_raw.split("."):
        if not label:
            encoded_labels.append("")
            continue
        if all(ord(c) <= 127 for c in label):
            encoded_labels.append(label)
        else:
            try:
                encoded_labels.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                encoded_labels.append(label)
    return ".".join(encoded_labels), has_punycode


def _extract_host_and_port(netloc: str) -> tuple[str, str, int | None, bool, bool]:
    """Safely parse userinfo, host, port, invalid_port flag, and userinfo flag."""
    has_userinfo = "@" in netloc
    if has_userinfo:
        userinfo, hostport = netloc.rsplit("@", 1)
    else:
        userinfo, hostport = "", netloc

    if not hostport:
        return userinfo, "", None, False, has_userinfo

    # Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:8080
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            return userinfo, hostport.lstrip("["), None, True, has_userinfo
        host = hostport[1:end_bracket]
        remainder = hostport[end_bracket + 1 :]
        if not remainder:
            return userinfo, host, None, False, has_userinfo
        if remainder.startswith(":"):
            port_str = remainder[1:]
            if port_str.isdigit():
                port_val = int(port_str)
                if 1 <= port_val <= 65535:
                    return userinfo, host, port_val, False, has_userinfo
            return userinfo, host, None, True, has_userinfo
        return userinfo, host, None, True, has_userinfo

    # Regular host or host:port
    if ":" in hostport:
        if hostport.count(":") > 1:
            return userinfo, hostport, None, False, has_userinfo
        host, port_str = hostport.rsplit(":", 1)
        if port_str == "":
            return userinfo, host, None, False, has_userinfo
        if port_str.isdigit():
            port_val = int(port_str)
            if 1 <= port_val <= 65535:
                return userinfo, host, port_val, False, has_userinfo
        return userinfo, host, None, True, has_userinfo

    return userinfo, hostport, None, False, has_userinfo


def _detect_scheme(cleaned: str) -> tuple[str, str]:
    """Detect explicit scheme and prepare a URL string suitable for urlsplit."""
    m_slashes = _SCHEME_WITH_SLASHES_RE.match(cleaned)
    if m_slashes:
        scheme = m_slashes.group(1).lower()
        if scheme in DISALLOWED_SCHEMES or scheme not in ALLOWED_SCHEMES:
            raise URLValidationError(
                f"Unsupported or disallowed URL scheme '{scheme}'. Only http and https are allowed."
            )
        return scheme, cleaned

    m_bare = _BARE_SCHEME_RE.match(cleaned)
    if m_bare:
        prefix = m_bare.group(1).lower()
        rest = m_bare.group(2)
        if prefix in DISALLOWED_SCHEMES:
            raise URLValidationError(
                f"Disallowed URL scheme '{prefix}' is not permitted."
            )
        if prefix in ALLOWED_SCHEMES and not rest.startswith("//"):
            raise URLValidationError(
                "Malformed URL scheme: expected 'http://' or 'https://'."
            )
        port_candidate = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if not port_candidate.isdigit() and "." not in prefix:
            raise URLValidationError(
                f"Unsupported URL scheme '{prefix}'. Only http and https are allowed."
            )

    return "", f"http://{cleaned}"


def _build_canonical_url(
    explicit_scheme: str,
    userinfo: str,
    has_userinfo: bool,
    hostname: str,
    is_ipv6: bool,
    port: int | None,
    canonical_path: str,
    query: str,
    fragment: str,
) -> str:
    """Reassemble canonical URL preserving all security-relevant structure."""
    prefix = f"{explicit_scheme}://" if explicit_scheme else ""
    auth = f"{userinfo}@" if has_userinfo else ""
    host_repr = f"[{hostname}]" if is_ipv6 else hostname
    port_repr = f":{port}" if port is not None else ""
    query_repr = f"?{query}" if query else ""
    frag_repr = f"#{fragment}" if fragment else ""
    return f"{prefix}{auth}{host_repr}{port_repr}{canonical_path}{query_repr}{frag_repr}"


def validate_url(url: str) -> str:
    """Validate an untrusted user URL string and return the trimmed URL."""
    if not isinstance(url, str):
        raise URLValidationError("URL must be a string.")

    cleaned = url.strip()
    if not cleaned:
        raise URLValidationError("URL cannot be empty.")

    if len(cleaned) < MIN_URL_LENGTH:
        raise URLValidationError(
            f"URL is too short (minimum {MIN_URL_LENGTH} characters)."
        )

    if len(cleaned) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
        )

    for ch in cleaned:
        code = ord(ch)
        if code < 32 or code == 127:
            raise URLValidationError("URL contains illegal control characters.")
        if ch.isspace():
            raise URLValidationError("URL must not contain whitespace characters.")

    parsed = parse_url(cleaned, strict=True)
    if not parsed.hostname:
        raise URLValidationError("URL must contain a valid hostname.")

    if parsed.has_invalid_port:
        raise URLValidationError("URL contains an invalid port number.")

    if not parsed.has_ip_address and parsed.hostname != "localhost":
        if "." not in parsed.hostname:
            raise URLValidationError(
                "URL hostname must be a valid domain name or IP address."
            )
        labels = parsed.hostname.split(".")
        if any(len(lbl) == 0 for lbl in labels):
            raise URLValidationError("URL hostname contains empty domain labels.")
        for lbl in labels:
            if all(ord(c) <= 127 for c in lbl):
                if not re.match(r"^[a-zA-Z0-9_-]{1,63}$", lbl):
                    raise URLValidationError(
                        "URL hostname contains invalid characters."
                    )

    return cleaned


def parse_url(raw_url: str, strict: bool = False) -> ParsedURL:
    """Parse and canonicalize a URL offline into structured components."""
    if not isinstance(raw_url, str):
        if strict:
            raise URLValidationError("URL must be a string.")
        raw_url = ""

    cleaned = raw_url.strip()
    if strict:
        explicit_scheme, url_to_split = _detect_scheme(cleaned)
    else:
        m_slashes = _SCHEME_WITH_SLASHES_RE.match(cleaned)
        if m_slashes:
            explicit_scheme = m_slashes.group(1).lower()
            url_to_split = cleaned
        else:
            explicit_scheme = ""
            url_to_split = f"http://{cleaned}" if cleaned else "http://"

    try:
        split = urlsplit(url_to_split)
    except ValueError as exc:
        if strict:
            raise URLValidationError("URL syntax could not be parsed.") from exc
        return ParsedURL(
            raw_url=cleaned,
            canonical_url=cleaned,
            explicit_scheme=explicit_scheme,
            effective_scheme=explicit_scheme or "http",
            raw_hostname="",
            hostname="",
            subdomain="",
            domain="",
            suffix="",
            registered_domain="",
            port=None,
            has_invalid_port=True,
            has_custom_port=True,
            has_ip_address=False,
            has_punycode=False,
            has_userinfo="@" in cleaned,
            path="",
            query="",
            fragment="",
        )

    effective_scheme = (split.scheme or "http").lower()
    userinfo, raw_host, port, has_invalid_port, has_userinfo = _extract_host_and_port(
        split.netloc
    )
    norm_host, has_punycode = _to_punycode_hostname(raw_host)

    is_ip = _is_ip_host(norm_host)
    is_ipv6 = is_ip and ":" in norm_host

    if is_ip:
        subdomain = ""
        domain = norm_host
        suffix = ""
        registered_domain = norm_host
        canonical_host = norm_host
    elif norm_host:
        ext = _TLD_EXTRACTOR(norm_host)
        subdomain = ext.subdomain or ""
        domain = ext.domain or ""
        suffix = ext.suffix or ""
        if domain and suffix:
            registered_domain = f"{domain}.{suffix}"
        else:
            registered_domain = norm_host

        # Canonicalize redundant leading 'www.' subdomain alias (ADR-006)
        if subdomain == "www":
            subdomain = ""
            canonical_host = registered_domain
        elif subdomain.startswith("www."):
            subdomain = subdomain[4:]
            canonical_host = f"{subdomain}.{registered_domain}"
        else:
            canonical_host = norm_host
    else:
        subdomain = ""
        domain = ""
        suffix = ""
        registered_domain = ""
        canonical_host = ""

    # RFC 3986 Section 6.2.3: sole root '/' is equivalent to empty path ''
    raw_path = split.path or ""
    canonical_path = "" if raw_path == "/" else raw_path
    query = split.query or ""
    fragment = split.fragment or ""

    canonical_url = _build_canonical_url(
        explicit_scheme=explicit_scheme,
        userinfo=userinfo,
        has_userinfo=has_userinfo,
        hostname=canonical_host,
        is_ipv6=is_ipv6,
        port=port,
        canonical_path=canonical_path,
        query=query,
        fragment=fragment,
    )

    default_port = DEFAULT_PORTS.get(effective_scheme)
    has_custom_port = has_invalid_port or (port is not None and port != default_port)

    return ParsedURL(
        raw_url=cleaned,
        canonical_url=canonical_url,
        explicit_scheme=explicit_scheme,
        effective_scheme=effective_scheme,
        raw_hostname=raw_host,
        hostname=canonical_host,
        subdomain=subdomain,
        domain=domain,
        suffix=suffix,
        registered_domain=registered_domain,
        port=port,
        has_invalid_port=has_invalid_port,
        has_custom_port=has_custom_port,
        has_ip_address=is_ip,
        has_punycode=has_punycode,
        has_userinfo=has_userinfo,
        path=canonical_path,
        query=query,
        fragment=fragment,
    )


def extract_registered_domain(url: str) -> str:
    """Return canonical grouping key (registered domain / eTLD+1, or IP/host fallback)."""
    parsed = parse_url(url, strict=False)
    return parsed.registered_domain or parsed.hostname or "__unknown__"
