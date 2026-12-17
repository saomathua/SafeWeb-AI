"""Unit tests for safe offline URL validation and parsing (`src/features/url_parser.py`)."""

from __future__ import annotations

import pytest

from src.features.url_parser import (
    URLValidationError,
    extract_registered_domain,
    parse_url,
    validate_url,
)
from src.utils.config import MAX_URL_LENGTH


class TestValidateURL:
    """Happy-path and adversarial/malformed input validation tests."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://www.google.com",
            "https://google.com/",
            "http://example.org/login?user=alice",
            "example.com/path/to/page",
            "www.university.edu.vn/portal",
            "http://192.168.1.1/admin",
            "http://192.168.1.1:8080/login",
            "https://[2001:db8::1]:8443/verify",
            "https://münchen.de/konto",
            "https://xn--pypal-4ve.com/signin",
            "http://google.com@evil.xyz/account",
            "https://sub.domain.co.uk/a%20b?x=1&y=2#frag",
        ],
    )
    def test_valid_urls_pass(self, url: str) -> None:
        cleaned = validate_url(f"  {url}  ")
        assert cleaned == url

    @pytest.mark.parametrize(
        "bad_url,expected_msg",
        [
            ("", "empty"),
            ("   ", "empty"),
            ("a.b", "short"),
            ("https://example.com/" + "a" * MAX_URL_LENGTH, "maximum allowed length"),
            ("http://example.com/path\r\nInjected: 1", "control characters"),
            ("http://example.com/\x00null", "control characters"),
            ("http://example.com/has space", "whitespace"),
            ("javascript:alert(1)", "Disallowed URL scheme"),
            ("JAVASCRIPT:alert('xss')", "Disallowed URL scheme"),
            ("data:text/html,<script>alert(1)</script>", "Disallowed URL scheme"),
            ("file:///etc/passwd", "Unsupported or disallowed URL scheme"),
            ("vbscript:msgbox(1)", "Disallowed URL scheme"),
            ("ftp://files.example.com/pub", "Unsupported or disallowed URL scheme"),
            ("http:example.com", "Malformed URL scheme"),
            ("notadomain", "valid domain"),
            ("http:///", "valid hostname"),
            ("http://example..com/path", "empty domain labels"),
            ("http://example.com:99999/path", "invalid port"),
            ("http://example.com:abc/path", "invalid port"),
            ("http://exa$mple.com/path", "invalid characters"),
        ],
    )
    def test_invalid_or_dangerous_urls_rejected(
        self, bad_url: str, expected_msg: str
    ) -> None:
        with pytest.raises(URLValidationError, match=expected_msg):
            validate_url(bad_url)

    def test_non_string_rejected(self) -> None:
        with pytest.raises(URLValidationError, match="string"):
            validate_url(None)  # type: ignore[arg-type]


class TestParseURL:
    """Detailed parsing behavior across standard and tricky URL structures."""

    def test_rfc3986_and_www_canonicalization_equivalence(self) -> None:
        p1 = parse_url("https://www.google.com/", strict=True)
        p2 = parse_url("https://www.google.com", strict=True)
        p3 = parse_url("https://google.com", strict=True)
        p4 = parse_url("HTTPS://GOOGLE.COM/", strict=True)

        assert p1.canonical_url == p2.canonical_url == p3.canonical_url == p4.canonical_url
        assert p1.canonical_url == "https://google.com"
        assert p1.hostname == "google.com"
        assert p1.registered_domain == "google.com"
        assert p1.subdomain == ""
        assert p1.path == ""

    def test_www_as_registered_domain_not_stripped(self) -> None:
        p = parse_url("https://www.co.uk/home", strict=True)
        assert p.registered_domain == "www.co.uk"
        assert p.hostname == "www.co.uk"
        assert p.subdomain == ""

    def test_missing_scheme_handled(self) -> None:
        p = parse_url("login.paypal-check.xyz/verify", strict=True)
        assert p.explicit_scheme == ""
        assert p.effective_scheme == "http"
        assert p.hostname == "login.paypal-check.xyz"
        assert p.registered_domain == "paypal-check.xyz"
        assert p.subdomain == "login"
        assert p.path == "/verify"

    def test_ip_hosts_ipv4_ipv6_decimal_hex(self) -> None:
        for ip_url in [
            "http://192.168.1.10/login",
            "https://[2001:db8::1]:8443/verify",
            "http://2130706433/admin",
            "http://0x7f.0x00.0x00.0x01/test",
        ]:
            p = parse_url(ip_url, strict=True)
            assert p.has_ip_address is True
            assert p.subdomain == ""

    def test_unicode_and_punycode_idn(self) -> None:
        p_uni = parse_url("https://münchen.de/konto", strict=True)
        assert p_uni.has_punycode is True
        assert p_uni.hostname == "xn--mnchen-3ya.de"
        assert p_uni.registered_domain == "xn--mnchen-3ya.de"

        p_ace = parse_url("https://xn--pypal-4ve.com/login", strict=True)
        assert p_ace.has_punycode is True
        assert p_ace.registered_domain == "xn--pypal-4ve.com"

    def test_at_symbol_userinfo_extracts_real_host(self) -> None:
        p = parse_url("http://trusted-bank.com@evil-phish.tk/login", strict=True)
        assert p.has_userinfo is True
        assert p.hostname == "evil-phish.tk"
        assert p.registered_domain == "evil-phish.tk"

    def test_custom_and_default_ports(self) -> None:
        assert parse_url("http://example.com:80/a", strict=True).has_custom_port is False
        assert parse_url("https://example.com:443/a", strict=True).has_custom_port is False
        assert parse_url("http://example.com:8080/a", strict=True).has_custom_port is True
        assert parse_url("http://example.com:443/a", strict=True).has_custom_port is True
        assert parse_url("https://example.com:8443/a", strict=True).has_custom_port is True

    def test_multi_level_public_suffix(self) -> None:
        assert extract_registered_domain("https://a.b.university.ac.uk/x") == "university.ac.uk"
        assert extract_registered_domain("https://portal.vnu.edu.vn/") == "vnu.edu.vn"
