from __future__ import annotations

import pytest

from domain.errors import InvalidUrlError
from services.investigation.url_normalization import normalize_url


class TestValidation:
    @pytest.mark.parametrize(
        "raw_url",
        [
            "",
            "   ",
            "not a url",
            "ftp://example.com",
            "javascript:alert(1)",
            "https://",
            "https:///path-no-host",
            "https://nohostatall",
            "x" * 2049,
        ],
    )
    def test_rejects_invalid_input(self, raw_url: str) -> None:
        with pytest.raises(InvalidUrlError):
            normalize_url(raw_url)

    def test_error_carries_a_stable_code(self) -> None:
        with pytest.raises(InvalidUrlError) as exc_info:
            normalize_url("ftp://example.com")
        assert exc_info.value.code == "INVALID_URL"

    def test_accepts_localhost(self) -> None:
        result = normalize_url("http://localhost:3000/path")
        assert result.hostname == "localhost"

    def test_rejects_a_bare_tld_with_only_a_trailing_dot(self) -> None:
        """"com." strips down to "com" — a bare TLD, not a complete hostname."""
        with pytest.raises(InvalidUrlError):
            normalize_url("https://com./login")


class TestNormalization:
    def test_lowercases_hostname_only(self) -> None:
        result = normalize_url("https://Example.COM/Login?x=1")
        assert result.hostname == "example.com"
        assert "Login" in result.path  # path casing is preserved

    def test_strips_fragment(self) -> None:
        result = normalize_url("https://example.com/path#section")
        assert "#" not in result.canonical
        assert result.canonical == "https://example.com/path"

    def test_preserves_query_string(self) -> None:
        result = normalize_url("https://example.com/login?next=/account&ref=email")
        assert result.query == "next=/account&ref=email"
        assert result.canonical.endswith("?next=/account&ref=email")

    def test_preserves_explicit_port(self) -> None:
        result = normalize_url("http://example.com:8080/a")
        assert result.port == 8080
        assert result.canonical == "http://example.com:8080/a"

    def test_no_port_when_not_specified(self) -> None:
        result = normalize_url("https://example.com")
        assert result.port is None
        assert ":" not in result.canonical.removeprefix("https://")

    def test_trims_surrounding_whitespace(self) -> None:
        result = normalize_url("  https://example.com/path  ")
        assert result.canonical == "https://example.com/path"

    def test_original_is_preserved_verbatim(self) -> None:
        raw = "https://Example.com/Path?x=1#frag"
        result = normalize_url(raw)
        assert result.original == raw

    def test_same_input_is_deterministic(self) -> None:
        assert normalize_url("https://example.com/a") == normalize_url("https://example.com/a")

    def test_does_not_add_a_trailing_slash(self) -> None:
        result = normalize_url("https://example.com")
        assert result.canonical == "https://example.com"

    def test_strips_a_trailing_root_dot_from_the_hostname(self) -> None:
        """A fully-qualified "example.com." is DNS-equivalent to "example.com"
        — left in, it silently breaks RDAP's TLD extraction
        ("example.com.".rsplit(".", 1)[-1] is "", not "com")."""
        result = normalize_url("https://example.com./login")
        assert result.hostname == "example.com"
        assert result.canonical == "https://example.com/login"

    def test_trailing_root_dot_and_uppercase_both_normalize(self) -> None:
        result = normalize_url("https://EXAMPLE.COM./login")
        assert result.hostname == "example.com"

    def test_localhost_with_a_trailing_dot_still_normalizes_to_localhost(self) -> None:
        result = normalize_url("http://localhost./path")
        assert result.hostname == "localhost"


class TestIpLiteralHosts:
    """Regression: IPv6-literal URLs were rejected outright.

    `urlsplit(...).hostname` strips the brackets from an IPv6 authority, so
    "https://[::1]/" arrives here as "::1" — no dot, not "localhost" — and
    the "hostname does not look complete" heuristic threw it out. These are
    valid http(s) URLs (RFC 3986 §3.2.2), and the ASN provider already has
    an explicit IPv6 code path, so rejecting them was a plain defect.
    """

    @pytest.mark.parametrize(
        ("raw_url", "expected_hostname", "expected_canonical"),
        [
            ("http://[::1]/", "::1", "http://[::1]/"),
            (
                "https://[2606:2800:220:1:248:1893:25c8:1946]/x",
                "2606:2800:220:1:248:1893:25c8:1946",
                "https://[2606:2800:220:1:248:1893:25c8:1946]/x",
            ),
            ("https://[2001:db8::1]:8443/p", "2001:db8::1", "https://[2001:db8::1]:8443/p"),
        ],
    )
    def test_accepts_ipv6_literals_and_rebrackets_the_canonical_form(
        self, raw_url: str, expected_hostname: str, expected_canonical: str
    ) -> None:
        result = normalize_url(raw_url)

        assert result.hostname == expected_hostname
        # Without brackets the reassembled canonical URL is unparseable —
        # the colons read as a port separator.
        assert result.canonical == expected_canonical

    def test_ipv4_literals_still_work(self) -> None:
        assert normalize_url("https://93.184.216.34/x").hostname == "93.184.216.34"

    def test_the_completeness_heuristic_still_rejects_bare_labels(self) -> None:
        """The IPv6 carve-out must not weaken the single-label check."""
        with pytest.raises(InvalidUrlError):
            normalize_url("https://notahost/")
