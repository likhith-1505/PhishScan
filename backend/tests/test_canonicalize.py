from __future__ import annotations

import pytest

from domain.infrastructure.canonicalize import (
    canonical_asn,
    canonical_domain,
    canonical_ip,
    canonical_nameserver,
    canonical_registrar_identity,
    certificate_identity,
    is_wildcard_san,
    wildcard_base_domain,
)


class TestCanonicalDomain:
    """Part C.1 — domain normalization."""

    def test_trailing_dot_is_equivalent_to_no_trailing_dot(self) -> None:
        assert canonical_domain("EXAMPLE.COM.") == canonical_domain("example.com")

    def test_lowercases(self) -> None:
        assert canonical_domain("Example.COM") == "example.com"

    def test_trims_surrounding_whitespace(self) -> None:
        assert canonical_domain("  example.com  ") == "example.com"

    def test_unicode_idn_normalizes_to_punycode(self) -> None:
        assert canonical_domain("münchen.de") == "xn--mnchen-3ya.de"

    def test_already_punycode_input_is_unaffected(self) -> None:
        assert canonical_domain("xn--mnchen-3ya.de") == "xn--mnchen-3ya.de"

    def test_unicode_and_punycode_forms_of_the_same_domain_match(self) -> None:
        assert canonical_domain("münchen.de") == canonical_domain("XN--MNCHEN-3YA.DE")

    def test_empty_string_does_not_raise(self) -> None:
        assert canonical_domain("") == ""

    def test_wildcard_prefix_is_preserved(self) -> None:
        """Canonicalizing a wildcard SAN string doesn't strip the marker —
        that's a separate, explicit decision (`wildcard_base_domain`)."""
        assert canonical_domain("*.EXAMPLE.COM") == "*.example.com"


class TestWildcardSan:
    def test_recognizes_wildcard_entries(self) -> None:
        assert is_wildcard_san("*.example.com") is True

    def test_does_not_flag_a_literal_domain(self) -> None:
        assert is_wildcard_san("example.com") is False

    def test_does_not_flag_a_domain_that_merely_contains_an_asterisk_later(self) -> None:
        assert is_wildcard_san("sub.example.com") is False

    def test_wildcard_base_domain_strips_the_marker_and_canonicalizes(self) -> None:
        assert wildcard_base_domain("*.EXAMPLE.COM.") == "example.com"


class TestCanonicalIp:
    """Part C.2 — IP normalization."""

    def test_ipv4_passes_through(self) -> None:
        assert canonical_ip("1.2.3.4") == "1.2.3.4"

    def test_ipv4_leading_whitespace_is_trimmed(self) -> None:
        assert canonical_ip("  1.2.3.4  ") == "1.2.3.4"

    def test_ipv6_shorthand_and_full_form_match(self) -> None:
        full = "2606:4700:0010:0000:0000:0000:6814:179a"
        short = "2606:4700:10::6814:179a"
        assert canonical_ip(full) == canonical_ip(short)

    def test_ipv6_uppercase_and_lowercase_hex_match(self) -> None:
        assert canonical_ip("2606:4700:10::6814:179A") == canonical_ip("2606:4700:10::6814:179a")

    def test_invalid_literal_raises(self) -> None:
        with pytest.raises(ValueError):
            canonical_ip("not-an-ip")


class TestCanonicalAsn:
    """Part C.3 — ASN normalization."""

    def test_already_canonical(self) -> None:
        assert canonical_asn("AS12345") == "AS12345"

    def test_lowercase_prefix(self) -> None:
        assert canonical_asn("as12345") == "AS12345"

    def test_whitespace_between_prefix_and_digits(self) -> None:
        assert canonical_asn("AS 12345") == "AS12345"

    def test_bare_digits_get_the_prefix_added(self) -> None:
        assert canonical_asn("12345") == "AS12345"

    def test_leading_zeros_are_stripped(self) -> None:
        assert canonical_asn("AS012345") == "AS12345"

    def test_surrounding_whitespace(self) -> None:
        assert canonical_asn("  AS12345  ") == "AS12345"

    def test_no_digits_raises(self) -> None:
        with pytest.raises(ValueError):
            canonical_asn("unknown")


class TestCanonicalRegistrarIdentity:
    """Part C.4 — registrar normalization."""

    def test_prefers_registrar_id_over_name(self) -> None:
        identity = canonical_registrar_identity(name="Example Registrar, LLC", registrar_id="376")
        assert identity == "iana-376"

    def test_same_registrar_id_is_stable_regardless_of_name_formatting(self) -> None:
        a = canonical_registrar_identity(name="Example Registrar, LLC", registrar_id="376")
        b = canonical_registrar_identity(name="EXAMPLE REGISTRAR LLC.", registrar_id="376")
        assert a == b

    def test_falls_back_to_slugified_name_when_no_id(self) -> None:
        identity = canonical_registrar_identity(name="Example Registrar, LLC", registrar_id=None)
        assert identity == "name-example-registrar-llc"

    def test_does_not_conflate_differently_named_registrars(self) -> None:
        """Conservative normalization: no suffix-stripping or fuzzy matching
        that could merge two genuinely different registrars."""
        a = canonical_registrar_identity(name="Example Registrar, LLC", registrar_id=None)
        b = canonical_registrar_identity(name="Another Registrar, LLC", registrar_id=None)
        assert a != b

    def test_no_name_or_id_is_unknown_not_a_crash(self) -> None:
        assert canonical_registrar_identity(name=None, registrar_id=None) == "unknown"


class TestCanonicalNameserver:
    """Part C.5 — nameserver normalization."""

    def test_trailing_dot_and_case(self) -> None:
        assert canonical_nameserver("NS1.EXAMPLE.COM.") == "ns1.example.com"

    def test_matches_canonical_domain_rules(self) -> None:
        assert canonical_nameserver("ns1.example.com") == canonical_nameserver("NS1.EXAMPLE.COM.")


class TestCertificateIdentity:
    """Part C.6 — certificate identity."""

    def test_prefers_ct_certificate_id(self) -> None:
        identity = certificate_identity(certificate_id="12345", issuer="Let's Encrypt", serial_number="ABCDEF")
        assert identity == "ctid-12345"

    def test_does_not_use_issuer_or_common_name_alone(self) -> None:
        """Two different certs from the same issuer must not collide."""
        a = certificate_identity(certificate_id="1", issuer="Let's Encrypt", serial_number="AAA")
        b = certificate_identity(certificate_id="2", issuer="Let's Encrypt", serial_number="BBB")
        assert a != b

    def test_falls_back_to_issuer_plus_serial_when_no_certificate_id(self) -> None:
        identity = certificate_identity(certificate_id=None, issuer="Let's Encrypt", serial_number="ABCDEF")
        assert identity.startswith("serial-")

    def test_same_serial_from_different_issuers_does_not_collide(self) -> None:
        """Serial numbers are only unique per-issuer — the fallback must pair them with the issuer."""
        a = certificate_identity(certificate_id=None, issuer="CA One", serial_number="SAME")
        b = certificate_identity(certificate_id=None, issuer="CA Two", serial_number="SAME")
        assert a != b

    def test_no_identifying_information_is_unknown_not_a_crash(self) -> None:
        assert certificate_identity(certificate_id=None, issuer=None, serial_number=None) == "unknown"
