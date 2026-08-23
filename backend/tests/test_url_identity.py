"""URL normalization and target identity.

The success criterion this file encodes:

    ONE USER INPUT -> ONE CANONICAL TARGET IDENTITY
                   -> CONSISTENT DOWNSTREAM REPRESENTATION

`normalize_url` is the single authoritative normalization boundary. Everything
downstream — DNS, RDAP, both CT providers, graph node identity, the repository
record — consumes `NormalizedUrl.hostname` and must agree with it exactly.
`TestEveryConsumerAgrees` proves that by capturing what each one would actually
send, rather than asserting it in prose.
"""

from __future__ import annotations

import contextlib

import httpx
import pytest

from domain.errors import InvalidUrlError
from domain.infrastructure.canonicalize import canonical_domain
from domain.infrastructure.identity import domain_node_id
from services.investigation.url_normalization import normalize_url


class TestPercentEncodingCannotBypassValidation:
    """A percent-encoded hostname walked past every guard.

    `urlsplit` does not decode the host, so `%00` sailed through the
    control-character check, `%0d%0a` through the whitespace check, and
    `ex%C3%A4mple.com` was never IDNA-encoded — reaching DNS, RDAP and both CT
    services as a literal `%`-containing string.
    """

    @pytest.mark.parametrize(
        "url,expected",
        [
            ("https://%65xample.com", "example.com"),  # %65 is "e"
            ("https://EX%41MPLE.com", "example.com"),  # %41 is "A"
            ("https://ex%C3%A4mple.com", "xn--exmple-cua.com"),  # UTF-8 for exämple.com
        ],
    )
    def test_a_percent_encoded_hostname_decodes_to_its_real_identity(self, url: str, expected: str) -> None:
        assert normalize_url(url).hostname == expected

    @pytest.mark.parametrize(
        "url",
        [
            "https://exa%00mple.com",  # NUL
            "https://exa%0d%0ample.com",  # CRLF
            "https://exa%09mple.com",  # TAB
            "https://exa%1fmple.com",  # C0
            "https://exa%7fmple.com",  # DEL
        ],
    )
    def test_percent_encoded_control_characters_are_rejected(self, url: str) -> None:
        with pytest.raises(InvalidUrlError):
            normalize_url(url)

    def test_malformed_percent_encoding_in_a_hostname_is_rejected(self) -> None:
        """`unquote` passes `%zz` through untouched, leaving a literal `%` that
        cannot appear in a hostname."""
        with pytest.raises(InvalidUrlError):
            normalize_url("https://exa%zzmple.com")

    def test_a_path_keeps_its_encoding(self) -> None:
        """Only the hostname is decoded. A path is opaque and its encoding is
        meaningful — decoding it would change what was requested."""
        normalized = normalize_url("https://example.com/%2e%2e%2f?a=%20")
        assert normalized.hostname == "example.com"
        assert "%2e%2e%2f" in normalized.canonical
        assert "%20" in normalized.canonical


class TestHostnamesDnsCannotRepresentAreRejected:
    """An empty label reached dnspython, which raises `EmptyLabel` from inside
    the resolver. An invalid name should be refused where the user can be told
    why, not surface downstream as a provider error reading like a fact about
    the domain."""

    @pytest.mark.parametrize(
        "url", ["https://example..com", "https://.example.com", "https://..example.com", "https://a..b.com"]
    )
    def test_empty_labels_are_rejected(self, url: str) -> None:
        with pytest.raises(InvalidUrlError, match="empty label"):
            normalize_url(url)

    def test_an_over_long_label_is_rejected(self) -> None:
        with pytest.raises(InvalidUrlError, match="63"):
            normalize_url("https://" + "a" * 64 + ".com")

    def test_an_over_long_hostname_is_rejected(self) -> None:
        with pytest.raises(InvalidUrlError, match="253"):
            normalize_url("https://" + "a." * 130 + "com")

    def test_a_hostname_that_only_becomes_too_long_after_idna_encoding_is_rejected(self) -> None:
        """Punycode expands: 40 single-character IDN labels are 83 characters
        as Unicode and over 253 encoded, so the length check has to run again
        after encoding. (Per-*label* overflow is caught by the IDNA codec
        itself, which raises before this check is reached.)"""
        hostname = ".".join(["ä"] * 40) + ".com"
        assert len(hostname) < 253, "the test case must be under the limit before encoding"
        with pytest.raises(InvalidUrlError, match="253"):
            normalize_url(f"https://{hostname}")

    def test_a_label_too_long_even_before_encoding_is_rejected_by_the_codec(self) -> None:
        with pytest.raises(InvalidUrlError):
            normalize_url("https://" + "ä" * 60 + ".com")

    def test_a_trailing_root_dot_is_still_accepted_and_stripped(self) -> None:
        """The FQDN marker is not an empty label — it must survive the new
        check that rejects genuinely empty ones."""
        assert normalize_url("https://example.com./path").hostname == "example.com"
        assert normalize_url("https://example.com...").hostname == "example.com"


class TestNormalizationInvariants:
    _VALID = [
        "https://example.com",
        "http://example.com/a/b?c=1",
        "HTTPS://EXAMPLE.COM./Path",
        "https://münchen.de",
        "https://ехample.com",
        "https://例子.测试",
        "https://xn--mnchen-3ya.de",
        "https://a.b.example.com",
        "https://192.0.2.1",
        "https://[2001:db8::1]:8443",
        "https://%65xample.com",
        "https://user:pass@example.com",
    ]

    @pytest.mark.parametrize("url", _VALID)
    def test_the_hostname_is_pure_ascii(self, url: str) -> None:
        hostname = normalize_url(url).hostname
        assert hostname.isascii(), f"{hostname!r} would be re-encoded differently by each provider"
        assert "%" not in hostname

    @pytest.mark.parametrize("url", _VALID)
    def test_normalization_is_idempotent(self, url: str) -> None:
        once = normalize_url(url)
        twice = normalize_url(once.canonical)
        assert once.hostname == twice.hostname
        assert once.canonical == twice.canonical

    @pytest.mark.parametrize("url", _VALID)
    def test_normalization_is_deterministic(self, url: str) -> None:
        assert normalize_url(url) == normalize_url(url)

    @pytest.mark.parametrize("url", _VALID)
    def test_the_hostname_is_already_canonical(self, url: str) -> None:
        """`canonical_domain` is what graph identity is derived from. If it
        would change the hostname, the name queried and the node built are
        different domains — which is exactly the defect this file guards."""
        hostname = normalize_url(url).hostname
        assert hostname == canonical_domain(hostname)

    @pytest.mark.parametrize(
        "invalid",
        [
            "https://example..com",
            "https://exa%00mple.com",
            "https://exa mple.com",
            "https://",
            "http://",
            "://example.com",
            "https://example.com:99999",
        ],
    )
    def test_normalization_never_turns_an_invalid_host_into_a_valid_one(self, invalid: str) -> None:
        with pytest.raises(InvalidUrlError):
            normalize_url(invalid)

    def test_embedded_credentials_are_discarded_and_the_real_host_survives(self) -> None:
        """`https://evil.test@example.com` is a request to example.com. The
        userinfo is a display trick, not part of the target."""
        assert normalize_url("https://evil.test@example.com/p").hostname == "example.com"
        assert "evil.test" not in normalize_url("https://evil.test@example.com/p").canonical

    def test_the_fragment_is_dropped_because_it_never_reaches_a_server(self) -> None:
        for url in ("https://example.com/#f", "https://example.com/#", "https://example.com/"):
            assert normalize_url(url).canonical == "https://example.com/"


class TestTargetIdentity:
    def test_the_same_domain_reached_differently_shares_one_graph_identity(self) -> None:
        """Distinct URL observations, one domain identity. Scheme, port, path
        and casing do not make a different domain."""
        identities = {
            domain_node_id(normalize_url(url).hostname)
            for url in (
                "https://example.com",
                "http://example.com",
                "https://example.com/",
                "https://EXAMPLE.COM",
                "https://example.com./path?a=1#f",
                "https://example.com:8443",
                "https://%65xample.com",
                "https://user:pw@example.com",
            )
        }
        assert identities == {"domain:example.com"}

    def test_an_idn_and_its_punycode_are_one_identity(self) -> None:
        assert domain_node_id(normalize_url("https://münchen.de").hostname) == domain_node_id(
            normalize_url("https://xn--mnchen-3ya.de").hostname
        )

    def test_distinct_domains_never_collapse(self) -> None:
        """The inverse failure: normalization must not deduplicate targets that
        are genuinely different."""
        identities = {
            domain_node_id(normalize_url(url).hostname)
            for url in (
                "https://example.com",
                "https://www.example.com",
                "https://sub.example.com",
                "https://example.net",
                "https://notexample.com",
                "https://example.com.evil.test",
            )
        }
        assert len(identities) == 6


class TestEveryConsumerAgrees:
    """The core guarantee, proven by capturing what each consumer sends.

    A previous defect had exactly this shape: DNS silently IDNA-encoded, the
    graph canonicalized to punycode, and crt.sh and RDAP percent-encoded raw
    UTF-8 — four representations of one target.
    """

    @staticmethod
    async def _queried_hostnames(hostname: str) -> dict[str, str]:
        import dns.name

        from providers.ct.cert_spotter import RealCertSpotterCertificateTransparencyProvider
        from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
        from providers.rdap.client import RealRdapProvider

        seen: dict[str, str] = {"dns": dns.name.from_text(hostname).to_text().rstrip(".")}

        rdap_urls: list[str] = []

        def rdap_handler(request: httpx.Request) -> httpx.Response:
            rdap_urls.append(str(request.url))
            if "bootstrap" in str(request.url):
                return httpx.Response(200, json={"services": [[["com", "de", "test"], ["https://rdap.test/"]]]})
            return httpx.Response(404)

        rdap = RealRdapProvider(
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(rdap_handler)),
            bootstrap_url="https://bootstrap.test/dns.json",
        )
        # A 404 is expected; the URL it built is what this captures.
        with contextlib.suppress(Exception):
            await rdap.lookup(hostname)
        queries = [u for u in rdap_urls if "bootstrap" not in u]
        if queries:
            seen["rdap"] = queries[0].rsplit("/domain/", 1)[-1]

        def ok(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        crt_urls: list[httpx.URL] = []

        def crt_handler(request: httpx.Request) -> httpx.Response:
            crt_urls.append(request.url)
            return ok(request)

        await RealCrtShCertificateTransparencyProvider(
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(crt_handler))
        ).lookup(hostname)
        seen["crt_sh"] = crt_urls[0].params["q"]

        cs_urls: list[httpx.URL] = []

        def cs_handler(request: httpx.Request) -> httpx.Response:
            cs_urls.append(request.url)
            return ok(request)

        await RealCertSpotterCertificateTransparencyProvider(
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(cs_handler))
        ).lookup(hostname)
        seen["cert_spotter"] = cs_urls[0].params["domain"]

        seen["graph"] = domain_node_id(hostname).removeprefix("domain:")
        seen["canonical_domain"] = canonical_domain(hostname)
        return seen

    @pytest.mark.parametrize(
        "url",
        [
            "https://münchen.de/",
            "https://ехample.com/",
            "https://ex%C3%A4mple.com/",
            "https://%65xample.com",
            "https://EXAMPLE.COM./p",
            "https://例子.测试",
            "https://a.b.example.com",
        ],
    )
    async def test_every_downstream_consumer_receives_the_same_hostname(self, url: str) -> None:
        hostname = normalize_url(url).hostname
        queried = await self._queried_hostnames(hostname)

        assert queried, "no consumer was captured"
        disagreements = {name: value for name, value in queried.items() if value != hostname}
        assert disagreements == {}, f"{hostname!r} was represented differently by: {disagreements}"

    async def test_no_consumer_receives_raw_unicode_or_percent_encoding(self) -> None:
        for url in ("https://münchen.de/", "https://ex%C3%A4mple.com/"):
            hostname = normalize_url(url).hostname
            for name, value in (await self._queried_hostnames(hostname)).items():
                assert value.isascii(), f"{name} received non-ASCII: {value!r}"
                assert "%" not in value, f"{name} received percent-encoding: {value!r}"


class TestTargetIdentitySurvivesTheInvestigation:
    async def test_the_stored_record_carries_the_canonical_hostname(
        self, investigation_service
    ) -> None:  # noqa: ANN001
        """Repository identity, graph identity and the reported domain must all
        be the one canonical hostname — not the string the user typed."""
        result = await investigation_service.investigate("https://MÜNCHEN.de./path?a=1#frag")

        assert result.domain == "xn--mnchen-3ya.de"
        assert result.url == "https://MÜNCHEN.de./path?a=1#frag", "the user's own input is preserved"
        subject = next(n for n in result.infrastructure_graph.nodes if n.is_subject)
        assert subject.id == "domain:xn--mnchen-3ya.de"

        stored = await investigation_service.get(result.id)
        assert stored.domain == result.domain
        stored_subject = next(n for n in stored.infrastructure_graph.nodes if n.is_subject)
        assert stored_subject.id == subject.id

    async def test_two_spellings_of_one_target_produce_the_same_graph_identity(
        self, investigation_service
    ) -> None:  # noqa: ANN001
        """The end-to-end form of the identity guarantee: however the user
        spells it, the subject node is the same domain."""
        spellings = ["https://münchen.de", "https://xn--mnchen-3ya.de", "https://M%C3%9CNCHEN.DE./"]
        subjects = set()
        for url in spellings:
            result = await investigation_service.investigate(url)
            subjects.add(next(n for n in result.infrastructure_graph.nodes if n.is_subject).id)
        assert subjects == {"domain:xn--mnchen-3ya.de"}


class TestOneDefinitionOfTargetSelfVariants:
    """`graph/builder.py` and both CT providers each carried a byte-identical
    copy of "which names mean the target itself". Identical today is exactly
    the arrangement that quietly stops being identical."""

    def test_the_rule_lives_in_one_place(self) -> None:
        import pathlib

        src = pathlib.Path(__file__).resolve().parents[1] / "src"
        offenders = [
            path.relative_to(src).as_posix()
            for path in src.rglob("*.py")
            if "__pycache__" not in path.parts
            and 'removeprefix("www.")' in path.read_text()
            and path.name != "canonicalize.py"
        ]
        assert offenders == [], f"the www-variant rule was reimplemented in: {offenders}"

    def test_it_folds_www_and_nothing_else(self) -> None:
        from domain.infrastructure.canonicalize import hostname_self_variants

        assert hostname_self_variants("example.com") == {"example.com", "www.example.com"}
        assert hostname_self_variants("www.example.com") == {"example.com", "www.example.com"}
        # A different subdomain is a different name, not the target restated.
        assert "mail.example.com" not in hostname_self_variants("example.com")
        assert "example.com" not in hostname_self_variants("mail.example.com")

    def test_it_canonicalises_its_input(self) -> None:
        from domain.infrastructure.canonicalize import hostname_self_variants

        assert hostname_self_variants("EXAMPLE.COM.") == hostname_self_variants("example.com")
