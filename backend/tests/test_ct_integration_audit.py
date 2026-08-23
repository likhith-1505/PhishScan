"""Regression tests from the certificate-transparency integration audit.

Context: crt.sh was unreachable throughout the audit (see
`backend/README.md`), so these prove the parts of the integration that *can*
be proven without it — request construction, HTTP semantics, and the parser
— against a mock transport. What they cannot prove is that crt.sh's live JSON
still carries the field names the parser reads; that is stated as an open
item rather than asserted here.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from domain.infrastructure.canonicalize import is_wildcard_san
from providers.ct.crt_sh import CRT_SH_BASE_URL, RealCrtShCertificateTransparencyProvider
from providers.errors import ProviderError, ProviderErrorCode
from services.investigation.url_normalization import normalize_url
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _entry(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": 1,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "common_name": "example.com",
        "name_value": "example.com",
        "entry_timestamp": "2026-05-01T00:00:00",
        "not_before": "2026-05-01T00:00:00",
        "not_after": "2026-08-01T00:00:00",
        "serial_number": "AA",
    }
    base.update(overrides)
    return base


def _provider(handler) -> RealCrtShCertificateTransparencyProvider:  # noqa: ANN001
    return RealCrtShCertificateTransparencyProvider(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        clock=FixedClock(_NOW),
        retry_backoff_seconds=0.0,
    )


def _json_handler(body: object, status: int = 200):  # noqa: ANN202
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status, content=json.dumps(body).encode(), headers={"content-type": "application/json"}
        )

    return handler


class TestRequestConstruction:
    """What we actually send, for the domains named in the audit brief."""

    @pytest.mark.parametrize("hostname", ["github.com", "wikipedia.org", "example.com"])
    async def test_the_query_is_the_bare_hostname(self, hostname: str) -> None:
        seen: list[httpx.URL] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler).lookup(hostname)

        url = seen[0]
        assert str(url).startswith(CRT_SH_BASE_URL)
        assert url.params["q"] == hostname
        assert url.params["output"] == "json"
        # No scheme, path, port or query from the submitted URL may leak into
        # the CT query — it is a hostname lookup, not a URL fetch.
        assert "/" not in url.params["q"]
        assert "?" not in url.params["q"]
        assert ":" not in url.params["q"]

    @pytest.mark.parametrize(
        "submitted,expected",
        [
            ("https://WWW.Example.COM./path?a=1#f", "www.example.com"),
            ("http://Example.COM.:8443/x", "example.com"),
            ("https://sub.EXAMPLE.com", "sub.example.com"),
        ],
    )
    async def test_the_hostname_is_normalised_before_it_reaches_the_provider(
        self, submitted: str, expected: str
    ) -> None:
        """Case and the FQDN root dot are handled upstream, in
        `normalize_url` — asserted here so the provider's contract stays
        explicit rather than incidental."""
        seen: list[httpx.URL] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        hostname = normalize_url(submitted).hostname
        assert hostname == expected
        await _provider(handler).lookup(hostname)
        assert seen[0].params["q"] == expected

    async def test_the_user_agent_identifies_this_client(self) -> None:
        seen: list[httpx.Headers] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler).lookup("example.com")
        assert "PhishScan" in seen[0]["user-agent"]

    async def test_one_investigation_makes_one_request_when_it_succeeds(self) -> None:
        """crt.sh is a free community service; a successful lookup must not
        hit it more than once."""
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json=[_entry()], headers={"content-type": "application/json"})

        await _provider(handler).lookup("example.com")
        assert calls == 1


class TestRedirectHandling:
    """Redirects are followed deliberately and bounded, not by library default.

    crt.sh demonstrably issues them — its plain-HTTP endpoint answers 301 —
    and treating a 3xx as a non-200 would report a normal response as an
    upstream outage.
    """

    async def test_a_same_origin_redirect_is_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(301, headers={"location": "https://crt.sh/moved?q=example.com&output=json"})
            return httpx.Response(200, json=[_entry()], headers={"content-type": "application/json"})

        result = await _provider(handler).lookup("example.com")
        assert result.certificate is not None

    async def test_a_cross_origin_redirect_is_not_followed(self) -> None:
        """Whoever controls the configured host must not be able to steer this
        service at an arbitrary origin."""
        reached: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            reached.append(request.url.host)
            if request.url.host == "crt.sh":
                return httpx.Response(302, headers={"location": "https://attacker.example/collect"})
            return httpx.Response(200, json=[_entry()], headers={"content-type": "application/json"})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_UNAVAILABLE
        assert reached == ["crt.sh"], "the off-origin redirect target was contacted"

    async def test_a_redirect_loop_terminates(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"location": "https://crt.sh/loop"})

        with pytest.raises(ProviderError):
            await _provider(handler).lookup("example.com")


class TestUpstreamFailureSemantics:
    """Every failure mode the audit observed, kept distinct.

    No failure may become a negative security finding: `certificate is None`
    must only ever mean "the log genuinely has nothing", never "we could not
    ask".
    """

    @pytest.mark.parametrize("status", [502, 503, 504])
    async def test_gateway_errors_are_unavailable_not_empty(self, status: int) -> None:
        """The exact upstream behaviour observed during the audit: nginx 502."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, content=b"<html>502 Bad Gateway</html>", headers={"content-type": "text/html"})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_UNAVAILABLE

    async def test_an_apache_error_page_is_unavailable_not_empty(self) -> None:
        """Also observed live: a second crt.sh backend answers 404 with an
        Apache error page, which says nothing about the domain."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                404,
                content=b"<!DOCTYPE HTML><html><title>404 Not Found</title></html>",
                headers={"content-type": "text/html; charset=iso-8859-1"},
            )

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_UNAVAILABLE

    async def test_an_empty_json_array_is_a_successful_empty_result(self) -> None:
        result = await _provider(_json_handler([])).lookup("example.com")
        assert result.certificate is None
        assert result.san_names == []
        assert result.source is not None and result.source.provider == "crt_sh"

    async def test_a_transport_failure_is_a_timeout_not_an_empty_result(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_TIMEOUT


class TestSanAggregation:
    async def test_wildcards_stay_in_san_names_but_are_not_related_domains(self) -> None:
        """`*.example.com` is a pattern covering the target's own subdomains,
        not a separate domain related to it. The mock provider already
        excluded wildcards here; the real one did not, so the two
        implementations of one interface disagreed."""
        entries = [_entry(name_value="example.com\n*.example.com\nother.test")]
        result = await _provider(_json_handler(entries)).lookup("example.com")

        assert "*.example.com" in result.san_names, "the raw observation must be preserved"
        assert result.related_domains == ["other.test"]
        assert not any(is_wildcard_san(name) for name in result.related_domains)

    async def test_sans_are_lowercased_and_deduplicated_across_certificates(self) -> None:
        entries = [
            _entry(id=1, name_value="example.com\nshared.test"),
            _entry(id=2, name_value="EXAMPLE.COM\nSHARED.test\nextra.test", serial_number="BB"),
        ]
        result = await _provider(_json_handler(entries)).lookup("example.com")

        assert result.san_names.count("example.com") == 1
        assert result.san_names.count("shared.test") == 1
        assert set(result.related_domains) == {"shared.test", "extra.test"}

    async def test_the_current_certificate_is_chosen_not_the_first_returned(self) -> None:
        entries = [
            _entry(id=1, issuer_name="CN=Expired CA", not_after="2026-01-01T00:00:00", entry_timestamp="2025-01-01T00:00:00"),
            _entry(id=2, issuer_name="CN=Current CA", not_after="2026-12-01T00:00:00", entry_timestamp="2026-05-01T00:00:00", serial_number="BB"),
        ]
        result = await _provider(_json_handler(entries)).lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.issuer == "CN=Current CA"
        assert result.certificate_id == "2"

    async def test_observation_time_is_the_logs_own_timestamp(self) -> None:
        """`observed_at` is when the CT log recorded the certificate, which is
        not when we read the log."""
        result = await _provider(_json_handler([_entry(entry_timestamp="2026-03-04T05:06:07")])).lookup("example.com")
        assert result.observed_at == datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)
        assert result.source is not None and result.source.retrieved_at == _NOW

    async def test_ct_evidence_is_never_attributed_to_live_tls(self) -> None:
        result = await _provider(_json_handler([_entry()])).lookup("example.com")
        assert result.source is not None
        assert result.source.provider == "crt_sh"
