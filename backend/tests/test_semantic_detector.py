"""The semantic detector's rules, and the boundaries they must respect.

The detector is a deterministic lexical baseline over the hostname — three
scoring rules and one reported-only count — deliberately not a model. It
exists to give the future learned semantic model an honest comparison, which
only works if it stays a *pure* function of the URL string: no infrastructure
input, no label input, no per-domain table, no randomness.

The bug class these lock down is token boundaries. Both token rules used a
bare `token in hostname` substring test, which has no notion of where a word
starts or ends, so a brand or keyword spelled inside a longer unrelated word
fired the rule at full weight:

    pineapple.example          -> "apple"      -> 45 pts, CRITICAL finding
    purchase.com               -> "chase"      -> 45 pts, CRITICAL finding
    login.microsoftonline.com  -> "microsoft"  -> 45 pts, CRITICAL finding
    accountants.example        -> "account"    -> 20 pts
    bloginfo.example           -> "login"      -> 20 pts

Brand impersonation is the heaviest weight in the module, so this was the
single largest false-positive source in the product.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path

import pytest

from services.detection.heuristics import (
    BRAND_DOMAINS,
    CREDENTIAL_KEYWORDS,
    LOW_COST_TLDS,
    assess_hostname,
    hostname_tokens,
    matched_brand_for,
)
from services.detection.semantic import LexicalSemanticDetector
from services.investigation.url_normalization import normalize_url

_MAX_SCORE = 45.0 + 20.0 + 15.0  # brand + credential keyword + low-cost TLD


class TestBrandTokenBoundaries:
    """A brand must appear as a *whole token*, not merely be spelled inside a
    longer word."""

    @pytest.mark.parametrize(
        "hostname",
        [
            "pineapple.example",  # apple
            "snapplebeverages.example",  # apple
            "applepie.example",  # apple
            "notapple.test",  # apple
            "purchase.com",  # chase — a real registered domain
            "chaser.example",  # chase
            "amazonia.example",  # amazon
            "googles.example",  # google
            "microsoftonline.com",  # microsoft
        ],
    )
    def test_a_brand_spelled_inside_a_longer_word_is_not_impersonation(self, hostname: str) -> None:
        assert matched_brand_for(hostname) is None
        assert assess_hostname(hostname).matched_brand is None

    @pytest.mark.parametrize(
        "hostname,expected",
        [
            ("evil-microsoft.example", "microsoft"),
            ("microsoft-login.example", "microsoft"),
            ("paypal-login.example", "paypal"),
            ("secure-paypal.example", "paypal"),
            ("google.com.evil.test", "google"),
            ("secure-apple-id.click", "apple"),
            ("supermarket-chase.example", "chase"),  # a real, separate token
            ("microsoft.example.attacker.test", "microsoft"),
        ],
    )
    def test_a_brand_as_its_own_token_outside_the_brands_domain_still_matches(
        self, hostname: str, expected: str
    ) -> None:
        assert matched_brand_for(hostname) == expected

    @pytest.mark.parametrize(
        "hostname",
        [
            "microsoft.com",
            "support.microsoft.com",
            "google.com",
            "docs.google.com",
            "apple.com",
            "photos.apple.com",
            "amazon.com",
            "aws.amazon.com",
            "paypal.com",
        ],
    )
    def test_a_brands_own_domain_and_subdomains_are_never_impersonation(self, hostname: str) -> None:
        assert matched_brand_for(hostname) is None

    def test_the_microsoftonline_case_is_resolved_structurally(self) -> None:
        """`login.microsoftonline.com` used to score 65 with a CRITICAL brand-
        impersonation finding. It resolves because `microsoftonline` is a
        different token from `microsoft` — not because the domain is on any
        list. Nothing here grants a domain an exemption."""
        assessment = assess_hostname("login.microsoftonline.com")

        assert assessment.matched_brand is None
        assert "microsoftonline" in hostname_tokens("login.microsoftonline.com")
        assert "microsoft" not in hostname_tokens("login.microsoftonline.com")
        # The login token is still reported — honestly, at its own weight.
        assert assessment.credential_keyword == "login"
        assert assessment.score == 20.0

    def test_no_domain_receives_a_scoring_exemption(self) -> None:
        """The brand list is a *reference* list, not a trust list. Every entry
        is excluded only by the structural `_is_within` rule, which applies to
        any hostname."""
        assert assess_hostname("microsoft.com.attacker.test").matched_brand == "microsoft"
        assert assess_hostname("paypal.com.evil.example").matched_brand == "paypal"


class TestCredentialKeywordTokenBoundaries:
    @pytest.mark.parametrize(
        "hostname",
        [
            "bloginfo.example",  # login
            "accountants.example",  # account
            "myaccountant.test",  # account
            "insecure-lab.test",  # secure
            "confirmation-bias.example",  # confirm
            "walletbrand.example",  # wallet
            "verifying.example",  # verify
            "updated-news.example",  # update
        ],
    )
    def test_a_keyword_spelled_inside_a_longer_word_does_not_fire(self, hostname: str) -> None:
        assert assess_hostname(hostname).credential_keyword is None

    @pytest.mark.parametrize(
        "hostname,expected",
        [
            # Which keyword is *reported* when several are present follows
            # `CREDENTIAL_KEYWORDS` order, not the order they appear in the
            # hostname — deterministic either way, and the weight is per-rule
            # rather than per-keyword, so the score is unaffected.
            ("secure-login.example", "login"),
            ("account-update.example", "account"),
            ("login.example.com", "login"),
            ("verify-now.test", "verify"),
            ("my-wallet-app.test", "wallet"),
        ],
    )
    def test_a_keyword_as_its_own_token_fires(self, hostname: str, expected: str) -> None:
        assert assess_hostname(hostname).credential_keyword == expected

    def test_which_keyword_is_reported_is_deterministic(self) -> None:
        assert {assess_hostname("secure-login-verify.example").credential_keyword for _ in range(50)} == {"login"}


class TestScoreMathematics:
    def test_weights_are_the_documented_constants(self) -> None:
        assert assess_hostname("evil-microsoft.example").score == 45.0
        assert assess_hostname("login.example.test").score == 20.0
        assert assess_hostname("nothing.xyz").score == 15.0

    def test_rules_are_independent_and_additive(self) -> None:
        assert assess_hostname("microsoft-login.xyz").score == _MAX_SCORE

    def test_score_never_leaves_its_bounds(self) -> None:
        crowded = "secure-login-verify-account-update-signin-wallet-confirm-paypal-microsoft-google.xyz"
        assert assess_hostname(crowded).score == _MAX_SCORE

        for hostname in ["", ".", "...", "--.--", "a", "x" * 300 + ".com", "1.2.3.4", "xn--a.xn--b"]:
            assert 0.0 <= assess_hostname(hostname).score <= _MAX_SCORE

    def test_one_underlying_fact_cannot_be_counted_twice(self) -> None:
        """Each rule contributes at most once however many times its condition
        is spelled in the hostname."""
        once = assess_hostname("login.example.test").score
        many = assess_hostname("login-login-login.login.example.test").score
        assert once == many == 20.0

        one_brand = assess_hostname("paypal.example.test").score
        two_brands = assess_hostname("paypal-google-apple.example.test").score
        assert one_brand == two_brands == 45.0


class TestOnlyTheHostnameIsRead:
    """§5: the detector reads `NormalizedUrl.hostname` and nothing else. Any
    finding text implying otherwise describes evidence never examined."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://example.com",
            "http://example.com",
            "https://example.com:8443",
            "https://example.com/login-verify-paypal",
            "https://example.com/?q=paypal-login",
            "https://example.com#paypal-login",
            "https://example.com/%2Flogin%2Fpaypal",
            "https://example.com/%252Flogin",
        ],
    )
    def test_scheme_port_path_query_and_fragment_never_change_the_score(self, url: str) -> None:
        signal = asyncio.run(LexicalSemanticDetector().predict(normalize_url(url)))
        assert signal.score == 0.0
        assert not [f for f in signal.features if f.name in {"brand_lookalike", "suspicious_keyword"}]


class TestSubdomainDepth:
    @pytest.mark.parametrize(
        "hostname,expected",
        [
            ("example.com", 0),
            ("www.example.com", 1),
            ("a.b.example.com", 2),
            ("a.b.c.d.example.com", 4),
            ("com", 0),
            ("example.com.", 0),  # a root dot is not a subdomain level
            ("a.b.example.com.", 2),
        ],
    )
    def test_depth_counts_subdomains_not_dots(self, hostname: str, expected: int) -> None:
        assert assess_hostname(hostname).subdomain_depth == expected

    def test_depth_agrees_with_the_ml_encoders_identically_named_feature(self) -> None:
        """Two parts of the codebase computed "subdomain depth" and disagreed
        by one. `ml/graphsage/features.py` uses `max(0, labels - 2)`; this
        asserts the heuristic matches it."""
        for hostname in ["example.com", "www.example.com", "a.b.c.example.com"]:
            encoder_definition = max(0, len(hostname.split(".")) - 2)
            assert assess_hostname(hostname).subdomain_depth == encoder_definition

    def test_depth_is_reported_but_never_scored(self) -> None:
        shallow = assess_hostname("example.com")
        deep = assess_hostname("a.b.c.d.e.f.g.example.com")
        assert deep.subdomain_depth > shallow.subdomain_depth
        assert deep.score == shallow.score == 0.0


class TestInternationalizedDomainsAreNotAutomaticallySuspicious:
    @pytest.mark.parametrize("hostname", ["xn--mnchen-3ya.de", "xn--80ak6aa92e.com", "xn--e1afmkfd.xn--p1ai"])
    def test_punycode_alone_never_fires_a_rule(self, hostname: str) -> None:
        assessment = assess_hostname(hostname)
        assert assessment.score == 0.0
        assert assessment.matched_brand is None
        assert assessment.credential_keyword is None


class TestDeterminismAndPurity:
    def test_repeated_evaluation_is_byte_identical(self) -> None:
        results = {assess_hostname("secure-paypal-verify.xyz") for _ in range(100)}
        assert len(results) == 1

    def test_an_intervening_evaluation_does_not_change_a_later_one(self) -> None:
        """§20: no module-level mutable state, no cached token set."""
        first = assess_hostname("wikipedia.org")
        assess_hostname("secure-paypal-verify.xyz")
        assess_hostname("google-login.top")
        assert assess_hostname("wikipedia.org") == first

    def test_configuration_tables_are_immutable(self) -> None:
        for table in (CREDENTIAL_KEYWORDS, BRAND_DOMAINS, LOW_COST_TLDS):
            assert isinstance(table, tuple)


class TestSemanticIsolation:
    """§18/§19: the semantic modality must stay independently measurable, so
    it may not read infrastructure, graph or label data. Asserted structurally
    — a behavioural test cannot prove the absence of a dependency."""

    _FORBIDDEN = (
        "providers",
        "services.enrichment",
        "services.graph",
        "domain.infrastructure",
        "domain.findings",
        "repositories",
        "ml",
    )

    @pytest.mark.parametrize(
        "path",
        ["src/services/detection/heuristics.py", "src/services/detection/semantic.py"],
    )
    def test_the_semantic_modules_import_no_infrastructure_or_label_source(self, path: str) -> None:
        tree = ast.parse(Path(path).read_text())
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")

        for module in imported:
            for forbidden in self._FORBIDDEN:
                assert not module.startswith(forbidden), f"{path} imports {module}"

    def test_the_detector_takes_only_a_normalized_url(self) -> None:
        import inspect

        parameters = inspect.signature(LexicalSemanticDetector.predict).parameters
        assert list(parameters) == ["self", "url"]

    def test_identical_urls_score_identically_regardless_of_any_external_context(self) -> None:
        """A label, verdict or provider result cannot reach the detector —
        there is no argument for one."""
        a = asyncio.run(LexicalSemanticDetector().predict(normalize_url("https://paypal-login.example")))
        b = asyncio.run(LexicalSemanticDetector().predict(normalize_url("https://paypal-login.example")))
        assert a.score == b.score
        assert [(f.name, f.value) for f in a.features] == [(f.name, f.value) for f in b.features]
