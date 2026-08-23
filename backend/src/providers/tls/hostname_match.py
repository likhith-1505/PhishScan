"""RFC 6125 hostname matching against a certificate's DNS names.

Live TLS inspection deliberately runs with certificate verification disabled —
a phishing investigation has to be able to *see* an expired, self-signed or
mismatched certificate rather than have the handshake refuse it. That means
the check `check_hostname=True` would have performed has to be done here
instead, on the parsed certificate, and reported as evidence rather than
enforced.

The naive version of this check is a suffix comparison, and it is wrong in a
way that matters: `wrong.host.badssl.com`.endswith(`.badssl.com`) is True, but
the certificate presented there is `*.badssl.com`, which under RFC 6125
matches exactly one label and therefore does **not** cover it. A suffix check
would report a genuine mismatch as a match — on a host that exists
specifically to demonstrate the mismatch.
"""

from __future__ import annotations


def _matches_one(hostname: str, dns_name: str) -> bool:
    """Whether a single certificate DNS name covers `hostname`."""
    candidate = dns_name.strip().rstrip(".").lower()
    if not candidate:
        return False

    if not candidate.startswith("*."):
        return hostname == candidate

    # RFC 6125 §6.4.3: the wildcard is only valid as the complete leftmost
    # label, and it matches exactly one label — never a dot.
    suffix = candidate[2:]
    if not suffix or "*" in suffix:
        return False
    # A wildcard needs something to the right of it that is itself more than a
    # public suffix; `*.com` covering every .com domain is not a certificate
    # any CA issues, and honouring it would be a matching bug rather than
    # leniency.
    if suffix.count(".") < 1:
        return False
    if not hostname.endswith(f".{suffix}"):
        return False
    leftmost = hostname[: -len(suffix) - 1]
    return bool(leftmost) and "." not in leftmost


def certificate_covers_hostname(hostname: str, dns_names: list[str]) -> bool:
    """Whether any of the certificate's DNS names covers `hostname`.

    `hostname` is expected to be the canonical A-label form produced by
    `normalize_url` — already lowercased, root-dot stripped and punycoded — so
    no re-normalization happens here beyond defensive casefolding.

    Only subject alternative names are considered. The subject common name is
    deliberately ignored: RFC 2818 deprecated it for this purpose and RFC 6125
    §6.4.4 makes SAN authoritative whenever present, which it is on every
    certificate a public CA has issued for many years.
    """
    normalized = hostname.strip().rstrip(".").lower()
    if not normalized:
        return False
    return any(_matches_one(normalized, name) for name in dns_names)
