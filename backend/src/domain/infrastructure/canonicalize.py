"""Canonicalization rules for every entity the infrastructure graph names.

The graph is meant to be a stable, deterministic representation: the same
underlying domain, IP, ASN, registrar, or nameserver must always normalize
to the same identity, regardless of which provider observed it, what casing
it arrived in, or whether DNS handed back a trailing root dot. Everything
here is a pure function — no I/O, no provider knowledge — so it can be unit
tested directly and reused anywhere graph identity is computed (see
`domain/infrastructure/identity.py`).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re

_ASN_DIGITS = re.compile(r"\d+")
_SLUG_INVALID_CHARS = re.compile(r"[^a-z0-9]+")


def canonical_domain(hostname: str) -> str:
    """Canonicalize a hostname/domain observed from any provider.

    - trims whitespace and a trailing root dot ("example.com." == "example.com")
    - lowercases
    - normalizes a Unicode (IDN) label to its punycode ("xn--...") form, so
      a domain observed once as Unicode and once as already-punycode still
      canonicalize to the same value

    Does not validate that the result is a well-formed hostname — callers
    are responsible for handing this well-formed input; this only makes
    equivalent inputs compare equal. Safe to call on a wildcard SAN entry
    ("*.example.com") too — the "*" is preserved as-is; stripping it is a
    separate, explicit decision (see `is_wildcard_san` / `wildcard_base_domain`).
    """
    value = hostname.strip().rstrip(".").lower()
    if not value or value.isascii():
        return value
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        # Not every Unicode string is valid IDNA input (stray punctuation,
        # empty labels, ...). Falling back to the lowercased original beats
        # raising out of what's meant to be a simple normalization helper.
        return value


def hostname_self_variants(hostname: str) -> set[str]:
    """The names that refer to the investigated target itself.

    Used to decide which entries in a certificate's SAN list are *other*
    domains rather than the target restated. Three byte-identical copies of
    this set previously lived in `graph/builder.py` and both CT providers —
    identical today, which is exactly the arrangement that quietly stops being
    identical.

    `www.` is treated as the same target because a certificate covering both
    `example.com` and `www.example.com` has not thereby revealed a second
    domain. No other prefix is folded: `mail.example.com` genuinely is a
    different name.
    """
    canonical = canonical_domain(hostname)
    bare = canonical.removeprefix("www.")
    return {canonical, bare, f"www.{bare}"}


def canonical_nameserver(hostname: str) -> str:
    """Nameservers are hostnames — same normalization as a domain."""
    return canonical_domain(hostname)


def is_wildcard_san(name: str) -> bool:
    return name.startswith("*.")


def wildcard_base_domain(name: str) -> str:
    """The canonical domain a wildcard SAN like `*.example.com` would cover.

    For metadata/documentation purposes only. A wildcard SAN is evidence
    about a *pattern*, not a literal domain — see the graph builder for why
    this is never used to create a Domain node on its own.
    """
    return canonical_domain(name.removeprefix("*."))


def canonical_ip(value: str) -> str:
    """Canonicalize an IPv4/IPv6 address so textual variants (leading
    zeros, IPv6 shorthand, mixed-case hex) always produce the same identity.

    Raises `ValueError` for anything that isn't a valid IP literal —
    callers should treat that as "don't build a node for this", not swallow
    it into a fabricated identity.
    """
    return ipaddress.ip_address(value.strip()).compressed


def canonical_asn(value: str) -> str:
    """`'AS12345'`, `'as 12345'`, `'12345'`, `' AS12345 '` all -> `'AS12345'`.

    Raises `ValueError` if no digits are found at all.
    """
    match = _ASN_DIGITS.search(value)
    if not match:
        raise ValueError(f"'{value}' does not contain an ASN number")
    return f"AS{int(match.group())}"


def canonical_registrar_identity(*, name: str | None, registrar_id: str | None) -> str:
    """Prefer a stable registrar ID (RDAP's IANA Registrar ID, where
    available) over a name-based identity. Names alone risk conflating two
    differently-formatted mentions of the same registrar, or — worse —
    collapsing two genuinely different registrars that happen to share a
    naming convention. Falls back to a conservatively slugified name (no
    suffix-stripping, no fuzzy matching) only when no stable ID exists.
    """
    if registrar_id and registrar_id.strip():
        return f"iana-{registrar_id.strip()}"
    if name and name.strip():
        slug = _SLUG_INVALID_CHARS.sub("-", name.strip().lower()).strip("-")
        return f"name-{slug}" if slug else "unknown"
    return "unknown"


def certificate_identity(*, certificate_id: str | None, issuer: str | None, serial_number: str | None) -> str:
    """The strongest stable certificate identifier available from the
    current CT model. Prefers the CT provider's own record ID (e.g.
    crt.sh's per-certificate database ID, stable across queries) — a
    serial number alone is only unique per-issuer, never globally, so it's
    only used as a fallback and always paired with the issuer.
    """
    if certificate_id and certificate_id.strip():
        return f"ctid-{certificate_id.strip()}"
    if serial_number and serial_number.strip():
        issuer_part = (issuer or "unknown-issuer").strip().lower()
        digest = hashlib.sha256(f"{issuer_part}|{serial_number.strip()}".encode()).hexdigest()[:16]
        return f"serial-{digest}"
    return "unknown"
