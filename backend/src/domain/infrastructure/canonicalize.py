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


_HOSTNAME_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def is_plausible_hostname(name: str) -> bool:
    """Whether `name` can be a DNS hostname at all.

    A SAN list is attacker-influenceable data: whoever requests a certificate
    chooses its names, and a CT log records what was issued without validating
    that every entry is a hostname. Entries like `not a hostname!`, `-`, or
    `a..b.com` were reaching the graph as Domain nodes, which is this service
    asserting the existence of infrastructure that cannot exist.

    Deliberately a *shape* check, not a registry check: two or more non-empty
    LDH labels, each at most 63 characters, no leading/trailing hyphen, total
    length within the DNS limit, and a non-numeric final label. Underscores are
    allowed because real certificates do carry `_`-prefixed service names. It
    answers "could this name be resolved", never "does this domain exist" —
    the latter is not knowable from a certificate, and guessing it would be the
    same fabrication this exists to prevent.

    Callers keep the raw SAN list intact regardless; this only gates whether a
    name is promoted to a claim about a domain.
    """
    value = name.strip().rstrip(".").lower()
    if not value or len(value) > 253:
        return False
    labels = value.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return False
    return all(_HOSTNAME_LABEL.match(label) for label in labels)


def related_domains_from_sans(hostname: str, san_names: list[str], *, limit: int) -> list[str]:
    """The *other* domains a certificate's SAN list reveals, canonically.

    One implementation for both CT providers and, transitively, the graph
    builder. They previously had three: crt.sh filtered wildcards with
    `is_wildcard_san`, Cert Spotter with a bare `startswith("*.")`, and neither
    canonicalized the surviving names — so a certificate carrying both
    `münchen.de` and `xn--mnchen-3ya.de` (the same domain, two encodings)
    reported two related domains while the graph, which does canonicalize,
    built one node. The evidence panel and the graph disagreed about how many
    domains the certificate covered.

    Wildcards are excluded because `*.example.com` is a pattern rather than a
    name, and implausible entries because they are not hostnames at all.
    """
    self_variants = hostname_self_variants(hostname)
    out: list[str] = []
    seen: set[str] = set()
    for raw in san_names:
        if is_wildcard_san(raw):
            continue
        name = canonical_domain(raw)
        if not name or name in self_variants or name in seen:
            continue
        if not is_plausible_hostname(name):
            continue
        seen.add(name)
        out.append(name)
        if len(out) >= limit:
            break
    return out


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
