"""The allowlist that decides which addresses this service may connect *to*.

Until live TLS inspection existed, PhishScan's SSRF story was structural
and absolute: nothing in the pipeline ever opened a socket to a target's
own infrastructure. DNS and Team Cymru are queries *about* an address;
crt.sh and the RDAP registries are fixed, first-party hosts. An attacker
who controlled a domain's DNS could make us *ask about* 127.0.0.1, but
never *reach* it.

Live TLS inspection is the first capability that genuinely requires
connecting to attacker-chosen infrastructure, so that boundary has to be
re-established explicitly rather than assumed. This module is that
boundary, and it is deliberately an allowlist of one property — "is this
address globally routable" — rather than a denylist of known-bad ranges,
because a denylist silently fails open on every range someone forgot.

The check is applied to the *resolved IP address*, immediately before the
connection, and the connection is then made to that exact validated
address. Validating the hostname and reconnecting by name would be a
textbook TOCTOU DNS-rebinding hole: the second resolution can return a
different answer than the one that passed the check.
"""

from __future__ import annotations

import ipaddress


class BlockedAddressError(ValueError):
    """Raised when a resolved address is not a legitimate public target."""


def is_public_address(value: str) -> bool:
    """True only for a globally-routable unicast address.

    `ipaddress.is_global` already excludes loopback, RFC 1918 private space,
    link-local (169.254.0.0/16 — and therefore 169.254.169.254, the cloud
    metadata endpoint), carrier-grade NAT, documentation ranges, and the
    IPv6 equivalents. Multicast and unspecified addresses are rejected
    separately: they are not private, but they are not a host we could be
    meaningfully inspecting either.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.is_multicast or address.is_unspecified:
        return False
    # IPv4-mapped IPv6 ("::ffff:127.0.0.1") reports is_global on the wrapper
    # while the address it actually reaches is the embedded v4 one, so the
    # embedded address is what has to pass.
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        return is_public_address(str(mapped))
    return bool(address.is_global)


def require_public_address(value: str) -> str:
    """Return `value` if it is a public address; raise `BlockedAddressError` otherwise."""
    if not is_public_address(value):
        raise BlockedAddressError(f"refusing to connect to non-public address '{value}'")
    return value


def public_addresses(values: list[str]) -> list[str]:
    """The subset of `values` safe to connect to, order preserved."""
    return [value for value in values if is_public_address(value)]
