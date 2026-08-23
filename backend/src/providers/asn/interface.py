"""The ASN / network-ownership provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Literal

from pydantic import BaseModel, ConfigDict

from providers.source import EnrichmentSource


class AsnResult(BaseModel):
    """One provider observation of which network announces one IP address.

    Scoped to a single address on purpose: "which ASN announces this IP" is
    only answerable per-address, and a domain resolving to several addresses
    can legitimately be announced by several different networks.
    """

    model_config = ConfigDict(frozen=True)

    ip_address: str
    """The address this observation is *about*, in canonical form
    (`ipaddress.ip_address(...).compressed`), so a compressed and an expanded
    spelling of one IPv6 address never read as two different subjects."""

    asn: str
    """The selected announcing ASN, always `AS<digits>` — see
    `origin_asns` and `origin_selection` for what "selected" means when a
    prefix has more than one origin."""

    origin_asns: tuple[str, ...] = ()
    """Every origin ASN the provider reported for this address, in canonical
    ascending order, `asn` included.

    A prefix genuinely can be announced by more than one AS — anycast
    deployments and multi-homed prefixes both do it, and Team Cymru reports
    those as several space-separated ASNs in one field, or as several TXT
    answers. Discarding the extras would turn "one of the networks announcing
    this address" into the unqualified claim "the network that owns this
    address", which the provider never established."""

    origin_selection: Literal["single", "lowest_asn"] = "single"
    """How `asn` was chosen. `single` means the provider reported exactly one
    origin and there was nothing to choose. `lowest_asn` means several were
    reported and the numerically lowest was picked — an arbitrary but
    *deterministic* rule, so the same address yields the same graph identity on
    every lookup. It is explicitly not a claim that the chosen AS is the
    primary or authoritative one; nothing in the response says which is."""

    organization: str | None = None
    """The AS name, when the provider reports one, and `None` when it does not.

    Nullable deliberately. This used to fall back to the string `f"AS{asn}"`,
    which is not an organization name — it is the ASN restated — and it was
    indistinguishable downstream from a real one: the graph node's
    `organization` metadata, the API's `asnOrganization`, the UI's "hosting
    provider" field and a user-facing "Hosting network (…)" evidence sentence
    all presented it as the operator's name. An unavailable name has to read
    as unavailable."""

    country: str | None = None
    prefix: str | None = None
    """The announced CIDR prefix `ip_address` falls within, if the provider
    reports one *and* it survives validation: it must parse, be of the same
    address family as `ip_address`, and actually contain it. A prefix that
    fails any of those is dropped rather than passed through, because it is
    then not a fact about this address. Never inferred from the ASN."""

    source: EnrichmentSource | None = None


class AsnProvider(ABC):
    @abstractmethod
    async def lookup(self, ip_address: str) -> AsnResult:
        """Look up the announcing ASN and organization for `ip_address`."""
        raise NotImplementedError
