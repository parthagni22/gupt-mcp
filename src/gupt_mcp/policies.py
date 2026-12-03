"""Policy packs: named sets of entity types to act on.

Pass one or several (``"hipaa,secrets"``) per call, or set a default in config.
``all`` (the default) covers every type in the catalog.
"""

from __future__ import annotations

from gupt_mcp.entities import CATALOG, by_category, by_region
from gupt_mcp.errors import UnknownPolicyError

#: Marker meaning "every entity type, known or not".
WILDCARD = "*"

_CONTACT = by_category("contact")
_PERSONAL = by_category("personal")
_NETWORK = by_category("network")
_FINANCIAL = by_category("financial") | by_category("crypto")
_GOV = by_category("government_id")
_HEALTH = by_category("healthcare")
_DEVICE = by_category("device_vehicle")
_SECRETS = by_category("secret")

#: The 18 HIPAA Safe-Harbor identifier categories, mapped onto our entity types.
_HIPAA = (
    {
        "PERSON", "STREET_ADDRESS", "LOCATION", "POSTAL_CODE", "GEO_COORDINATES",
        "DATE_OF_BIRTH", "MEDICAL_DATE", "DATE_TIME", "AGE_OVER_89",
        "PHONE_NUMBER", "IN_PHONE", "EMAIL_ADDRESS", "URL", "IP_ADDRESS",
        "US_SSN", "US_ITIN", "BANK_ACCOUNT", "CREDIT_CARD", "IBAN_CODE",
        "US_DRIVERS_LICENSE", "US_PASSPORT", "PASSPORT_NUMBER", "CUSTOM_TERM", "USERNAME",
    }
    | _HEALTH
    | _DEVICE
    | _GOV
)

POLICIES: dict[str, tuple[str, frozenset[str]]] = {
    "all": ("Every entity type Gupt knows", frozenset(CATALOG)),
    "pii": (
        "General personal data: identity, contact, network, government IDs",
        _PERSONAL | _CONTACT | _NETWORK | _GOV | {"CREDIT_CARD", "BANK_ACCOUNT"},
    ),
    "hipaa": ("US HIPAA Safe-Harbor: the 18 identifier categories", frozenset(_HIPAA)),
    "phi": ("Protected health information (alias of hipaa plus health IDs worldwide)", frozenset(_HIPAA)),
    "gdpr": (
        "EU GDPR personal data (incl. special-category NRP)",
        _PERSONAL | _CONTACT | _NETWORK | _GOV | _FINANCIAL | _HEALTH | _DEVICE,
    ),
    "dpdp": (
        "India Digital Personal Data Protection Act, 2023",
        by_region("IN") | _PERSONAL | _CONTACT | _NETWORK
        | {"CREDIT_CARD", "BANK_ACCOUNT", "PASSPORT_NUMBER"} | _HEALTH,
    ),
    "pci": (
        "PCI-DSS cardholder and payment data",
        frozenset({"CREDIT_CARD", "IBAN_CODE", "BANK_ACCOUNT", "US_BANK_ROUTING", "IN_UPI_ID",
                   "SWIFT_BIC", "NIGERIA_BVN"}),
    ),
    "financial": ("Banking, payments and crypto", _FINANCIAL),
    "secrets": ("API keys, tokens, private keys, passwords", _SECRETS),
    "india": ("Every Indian identifier", by_region("IN")),
    "government_ids": ("National / tax / passport / licence numbers, all countries", _GOV),
    "contact": ("Email, phone, URL", _CONTACT),
}


def resolve_policy(
    spec: str | None, default: str = "all", *, always: frozenset[str] = frozenset()
) -> frozenset[str]:
    """Resolve ``"hipaa"`` / ``"hipaa, secrets"`` / ``"+EMAIL_ADDRESS"`` to entity types.

    Comma-separated items are unioned. An item may be a policy name or a single
    entity type; an item prefixed with ``-`` is removed, e.g. ``"all,-URL"``.
    ``always`` (your custom-rule and deny-list types) is added to every policy,
    because you configured those deliberately; exclude them with ``-TYPE``.
    """
    spec = (spec or default).strip()
    include: set[str] = set()
    exclude: set[str] = set()
    for raw in spec.split(","):
        item = raw.strip()
        if not item:
            continue
        target = exclude if item.startswith("-") else include
        item = item.lstrip("+-").strip()
        if item.lower() == "all":
            target |= POLICIES["all"][1] | {WILDCARD}
        elif item.lower() in POLICIES:
            target |= POLICIES[item.lower()][1]
        elif item.upper() in CATALOG or item.isupper():
            target.add(item.upper())
        else:
            known = ", ".join(sorted(POLICIES))
            raise UnknownPolicyError(f"unknown policy or entity {item!r}; policies: {known}")
    if not include:  # only exclusions given, e.g. "-URL": start from the default policy
        name = default.lower() if default.lower() in POLICIES else "all"
        include = set(POLICIES[name][1]) | ({WILDCARD} if name == "all" else set())
    # Record exclusions as "-TYPE" so the wildcard cannot re-admit them.
    return frozenset((include | always) - exclude) | {f"-{e}" for e in exclude}


def allows(wanted: frozenset[str], entity_type: str) -> bool:
    """Whether a resolved policy covers ``entity_type``. ``all`` covers every type,
    including ones outside the catalog (custom engines), so nothing is dropped."""
    if entity_type in wanted:
        return True
    return WILDCARD in wanted and f"-{entity_type}" not in wanted
