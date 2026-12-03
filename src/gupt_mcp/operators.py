"""Replacement modes and the :class:`TokenBook` that makes them reversible.

Modes
-----
``placeholder``  ``<<EMAIL_ADDRESS_1>>``: typed, numbered, reversible (default).
``synthetic``    realistic fake values (valid checksums, same format), reversible.
                 The model reads natural-looking text and reasons better.
``hash``         ``<<EMAIL_ADDRESS#3f9a1c2b>>``: keyed HMAC pseudonym, stable
                 across sessions with the same key (joinable analytics), reversible
                 within a session.
``mask``         ``j***@e******.com`` / ``XXXX XXXX 1234``: partial, irreversible.
``label``        ``<<EMAIL_ADDRESS>>``: type only, irreversible.

A :class:`TokenBook` remembers ``(entity_type, value) -> token`` so the same
value always gets the same token within a session, across many calls.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import re
import secrets
import string
import threading
from dataclasses import dataclass, field

from gupt_mcp import checksums as cs
from gupt_mcp.entities import CATALOG

MODES = ("placeholder", "synthetic", "hash", "mask", "label")
REVERSIBLE_MODES = frozenset({"placeholder", "synthetic", "hash"})
DEFAULT_TEMPLATE = "<<{type}_{n}>>"


def validate_template(template: str) -> str:
    if "{type}" not in template or "{n}" not in template:
        raise ValueError("placeholder_template must contain both {type} and {n}")
    try:
        template.format(type="X", n=1)
    except (KeyError, IndexError, ValueError) as exc:
        raise ValueError(f"placeholder_template is invalid: {exc}") from exc
    return template


@dataclass
class TokenBook:
    """The reversible mapping for one session. Thread-safe."""

    tokens: dict[str, str] = field(default_factory=dict)  # token -> original value
    _by_value: dict[tuple[str, str, str], str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def lookup(self, mode: str, entity_type: str, value: str) -> str | None:
        return self._by_value.get((mode, entity_type, value))

    def next_index(self, entity_type: str) -> int:
        self._counters[entity_type] = self._counters.get(entity_type, 0) + 1
        return self._counters[entity_type]

    def record(self, mode: str, entity_type: str, value: str, token: str) -> None:
        self.tokens[token] = value
        self._by_value[(mode, entity_type, value)] = token

    def __len__(self) -> int:
        return len(self.tokens)


class Replacer:
    """Turns ``(entity_type, value)`` into replacement text for a given mode."""

    def __init__(self, *, template: str = DEFAULT_TEMPLATE, secret_key: bytes | None = None) -> None:
        self.template = validate_template(template)
        self.key_is_ephemeral = secret_key is None
        self._key = secret_key or secrets.token_bytes(32)

    # -- public ---------------------------------------------------------------

    def replace(
        self, mode: str, entity_type: str, value: str, book: TokenBook, haystack: str
    ) -> str:
        """Return the replacement. Reversible modes record it in ``book``; the
        token is guaranteed absent from ``haystack`` and unique in the book."""
        if mode == "mask":
            return mask_value(entity_type, value)
        if mode == "label":
            return re.sub(r"[_#\-:. ]?\{n\}", "", self.template).format(type=entity_type)
        if mode not in REVERSIBLE_MODES:
            raise ValueError(f"unknown mode {mode!r}; choose one of {', '.join(MODES)}")

        with book._lock:
            existing = book.lookup(mode, entity_type, value)
            if existing is not None:
                return existing
            for attempt in range(1000):
                token = self._candidate(mode, entity_type, value, book, attempt)
                if token and token not in book.tokens and token not in haystack and token != value:
                    book.record(mode, entity_type, value, token)
                    return token
        raise RuntimeError("could not allocate a collision-free token")  # pragma: no cover

    # -- internals ------------------------------------------------------------

    def _digest(self, *parts: str) -> bytes:
        return hmac.new(self._key, "\x1f".join(parts).encode(), hashlib.sha256).digest()

    def _candidate(
        self, mode: str, entity_type: str, value: str, book: TokenBook, attempt: int
    ) -> str:
        if mode == "placeholder":
            n = book.next_index(entity_type)
            return self.template.format(type=entity_type, n=n)
        if mode == "hash":
            width = 8 + 2 * (attempt // 3)
            tag = self._digest("hash", entity_type, value).hex()[:width]
            suffix = "" if attempt % 3 == 0 else f".{attempt}"
            return f"<<{entity_type}#{tag}{suffix}>>"
        # synthetic
        rng = random.Random(self._digest("synthetic", entity_type, value, str(attempt)))
        fake = synthesize(entity_type, value, rng)
        if fake is None:  # no generator for this type: fall back to a placeholder
            n = book.next_index(entity_type)
            return self.template.format(type=entity_type, n=n)
        return fake


# ---------------------------------------------------------------------------
# mask
# ---------------------------------------------------------------------------

_SECRET_TYPES_PREFIX = 4


def mask_value(entity_type: str, value: str) -> str:
    if entity_type == "EMAIL_ADDRESS" and "@" in value:
        local, _, domain = value.partition("@")
        host, dot, tld = domain.rpartition(".")
        return f"{local[:1]}***@{host[:1]}{'*' * max(len(host) - 1, 1)}{dot}{tld}"
    digits = sum(ch.isdigit() for ch in value)
    if entity_type in {"IN_AADHAAR", "IN_AADHAAR_VID"}:
        return _mask_keep_last(value, 4, "X")
    if digits >= 6 and digits >= len(value) * 0.6:
        return _mask_keep_last(value, 4, "*")
    if entity_type.endswith(("_KEY", "_TOKEN", "SECRET", "JWT", "WEBHOOK")):
        keep = min(_SECRET_TYPES_PREFIX, len(value) // 4)
        return value[:keep] + "*" * min(max(len(value) - keep, 4), 12)
    return "".join(
        ch if i == 0 or not ch.isalnum() else "*" for i, ch in enumerate(value)
    )


def _mask_keep_last(value: str, keep: int, symbol: str) -> str:
    total = sum(ch.isalnum() for ch in value)
    seen = 0
    out = []
    for ch in value:
        if ch.isalnum():
            seen += 1
            out.append(ch if seen > total - keep else symbol)
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# synthetic
# ---------------------------------------------------------------------------

_FIRST = (
    "Aarav", "Vivaan", "Ishaan", "Kabir", "Ananya", "Diya", "Meera", "Saanvi", "Rohan",
    "Priya", "Arjun", "Kavya", "Liam", "Olivia", "Noah", "Emma", "Mateo", "Sofia",
    "Yuki", "Hana", "Omar", "Layla", "Lucas", "Amara", "Elena", "Kenji", "Zara", "Nikhil",
)
_LAST = (
    "Sharma", "Verma", "Iyer", "Nair", "Reddy", "Kulkarni", "Banerjee", "Mehta", "Gill",
    "Khan", "Fernandes", "Patel", "Smith", "Garcia", "Mueller", "Rossi", "Tanaka",
    "Okafor", "Novak", "Silva", "Haddad", "Larsen", "Kowalski", "Dubois", "Chen",
)
_CITIES = (
    "Lakeview", "Riverton", "Maplewood", "Sunnydale", "Greenfield", "Fairhaven",
    "Ashford", "Brookside", "Kingsport", "Westbury",
)
_STREETS = ("Banyan", "Neem", "Oak", "Cedar", "Lotus", "Willow", "Maple", "Juniper")
_UPI_HANDLES = ("okaxis", "ybl", "oksbi", "okhdfcbank", "paytm", "upi")


def _shape(value: str, rng: random.Random) -> str:
    """Replace each letter/digit with a random one of the same kind and case,
    keeping separators: preserves the format of any identifier."""
    out = []
    for ch in value:
        if ch.isdigit():
            out.append(rng.choice(string.digits))
        elif ch.isupper():
            out.append(rng.choice(string.ascii_uppercase))
        elif ch.islower():
            out.append(rng.choice(string.ascii_lowercase))
        else:
            out.append(ch)
    return "".join(out)


def _fill_digits(template: str, digits: list[int]) -> str:
    it = iter(digits)
    return "".join(str(next(it)) if ch.isdigit() else ch for ch in template)


def _with_check(value: str, rng: random.Random, first: str, check) -> str:  # type: ignore[no-untyped-def]
    n = sum(ch.isdigit() for ch in value)
    body = [int(rng.choice(first))] + [rng.randrange(10) for _ in range(n - 2)]
    return _fill_digits(value, [*body, check(body)])


_MONTH_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _fake_date(value: str, rng: random.Random) -> str | None:
    """A valid random date in the same layout. Day and month both stay <= 12
    so the result is valid whether the source was D/M/Y or M/D/Y."""
    parts = re.split(r"([/.\- ,]+)", value.strip())
    nums = [p for p in parts if p.isdigit()]
    if len(nums) == 3:
        year_pos = 0 if len(nums[0]) == 4 else 2
        out, k = [], 0
        for p in parts:
            if not p.isdigit():
                out.append(p)
                continue
            if k == year_pos:
                out.append(str(rng.randrange(1940, 2012)) if len(p) == 4 else f"{rng.randrange(40, 100):02d}")
            else:
                out.append(f"{rng.randrange(1, 13):0{len(p)}d}")
            k += 1
        return "".join(out)
    if re.search(r"[A-Za-z]{3}", value):
        day, month, year = rng.randrange(1, 29), rng.choice(_MONTH_NAMES), rng.randrange(1940, 2012)
        return f"{day} {month} {year}"
    return None


def _name(rng: random.Random) -> str:
    return f"{rng.choice(_FIRST)} {rng.choice(_LAST)}"


def synthesize(entity_type: str, value: str, rng: random.Random) -> str | None:
    """A realistic fake for ``value``, or ``None`` if the type has no generator."""
    t = entity_type
    if t == "PERSON":
        words = len(value.split())
        return rng.choice(_FIRST) if words == 1 else _name(rng)
    if t == "EMAIL_ADDRESS":
        first, last = rng.choice(_FIRST).lower(), rng.choice(_LAST).lower()
        return f"{first}.{last}{rng.randrange(10, 99)}@example.com"
    if t == "IN_UPI_ID":
        return f"{rng.choice(_FIRST).lower()}{rng.randrange(100, 999)}@{rng.choice(_UPI_HANDLES)}"
    if t == "IN_ABHA_ADDRESS":
        return f"{rng.choice(_FIRST).lower()}{rng.randrange(1000, 9999)}@abdm"
    if t == "LOCATION":
        return rng.choice(_CITIES)
    if t == "STREET_ADDRESS":
        return f"{rng.randrange(1, 999)} {rng.choice(_STREETS)} Street"
    if t == "IN_AADHAAR":
        return _with_check(value, rng, "23456789", cs.verhoeff_check_digit)
    if t == "CREDIT_CARD":
        return _with_check(value, rng, "4", cs.luhn_check_digit)
    if t in {"IMEI", "CANADA_SIN"}:
        return _with_check(value, rng, "123456789", cs.luhn_check_digit)
    if t == "IN_PAN":
        letters = "".join(rng.choice(string.ascii_uppercase) for _ in range(3))
        return f"{letters}P{rng.choice(string.ascii_uppercase)}{rng.randrange(1000, 9999)}" \
               f"{rng.choice(string.ascii_uppercase)}"
    if t == "IN_GSTIN":
        state = f"{rng.randrange(1, 38):02d}"
        pan = "".join(rng.choice(string.ascii_uppercase) for _ in range(5))
        body = f"{state}{pan}{rng.randrange(1000, 9999)}{rng.choice(string.ascii_uppercase)}1Z"
        return body + cs.gstin_check_char(body)
    if t == "IN_PHONE":
        # Keep the +91 / 0 prefix digits, mint a new 10-digit mobile number.
        original = [int(c) for c in value if c.isdigit()]
        tail = [rng.choice((7, 8, 9))] + [rng.randrange(10) for _ in range(9)]
        return _fill_digits(value, original[: len(original) - 10] + tail)
    if t == "PHONE_NUMBER":
        # Same layout; the last seven digits use the fictional 555-01xx range.
        n = sum(c.isdigit() for c in value)
        fresh = [rng.randrange(1, 10)] + [rng.randrange(10) for _ in range(n - 1)]
        if n >= 7:
            fresh[-7:] = [5, 5, 5, 0, 1, rng.randrange(10), rng.randrange(10)]
        return _fill_digits(value, fresh)
    if t == "IP_ADDRESS":
        if ":" in value:
            return f"2001:db8::{rng.randrange(1, 0xFFFF):x}:{rng.randrange(1, 0xFFFF):x}"
        return f"198.51.100.{rng.randrange(1, 255)}"
    if t == "URL":
        return f"https://example.com/r/{rng.randrange(10**5, 10**6)}"
    if t in {"DATE_OF_BIRTH", "MEDICAL_DATE", "DATE_TIME"}:
        return _fake_date(value, rng)
    if t == "NPI":
        body = [rng.choice((1, 2))] + [rng.randrange(10) for _ in range(8)]
        return "".join(map(str, body)) + str(cs.luhn_check_digit([8, 0, 8, 4, 0, *body]))
    if t == "IN_VEHICLE_REG" and re.match(r"[A-Z]{2}", value):
        return rng.choice(("MH", "KA", "DL", "TN", "GJ", "UP", "WB", "TS")) + _shape(value[2:], rng)
    if CATALOG.get(t) is not None and CATALOG[t].category == "secret":
        prefix = re.match(r"^(?:[A-Za-z]{1,12}[-_.]){1,2}", value)
        keep = prefix.group(0) if prefix and len(prefix.group(0)) < len(value) // 2 else ""
        return keep + _shape(value[len(keep):], rng)
    if t == "US_SSN":
        return _fill_digits(value, [9, 0, 0] + [rng.randrange(10) for _ in range(6)])
    if t in {"AGE_OVER_89", "CUSTOM_TERM", "NRP", "GEO_COORDINATES"}:
        return None
    if any(ch.isalnum() for ch in value):
        return _shape(value, rng)
    return None
