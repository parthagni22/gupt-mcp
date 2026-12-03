"""The detection :class:`Rule` and its config-file loader.

Scoring model
-------------
A rule match starts at ``score``. If one of its ``context`` words appears within
the surrounding window, the score is lifted to ``max(score + CONTEXT_BONUS,
CONTEXT_MIN)``. A rule with ``needs_context`` is discarded when no context word
is near. If any ``exclude`` word is near (e.g. "order id", "invoice"), the match
is discarded: a cheap, explicit way to kill known false positives.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from gupt_mcp import checksums

CONTEXT_BONUS = 0.3
CONTEXT_MIN = 0.7
WINDOW_BEFORE = 40
WINDOW_AFTER = 20

#: A label-anchored identifier value: letters/digits with internal - or /
#: separators, containing at least one digit (so ordinary words never match).
ID_TOKEN = r"((?=[A-Za-z0-9/\-]*\d)[A-Za-z0-9](?:[A-Za-z0-9]|[\-/](?=[A-Za-z0-9])){2,30})(?![\w\-/])"

_FLAGS = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
    "VERBOSE": re.VERBOSE,
    "ASCII": re.ASCII,
}


@dataclass(frozen=True)
class Rule:
    """One detection rule.

    Attributes:
        entity: canonical entity name from :mod:`gupt_mcp.entities`.
        pattern: regular expression. With ``capture`` > 0 only that group is
            reported, so a rule can anchor on a label ("PAN: …") without
            redacting the label itself.
        score: base confidence in ``[0, 1]``.
        context: words that raise confidence when found near the match.
        needs_context: drop the match unless a context word is near.
        exclude: words that veto the match when found near it.
        check: optional check-digit validator.
        capture: capture group to report (0 = whole match).
        flags: regex flags (case-insensitive by default).
        name: short rule id, shown in diagnostics.
    """

    entity: str
    pattern: str
    score: float
    context: tuple[str, ...] = ()
    needs_context: bool = False
    exclude: tuple[str, ...] = ()
    check: Callable[[str], bool] | None = None
    capture: int = 0
    flags: int = field(default=re.IGNORECASE)
    name: str = ""


def _words_matcher(words: tuple[str, ...]) -> re.Pattern[str] | None:
    if not words:
        return None
    alternation = "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
    return re.compile(rf"(?<!\w)(?:{alternation})(?!\w)", re.IGNORECASE)


@dataclass(frozen=True)
class CompiledRule:
    rule: Rule
    regex: re.Pattern[str]
    context: re.Pattern[str] | None
    exclude: re.Pattern[str] | None

    @classmethod
    def build(cls, rule: Rule) -> CompiledRule:
        return cls(
            rule=rule,
            regex=re.compile(rule.pattern, rule.flags),
            context=_words_matcher(rule.context),
            exclude=_words_matcher(rule.exclude),
        )

    def score_at(self, text: str, start: int, end: int) -> float | None:
        """Context-adjusted score for a match at ``[start, end)``, or ``None`` to drop it."""
        if self.context is None and self.exclude is None:
            return self.rule.score
        window = text[max(0, start - WINDOW_BEFORE) : end + WINDOW_AFTER]
        if self.exclude is not None and self.exclude.search(window):
            return None
        if self.context is not None and self.context.search(window):
            return min(1.0, max(self.rule.score + CONTEXT_BONUS, CONTEXT_MIN))
        return None if self.rule.needs_context else self.rule.score


_ENTITY_NAME = re.compile(r"[A-Z][A-Z0-9_]{1,63}")


def rule_from_config(spec: Mapping[str, Any]) -> Rule:
    """Build a :class:`Rule` from a config-file object, failing loudly on any
    malformed field so a bad config stops startup instead of silently weakening
    detection. ``check`` names a built-in validator; config cannot inject code.

    Accepted keys: ``entity`` (required), ``pattern`` (required), ``score``,
    ``context``, ``needs_context``, ``exclude``, ``check``, ``capture``,
    ``flags``, ``name``.
    """
    if not isinstance(spec, Mapping):
        raise ValueError(f"rule must be a JSON object, got {type(spec).__name__}")

    entity = spec.get("entity")
    if not isinstance(entity, str) or not _ENTITY_NAME.fullmatch(entity):
        raise ValueError(f"rule 'entity' must be UPPER_SNAKE_CASE, got {entity!r}")

    def fail(msg: str) -> ValueError:
        return ValueError(f"rule {entity}: {msg}")

    pattern = spec.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        raise fail("'pattern' must be a non-empty string")

    score = spec.get("score", 0.8)
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
        raise fail("'score' must be a number in [0, 1]")

    def words(key: str) -> tuple[str, ...]:
        raw = spec.get(key, [])
        if not isinstance(raw, list) or not all(isinstance(w, str) and w for w in raw):
            raise fail(f"'{key}' must be an array of non-empty strings")
        return tuple(raw)

    needs_context = spec.get("needs_context", False)
    if not isinstance(needs_context, bool):
        raise fail("'needs_context' must be true or false")

    capture = spec.get("capture", 0)
    if isinstance(capture, bool) or not isinstance(capture, int) or capture < 0:
        raise fail("'capture' must be a non-negative integer")

    check = None
    check_name = spec.get("check")
    if check_name is not None:
        if check_name not in checksums.VALIDATORS:
            raise fail(f"'check' must be one of: {', '.join(sorted(checksums.VALIDATORS))}")
        check = checksums.VALIDATORS[check_name]

    raw_flags = spec.get("flags", ["IGNORECASE"])
    if not isinstance(raw_flags, list):
        raise fail("'flags' must be an array of flag names")
    flags = 0
    for flag in raw_flags:
        if not isinstance(flag, str) or flag.upper() not in _FLAGS:
            raise fail(f"unknown flag {flag!r}; allowed: {', '.join(_FLAGS)}")
        flags |= _FLAGS[flag.upper()]

    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        raise fail(f"'pattern' does not compile: {exc}") from exc
    if capture > compiled.groups:
        raise fail(f"'capture' {capture} but the pattern has {compiled.groups} group(s)")

    return Rule(
        entity=entity,
        pattern=pattern,
        score=float(score),
        context=words("context"),
        needs_context=needs_context,
        exclude=words("exclude"),
        check=check,
        capture=capture,
        flags=flags,
        name=str(spec.get("name") or f"custom:{entity}"),
    )
