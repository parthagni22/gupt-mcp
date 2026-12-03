"""The Gupt core: scan, redact, restore.

Guarantees
----------
* **Fail-safe.** An engine crash or malformed result blocks the call
  (:class:`DetectionError`). A low-confidence finding is never silently passed
  through: by default it is redacted anyway (over-redaction is safe); with
  ``on_uncertain="block"`` the whole call is refused instead.
* **No partial spans.** Overlapping findings are merged into their union, so a
  byte that *any* rule flagged is never left in clear text.
* **Exact inverse.** Reversible tokens are unique within the session and absent
  from the input, and restore is a single left-to-right pass, so
  ``restore(redact(x)) == x`` for any ``x``.
* **Position-based.** Spans are cut by offset, never by search-and-replace.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from gupt_mcp.engine import Engine
from gupt_mcp.errors import (
    DetectionError,
    InputTooLargeError,
    InvalidInputError,
    LowConfidenceError,
    RestoreError,
)
from gupt_mcp.operators import MODES, REVERSIBLE_MODES, Replacer, TokenBook
from gupt_mcp.policies import allows, resolve_policy
from gupt_mcp.types import Entity, RedactionResult, Replacement

log = logging.getLogger("gupt_mcp")

AuditSink = Callable[[str, dict[str, object]], None]


@dataclass(frozen=True)
class Settings:
    """Tunable behaviour of a :class:`Redactor`.

    Attributes:
        trust_threshold: findings scoring below this are *uncertain*.
        noise_floor: findings below this are ignored as noise.
        on_uncertain: ``"redact"`` (redact uncertain findings too) or ``"block"``
            (refuse the whole call).
        max_chars: inputs longer than this are rejected.
        default_mode / default_policy: used when a call does not specify one.
        entity_thresholds: per-type trust thresholds.
        entity_modes: per-type replacement mode, e.g. ``{"CREDIT_CARD": "mask"}``.
        allow_values: exact values never redacted (case-insensitive).
        allow_patterns: regexes; a finding whose text fully matches is kept.
        always_entities: custom types added to every policy.
    """

    trust_threshold: float = 0.5
    noise_floor: float = 0.3
    on_uncertain: str = "redact"
    max_chars: int = 500_000
    default_mode: str = "placeholder"
    default_policy: str = "all"
    entity_thresholds: Mapping[str, float] = field(default_factory=dict)
    entity_modes: Mapping[str, str] = field(default_factory=dict)
    allow_values: frozenset[str] = frozenset()
    allow_patterns: tuple[re.Pattern[str], ...] = ()
    always_entities: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not 0.0 <= self.noise_floor <= self.trust_threshold <= 1.0:
            raise ValueError("need 0 <= noise_floor <= trust_threshold <= 1")
        if self.on_uncertain not in ("redact", "block"):
            raise ValueError("on_uncertain must be 'redact' or 'block'")
        if self.max_chars <= 0:
            raise ValueError("max_chars must be positive")
        if self.default_mode not in MODES:
            raise ValueError(f"default_mode must be one of {', '.join(MODES)}")
        for etype, mode in self.entity_modes.items():
            if mode not in MODES:
                raise ValueError(f"entity_modes[{etype}] must be one of {', '.join(MODES)}")
        for etype, value in self.entity_thresholds.items():
            if not self.noise_floor <= value <= 1.0:
                raise ValueError(f"entity_thresholds[{etype}] must be in [noise_floor, 1]")
        resolve_policy(self.default_policy)  # validates the name


class Redactor:
    """Detects sensitive data with an :class:`~gupt_mcp.engine.Engine` and
    replaces it according to :class:`Settings`."""

    def __init__(
        self,
        engine: Engine,
        settings: Settings | None = None,
        *,
        replacer: Replacer | None = None,
        audit: AuditSink | None = None,
    ) -> None:
        self.engine = engine
        self.settings = settings or Settings()
        self.replacer = replacer or Replacer()
        self._audit = audit
        self._allow_lower = frozenset(v.lower() for v in self.settings.allow_values)

    # -- public API -------------------------------------------------------------

    def entities_for(self, policy: str | None) -> frozenset[str]:
        return resolve_policy(
            policy, self.settings.default_policy, always=self.settings.always_entities
        )

    def scan(
        self, text: str, *, policy: str | None = None, extra: Sequence[Entity] = ()
    ) -> list[Entity]:
        """Every finding at or above the noise floor, overlaps *not* merged, in
        reading order. Never blocks on low confidence: it is for inspection."""
        self._check(text)
        found = self._candidates(text, self.entities_for(policy), extra)
        return sorted(found, key=lambda e: (e.start, -e.end, e.entity_type))

    def redact(
        self,
        text: str,
        *,
        book: TokenBook | None = None,
        policy: str | None = None,
        mode: str | None = None,
        extra: Sequence[Entity] = (),
        haystack: str | None = None,
    ) -> RedactionResult:
        """Replace every finding.

        Args:
            book: session token book; pass the same book across calls for
                consistent tokens. A fresh one is used if omitted.
            policy: policy spec (see :func:`gupt_mcp.policies.resolve_policy`).
            mode: replacement mode for this call (per-entity overrides still apply).
            extra: findings supplied by the caller (e.g. JSON field-name hints).
            haystack: text tokens must not collide with (defaults to ``text``);
                structured redaction passes the whole document.
        """
        self._check(text)
        mode = mode or self.settings.default_mode
        if mode not in MODES:
            raise InvalidInputError(f"unknown mode {mode!r}; choose one of {', '.join(MODES)}")
        book = book if book is not None else TokenBook()

        try:
            found = self._candidates(text, self.entities_for(policy), extra)
        except DetectionError:
            self._emit("blocked", {"reason": DetectionError.code})
            raise

        uncertain = [e for e in found if e.score < self._threshold(e.entity_type)]
        if uncertain and self.settings.on_uncertain == "block":
            self._emit("blocked", {"reason": LowConfidenceError.code,
                                   "types": dict(Counter(e.entity_type for e in uncertain))})
            raise LowConfidenceError(
                f"{len(uncertain)} finding(s) below the trust threshold; refusing to "
                "return text that may still contain sensitive data",
                details={"uncertain": [
                    {"entity_type": e.entity_type, "score": round(e.score, 3),
                     "threshold": self._threshold(e.entity_type)} for e in uncertain
                ]},
            )

        spans = merge_spans(found, text)
        corpus = text if haystack is None else haystack
        out: list[str] = []
        replacements: list[Replacement] = []
        used: dict[str, str] = {}
        cursor = 0
        for span in spans:
            span_mode = self.settings.entity_modes.get(span.entity_type, mode)
            token = self.replacer.replace(span_mode, span.entity_type, span.text, book, corpus)
            reversible = span_mode in REVERSIBLE_MODES
            if reversible:
                used[token] = span.text
            out.append(text[cursor : span.start])
            out.append(token)
            cursor = span.end
            replacements.append(
                Replacement(span.entity_type, span.start, span.end, span.score, token, reversible)
            )
        out.append(text[cursor:])

        self._emit("redact", {
            "types": dict(Counter(r.entity_type for r in replacements)),
            "count": len(replacements),
            "mode": mode,
            "chars": len(text),
        })
        return RedactionResult(
            redacted_text="".join(out),
            token_map=used,
            replacements=tuple(replacements),
            uncertain_redacted=len(uncertain),
        )

    @staticmethod
    def restore(text: str, tokens: Mapping[str, str]) -> str:
        """Swap every token back to its original value in one left-to-right pass,
        so restored values are never re-scanned or re-expanded."""
        if not isinstance(text, str):
            raise InvalidInputError("text must be a string")
        if not isinstance(tokens, Mapping):
            raise InvalidInputError("tokens must be a mapping of token -> original value")
        if not tokens:
            return text
        for key, value in tokens.items():
            if not isinstance(key, str) or not isinstance(value, str) or not key:
                raise RestoreError("token map entries must be non-empty string -> string")
        pattern = re.compile("|".join(re.escape(k) for k in sorted(tokens, key=len, reverse=True)))
        return pattern.sub(lambda m: tokens[m.group(0)], text)

    # -- internals -------------------------------------------------------------

    def _threshold(self, entity_type: str) -> float:
        return self.settings.entity_thresholds.get(entity_type, self.settings.trust_threshold)

    def _check(self, text: str) -> None:
        if not isinstance(text, str):
            raise InvalidInputError("text must be a string")
        if len(text) > self.settings.max_chars:
            raise InputTooLargeError(
                f"input is {len(text)} characters; the limit is {self.settings.max_chars}",
                details={"length": len(text), "limit": self.settings.max_chars},
            )

    def _allowed(self, value: str) -> bool:
        if value.lower() in self._allow_lower:
            return True
        return any(p.fullmatch(value) for p in self.settings.allow_patterns)

    def _candidates(
        self, text: str, wanted: frozenset[str], extra: Iterable[Entity]
    ) -> list[Entity]:
        try:
            raw = list(self.engine.detect(text))
        except Exception as exc:  # any engine failure is unknown risk: block
            raise DetectionError("detection engine failed; refusing to pass text through") from exc
        raw.extend(extra)
        kept: list[Entity] = []
        for ent in raw:
            if not isinstance(ent, Entity):
                raise DetectionError(f"engine returned a non-Entity: {type(ent).__name__}")
            if not 0 <= ent.start < ent.end <= len(text):
                raise DetectionError(f"engine returned span [{ent.start}:{ent.end}] outside the text")
            if not allows(wanted, ent.entity_type) or ent.score < self.settings.noise_floor:
                continue
            if self._allowed(text[ent.start : ent.end]):
                continue
            kept.append(ent)
        return kept

    def _emit(self, event: str, fields: dict[str, object]) -> None:
        if self._audit is None:
            return
        try:
            self._audit(event, fields)
        except Exception:  # auditing must never break redaction
            log.warning("gupt: audit sink failed", exc_info=True)


def merge_spans(found: Iterable[Entity], text: str) -> list[Entity]:
    """Collapse overlapping findings into non-overlapping spans covering their union.

    The merged span takes the type and score of its strongest member (score,
    then length, then type name), a total order, so output is deterministic.
    """
    ordered = sorted(found, key=lambda e: (e.start, e.end))
    groups: list[list[Entity]] = []
    end = -1
    for ent in ordered:
        if groups and ent.start < end:
            groups[-1].append(ent)
            end = max(end, ent.end)
        else:
            groups.append([ent])
            end = ent.end
    merged: list[Entity] = []
    for group in groups:
        best = max(group, key=lambda e: (e.score, e.end - e.start, e.entity_type))
        lo = min(e.start for e in group)
        hi = max(e.end for e in group)
        merged.append(Entity(best.entity_type, lo, hi, best.score, text[lo:hi]))
    return merged

