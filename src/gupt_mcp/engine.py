"""Detection engines.

An engine is anything with ``detect(text) -> list[Entity]``. Engines must be
deterministic and must never send data over the network. They report every
*candidate*; the trust decision belongs to :class:`~gupt_mcp.redactor.Redactor`.

* :class:`PatternEngine`: the built-in rules (regex + checksum + context) plus
  your deny-list terms. Zero dependencies.
* :class:`SpacyNerEngine`: optional statistical NER (``pip install
  "gupt-mcp[ner]"``) for free-text names, places and dates.
* :class:`StackedEngine`: runs several engines and pools their findings.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import ClassVar, Protocol, runtime_checkable

from gupt_mcp.recognizers import BUILTIN_RULES, CompiledRule, Rule
from gupt_mcp.types import Entity


@runtime_checkable
class Engine(Protocol):
    name: str

    def detect(self, text: str) -> list[Entity]: ...


class PatternEngine:
    """Regex + checksum + context rules, and an optional deny-list of terms."""

    name = "pattern"

    def __init__(
        self,
        rules: Iterable[Rule] = BUILTIN_RULES,
        *,
        deny_terms: Sequence[str] = (),
    ) -> None:
        self._rules = [CompiledRule.build(rule) for rule in rules]
        terms = sorted({t for t in deny_terms if t.strip()}, key=len, reverse=True)
        self._deny = (
            re.compile(
                r"(?<!\w)(?:" + "|".join(re.escape(t) for t in terms) + r")(?!\w)", re.IGNORECASE
            )
            if terms
            else None
        )

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def detect(self, text: str) -> list[Entity]:
        found: list[Entity] = []
        for compiled in self._rules:
            rule = compiled.rule
            for match in compiled.regex.finditer(text):
                start, end = match.span(rule.capture)
                if start < 0 or end <= start:
                    continue
                value = text[start:end]
                if rule.check is not None and not rule.check(value):
                    continue
                score = compiled.score_at(text, start, end)
                if score is None:
                    continue
                found.append(Entity(rule.entity, start, end, score, value))
        if self._deny is not None:
            found.extend(
                Entity("CUSTOM_TERM", m.start(), m.end(), 1.0, m.group(0))
                for m in self._deny.finditer(text)
            )
        return found


class SpacyNerEngine:
    """Statistical NER via spaCy: PERSON, LOCATION, NRP, DATE_TIME.

    spaCy gives no per-entity probability, so labels get a fixed score: high
    enough to redact (``0.8``) for people and places, lower (``0.6``) for dates.
    """

    name = "spacy"

    _LABELS: ClassVar[dict[str, tuple[str, float]]] = {
        "PERSON": ("PERSON", 0.8),
        "PER": ("PERSON", 0.8),
        "GPE": ("LOCATION", 0.75),
        "LOC": ("LOCATION", 0.75),
        "FAC": ("LOCATION", 0.7),
        "NORP": ("NRP", 0.6),
        "DATE": ("DATE_TIME", 0.6),
    }

    def __init__(self, model: str = "en_core_web_sm") -> None:
        try:
            import spacy
        except ImportError as exc:
            raise ImportError(
                'The NER engine needs spaCy: pip install "gupt-mcp[ner]" && '
                f"python -m spacy download {model}"
            ) from exc
        try:
            self._nlp = spacy.load(model, disable=["lemmatizer", "textcat"])
        except OSError as exc:
            raise ImportError(
                f"spaCy model {model!r} is not installed: python -m spacy download {model}"
            ) from exc

    def detect(self, text: str) -> list[Entity]:
        out: list[Entity] = []
        for ent in self._nlp(text).ents:
            mapped = self._LABELS.get(ent.label_)
            if mapped is None or not ent.text.strip():
                continue
            if mapped[0] == "DATE_TIME" and not any(ch.isdigit() for ch in ent.text):
                continue  # "yesterday", "last week": not identifying
            out.append(Entity(mapped[0], ent.start_char, ent.end_char, mapped[1], ent.text))
        return out


class StackedEngine:
    """Runs several engines over the same text and pools every candidate."""

    def __init__(self, engines: Sequence[Engine]) -> None:
        if not engines:
            raise ValueError("StackedEngine needs at least one engine")
        self.engines = tuple(engines)
        self.name = "+".join(e.name for e in engines)

    def detect(self, text: str) -> list[Entity]:
        pooled: list[Entity] = []
        for engine in self.engines:
            pooled.extend(engine.detect(text))
        return pooled
