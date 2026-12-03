"""Plain value types shared across the core (no MCP / Presidio imports)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Entity:
    """One detected sensitive span in the *original* text.

    ``text[start:end]`` is the matched substring; ``score`` is the engine's
    confidence in ``[0, 1]``.
    """

    entity_type: str
    start: int
    end: int
    score: float
    text: str

    def __post_init__(self) -> None:
        if self.start < 0 or self.end < self.start:
            raise ValueError(f"invalid span: start={self.start} end={self.end}")
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(f"score out of range: {self.score}")


@dataclass(frozen=True, slots=True)
class Replacement:
    """What one redacted span was turned into."""

    entity_type: str
    start: int
    end: int
    score: float
    replacement: str
    reversible: bool


@dataclass(frozen=True, slots=True)
class DetectionResult:
    entities: tuple[Entity, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Result of :meth:`gupt_mcp.redactor.Redactor.redact`.

    ``token_map`` holds only the *reversible* replacements used by this call
    (replacement -> original value). ``uncertain_redacted`` counts low-confidence
    spans that were redacted anyway under ``on_uncertain="redact"``.
    """

    redacted_text: str
    token_map: dict[str, str] = field(default_factory=dict)
    replacements: tuple[Replacement, ...] = field(default_factory=tuple)
    uncertain_redacted: int = 0
