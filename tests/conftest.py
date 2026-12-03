from __future__ import annotations

from gupt_mcp.types import Entity


class FakeEngine:
    """Returns exactly the entities it is given (or raises), so core tests exercise
    orchestration rather than any real detector."""

    name = "fake"

    def __init__(self, entities: list[Entity] | None = None, exc: Exception | None = None) -> None:
        self.entities = list(entities or [])
        self.exc = exc

    def detect(self, text: str) -> list[Entity]:
        if self.exc is not None:
            raise self.exc
        return list(self.entities)


def ents(text: str, *specs: tuple[str, int, int, float]) -> list[Entity]:
    return [Entity(t, s, e, sc, text[s:e]) for t, s, e, sc in specs]
