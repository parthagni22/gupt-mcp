"""The session vault: where reversible token maps live, *inside* the server.

When an LLM is the MCP client, every tool result lands in the model's context.
Returning the token map from ``redact`` would hand the model the very values we
just hid. So by default Gupt keeps each map in this vault and returns only an
opaque ``session_id``; ``restore`` looks the map up server-side.

Sessions expire after ``ttl_seconds`` of inactivity, the vault holds at most
``max_sessions`` (least-recently-used evicted first), and nothing is written to
disk. Session ids are 128-bit random, so they cannot be guessed.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from gupt_mcp.errors import SessionNotFoundError
from gupt_mcp.operators import TokenBook


@dataclass
class Session:
    id: str
    book: TokenBook = field(default_factory=TokenBook)
    created: float = field(default_factory=time.monotonic)
    touched: float = field(default_factory=time.monotonic)
    calls: int = 0


class Vault:
    def __init__(self, *, ttl_seconds: float = 4 * 3600, max_sessions: int = 1000) -> None:
        if ttl_seconds <= 0 or max_sessions <= 0:
            raise ValueError("ttl_seconds and max_sessions must be positive")
        self.ttl = ttl_seconds
        self.max_sessions = max_sessions
        self._sessions: OrderedDict[str, Session] = OrderedDict()
        self._lock = threading.Lock()

    def open(self, session_id: str | None = None) -> Session:
        """Return the session ``session_id`` (refreshing it), or create a new one
        when ``session_id`` is ``None``."""
        with self._lock:
            self._expire()
            if session_id is None:
                session = Session(id="gupt_" + secrets.token_urlsafe(16))
                self._sessions[session.id] = session
                while len(self._sessions) > self.max_sessions:
                    self._sessions.popitem(last=False)
            else:
                session = self._get(session_id)
            session.touched = time.monotonic()
            session.calls += 1
            self._sessions.move_to_end(session.id)
            return session

    def get(self, session_id: str) -> Session:
        with self._lock:
            self._expire()
            session = self._get(session_id)
            session.touched = time.monotonic()
            self._sessions.move_to_end(session.id)
            return session

    def forget(self, session_id: str) -> bool:
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._expire()
            return {
                "sessions": len(self._sessions),
                "tokens": sum(len(s.book) for s in self._sessions.values()),
            }

    # -- internals --------------------------------------------------------------

    def _get(self, session_id: str) -> Session:
        session = self._sessions.get(session_id) if isinstance(session_id, str) else None
        if session is None:
            raise SessionNotFoundError(
                "unknown or expired session_id; redact again to start a new session"
            )
        return session

    def _expire(self) -> None:
        cutoff = time.monotonic() - self.ttl
        while self._sessions:
            oldest = next(iter(self._sessions.values()))
            if oldest.touched >= cutoff:
                break
            self._sessions.popitem(last=False)
