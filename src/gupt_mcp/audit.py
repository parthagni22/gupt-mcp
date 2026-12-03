"""Audit records: what *types* were redacted or why a call was blocked.

Records never contain detected values, so they are safe to ship to ordinary log
tooling. They go to the ``gupt_mcp.audit`` logger (stderr) and, optionally, are
appended as JSON lines to a file.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path

AuditSink = Callable[[str, dict[str, object]], None]


def make_sink(*, to_log: bool, path: str | None) -> AuditSink | None:
    if not to_log and not path:
        return None
    logger = logging.getLogger("gupt_mcp.audit")
    file_path = Path(path).expanduser() if path else None
    lock = threading.Lock()

    def sink(event: str, fields: dict[str, object]) -> None:
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
        line = json.dumps(record, sort_keys=True, default=str)
        if to_log:
            logger.info(line)
        if file_path is not None:
            with lock, file_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    return sink
