"""Gupt (गुप्त, "hidden"): a privacy firewall between your data and AI.

Detects and redacts PII, PHI and secrets before text, files or JSON reach a
language model, then restores the originals afterwards. Use it as an MCP server
(``gupt-mcp``), a CLI (``gupt``), or a library::

    from gupt_mcp import Gupt

    g = Gupt()
    out = g.redact("Aadhaar 2341 2341 2346, mail rahul@example.com")
    out["redacted_text"]   # 'Aadhaar <<IN_AADHAAR_1>>, mail <<EMAIL_ADDRESS_1>>'
    g.restore(out["redacted_text"], session_id=out["session_id"])["text"]
"""

from __future__ import annotations

__version__ = "0.1.0"

from gupt_mcp.app import Gupt
from gupt_mcp.config import Config
from gupt_mcp.errors import GuptError
from gupt_mcp.redactor import Redactor, Settings

__all__ = ["Config", "Gupt", "GuptError", "Redactor", "Settings", "__version__"]
