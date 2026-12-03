"""The Gupt MCP server (stdio by default, or streamable HTTP).

A thin shell over :class:`gupt_mcp.app.Gupt`: each tool validates arguments,
calls the service, and maps any :class:`GuptError` to an MCP tool error, so a
client sees ``isError`` and never partial or unredacted output.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Annotated, Any, TypeVar

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import Field

from gupt_mcp import __version__
from gupt_mcp.app import Gupt, from_env
from gupt_mcp.errors import GuptError
from gupt_mcp.operators import MODES

log = logging.getLogger("gupt_mcp")

INSTRUCTIONS = """\
Gupt is a privacy firewall. Use it to keep personal data (PII), health data (PHI) and
secrets out of model context, logs and third-party tools.

Workflow:
1. Prefer the *file* tools for user data on disk: `redact_file` reads the file inside
   the server and returns only the redacted version, so raw values never enter this
   conversation. `scan_files` audits a folder and returns counts plus masked samples.
2. For text you must forward to another tool, API or agent, call `redact` first and
   send `redacted_text` onward. Tokens look like <<EMAIL_ADDRESS_1>>; keep them intact
   (do not reformat or translate them) so they can be restored.
3. Reuse the returned `session_id` on later calls: the same value then always maps to
   the same token, across texts, files and JSON.
4. To put real values back, call `restore_file` (writes to disk, never shows the values
   here). `restore` returns the values into the conversation; use it only when the user
   wants to see them.
5. The original values are held in a server-side vault and are never returned by
   redact; you only see the session_id.
Modes: placeholder (default), synthetic (realistic fakes), hash, mask, label.
Policies: all, pii, hipaa, phi, gdpr, dpdp, pci, financial, secrets, india,
government_ids, contact; combine with commas, exclude with '-TYPE'.
"""

_T = TypeVar("_T")

PolicyArg = Annotated[
    str | None,
    Field(description="Policy pack(s), e.g. 'hipaa', 'dpdp,secrets', 'all,-URL'. Default: server setting."),
]
ModeArg = Annotated[
    str | None,
    Field(description=f"Replacement mode: one of {', '.join(MODES)}. Default: server setting."),
]
SessionArg = Annotated[
    str | None,
    Field(description="Reuse an existing session for consistent tokens. Omit to start a new one."),
]

_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
_LOCAL = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False)


def _guard(fn: Callable[[], _T]) -> _T:
    try:
        return fn()
    except GuptError as exc:
        raise ToolError(str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise ToolError(f"[INVALID_INPUT] not valid JSON: {exc}") from exc


def create_server(gupt: Gupt | None = None) -> MCPServer:
    """Build the MCP server. Inject a :class:`Gupt` in tests; otherwise one is
    built from the environment."""
    g = gupt or from_env()
    mcp = MCPServer(
        "gupt-mcp",
        title="Gupt: privacy firewall for AI",
        description="Detect, redact and restore PII, PHI and secrets before data reaches an LLM.",
        instructions=INSTRUCTIONS,
        version=__version__,
    )

    # ---------------------------------------------------------------- text

    @mcp.tool(title="Redact text", annotations=_LOCAL)
    def redact(
        text: Annotated[str, Field(description="Text to scrub")],
        policy: PolicyArg = None,
        mode: ModeArg = None,
        session_id: SessionArg = None,
    ) -> dict[str, Any]:
        """Replace PII/PHI/secrets in text with tokens. Returns redacted_text and a
        session_id; the original values stay in the server vault."""
        return _guard(lambda: g.redact(text, policy=policy, mode=mode, session_id=session_id))

    @mcp.tool(title="Restore text", annotations=_READ_ONLY)
    def restore(
        text: Annotated[str, Field(description="Text containing Gupt tokens")],
        session_id: Annotated[str, Field(description="Session that produced the tokens")],
    ) -> dict[str, Any]:
        """Put the original values back into text. This reveals them in the
        conversation; prefer restore_file to write the result to disk."""
        return _guard(lambda: g.restore(text, session_id=session_id))

    @mcp.tool(title="Scan text", annotations=_READ_ONLY)
    def scan(
        text: Annotated[str, Field(description="Text to inspect")],
        policy: PolicyArg = None,
    ) -> dict[str, Any]:
        """Report the sensitive data found in text (type, position, confidence,
        masked preview) without changing it."""
        return _guard(lambda: g.scan(text, policy=policy))

    # ---------------------------------------------------------------- JSON

    @mcp.tool(title="Redact JSON", annotations=_LOCAL)
    def redact_json(
        data: Annotated[Any, Field(description="A JSON object/array, or a JSON string")],
        policy: PolicyArg = None,
        mode: ModeArg = None,
        session_id: SessionArg = None,
        use_field_hints: Annotated[
            bool, Field(description="Also redact whole values under telling keys (name, aadhaar, password…)")
        ] = True,
    ) -> dict[str, Any]:
        """Redact a JSON document while keeping its structure. Field names count as
        evidence: values under keys like 'name' or 'address' are redacted whole."""
        return _guard(lambda: g.redact_json(
            data, policy=policy, mode=mode, session_id=session_id, use_field_hints=use_field_hints
        ))

    @mcp.tool(title="Restore JSON", annotations=_READ_ONLY)
    def restore_json(
        data: Annotated[Any, Field(description="Redacted JSON (object/array or string)")],
        session_id: Annotated[str, Field(description="Session that produced the tokens")],
    ) -> dict[str, Any]:
        """Put original values back into a redacted JSON document."""
        return _guard(lambda: g.restore_json(data, session_id=session_id))

    # ---------------------------------------------------------------- files

    @mcp.tool(title="Redact a file", annotations=_LOCAL)
    def redact_file(
        path: Annotated[str, Field(description="File to read (inside the allowed directories)")],
        output_path: Annotated[str | None, Field(description="Also write the redacted copy here")] = None,
        policy: PolicyArg = None,
        mode: ModeArg = None,
        session_id: SessionArg = None,
        overwrite: Annotated[bool, Field(description="Allow replacing an existing output file")] = False,
        return_content: Annotated[bool, Field(description="Return the redacted content in the result")] = True,
    ) -> dict[str, Any]:
        """Read a local file inside the server and return/write only its redacted
        version, so raw contents never enter the conversation. JSON, JSONL and CSV
        keep their structure; everything else is treated as text."""
        return _guard(lambda: g.redact_file(
            path, output_path=output_path, policy=policy, mode=mode, session_id=session_id,
            overwrite=overwrite, return_content=return_content,
        ))

    @mcp.tool(title="Restore to a file", annotations=_LOCAL)
    def restore_file(
        session_id: Annotated[str, Field(description="Session that produced the tokens")],
        output_path: Annotated[str, Field(description="Where to write the restored result")],
        path: Annotated[str | None, Field(description="Redacted file to restore")] = None,
        text: Annotated[str | None, Field(description="Or: redacted text to restore")] = None,
        overwrite: Annotated[bool, Field(description="Allow replacing an existing output file")] = False,
    ) -> dict[str, Any]:
        """Restore real values and write the result to disk. The restored content is
        not returned, so the values never appear in the conversation."""
        return _guard(lambda: g.restore_file(
            session_id=session_id, output_path=output_path, path=path, text=text, overwrite=overwrite
        ))

    @mcp.tool(title="Scan files for sensitive data", annotations=_READ_ONLY)
    def scan_files(
        path: Annotated[str, Field(description="File or directory to audit")],
        policy: PolicyArg = None,
        include: Annotated[list[str] | None, Field(description="Glob patterns to include, e.g. ['*.csv']")] = None,
        exclude: Annotated[list[str] | None, Field(description="Glob patterns to skip")] = None,
        max_files: Annotated[int, Field(ge=1, le=20000, description="Stop after this many files")] = 2000,
    ) -> dict[str, Any]:
        """Audit a file or folder: per-file counts of PII/PHI/secrets with masked
        samples and line numbers. Raw values are never returned."""
        return _guard(lambda: g.scan_path(
            path, policy=policy, include=include or (), exclude=exclude or (), max_files=max_files
        ))

    # ---------------------------------------------------------------- admin

    @mcp.tool(title="Forget a session", annotations=_LOCAL)
    def forget_session(
        session_id: Annotated[str, Field(description="Session to delete from the vault")],
    ) -> dict[str, Any]:
        """Delete a session's stored originals now. Its tokens can no longer be restored."""
        return _guard(lambda: g.forget(session_id))

    @mcp.tool(title="List entity types", annotations=_READ_ONLY)
    def list_entities(
        category: Annotated[str | None, Field(description="Filter: personal, contact, network, financial, crypto, government_id, healthcare, device_vehicle, secret")] = None,
        region: Annotated[str | None, Field(description="Filter by region code, e.g. IN, US, EU country codes, global")] = None,
    ) -> dict[str, Any]:
        """List the sensitive-data types Gupt detects, and the policy packs."""
        items = g.entities(category, region)
        return {"count": len(items), "entities": items, "policies": g.policies()}

    @mcp.tool(title="Gupt status", annotations=_READ_ONLY)
    def gupt_status() -> dict[str, Any]:
        """Server configuration and vault statistics (no sensitive values)."""
        return g.info()

    # ---------------------------------------------------------------- resources & prompts

    @mcp.resource("gupt://entities", name="entities", mime_type="application/json",
                  description="Catalog of detectable entity types")
    def entities_resource() -> str:
        return json.dumps(g.entities(), indent=2)

    @mcp.resource("gupt://policies", name="policies", mime_type="application/json",
                  description="Available policy packs")
    def policies_resource() -> str:
        return json.dumps(g.policies(), indent=2)

    @mcp.prompt(title="Work on a sensitive file safely")
    def safe_file_workflow(path: str, task: str) -> str:
        """Guide the model through redact -> work on tokens -> restore to disk."""
        return (
            f"I need you to: {task}\n\n"
            f"The data is in {path} and contains personal information. Follow this procedure:\n"
            f"1. Call redact_file with path={path!r} (do not read the file any other way).\n"
            "2. Do the task using only the redacted content. Keep every <<TOKEN>> exactly as written.\n"
            "3. Save your result with restore_file (same session_id) to a new output path, "
            "so the real values are filled in on disk without being shown here.\n"
            "4. Tell me where the output was written. Do not call restore."
        )

    @mcp.prompt(title="Audit a folder for leaked PII and secrets")
    def privacy_audit(path: str) -> str:
        """Ask the model to audit a folder and summarise the risks."""
        return (
            f"Run scan_files on {path!r}. Summarise which files hold the most sensitive data, "
            "group the findings by category (secrets first, then government IDs, health, "
            "financial, contact), and recommend concrete fixes. Never ask to see raw values."
        )

    return mcp


def main() -> None:
    """``gupt-mcp`` entry point: serve MCP over stdio."""
    logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
    create_server().run()


if __name__ == "__main__":
    main()
