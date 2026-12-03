"""MCP contract (in-process client) and CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import anyio
import pytest
from mcp import Client

from gupt_mcp.app import Gupt
from gupt_mcp.cli import main as cli_main
from gupt_mcp.config import Config
from gupt_mcp.server import create_server

EXPECTED_TOOLS = {
    "redact", "restore", "scan", "redact_json", "restore_json", "redact_file",
    "restore_file", "scan_files", "forget_session", "list_entities", "gupt_status",
}


def _call(tmp_path: Path, steps):  # type: ignore[no-untyped-def]
    async def run():  # type: ignore[no-untyped-def]
        server = create_server(Gupt(Config(allowed_dirs=(str(tmp_path),))))
        async with Client(server) as client:
            return await steps(client)

    return anyio.run(run)


def test_tools_listed(tmp_path: Path) -> None:
    async def steps(c):  # type: ignore[no-untyped-def]
        return {t.name for t in (await c.list_tools()).tools}

    assert _call(tmp_path, steps) == EXPECTED_TOOLS


def test_redact_result_never_contains_originals(tmp_path: Path) -> None:
    secret = "Aadhaar 2341 2341 2346 mail rahul@example.com"

    async def steps(c):  # type: ignore[no-untyped-def]
        r = await c.call_tool("redact", {"text": secret})
        raw = json.dumps(r.structured_content) + "".join(getattr(x, "text", "") for x in r.content)
        restored = await c.call_tool(
            "restore", {"text": r.structured_content["redacted_text"], "session_id": r.structured_content["session_id"]}
        )
        return r.is_error, raw, restored.structured_content["text"]

    is_error, raw, restored = _call(tmp_path, steps)
    assert not is_error
    assert "2341 2341 2346" not in raw and "rahul@example.com" not in raw
    assert restored == secret


def test_errors_are_tool_errors(tmp_path: Path) -> None:
    async def steps(c):  # type: ignore[no-untyped-def]
        a = await c.call_tool("restore", {"text": "x", "session_id": "gupt_missing"})
        b = await c.call_tool("redact_file", {"path": "../../etc/passwd"})
        return a, b

    a, b = _call(tmp_path, steps)
    assert a.is_error and "SESSION_NOT_FOUND" in a.content[0].text
    assert b.is_error and "ACCESS_DENIED" in b.content[0].text


def test_cli_scan_fail_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "clean.txt").write_text("nothing here", encoding="utf-8")
    assert cli_main(["scan", str(tmp_path), "--fail"]) == 0
    (tmp_path / "leak.txt").write_text("key AKIAIOSFODNN7EXAMPLE", encoding="utf-8")
    assert cli_main(["scan", str(tmp_path), "--fail"]) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in capsys.readouterr().out


def test_cli_redact_restore_roundtrip(tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_text("PAN ABCPE1234F, UPI rahul@okaxis\n", encoding="utf-8")
    out, mp, back = tmp_path / "out.txt", tmp_path / "map.json", tmp_path / "back.txt"
    assert cli_main(["redact", str(src), "-o", str(out), "--map", str(mp)]) == 0
    assert "ABCPE1234F" not in out.read_text(encoding="utf-8")
    assert cli_main(["restore", str(out), "--map", str(mp), "-o", str(back)]) == 0
    assert back.read_text(encoding="utf-8") == src.read_text(encoding="utf-8")


def test_stdio_server_starts(tmp_path: Path) -> None:
    """Real subprocess over stdio: the installed entry point answers initialize + list_tools."""
    from mcp import StdioServerParameters

    params = StdioServerParameters(
        command=sys.executable, args=["-m", "gupt_mcp", "serve"], env={"GUPT_ALLOWED_DIRS": str(tmp_path)}
    )

    async def run():  # type: ignore[no-untyped-def]
        with anyio.fail_after(60):
            async with Client(params) as c:
                return {t.name for t in (await c.list_tools()).tools}

    assert anyio.run(run) == EXPECTED_TOOLS


def test_module_version() -> None:
    out = subprocess.run([sys.executable, "-m", "gupt_mcp", "--version"], capture_output=True, text=True)
    assert out.stdout.startswith("gupt ")
