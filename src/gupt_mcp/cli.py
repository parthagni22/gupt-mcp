"""The ``gupt`` command line.

    gupt serve                       # MCP over stdio (same as `gupt-mcp`)
    gupt serve --http --port 8765    # MCP over streamable HTTP
    gupt redact notes.txt -o notes.safe.txt --map notes.map.json
    gupt restore reply.txt --map notes.map.json
    gupt scan src/ data/ --fail      # CI / pre-commit gate: exit 1 on findings
    gupt entities --region IN
    gupt policies
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from gupt_mcp import __version__
from gupt_mcp.config import Config
from gupt_mcp.errors import GuptError
from gupt_mcp.operators import MODES


def _gupt(config: Config, dirs: Sequence[str] | None = None):  # type: ignore[no-untyped-def]
    from gupt_mcp.app import Gupt

    if dirs is not None:
        config = dataclasses.replace(config, allowed_dirs=tuple(dirs))
    return Gupt(config)


def _read(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    return Path(source).read_text(encoding="utf-8-sig")


def _write(target: str | None, content: str) -> None:
    if target in (None, "-"):
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")
    else:
        Path(target).write_text(content, encoding="utf-8", newline="")


def cmd_serve(args: argparse.Namespace, config: Config) -> int:
    from gupt_mcp.server import create_server

    server = create_server(_gupt(config))
    if args.http:
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(
                f"gupt: WARNING serving on {args.host}: anyone who can reach this port can "
                "use the vault. Put it behind authentication / a private network.",
                file=sys.stderr,
            )
        server.run("streamable-http", host=args.host, port=args.port)
    else:
        server.run()
    return 0


def cmd_redact(args: argparse.Namespace, config: Config) -> int:
    from gupt_mcp.operators import TokenBook

    g = _gupt(config, dirs=[str(Path.cwd())])
    text = _read(args.input)
    book = TokenBook()
    if args.map and Path(args.map).exists() and args.append_map:
        for token, value in json.loads(Path(args.map).read_text(encoding="utf-8")).items():
            book.tokens[token] = value
    suffix = Path(args.input).suffix.lower() if args.input != "-" else ""
    if args.json or suffix in (".json", ".jsonl", ".ndjson", ".csv", ".tsv"):
        redacted, reps, _ = g._redact_document(
            Path(args.input if args.input != "-" else "stdin.json"), text, book, args.policy, args.mode
        )
    else:
        result = g.redactor.redact(text, book=book, policy=args.policy, mode=args.mode)
        redacted, reps = result.redacted_text, result.replacements
    _write(args.output, redacted)
    if args.map:
        Path(args.map).write_text(json.dumps(book.tokens, indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str, int] = {}
    for r in reps:
        counts[r.entity_type] = counts.get(r.entity_type, 0) + 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "nothing found"
    print(f"gupt: {len(reps)} redaction(s): {summary}", file=sys.stderr)
    if args.map:
        print(f"gupt: token map written to {args.map}. Keep it private.", file=sys.stderr)
    return 0


def cmd_restore(args: argparse.Namespace, config: Config) -> int:
    from gupt_mcp.redactor import Redactor

    tokens = json.loads(Path(args.map).read_text(encoding="utf-8"))
    _write(args.output, Redactor.restore(_read(args.input), tokens))
    return 0


def cmd_scan(args: argparse.Namespace, config: Config) -> int:
    roots = [str(Path(p).resolve().parent if Path(p).is_file() else Path(p).resolve()) for p in args.paths]
    g = _gupt(config, dirs=roots)
    reports: list[dict[str, Any]] = []
    for p in args.paths:
        reports.append(g.scan_path(str(Path(p).resolve()), policy=args.policy,
                                   include=args.include or (), exclude=args.exclude or (),
                                   max_files=args.max_files))
    files = [f for r in reports for f in r["files"]]
    totals: dict[str, int] = {}
    for r in reports:
        for k, v in r["totals"].items():
            totals[k] = totals.get(k, 0) + v
    scanned = sum(r["files_scanned"] for r in reports)
    if args.format == "json":
        print(json.dumps({"files_scanned": scanned, "totals": totals, "files": files}, indent=2))
    else:
        for f in files:
            rel = f["path"]
            print(f"{rel}")
            for s in f["samples"]:
                print(f"  line {s['line']:>5}  {s['entity_type']:<24} {s['masked']}")
            extra = sum(f["counts"].values()) - len(f["samples"])
            if extra > 0:
                print(f"  ... and {extra} more ({', '.join(f'{k}={v}' for k, v in f['counts'].items())})")
        print(f"\ngupt: scanned {scanned} file(s); {len(files)} with findings", file=sys.stderr)
        if totals:
            print("gupt: " + ", ".join(f"{k}={v}" for k, v in sorted(totals.items(), key=lambda kv: -kv[1])),
                  file=sys.stderr)
    return 1 if (args.fail and files) else 0


def cmd_entities(args: argparse.Namespace, config: Config) -> int:
    from gupt_mcp.app import Gupt

    items = Gupt.entities(args.category, args.region)
    if args.format == "json":
        print(json.dumps(items, indent=2, ensure_ascii=False))
        return 0
    for e in items:
        print(f"{e['name']:<26} {e['category']:<15} {e['region']:<7} {e['description']}")
    print(f"\n{len(items)} entity type(s)", file=sys.stderr)
    return 0


def cmd_policies(args: argparse.Namespace, config: Config) -> int:
    from gupt_mcp.app import Gupt

    for p in Gupt.policies():
        print(f"{p['name']:<15} {p['entity_count']:>4} types  {p['description']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gupt", description="Gupt: detect, redact and restore PII, PHI and secrets."
    )
    parser.add_argument("--version", action="version", version=f"gupt {__version__}")
    parser.add_argument("--config", help="JSON/TOML config file (overrides GUPT_CONFIG)")
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the MCP server")
    s.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.set_defaults(func=cmd_serve)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--policy", help="policy pack(s), e.g. hipaa,secrets")

    r = sub.add_parser("redact", help="redact a file or stdin")
    r.add_argument("input", nargs="?", default="-", help="file to redact, or - for stdin")
    r.add_argument("-o", "--output", help="write here instead of stdout")
    r.add_argument("--map", help="write the token map (JSON) here, for `gupt restore`")
    r.add_argument("--append-map", action="store_true", help="reuse tokens from an existing --map")
    r.add_argument("--mode", choices=MODES)
    r.add_argument("--json", action="store_true", help="treat stdin as JSON")
    common(r)
    r.set_defaults(func=cmd_redact)

    rs = sub.add_parser("restore", help="restore tokens using a token map")
    rs.add_argument("input", nargs="?", default="-")
    rs.add_argument("--map", required=True)
    rs.add_argument("-o", "--output")
    rs.set_defaults(func=cmd_restore)

    sc = sub.add_parser("scan", help="report sensitive data in files / folders")
    sc.add_argument("paths", nargs="+")
    sc.add_argument("--fail", action="store_true", help="exit with status 1 if anything is found")
    sc.add_argument("--format", choices=("table", "json"), default="table")
    sc.add_argument("--include", action="append", help="glob to include (repeatable)")
    sc.add_argument("--exclude", action="append", help="glob to exclude (repeatable)")
    sc.add_argument("--max-files", type=int, default=5000)
    common(sc)
    sc.set_defaults(func=cmd_scan)

    e = sub.add_parser("entities", help="list detectable entity types")
    e.add_argument("--category")
    e.add_argument("--region")
    e.add_argument("--format", choices=("table", "json"), default="table")
    e.set_defaults(func=cmd_entities)

    p = sub.add_parser("policies", help="list policy packs")
    p.set_defaults(func=cmd_policies)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        import os

        env = dict(os.environ)
        if args.config:
            env["GUPT_CONFIG"] = args.config
        config = Config.load(env)
        return int(args.func(args, config))
    except (GuptError, ValueError, OSError) as exc:
        print(f"gupt: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
