"""The Gupt service layer.

:class:`Gupt` wires engine, redactor, vault and file sandbox together and
implements every operation as a plain method returning JSON-ready dicts. The MCP
server and the CLI are thin shells around it, and it is the right entry point
for using Gupt as a Python library.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from gupt_mcp import __version__
from gupt_mcp.audit import make_sink
from gupt_mcp.config import Config
from gupt_mcp.engine import Engine, PatternEngine, SpacyNerEngine, StackedEngine
from gupt_mcp.entities import CATALOG
from gupt_mcp.errors import AccessDeniedError, GuptError, InvalidInputError
from gupt_mcp.files import FileSandbox
from gupt_mcp.operators import Replacer, TokenBook, mask_value
from gupt_mcp.policies import POLICIES
from gupt_mcp.recognizers import BUILTIN_RULES, rule_from_config
from gupt_mcp.redactor import Redactor, Settings, merge_spans
from gupt_mcp.structured import FieldHints, StructuredRedactor
from gupt_mcp.types import Entity, Replacement
from gupt_mcp.vault import Vault

log = logging.getLogger("gupt_mcp")

DEFAULT_RETURN_CHARS = 60_000


def build_engine(config: Config, custom_rules: Sequence[Any] = ()) -> Engine:
    pattern = PatternEngine((*BUILTIN_RULES, *custom_rules), deny_terms=config.deny_list)
    if config.engine == "pattern":
        return pattern
    try:
        ner = SpacyNerEngine(config.spacy_model)
    except ImportError:
        if config.engine == "ner":
            raise
        log.info("gupt: spaCy not available; using the pattern engine only")
        return pattern
    return StackedEngine([pattern, ner])


def _default_dirs() -> tuple[str, ...]:
    cwd = Path.cwd().resolve()
    return () if cwd.parent == cwd else (str(cwd),)


class Gupt:
    """Everything Gupt can do, as JSON-ready methods."""

    def __init__(self, config: Config | None = None, *, engine: Engine | None = None) -> None:
        self.config = config = config or Config.load()
        custom_rules = [rule_from_config(spec) for spec in config.rules]
        custom_types = frozenset(r.entity for r in custom_rules)
        if config.deny_list:
            custom_types |= {"CUSTOM_TERM"}
        self.engine = engine or build_engine(config, custom_rules)
        try:
            allow_patterns = tuple(re.compile(p) for p in config.allow_patterns)
        except re.error as exc:
            raise ValueError(f"allow_patterns: {exc}") from exc
        settings = Settings(
            trust_threshold=config.trust_threshold,
            noise_floor=config.noise_floor,
            on_uncertain=config.on_uncertain,
            max_chars=config.max_chars,
            default_mode=config.mode,
            default_policy=config.policy,
            entity_thresholds=config.entity_thresholds,
            entity_modes=config.entity_modes,
            allow_values=frozenset(config.allow_list),
            allow_patterns=allow_patterns,
            always_entities=custom_types,
        )
        secret = config.secret_key.encode() if config.secret_key else None
        self.redactor = Redactor(
            self.engine,
            settings,
            replacer=Replacer(template=config.placeholder_template, secret_key=secret),
            audit=make_sink(to_log=config.audit_log, path=config.audit_file),
        )
        self.structured = StructuredRedactor(self.redactor, FieldHints.build(config.field_hints))
        self.vault = Vault(
            ttl_seconds=config.vault_ttl_minutes * 60, max_sessions=config.vault_max_sessions
        )
        dirs = config.allowed_dirs if config.allowed_dirs is not None else _default_dirs()
        self.sandbox = FileSandbox.from_dirs(dirs, config.max_file_bytes)
        self.custom_rule_count = len(custom_rules)

    # ------------------------------------------------------------------ text

    def redact(
        self,
        text: str,
        *,
        policy: str | None = None,
        mode: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        session = self.vault.open(session_id)
        result = self.redactor.redact(text, book=session.book, policy=policy, mode=mode)
        return self._envelope(
            {"redacted_text": result.redacted_text},
            session.id,
            result.replacements,
            result.uncertain_redacted,
            result.token_map,
        )

    def restore(self, text: str, *, session_id: str) -> dict[str, Any]:
        if not self.config.allow_restore_text:
            raise AccessDeniedError(
                "restoring into the conversation is disabled (GUPT_ALLOW_RESTORE_TEXT=false); "
                "use restore_file to write the restored result to disk instead"
            )
        book = self.vault.get(session_id).book
        return {"text": Redactor.restore(text, book.tokens), "tokens_known": len(book)}

    def scan(
        self, text: str, *, policy: str | None = None, show_values: bool = False
    ) -> dict[str, Any]:
        found = self.redactor.scan(text, policy=policy)
        return {
            "findings": [self._finding(e, show_values) for e in found],
            "summary": dict(Counter(e.entity_type for e in found)),
            "count": len(found),
            "would_block": any(
                e.score < self.redactor._threshold(e.entity_type) for e in found
            ) and self.config.on_uncertain == "block",
        }

    # ------------------------------------------------------------------ JSON

    def redact_json(
        self,
        data: Any,
        *,
        policy: str | None = None,
        mode: str | None = None,
        session_id: str | None = None,
        use_field_hints: bool = True,
    ) -> dict[str, Any]:
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except json.JSONDecodeError as exc:
                raise InvalidInputError(f"data is not valid JSON: {exc}") from exc
        session = self.vault.open(session_id)
        before = dict(session.book.tokens)
        res = self.structured.redact_json(
            data, book=session.book, policy=policy, mode=mode, use_hints=use_field_hints
        )
        used = {t: v for t, v in session.book.tokens.items() if t not in before}
        return self._envelope(
            {"data": res.data}, session.id, res.replacements, res.uncertain_redacted, used
        )

    def restore_json(self, data: Any, *, session_id: str) -> dict[str, Any]:
        if not self.config.allow_restore_text:
            raise AccessDeniedError("restoring into the conversation is disabled")
        if isinstance(data, str):
            data = json.loads(data)
        book = self.vault.get(session_id).book
        return {"data": StructuredRedactor.restore_json(data, book.tokens)}

    # ------------------------------------------------------------------ files

    def redact_file(
        self,
        path: str,
        *,
        output_path: str | None = None,
        policy: str | None = None,
        mode: str | None = None,
        session_id: str | None = None,
        overwrite: bool = False,
        return_content: bool = True,
        max_return_chars: int = DEFAULT_RETURN_CHARS,
    ) -> dict[str, Any]:
        source, content = self.sandbox.read_text(path)
        session = self.vault.open(session_id)
        before = set(session.book.tokens)
        redacted, replacements, uncertain = self._redact_document(
            source, content, session.book, policy, mode
        )
        used = {t: v for t, v in session.book.tokens.items() if t not in before}
        payload: dict[str, Any] = {"source": str(source), "format": _format_of(source)}
        if output_path:
            written = self.sandbox.write_text(output_path, redacted, overwrite=overwrite)
            payload["output_path"] = str(written)
        if return_content or not output_path:
            payload["redacted_content"] = redacted[:max_return_chars]
            payload["truncated"] = len(redacted) > max_return_chars
        return self._envelope(payload, session.id, replacements, uncertain, used)

    def restore_file(
        self,
        *,
        session_id: str,
        output_path: str,
        path: str | None = None,
        text: str | None = None,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Restore ``path`` or ``text`` and write the result to ``output_path``.
        The restored content is never returned, so real values stay out of the
        model's context entirely."""
        if (path is None) == (text is None):
            raise InvalidInputError("pass exactly one of path or text")
        if path is not None:
            _, text = self.sandbox.read_text(path)
        assert text is not None
        book = self.vault.get(session_id).book
        restored = Redactor.restore(text, book.tokens)
        written = self.sandbox.write_text(output_path, restored, overwrite=overwrite)
        replaced = sum(text.count(t) for t in book.tokens)
        return {"output_path": str(written), "tokens_restored": replaced, "bytes": len(restored.encode())}

    def scan_path(
        self,
        path: str,
        *,
        policy: str | None = None,
        include: Sequence[str] = (),
        exclude: Sequence[str] = (),
        max_files: int = 2000,
    ) -> dict[str, Any]:
        """Report sensitive data across a file or directory tree: counts by type
        per file, plus masked samples. Raw values are never returned."""
        files: list[dict[str, Any]] = []
        totals: Counter[str] = Counter()
        skipped: list[dict[str, str]] = []
        scanned = 0
        for file in self.sandbox.walk(path, include=include, exclude=exclude, max_files=max_files):
            scanned += 1
            try:
                _, content = self.sandbox.read_text(str(file))
                found = merge_spans(self.redactor.scan(content, policy=policy), content)
                if _format_of(file) != "text":
                    # Structured files: count with field-name hints too.
                    _, reps, _ = self._redact_document(file, content, TokenBook(), policy, "label")
                    counts = Counter(r.entity_type for r in reps)
                else:
                    counts = Counter(e.entity_type for e in found)
            except GuptError as exc:
                skipped.append({"path": str(file), "reason": exc.code})
                continue
            if not counts:
                continue
            totals.update(counts)
            files.append({
                "path": str(file),
                "counts": dict(counts),
                "samples": [
                    {"entity_type": e.entity_type, "line": content.count("\n", 0, e.start) + 1,
                     "masked": mask_value(e.entity_type, e.text)}
                    for e in found[:5]
                ],
            })
        files.sort(key=lambda f: -sum(f["counts"].values()))
        return {
            "files_scanned": scanned,
            "files_with_findings": len(files),
            "totals": dict(totals.most_common()),
            "files": files,
            "skipped": skipped,
        }

    # ------------------------------------------------------------------ admin

    def forget(self, session_id: str) -> dict[str, Any]:
        return {"forgotten": self.vault.forget(session_id)}

    def info(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "engine": getattr(self.engine, "name", type(self.engine).__name__),
            "builtin_rules": len(BUILTIN_RULES),
            "custom_rules": self.custom_rule_count,
            "entity_types": len(CATALOG),
            "default_mode": self.config.mode,
            "default_policy": self.config.policy,
            "on_uncertain": self.config.on_uncertain,
            "trust_threshold": self.config.trust_threshold,
            "token_map_exposed": self.config.expose_token_map,
            "restore_to_conversation": self.config.allow_restore_text,
            "allowed_dirs": [str(r) for r in self.sandbox.roots],
            "vault": self.vault.stats(),
            "hash_key_ephemeral": self.redactor.replacer.key_is_ephemeral,
        }

    @staticmethod
    def entities(category: str | None = None, region: str | None = None) -> list[dict[str, str]]:
        return [
            {"name": e.name, "category": e.category, "region": e.region, "description": e.description}
            for e in CATALOG.values()
            if (category is None or e.category == category)
            and (region is None or e.region.lower() == region.lower())
        ]

    @staticmethod
    def policies() -> list[dict[str, Any]]:
        return [
            {"name": name, "description": desc, "entity_count": len(types)}
            for name, (desc, types) in POLICIES.items()
        ]

    # ------------------------------------------------------------------ internals

    def _redact_document(
        self, source: Path, content: str, book: TokenBook, policy: str | None, mode: str | None
    ) -> tuple[str, list[Replacement], int]:
        fmt = _format_of(source)
        if fmt == "json":
            try:
                data = json.loads(content)
            except json.JSONDecodeError:
                fmt = "text"
            else:
                res = self.structured.redact_json(data, book=book, policy=policy, mode=mode)
                return json.dumps(res.data, ensure_ascii=False, indent=2) + "\n", res.replacements, res.uncertain_redacted
        if fmt == "jsonl":
            lines, reps, unc = [], [], 0
            for line in content.splitlines(keepends=True):
                body = line.rstrip("\r\n")
                ending = line[len(body):]
                try:
                    data = json.loads(body) if body.strip() else None
                except json.JSONDecodeError:
                    data = None
                if data is None:
                    r = self.redactor.redact(body, book=book, policy=policy, mode=mode, haystack=content)
                    lines.append(r.redacted_text + ending)
                    reps.extend(r.replacements)
                    unc += r.uncertain_redacted
                else:
                    sr = self.structured.redact_json(data, book=book, policy=policy, mode=mode)
                    lines.append(json.dumps(sr.data, ensure_ascii=False) + ending)
                    reps.extend(sr.replacements)
                    unc += sr.uncertain_redacted
            return "".join(lines), reps, unc
        if fmt in ("csv", "tsv"):
            out, res = self.structured.redact_csv(
                content, book=book, policy=policy, mode=mode,
                delimiter="\t" if fmt == "tsv" else None,
            )
            return out, res.replacements, res.uncertain_redacted
        r = self.redactor.redact(content, book=book, policy=policy, mode=mode)
        return r.redacted_text, list(r.replacements), r.uncertain_redacted

    def _envelope(
        self,
        payload: dict[str, Any],
        session_id: str,
        replacements: Iterable[Replacement],
        uncertain: int,
        token_map: dict[str, str],
    ) -> dict[str, Any]:
        reps = list(replacements)
        payload.update({
            "session_id": session_id,
            "redactions": len(reps),
            "summary": dict(Counter(r.entity_type for r in reps)),
            "uncertain_redacted": uncertain,
            "reversible": any(r.reversible for r in reps),
        })
        if self.config.expose_token_map:
            payload["token_map"] = token_map
        return payload

    def _finding(self, e: Entity, show_values: bool) -> dict[str, Any]:
        item: dict[str, Any] = {
            "entity_type": e.entity_type,
            "start": e.start,
            "end": e.end,
            "score": round(e.score, 3),
            "masked": mask_value(e.entity_type, e.text),
            "certain": e.score >= self.redactor._threshold(e.entity_type),
        }
        if show_values:
            item["text"] = e.text
        return item


def _format_of(path: Path) -> str:
    suffix = path.suffix.lower()
    return {".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl", ".csv": "csv", ".tsv": "tsv"}.get(
        suffix, "text"
    )


def from_env() -> Gupt:
    """Build :class:`Gupt` from ``GUPT_*`` environment variables / ``GUPT_CONFIG``."""
    return Gupt(Config.load(os.environ))
