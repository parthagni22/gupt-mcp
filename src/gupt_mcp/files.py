"""Sandboxed file access for the file tools.

The point of the file tools: the model passes a *path*, the server reads the
file locally, and only the redacted version ever reaches the model's context.

Every path is resolved (symlinks included) and must fall inside one of the
allowed roots, or the call fails with :class:`AccessDeniedError`.
"""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from gupt_mcp.errors import AccessDeniedError, InputTooLargeError, InvalidInputError

TEXT_SUFFIXES = frozenset(
    {
        ".txt", ".md", ".markdown", ".rst", ".log", ".csv", ".tsv", ".json", ".jsonl",
        ".ndjson", ".xml", ".html", ".htm", ".yaml", ".yml", ".toml", ".ini", ".cfg",
        ".conf", ".env", ".properties", ".sql", ".py", ".js", ".ts", ".tsx", ".jsx",
        ".java", ".kt", ".go", ".rs", ".rb", ".php", ".cs", ".c", ".h", ".cpp", ".hpp",
        ".sh", ".ps1", ".bat", ".tf", ".hl7", ".fhir", ".eml", ".vcf", ".srt", ".vtt", "",
    }
)
SKIP_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
     ".pytest_cache", ".ruff_cache", "dist", "build", ".tox", ".idea", ".vscode", ".next"}
)


@dataclass(frozen=True)
class FileSandbox:
    roots: tuple[Path, ...]
    max_bytes: int = 5_000_000

    @classmethod
    def from_dirs(cls, dirs: Sequence[str], max_bytes: int = 5_000_000) -> FileSandbox:
        roots = []
        for d in dirs:
            root = Path(d).expanduser().resolve()
            if root.parent == root:
                raise ValueError(f"refusing to allow a filesystem root as a sandbox dir: {root}")
            roots.append(root)
        return cls(tuple(roots), max_bytes)

    def resolve(self, raw: str, *, must_exist: bool = True) -> Path:
        if not self.roots:
            raise AccessDeniedError(
                "file tools are disabled: set GUPT_ALLOWED_DIRS to the folders Gupt may read"
            )
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise InvalidInputError("path must be a non-empty string")
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = self.roots[0] / p
        resolved = p.resolve()
        if not any(resolved == r or resolved.is_relative_to(r) for r in self.roots):
            allowed = ", ".join(str(r) for r in self.roots)
            raise AccessDeniedError(f"{raw!r} is outside the allowed directories ({allowed})")
        if must_exist and not resolved.exists():
            raise InvalidInputError(f"no such file or directory: {raw}")
        return resolved

    def read_text(self, raw: str) -> tuple[Path, str]:
        path = self.resolve(raw)
        if not path.is_file():
            raise InvalidInputError(f"not a file: {raw}")
        size = path.stat().st_size
        if size > self.max_bytes:
            raise InputTooLargeError(
                f"{raw} is {size} bytes; the file limit is {self.max_bytes}",
                details={"bytes": size, "limit": self.max_bytes},
            )
        data = path.read_bytes()
        if b"\x00" in data[:8192]:
            raise InvalidInputError(f"{raw} looks binary; only text files are supported")
        try:
            return path, data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise InvalidInputError(f"{raw} is not UTF-8 text") from exc

    def write_text(self, raw: str, content: str, *, overwrite: bool = False) -> Path:
        path = self.resolve(raw, must_exist=False)
        if path.exists() and not overwrite:
            raise AccessDeniedError(f"{raw} already exists; pass overwrite=true to replace it")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="")
        return path

    def walk(
        self,
        raw: str,
        *,
        include: Sequence[str] = (),
        exclude: Sequence[str] = (),
        max_files: int = 2000,
    ) -> Iterator[Path]:
        """Text files under ``raw`` (or ``raw`` itself), skipping VCS/vendor dirs."""
        base = self.resolve(raw)
        if base.is_file():
            yield base
            return
        count = 0
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                path = Path(dirpath) / name
                rel = path.relative_to(base).as_posix()
                if include and not any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in include):
                    continue
                if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in exclude):
                    continue
                if not include and path.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                try:
                    if path.stat().st_size > self.max_bytes:
                        continue
                except OSError:
                    continue
                yield path
                count += 1
                if count >= max_files:
                    return
