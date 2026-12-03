"""Configuration from an optional JSON/TOML file plus ``GUPT_*`` environment
variables (environment wins). Everything has a safe default; anything malformed
stops startup with a clear message instead of silently weakening protection."""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("gupt_mcp")

ENGINES = ("auto", "pattern", "ner")


@dataclass(frozen=True)
class Config:
    engine: str = "pattern"
    spacy_model: str = "en_core_web_sm"
    trust_threshold: float = 0.5
    noise_floor: float = 0.3
    on_uncertain: str = "redact"
    max_chars: int = 500_000
    mode: str = "placeholder"
    policy: str = "all"
    placeholder_template: str = "<<{type}_{n}>>"
    secret_key: str | None = None
    entity_thresholds: Mapping[str, float] = field(default_factory=dict)
    entity_modes: Mapping[str, str] = field(default_factory=dict)
    allow_list: tuple[str, ...] = ()
    allow_patterns: tuple[str, ...] = ()
    deny_list: tuple[str, ...] = ()
    rules: tuple[Mapping[str, Any], ...] = ()
    field_hints: Mapping[str, str] = field(default_factory=dict)
    vault_ttl_minutes: float = 240.0
    vault_max_sessions: int = 1000
    expose_token_map: bool = False
    allow_restore_text: bool = True
    allowed_dirs: tuple[str, ...] | None = None
    max_file_bytes: int = 5_000_000
    audit_log: bool = False
    audit_file: str | None = None

    @classmethod
    def load(cls, env: Mapping[str, str] | None = None) -> Config:
        env = os.environ if env is None else env
        data = _read_file(env.get("GUPT_CONFIG"))
        unknown = set(data) - set(cls.__dataclass_fields__)
        for key in sorted(unknown):
            log.warning("gupt: ignoring unknown config key %r", key)
        return cls.from_mapping(data, env)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any], env: Mapping[str, str] | None = None) -> Config:
        env = env or {}
        r = _Reader(data, env)
        cfg = cls(
            engine=r.choice("engine", "GUPT_ENGINE", "pattern", ENGINES),
            spacy_model=r.string("spacy_model", "GUPT_SPACY_MODEL", "en_core_web_sm"),
            trust_threshold=r.number("trust_threshold", "GUPT_TRUST_THRESHOLD", 0.5),
            noise_floor=r.number("noise_floor", "GUPT_NOISE_FLOOR", 0.3),
            on_uncertain=r.choice("on_uncertain", "GUPT_ON_UNCERTAIN", "redact", ("redact", "block")),
            max_chars=int(r.number("max_chars", "GUPT_MAX_CHARS", 500_000)),
            mode=r.string("mode", "GUPT_MODE", "placeholder"),
            policy=r.string("policy", "GUPT_POLICY", "all"),
            placeholder_template=r.string("placeholder_template", "GUPT_PLACEHOLDER_TEMPLATE", "<<{type}_{n}>>"),
            secret_key=r.string("secret_key", "GUPT_SECRET_KEY", "") or None,
            entity_thresholds=r.mapping("entity_thresholds", float),
            entity_modes=r.mapping("entity_modes", str),
            allow_list=r.strings("allow_list", "GUPT_ALLOW_LIST"),
            allow_patterns=r.strings("allow_patterns", None),
            deny_list=r.strings("deny_list", "GUPT_DENY_LIST"),
            rules=r.objects("rules"),
            field_hints=r.mapping("field_hints", str),
            vault_ttl_minutes=r.number("vault_ttl_minutes", "GUPT_VAULT_TTL_MINUTES", 240.0),
            vault_max_sessions=int(r.number("vault_max_sessions", "GUPT_VAULT_MAX_SESSIONS", 1000)),
            expose_token_map=r.flag("expose_token_map", "GUPT_EXPOSE_TOKEN_MAP", False),
            allow_restore_text=r.flag("allow_restore_text", "GUPT_ALLOW_RESTORE_TEXT", True),
            allowed_dirs=r.dirs(),
            max_file_bytes=int(r.number("max_file_bytes", "GUPT_MAX_FILE_BYTES", 5_000_000)),
            audit_log=r.flag("audit_log", "GUPT_AUDIT_LOG", False),
            audit_file=r.string("audit_file", "GUPT_AUDIT_FILE", "") or None,
        )
        if cfg.vault_ttl_minutes <= 0 or cfg.vault_max_sessions <= 0:
            raise ValueError("vault_ttl_minutes and vault_max_sessions must be positive")
        return cfg


def _read_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path).expanduser()
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read config file {p}: {exc}") from exc
    try:
        if p.suffix.lower() == ".toml":
            import tomllib  # Python 3.11+

            data: Any = tomllib.loads(raw)
        else:
            data = json.loads(raw)
    except ModuleNotFoundError as exc:
        raise ValueError("TOML config needs Python 3.11+; use a .json config instead") from exc
    except ValueError as exc:
        raise ValueError(f"config file {p} is not valid: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"config file {p} must contain an object at the top level")
    return data


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


class _Reader:
    def __init__(self, data: Mapping[str, Any], env: Mapping[str, str]) -> None:
        self.data, self.env = data, env

    def _env(self, name: str | None) -> str | None:
        if name is None:
            return None
        value = self.env.get(name)
        return value if value is not None and value.strip() != "" else None

    def string(self, key: str, env: str, default: str) -> str:
        raw = self._env(env)
        if raw is not None:
            return raw.strip()
        value = self.data.get(key, default)
        if not isinstance(value, str):
            raise ValueError(f"{key} must be a string")
        return value

    def choice(self, key: str, env: str, default: str, allowed: tuple[str, ...]) -> str:
        value = self.string(key, env, default).lower()
        if value not in allowed:
            raise ValueError(f"{key} must be one of {', '.join(allowed)}; got {value!r}")
        return value

    def number(self, key: str, env: str, default: float) -> float:
        raw = self._env(env)
        if raw is not None:
            try:
                return float(raw)
            except ValueError as exc:
                raise ValueError(f"{env} must be a number; got {raw!r}") from exc
        value = self.data.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{key} must be a number")
        return float(value)

    def flag(self, key: str, env: str, default: bool) -> bool:
        raw = self._env(env)
        if raw is not None:
            low = raw.strip().lower()
            if low in _TRUE:
                return True
            if low in _FALSE:
                return False
            raise ValueError(f"{env} must be true or false; got {raw!r}")
        value = self.data.get(key, default)
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be true or false")
        return value

    def strings(self, key: str, env: str | None) -> tuple[str, ...]:
        raw = self._env(env)
        if raw is not None:
            return tuple(s.strip() for s in raw.split(",") if s.strip())
        value = self.data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"{key} must be an array of strings")
        return tuple(value)

    def mapping(self, key: str, kind: type) -> dict[str, Any]:
        value = self.data.get(key, {})
        if not isinstance(value, dict):
            raise ValueError(f"{key} must be an object")
        out: dict[str, Any] = {}
        for k, v in value.items():
            if kind is float:
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError(f"{key}[{k!r}] must be a number")
                out[k] = float(v)
            else:
                if not isinstance(v, str):
                    raise ValueError(f"{key}[{k!r}] must be a string")
                out[k] = v
        return out

    def objects(self, key: str) -> tuple[Mapping[str, Any], ...]:
        value = self.data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
            raise ValueError(f"{key} must be an array of objects")
        return tuple(value)

    def dirs(self) -> tuple[str, ...] | None:
        raw = self._env("GUPT_ALLOWED_DIRS")
        if raw is not None:
            return tuple(d.strip() for d in raw.split(os.pathsep) if d.strip())
        if "allowed_dirs" not in self.data:
            return None
        return self.strings("allowed_dirs", None)
