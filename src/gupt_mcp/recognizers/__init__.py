"""The built-in rule set."""

from __future__ import annotations

from gupt_mcp.recognizers import core, healthcare, india, international, secrets
from gupt_mcp.recognizers.base import CompiledRule, Rule, rule_from_config

BUILTIN_RULES: tuple[Rule, ...] = (
    core.RULES + healthcare.RULES + india.RULES + international.RULES + secrets.RULES
)

__all__ = ["BUILTIN_RULES", "CompiledRule", "Rule", "rule_from_config"]
