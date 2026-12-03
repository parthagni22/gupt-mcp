"""Credentials and secrets: API keys, tokens, private keys, passwords in URLs."""

from __future__ import annotations

import re

from gupt_mcp.recognizers.base import Rule

_TAIL = r"(?![A-Za-z0-9_\-])"

_PLACEHOLDER_VALUES = frozenset(
    {
        "null", "none", "true", "false", "password", "passwd", "secret", "changeme",
        "example", "redacted", "undefined", "your_password", "your-password", "xxxxxx",
        "required", "optional", "string", "token", "placeholder",
    }
)


def looks_like_real_secret(value: str) -> bool:
    """Reject obvious placeholders: ``${VAR}``, ``<your-key>``, ``****``,
    ``os.environ[...]``, ``changeme`` and the like."""
    if value[0] in "${<%*([" or value.lower() in _PLACEHOLDER_VALUES:
        return False
    if len(set(value)) <= 2 or re.search(r"[()\[\]]", value):
        return False
    return not re.fullmatch(r"[a-z_]+", value)  # bare identifier, e.g. a variable name


def _key(entity: str, pattern: str, score: float = 0.95, name: str = "") -> Rule:
    return Rule(entity, pattern, score, flags=0, name=name or entity.lower())


RULES: tuple[Rule, ...] = (
    _key("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|APKA)[A-Z0-9]{16}\b"),
    Rule(
        "AWS_SECRET_KEY",
        r"(?i:aws.{0,20}?(?:secret|private).{0,20}?)[\"'\s]*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        0.95,
        capture=1,
        flags=0,
        name="aws_secret",
    ),
    _key("GITHUB_TOKEN", rf"\b(?:gh[pousr]_[A-Za-z0-9]{{36,255}}|github_pat_[A-Za-z0-9_]{{22,255}}){_TAIL}"),
    _key("GITLAB_TOKEN", rf"\bgl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_\-]{{20,}}{_TAIL}"),
    _key("ANTHROPIC_API_KEY", rf"\bsk-ant-(?:api|admin)\d{{2}}-[A-Za-z0-9_\-]{{20,}}{_TAIL}", 0.98),
    _key("OPENAI_API_KEY", rf"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{{20,}}{_TAIL}", 0.9),
    _key("GOOGLE_API_KEY", rf"\bAIza[0-9A-Za-z_\-]{{35}}{_TAIL}"),
    _key("GOOGLE_API_KEY", rf"\bGOCSPX-[A-Za-z0-9_\-]{{28}}{_TAIL}", name="google_oauth_secret"),
    _key("GOOGLE_API_KEY", rf"\bya29\.[0-9A-Za-z_\-]{{20,}}{_TAIL}", 0.9, name="google_oauth_token"),
    _key("HUGGINGFACE_TOKEN", r"\bhf_[A-Za-z0-9]{34,}\b"),
    _key(
        "AI_PROVIDER_KEY",
        r"\b(?:gsk_[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{37,}|pplx-[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,})\b",
    ),
    _key("STRIPE_KEY", r"\b(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{24,})\b"),
    _key("RAZORPAY_KEY", r"\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b"),
    _key("SLACK_TOKEN", r"\bxox[abposre]-[A-Za-z0-9\-]{10,}", name="slack_token"),
    _key(
        "SLACK_TOKEN",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        0.97,
        name="slack_webhook",
    ),
    _key(
        "DISCORD_WEBHOOK",
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
        0.97,
    ),
    _key("TELEGRAM_BOT_TOKEN", rf"\b\d{{8,10}}:AA[A-Za-z0-9_\-]{{33}}{_TAIL}"),
    _key("TWILIO_KEY", r"\b(?:SK|AC)[0-9a-f]{32}\b", 0.85),
    _key("SENDGRID_KEY", rf"\bSG\.[A-Za-z0-9_\-]{{22}}\.[A-Za-z0-9_\-]{{43}}{_TAIL}", 0.98),
    _key("NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _key("PYPI_TOKEN", rf"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{{50,}}{_TAIL}", 0.98),
    _key("SHOPIFY_TOKEN", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    _key("DIGITALOCEAN_TOKEN", r"\bdo[por]_v1_[a-f0-9]{64}\b"),
    Rule(
        "AZURE_STORAGE_KEY",
        r"AccountKey=([A-Za-z0-9+/]{86}==)",
        0.97,
        capture=1,
        flags=0,
        name="azure_storage_key",
    ),
    _key("JWT", rf"\beyJ[A-Za-z0-9_\-]{{5,}}\.eyJ[A-Za-z0-9_\-]{{5,}}\.[A-Za-z0-9_\-]{{10,}}{_TAIL}", 0.9),
    _key(
        "PRIVATE_KEY",
        r"-----BEGIN[A-Z ]{0,30} PRIVATE KEY(?: BLOCK)?-----[\s\S]{20,12000}?"
        r"-----END[A-Z ]{0,30} PRIVATE KEY(?: BLOCK)?-----",
        0.99,
    ),
    Rule(
        "URL_CREDENTIALS",
        r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]{1,128}:([^\s@/]{1,256})@",
        0.95,
        capture=1,
        name="url_credentials",
    ),
    Rule(
        "GENERIC_SECRET",
        r"(?:\b|_)(?:pass(?:word|wd|phrase)?|pwd|secret|api[_\-]?key|access[_\-]?token"
        r"|auth[_\-]?token|client[_\-]?secret|private[_\-]?key|secret[_\-]?key|token)"
        r"[\"']?\s*(?:[:=]|=>|:=)\s*[\"']?([^\s\"'`,;]{6,200})",
        0.75,
        capture=1,
        check=looks_like_real_secret,
        name="generic_secret",
    ),
)
