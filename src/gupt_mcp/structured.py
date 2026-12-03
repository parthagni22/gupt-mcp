"""Structure-aware redaction for JSON and CSV.

Values are scanned like any text, and **field names are evidence too**: a value
under ``"name"``, ``"aadhaar"`` or ``"password"`` is redacted whole even when no
pattern matches it. That catches names and addresses without an NER model, the
most common gap in regex-only redaction.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from gupt_mcp.operators import TokenBook
from gupt_mcp.redactor import Redactor
from gupt_mcp.types import Entity, Replacement

HINT_SCORE = 0.9

#: (pattern over the normalised key, entity type). First match wins.
DEFAULT_FIELD_HINTS: tuple[tuple[str, str], ...] = (
    (r"(^|_)(aadha?ar|uidai)(_|$)", "IN_AADHAAR"),
    (r"^pan(_?(no|num|number|card))?$", "IN_PAN"),
    (r"gstin", "IN_GSTIN"),
    (r"(^|_)(upi|vpa)(_|$)", "IN_UPI_ID"),
    (r"abha", "IN_ABHA_NUMBER"),
    (r"(^|_)(ssn|social_security)", "US_SSN"),
    (r"passport", "PASSPORT_NUMBER"),
    (r"(^|_)(dob|birth|birthday|birth_?date|date_of_birth)(_|$)", "DATE_OF_BIRTH"),
    (r"e_?mail", "EMAIL_ADDRESS"),
    (r"(^|_)(phone|mobile|mob|tel|telephone|fax|whatsapp|contact_?(no|number))(_|$)", "PHONE_NUMBER"),
    (r"(password|passwd|pwd|secret|api_?key|access_?key|token|private_?key|credential)", "GENERIC_SECRET"),
    (r"(card_?(no|num|number)|credit_?card|cc_?num)", "CREDIT_CARD"),
    (r"iban", "IBAN_CODE"),
    (r"(account_?(no|num|number)|acct_?(no|num)|bank_?account)", "BANK_ACCOUNT"),
    (r"(^|_)(mrn|uhid|medical_record|patient_?id|hospital_?id)(_|$)", "MEDICAL_RECORD_NUMBER"),
    (r"(member_?id|policy_?(no|num|number)|insurance_?id|subscriber_?id)", "HEALTH_PLAN_ID"),
    (r"(^|_)(ip|ip_?addr(ess)?|client_?ip|remote_?addr)(_|$)", "IP_ADDRESS"),
    (r"(^|_)(user_?name|login|handle|screen_?name)(_|$)", "USERNAME"),
    (r"(^|_)(zip|zip_?code|postal_?code|post_?code|pin_?code|pincode)(_|$)", "POSTAL_CODE"),
    (r"(^|_)(lat|latitude|lng|lon|longitude|geo|coordinates)(_|$)", "GEO_COORDINATES"),
    (r"(address|street|addr_?line|landmark|locality)", "STREET_ADDRESS"),
    (r"(^|_)(city|town|village|district|tehsil|taluk)(_|$)", "LOCATION"),
    (
        r"(^|_)(name|full_?name|first_?name|last_?name|surname|middle_?name|given_?name"
        r"|family_?name|patient|patient_?name|guardian|father|mother|spouse|husband|wife"
        r"|nominee|customer_?name|contact_?name|emergency_contact|doctor|physician)(_name)?(_|$)",
        "PERSON",
    ),
)


def _normalise_key(key: str) -> str:
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return re.sub(r"[^a-z0-9]+", "_", snake.lower()).strip("_")


@dataclass
class FieldHints:
    rules: list[tuple[re.Pattern[str], str]] = field(default_factory=list)

    @classmethod
    def build(cls, custom: Mapping[str, str] | None = None) -> FieldHints:
        """Custom hints (exact normalised key -> type) take precedence over defaults."""
        rules = [(re.compile(rf"^{re.escape(_normalise_key(k))}$"), v) for k, v in (custom or {}).items()]
        rules += [(re.compile(p), t) for p, t in DEFAULT_FIELD_HINTS]
        return cls(rules)

    def entity_for(self, key: str | None) -> str | None:
        if not key:
            return None
        norm = _normalise_key(key)
        for pattern, etype in self.rules:
            if pattern.search(norm):
                return etype
        return None


@dataclass
class StructuredResult:
    data: Any
    replacements: list[Replacement] = field(default_factory=list)
    uncertain_redacted: int = 0


class StructuredRedactor:
    def __init__(self, redactor: Redactor, hints: FieldHints | None = None) -> None:
        self.redactor = redactor
        self.hints = hints or FieldHints.build()

    def _value(
        self,
        value: str,
        key: str | None,
        book: TokenBook,
        policy: str | None,
        mode: str | None,
        haystack: str,
        result: StructuredResult,
    ) -> str:
        hinted = self.hints.entity_for(key)
        extra = [Entity(hinted, 0, len(value), HINT_SCORE, value)] if hinted and value.strip() else []
        res = self.redactor.redact(
            value, book=book, policy=policy, mode=mode, extra=extra, haystack=haystack
        )
        result.replacements.extend(res.replacements)
        result.uncertain_redacted += res.uncertain_redacted
        return res.redacted_text

    # -- JSON -----------------------------------------------------------------------

    def redact_json(
        self,
        data: Any,
        *,
        book: TokenBook,
        policy: str | None = None,
        mode: str | None = None,
        use_hints: bool = True,
    ) -> StructuredResult:
        """Redact every string (and hinted number) in a JSON-compatible value,
        keeping its structure. Keys are scanned too."""
        haystack = json.dumps(data, ensure_ascii=False, default=str)
        result = StructuredResult(data=None)

        def text(value: str, key: str | None) -> str:
            return self._value(value, key if use_hints else None, book, policy, mode, haystack, result)

        def walk(node: Any, key: str | None) -> Any:
            if isinstance(node, Mapping):
                return {text(str(k), None): walk(v, str(k)) for k, v in node.items()}
            if isinstance(node, (list, tuple)):
                return [walk(v, key) for v in node]
            if isinstance(node, str):
                return text(node, key)
            if isinstance(node, (int, float)) and not isinstance(node, bool):
                hinted = self.hints.entity_for(key) if use_hints else None
                if hinted:
                    redacted = text(str(node), key)
                    return redacted if redacted != str(node) else node
            return node

        result.data = walk(data, None)
        return result

    @staticmethod
    def restore_json(data: Any, tokens: Mapping[str, str]) -> Any:
        if isinstance(data, Mapping):
            return {Redactor.restore(str(k), tokens): StructuredRedactor.restore_json(v, tokens)
                    for k, v in data.items()}
        if isinstance(data, list):
            return [StructuredRedactor.restore_json(v, tokens) for v in data]
        if isinstance(data, str):
            return Redactor.restore(data, tokens)
        return data

    # -- CSV ------------------------------------------------------------------------

    def redact_csv(
        self,
        content: str,
        *,
        book: TokenBook,
        policy: str | None = None,
        mode: str | None = None,
        delimiter: str | None = None,
    ) -> tuple[str, StructuredResult]:
        """Redact a CSV/TSV document cell by cell; the header row supplies hints."""
        if delimiter is None:
            try:
                delimiter = csv.Sniffer().sniff(content[:4096], delimiters=",;\t|").delimiter
            except csv.Error:
                delimiter = ","
        rows = list(csv.reader(io.StringIO(content), delimiter=delimiter))
        result = StructuredResult(data=None)
        if not rows:
            return content, result
        header = rows[0]
        out = io.StringIO()
        writer = csv.writer(out, delimiter=delimiter, lineterminator="\n")
        writer.writerow(header)
        for row in rows[1:]:
            writer.writerow([
                self._value(cell, header[i] if i < len(header) else None,
                            book, policy, mode, content, result)
                for i, cell in enumerate(row)
            ])
        return out.getvalue(), result
