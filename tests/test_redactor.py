from __future__ import annotations

import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from conftest import FakeEngine, ents
from gupt_mcp import checksums as cs
from gupt_mcp.engine import PatternEngine
from gupt_mcp.errors import DetectionError, InputTooLargeError, LowConfidenceError
from gupt_mcp.operators import REVERSIBLE_MODES, Replacer, TokenBook, mask_value, synthesize
from gupt_mcp.redactor import Redactor, Settings
from gupt_mcp.types import Entity

TEXT = "mail a@b.co and ssn 078-05-1120"


def test_engine_crash_blocks() -> None:
    r = Redactor(FakeEngine(exc=RuntimeError("boom")))
    with pytest.raises(DetectionError):
        r.redact(TEXT)


def test_out_of_range_span_blocks() -> None:
    r = Redactor(FakeEngine([Entity("X", 0, 999, 0.9, "x")]))
    with pytest.raises(DetectionError):
        r.redact("short")


def test_uncertain_is_redacted_by_default() -> None:
    r = Redactor(FakeEngine(ents(TEXT, ("EMAIL_ADDRESS", 5, 11, 0.4))))
    res = r.redact(TEXT)
    assert "a@b.co" not in res.redacted_text
    assert res.uncertain_redacted == 1


def test_uncertain_blocks_when_configured() -> None:
    r = Redactor(FakeEngine(ents(TEXT, ("EMAIL_ADDRESS", 5, 11, 0.4))), Settings(on_uncertain="block"))
    with pytest.raises(LowConfidenceError) as info:
        r.redact(TEXT)
    assert "a@b.co" not in str(info.value)  # errors never echo values


def test_below_noise_floor_is_ignored() -> None:
    r = Redactor(FakeEngine(ents(TEXT, ("EMAIL_ADDRESS", 5, 11, 0.1))))
    assert r.redact(TEXT).redacted_text == TEXT


def test_partial_overlap_redacts_union() -> None:
    text = "abcdefghij"
    r = Redactor(FakeEngine(ents(text, ("A", 0, 6, 0.9), ("B", 4, 10, 0.8))))
    res = r.redact(text)
    assert res.redacted_text == "<<A_1>>"
    assert all(ch not in res.redacted_text for ch in "ghij")


def test_input_limit() -> None:
    r = Redactor(FakeEngine(), Settings(max_chars=5))
    with pytest.raises(InputTooLargeError):
        r.redact("123456")


def test_allow_list_and_patterns() -> None:
    text = "support@acme.com and jane@acme.com and bob@corp.io"
    r = Redactor(
        PatternEngine(),
        Settings(allow_values=frozenset({"SUPPORT@acme.com"}), allow_patterns=(re.compile(r".*@corp\.io"),)),
    )
    out = r.redact(text).redacted_text
    assert "support@acme.com" in out and "bob@corp.io" in out and "jane@acme.com" not in out


def test_entity_modes_override() -> None:
    text = "card 4111 1111 1111 1111 mail x@y.com"
    r = Redactor(PatternEngine(), Settings(entity_modes={"CREDIT_CARD": "mask"}))
    out = r.redact(text).redacted_text
    assert "**** **** **** 1111" in out and "<<EMAIL_ADDRESS_1>>" in out


def test_policy_filters_types() -> None:
    text = "mail x@y.com key AKIAIOSFODNN7EXAMPLE"
    r = Redactor(PatternEngine())
    out = r.redact(text, policy="secrets").redacted_text
    assert "x@y.com" in out and "AKIA" not in out
    out = r.redact(text, policy="all,-EMAIL_ADDRESS").redacted_text
    assert "x@y.com" in out


def test_session_tokens_are_consistent_across_calls() -> None:
    r = Redactor(PatternEngine())
    book = TokenBook()
    a = r.redact("mail x@y.com", book=book).redacted_text
    b = r.redact("again x@y.com and z@y.com", book=book).redacted_text
    assert a == "mail <<EMAIL_ADDRESS_1>>"
    assert b == "again <<EMAIL_ADDRESS_1>> and <<EMAIL_ADDRESS_2>>"


def test_token_never_collides_with_existing_text() -> None:
    text = "literal <<EMAIL_ADDRESS_1>> and x@y.com"
    r = Redactor(PatternEngine())
    book = TokenBook()
    res = r.redact(text, book=book)
    token = res.replacements[0].replacement
    assert token != "<<EMAIL_ADDRESS_1>>"  # the literal already in the text is never reused
    assert res.redacted_text == f"literal <<EMAIL_ADDRESS_1>> and {token}"
    assert r.restore(res.redacted_text, book.tokens) == text


def test_restore_is_single_pass() -> None:
    assert Redactor.restore("<<A>> <<B>>", {"<<A>>": "<<B>>", "<<B>>": "z"}) == "<<B>> z"


@pytest.mark.parametrize("mode", sorted(REVERSIBLE_MODES))
def test_real_engine_roundtrip(mode: str) -> None:
    text = (
        "Dr. Priya Nair, Aadhaar 2341 2341 2346, PAN ABCPE1234F, +91 98765 43210, "
        "card 4111 1111 1111 1111, ssn 078-05-1120, DOB: 12/03/1985, key AKIAIOSFODNN7EXAMPLE"
    )
    r = Redactor(PatternEngine())
    book = TokenBook()
    res = r.redact(text, mode=mode, book=book)
    for secret in ("Priya Nair", "2341 2341 2346", "ABCPE1234F", "98765 43210", "078-05-1120"):
        assert secret not in res.redacted_text
    assert r.restore(res.redacted_text, book.tokens) == text


@settings(max_examples=200, deadline=None)
@given(
    text=st.text(min_size=1, max_size=60),
    cuts=st.lists(st.tuples(st.integers(0, 60), st.integers(1, 8), st.floats(0.5, 1.0)), max_size=6),
    mode=st.sampled_from(sorted(REVERSIBLE_MODES)),
)
def test_property_roundtrip_any_text(text: str, cuts: list[tuple[int, int, float]], mode: str) -> None:
    spans = []
    for start, length, score in cuts:
        start = min(start, len(text) - 1)
        end = min(len(text), start + length)
        if end > start:
            spans.append(Entity("EMAIL_ADDRESS", start, end, score, text[start:end]))
    r = Redactor(FakeEngine(spans))
    book = TokenBook()
    res = r.redact(text, mode=mode, book=book)
    assert r.restore(res.redacted_text, book.tokens) == text


def test_mask_formats() -> None:
    assert mask_value("IN_AADHAAR", "2341 2341 2346") == "XXXX XXXX 2346"
    assert mask_value("CREDIT_CARD", "4111-1111-1111-1111") == "****-****-****-1111"
    assert mask_value("EMAIL_ADDRESS", "rahul@gmail.com").startswith("r***@g")


def test_synthetic_values_are_valid() -> None:
    import random

    rng = random.Random(7)
    assert cs.aadhaar_is_valid(synthesize("IN_AADHAAR", "2341 2341 2346", rng) or "")
    assert cs.credit_card_is_valid(synthesize("CREDIT_CARD", "4111 1111 1111 1111", rng) or "")
    assert cs.gstin_is_valid(synthesize("IN_GSTIN", "27AAPFU0939F1ZV", rng) or "")
    assert cs.npi_is_valid(synthesize("NPI", "1234567893", rng) or "")
    fake_key = synthesize("OPENAI_API_KEY", "sk-proj-" + "abcdefghijklmnopqrstuvwx1234", rng) or ""
    assert fake_key.startswith("sk-proj-")


def test_hash_mode_is_stable_with_same_key() -> None:
    a = Replacer(secret_key=b"k").replace("hash", "EMAIL_ADDRESS", "x@y.com", TokenBook(), "")
    b = Replacer(secret_key=b"k").replace("hash", "EMAIL_ADDRESS", "x@y.com", TokenBook(), "")
    c = Replacer(secret_key=b"other").replace("hash", "EMAIL_ADDRESS", "x@y.com", TokenBook(), "")
    assert a == b != c


def test_label_and_custom_template() -> None:
    rep = Replacer(template="[{type}#{n}]")
    book = TokenBook()
    assert rep.replace("placeholder", "PERSON", "Ann", book, "") == "[PERSON#1]"
    assert rep.replace("label", "PERSON", "Ann", book, "") == "[PERSON]"
    with pytest.raises(ValueError):
        Replacer(template="[{type}]")
