"""Service layer: vault, sessions, files, JSON, config."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from gupt_mcp.app import Gupt
from gupt_mcp.config import Config
from gupt_mcp.errors import AccessDeniedError, SessionNotFoundError
from gupt_mcp.vault import Vault


@pytest.fixture
def g(tmp_path: Path) -> Gupt:
    return Gupt(Config(allowed_dirs=(str(tmp_path),)))


def test_redact_hides_token_map_by_default(g: Gupt) -> None:
    out = g.redact("mail rahul@example.com")
    assert "token_map" not in out
    assert "rahul@example.com" not in json.dumps(out)
    assert g.restore(out["redacted_text"], session_id=out["session_id"])["text"] == "mail rahul@example.com"


def test_token_map_can_be_exposed(tmp_path: Path) -> None:
    g = Gupt(Config(expose_token_map=True, allowed_dirs=(str(tmp_path),)))
    out = g.redact("mail rahul@example.com")
    assert out["token_map"] == {"<<EMAIL_ADDRESS_1>>": "rahul@example.com"}


def test_restore_text_can_be_disabled(tmp_path: Path) -> None:
    g = Gupt(Config(allow_restore_text=False, allowed_dirs=(str(tmp_path),)))
    out = g.redact("mail rahul@example.com")
    with pytest.raises(AccessDeniedError):
        g.restore(out["redacted_text"], session_id=out["session_id"])


def test_unknown_session(g: Gupt) -> None:
    with pytest.raises(SessionNotFoundError):
        g.restore("x", session_id="gupt_nope")


def test_forget(g: Gupt) -> None:
    sid = g.redact("x@y.com")["session_id"]
    assert g.forget(sid)["forgotten"] is True
    with pytest.raises(SessionNotFoundError):
        g.restore("x", session_id=sid)


def test_vault_ttl_and_lru() -> None:
    v = Vault(ttl_seconds=0.05, max_sessions=2)
    a = v.open().id
    time.sleep(0.1)
    with pytest.raises(SessionNotFoundError):
        v.get(a)
    s1, s2, s3 = v.open().id, v.open().id, v.open().id
    with pytest.raises(SessionNotFoundError):
        v.get(s1)
    assert v.get(s2) and v.get(s3)


def test_redact_json_uses_field_hints(g: Gupt) -> None:
    data = {"patient": {"fullName": "Meera Iyer", "city": "Pune", "age": 41, "notes": "call 9876543210"}}
    out = g.redact_json(data)
    p = out["data"]["patient"]
    assert p["fullName"] == "<<PERSON_1>>" and p["city"] == "<<LOCATION_1>>" and p["age"] == 41
    assert "9876543210" not in p["notes"]
    back = g.restore_json(out["data"], session_id=out["session_id"])["data"]
    assert back == data | {"patient": data["patient"] | {"age": 41}}


def test_redact_and_restore_file_roundtrip(g: Gupt, tmp_path: Path) -> None:
    src = tmp_path / "note.txt"
    src.write_text("Patient: Rahul Verma, Aadhaar 2341 2341 2346\n", encoding="utf-8")
    out = g.redact_file(str(src), output_path="note.safe.txt")
    assert "2341" not in out["redacted_content"]
    restored = g.restore_file(session_id=out["session_id"], path="note.safe.txt", output_path="note.out.txt")
    assert "text" not in restored  # restored content is never returned
    assert (tmp_path / "note.out.txt").read_text(encoding="utf-8") == src.read_text(encoding="utf-8")


def test_csv_file(g: Gupt, tmp_path: Path) -> None:
    (tmp_path / "u.csv").write_text("id,name,email\n1,Meera Iyer,m@x.com\n", encoding="utf-8")
    out = g.redact_file("u.csv")
    assert out["format"] == "csv"
    assert "Meera" not in out["redacted_content"] and "m@x.com" not in out["redacted_content"]


def test_sandbox_blocks_escape(g: Gupt, tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-gupt.txt"
    outside.write_text("secret", encoding="utf-8")
    try:
        with pytest.raises(AccessDeniedError):
            g.redact_file(str(outside))
        with pytest.raises(AccessDeniedError):
            g.redact_file("../outside-gupt.txt")
    finally:
        outside.unlink()


def test_output_not_overwritten_without_flag(g: Gupt, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("x@y.com", encoding="utf-8")
    (tmp_path / "b.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(AccessDeniedError):
        g.redact_file("a.txt", output_path="b.txt")
    g.redact_file("a.txt", output_path="b.txt", overwrite=True)


def test_scan_path_reports_masked_only(g: Gupt, tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("AWS=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.txt").write_text("a@b.com", encoding="utf-8")
    report = g.scan_path(str(tmp_path))
    assert report["files_with_findings"] == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(report)


def test_custom_rules_deny_list_and_hints(tmp_path: Path) -> None:
    cfg = Config.from_mapping({
        "rules": [{"entity": "EMPLOYEE_ID", "pattern": r"\bEMP-\d{5}\b", "score": 0.9}],
        "deny_list": ["Project Falcon"],
        "field_hints": {"emp_code": "EMPLOYEE_ID"},
        "allowed_dirs": [str(tmp_path)],
    })
    g = Gupt(cfg)
    out = g.redact("EMP-12345 works on project falcon")["redacted_text"]
    assert out == "<<EMPLOYEE_ID_1>> works on <<CUSTOM_TERM_1>>"
    assert g.redact_json({"emp_code": "X9"})["data"] == {"emp_code": "<<EMPLOYEE_ID_1>>"}


@pytest.mark.parametrize(
    "bad",
    [
        {"rules": [{"entity": "lower", "pattern": "x"}]},
        {"rules": [{"entity": "X_ID", "pattern": "("}]},
        {"rules": [{"entity": "X_ID", "pattern": "x", "check": "nope"}]},
        {"engine": "magic"},
        {"trust_threshold": "high"},
        {"entity_modes": {"EMAIL_ADDRESS": 3}},
    ],
)
def test_bad_config_fails_loudly(bad: dict, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        Gupt(Config.from_mapping(bad | {"allowed_dirs": [str(tmp_path)]}))


def test_env_overrides_file(tmp_path: Path) -> None:
    cfg_file = tmp_path / "g.json"
    cfg_file.write_text(json.dumps({"mode": "mask", "policy": "pii"}), encoding="utf-8")
    cfg = Config.load({"GUPT_CONFIG": str(cfg_file), "GUPT_MODE": "hash"})
    assert cfg.mode == "hash" and cfg.policy == "pii"
