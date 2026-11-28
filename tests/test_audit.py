"""Audit: append-only, owner-only, and unable to leak a credential."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from auth_core.audit import REDACTED, SENSITIVE_KEYS, AuditLog, redact

NOW = 1_800_000_000.0
MODE_MASK = 0o777


def lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_record_appends_one_json_object_per_line(tmp_path: Path) -> None:
    path = tmp_path / "state" / "audit.jsonl"
    audit = AuditLog(path, clock=lambda: NOW)
    assert audit.record("verify", tier="standard", granted=True) is True
    assert audit.record("verify", tier="critical", granted=False) is True
    written = lines(path)
    assert len(written) == 2
    assert written[0]["event"] == "verify"
    assert written[0]["tier"] == "standard"
    assert written[0]["epoch"] == NOW
    assert written[0]["pid"] == os.getpid()
    assert written[0]["uid"] == os.geteuid()
    assert written[0]["ts"].endswith("Z")


def test_the_file_and_its_directory_are_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "deep" / "state" / "audit.jsonl"
    AuditLog(path).record("boot")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_an_existing_loose_file_is_tightened(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    os.chmod(path, 0o644)
    AuditLog(path).record("boot")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_redaction_is_recursive_and_key_based() -> None:
    payload = {
        "tier": "critical",
        "secret": "hunter2",
        "nested": {"password": "p", "ok": 1, "token": "t"},
        "items": [{"credential": "c"}, {"keep": "me"}],
        "authkey": "k",
    }
    redacted = redact(payload)
    assert redacted["tier"] == "critical"
    assert redacted["secret"] == REDACTED
    assert redacted["nested"] == {"password": REDACTED, "ok": 1, "token": REDACTED}
    assert redacted["items"] == [{"credential": REDACTED}, {"keep": "me"}]
    assert redacted["authkey"] == REDACTED


def test_the_original_mapping_is_not_mutated() -> None:
    payload = {"secret": "hunter2"}
    redact(payload)
    assert payload["secret"] == "hunter2"


def test_every_sensitive_marker_is_redacted() -> None:
    for key in SENSITIVE_KEYS:
        assert redact({key: "value"})[key] == REDACTED
        assert redact({key.upper(): "value"})[key.upper()] == REDACTED
        assert redact({f"the_{key}_here": "value"})[f"the_{key}_here"] == REDACTED


def test_scalars_and_sequences_survive_redaction() -> None:
    assert redact(1) == 1
    assert redact("text") == "text"
    assert redact(None) is None
    assert redact([1, "two", None]) == [1, "two", None]
    assert redact(("a", "b")) == ["a", "b"]


def test_a_recorded_secret_never_reaches_the_file(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(path)
    audit.record(
        "verify",
        username="kpihx",
        secret="hunter2",
        evidence={"password": "hunter2", "token": "abc", "reading": {"trust": 0.9}},
    )
    text = path.read_text(encoding="utf-8")
    assert "hunter2" not in text
    entry = lines(path)[0]
    assert entry["secret"] == REDACTED
    assert entry["evidence"]["token"] == REDACTED
    assert entry["evidence"]["reading"]["trust"] == 0.9


def test_disabled_audit_writes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(path, enabled=False)
    assert audit.record("verify") is False
    assert not path.exists()
    assert audit.written == 0
    assert audit.last_error is None


def test_a_write_failure_is_remembered_not_raised(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    audit = AuditLog(blocker / "audit.jsonl")
    assert audit.record("verify") is False
    assert audit.last_error is not None
    assert "NotADirectoryError" in audit.last_error or "FileExistsError" in audit.last_error


def test_status_reports_health(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(path, clock=lambda: NOW)
    audit.record("one")
    status = audit.status()
    assert status == {
        "path": str(path),
        "enabled": True,
        "written": 1,
        "last_error": None,
    }


def test_a_later_success_clears_the_last_error(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    audit = AuditLog(blocker / "audit.jsonl")
    assert audit.record("fails") is False
    audit.path = tmp_path / "audit.jsonl"
    assert audit.record("works") is True
    assert audit.last_error is None


def test_exotic_values_are_serialised_not_crashed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(path)
    assert audit.record("weird", value=Path("/tmp/x"), pair=(1, 2)) is True
    entry = lines(path)[0]
    assert entry["value"] == "/tmp/x"
    assert entry["pair"] == [1, 2]


def test_keys_are_sorted_for_a_stable_diff(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record("stable", zulu=1, alpha=2)
    raw = path.read_text(encoding="utf-8")
    assert raw.index('"alpha"') < raw.index('"zulu"')
