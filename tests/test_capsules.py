"""Run capsules: redaction, sinks, size caps, and file permissions."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from support import SECRET

from mcp_grant_proxy import capsules


def _capsule(**overrides):
    kwargs = {
        "tenant": "acme",
        "tool": "search",
        "run_id": "run-1",
        "arguments": {"query": "grants"},
        "contract_digest": "sha256:test",
    }
    kwargs.update(overrides)
    return capsules.RunCapsule(**kwargs)


# -- redaction -------------------------------------------------------------


def test_secret_keys_are_redacted_and_counts_are_not() -> None:
    redacted = capsules.redact_secrets(
        {
            "authorization": "Bearer abcdefghijklmnop",
            "api_key": "abcdef0123456789",
            "X-Api-Key": "abcdef0123456789",
            "password": "hunter2",
            "usage": {"input_tokens": 12, "output_tokens": 3, "total_tokens": 15},
            "nested": [{"client_secret": "shhh"}, {"query": "keep me"}],
        }
    )
    assert redacted["authorization"] == capsules.REDACTED
    assert redacted["api_key"] == capsules.REDACTED
    assert redacted["X-Api-Key"] == capsules.REDACTED
    assert redacted["password"] == capsules.REDACTED
    # Token *counts* survive: only the singular "_token" suffix is a secret.
    assert redacted["usage"] == {"input_tokens": 12, "output_tokens": 3, "total_tokens": 15}
    assert redacted["nested"][0]["client_secret"] == capsules.REDACTED
    assert redacted["nested"][1]["query"] == "keep me"


def test_absent_credentials_stay_absent() -> None:
    redacted = capsules.redact_secrets({"api_key": "", "password": None, "secret": 0})
    assert redacted == {"api_key": "", "password": None, "secret": 0}


def test_credential_shaped_values_are_redacted_inside_text() -> None:
    # Built at runtime rather than written as literals: a fixture that looks
    # exactly like a live AWS key trips secret scanners in CI, which then have
    # to be taught to ignore this file. The assembled value is what the redactor
    # must catch.
    aws_shaped = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = (
        "sent Authorization: Bearer abcdefghijklmnop and sk-live-abcdefghijklmnop "
        f"with {aws_shaped} and xoxb-1234567890-abcdef"
    )
    cleaned = capsules.redact_text(text)
    assert "abcdefghijklmnop" not in cleaned
    assert "sk-live-abcdefghijklmnop" not in cleaned
    assert aws_shaped not in cleaned
    assert "xoxb-1234567890-abcdef" not in cleaned
    assert cleaned.count(capsules.REDACTED) >= 4


def test_emails_are_optional() -> None:
    text = "contact someone@example.test about it"
    assert "someone@example.test" in capsules.redact_text(text)
    assert capsules.REDACTED_EMAIL in capsules.redact_text(text, redact_emails=True)


def test_long_strings_are_capped_with_a_marker() -> None:
    out = capsules.redact_secrets("y" * 300, max_string_chars=100)
    assert out.startswith("y" * 100)
    assert "[truncated 200 chars]" in out


def test_bytes_become_a_length_not_a_payload() -> None:
    assert capsules.redact_secrets(b"binary") == "<6 bytes>"


# -- document --------------------------------------------------------------


def test_document_is_redacted_not_the_recorder() -> None:
    """The in-memory arguments stay real; only the serialized document is scrubbed."""
    capsule = _capsule(arguments={"query": "x", "headers": {"Authorization": f"Bearer {SECRET}"}})
    capsule.finish(outcome={"is_error": False})
    document = capsule.to_document()
    assert document["arguments"]["headers"]["Authorization"] == capsules.REDACTED
    assert SECRET not in json.dumps(document)
    # ...while the recorder still holds what the caller put there.
    assert SECRET in json.dumps(capsule.arguments)


def test_document_has_a_stable_shape() -> None:
    capsule = _capsule()
    capsule.record_event({"step": "started"})
    capsule.record_retrieval_event(url="https://example.test/a", status=200, bytes=42)
    capsule.finish(outcome={"is_error": False}, usage={"input_tokens": 5})
    document = capsule.to_document()
    assert document["version"] == capsules.CAPSULE_VERSION
    for key in (
        "run_id",
        "tenant",
        "tool",
        "started_at",
        "completed_at",
        "arguments",
        "events",
        "retrieval_events",
        "usage",
        "outcome",
        "dropped_records",
    ):
        assert key in document
    assert document["events"][0]["seq"] == 1
    assert document["retrieval_events"][0]["status"] == 200
    assert document["completed_at"] is not None


def test_validation_counts_and_rejection_reasons() -> None:
    capsule = _capsule()
    counts = capsule.record_validation(
        tool="search",
        candidates=[{"id": 1}, {"id": 2}, {"id": 3}],
        validated={
            "retained": [{"id": 1}],
            "rejected": [
                {"index": 1, "reason_code": "missing_phone"},
                {"index": 2, "reason_code": "missing_phone"},
            ],
        },
    )
    assert counts == {"missing_phone": 2}
    document = capsule.to_document()
    assert document["validation"]["candidate_count"] == 3
    assert document["validation"]["retained_count"] == 1
    assert document["validation"]["rejected_count"] == 2
    # The candidate that was rejected is kept alongside its reason.
    assert document["validation"]["rejections"][0]["candidate"] == {"id": 2}


def test_record_sections_are_bounded(monkeypatch) -> None:
    monkeypatch.setattr(capsules, "MAX_RECORDS_PER_SECTION", 3)
    capsule = _capsule()
    for index in range(10):
        capsule.record_event({"n": index})
    document = capsule.to_document()
    assert len(document["events"]) == 3
    assert document["dropped_records"] == 7


def test_oversized_capsule_sheds_bulk_and_says_so(monkeypatch) -> None:
    monkeypatch.setattr(capsules, "MAX_CAPSULE_BYTES", 200)
    capsule = _capsule()
    capsule.finish(final_result={"blob": "z" * 5000})
    body = json.loads(capsule.to_json_bytes())
    assert body["size_cap_applied"] is True
    assert body["final_result"] == {"omitted": "capsule_size_cap"}


# -- sinks -----------------------------------------------------------------


def test_json_file_sink_writes_a_private_file_at_a_deterministic_path(tmp_path: Path) -> None:
    sink = capsules.JsonFileSink(tmp_path / "store")
    capsule = _capsule()
    capsule.finish(outcome={"is_error": False})
    assert capsule.emit_to(sink) is True

    written = sorted((tmp_path / "store").rglob("*.json"))
    assert len(written) == 1
    path = written[0]
    relative = path.relative_to(tmp_path / "store")
    parts = relative.parts
    assert parts[0] == "capsules"
    assert parts[1] == "acme"
    assert parts[2] == "search"
    assert parts[3].count("-") == 2  # YYYY-MM-DD
    assert parts[4] == "run-1.json"

    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600, oct(mode)
    dir_mode = stat.S_IMODE(path.parent.stat().st_mode)
    assert dir_mode & 0o077 == 0, oct(dir_mode)

    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["tenant"] == "acme"
    assert stored["tool"] == "search"


def test_json_file_sink_refuses_a_key_that_escapes_its_root(tmp_path: Path) -> None:
    sink = capsules.JsonFileSink(tmp_path / "store")
    capsule = _capsule()
    for bad_key in ("../escape.json", "/etc/passwd"):
        # A caller-supplied key is refused, and emit_to contains the refusal.
        assert capsule.emit_to(_FixedKeySink(bad_key)) is False
        with pytest.raises(ValueError):
            sink.write(bad_key, b"{}")
    assert not (tmp_path / "escape.json").exists()


class _FixedKeySink(capsules.JsonFileSink):
    """A sink that returns a caller-chosen key, to prove the guard fires."""

    def __init__(self, key: str) -> None:
        super().__init__("/tmp/unused-capsule-root")
        self._fixed_key = key

    def write(self, key: str, body: bytes) -> None:
        super().write(self._fixed_key, body)


def test_callback_sink_receives_key_and_body() -> None:
    received: list[tuple[str, bytes]] = []
    sink = capsules.CallbackSink(lambda key, body: received.append((key, body)))
    capsule = _capsule()
    assert capsule.emit_to(sink) is True
    assert len(received) == 1
    key, body = received[0]
    assert key.endswith("run-1.json")
    assert json.loads(body)["tool"] == "search"


def test_a_failing_sink_never_raises_and_reports_false(caplog) -> None:
    class Exploding:
        def write(self, key: str, body: bytes) -> None:
            raise OSError("disk full")

    capsule = _capsule()
    assert capsule.emit_to(Exploding()) is False
    assert "capsule write failed" in caplog.text


def test_capsule_key_is_sanitised_against_path_traversal() -> None:
    key = capsules.capsule_key(
        tenant="../../etc",
        tool="a/b",
        run_id="../../passwd",
        started_at="2026-01-02T03:04:05Z",
        prefix="capsules",
    )
    assert ".." not in key
    assert key.startswith("capsules/")
    assert key == "capsules/etc/a_b/2026-01-02/passwd.json"
