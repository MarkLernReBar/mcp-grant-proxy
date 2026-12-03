"""Run capsules: a redacted, per-call record of what a proxy actually did.

A capsule answers the question an operator asks after something goes wrong —
*what exactly did this call send and return?* — without becoming a second copy
of the secrets and user data that flowed through the proxy.

Design rules, in order of importance:

1. **Redaction happens on the way out, not on the way in.** The recorder can
   hold real arguments in memory (the caller put them there); the document that
   is serialized and written is redacted by :func:`redact_secrets`, and there is
   no code path that serializes unredacted.
2. **Secret-shaped keys and values are both scrubbed.** A key allow-list alone
   misses ``{"headers": {"Authorization": "Bearer ..."}}`` collapsed into a
   string; a value pattern alone misses ``{"api_key": "hunter2"}``.
3. **Recording never fails the call it observes.** An unwritable capsule
   directory is reported (the sink returns ``False`` and logs), never raised
   into the request path.
4. **Capsules are private.** The local file sink creates directories and files
   with owner-only permissions, because a capsule contains request arguments.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

__all__ = [
    "CAPSULE_VERSION",
    "MAX_CAPSULE_BYTES",
    "MAX_RECORDS_PER_SECTION",
    "MAX_STRING_CHARS",
    "REDACTED",
    "REDACTED_EMAIL",
    "RunCapsule",
    "CapsuleSink",
    "JsonFileSink",
    "CallbackSink",
    "redact_secrets",
    "redact_text",
    "capsule_key",
]

logger = logging.getLogger(__name__)

CAPSULE_VERSION = "run-capsule-v1"
MAX_CAPSULE_BYTES = 8 * 1024 * 1024
MAX_STRING_CHARS = 200_000
MAX_RECORDS_PER_SECTION = 2_000

REDACTED = "[REDACTED]"
REDACTED_EMAIL = "[redacted-email]"

# Keys whose *value* is a credential. Matched case-insensitively after the
# separators common in header maps are normalised away.
_SECRET_KEYS = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "xapikey",
        "xamzsecuritytoken",
        "apikey",
        "accesstoken",
        "sessiontoken",
        "refreshtoken",
        "bearertoken",
        "awsaccesskeyid",
        "awssecretaccesskey",
        "awssessiontoken",
        "awsbearertokenbedrock",
        "secret",
        "password",
        "clientsecret",
        "grant",
        "bearer",
    }
)
# ``input_tokens``/``max_tokens`` are counts, never credentials; only the
# singular ``_token`` suffix names a secret. That distinction is the difference
# between a useful usage section and a redacted one.
_SECRET_KEY_SUFFIXES = (
    "_api_key",
    "_apikey",
    "_secret",
    "_password",
    "_token",
    "_secret_access_key",
    "_session_token",
)

_SECRET_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), f"Bearer {REDACTED}"),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), REDACTED),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), REDACTED),
    (
        re.compile(
            r"(?i)\b(x-api-key|api[_-]?key|authorization|aws_secret_access_key"
            r"|aws_session_token|client_secret)"
            r"(\s*[:=]\s*[\"']?)[A-Za-z0-9._~+/=-]{8,}"
        ),
        rf"\1\2{REDACTED}",
    ),
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _normalise_key(key: str) -> str:
    return re.sub(r"[-_\s]", "", key).strip().lower()


def is_secret_key(key: str) -> bool:
    """True when a mapping key names a credential rather than a count."""
    normalised = key.strip().lower()
    if _normalise_key(normalised) in _SECRET_KEYS:
        return True
    return any(normalised.endswith(suffix) for suffix in _SECRET_KEY_SUFFIXES)


def redact_text(text: str, *, redact_emails: bool = False) -> str:
    """Scrub credential-shaped substrings (and optionally emails) from text."""
    cleaned = text
    for pattern, replacement in _SECRET_VALUE_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if redact_emails:
        cleaned = _EMAIL_RE.sub(REDACTED_EMAIL, cleaned)
    return cleaned


def redact_secrets(value: Any, *, max_string_chars: int = MAX_STRING_CHARS) -> Any:
    """Return a JSON-safe deep copy with credentials removed.

    Round-trips every JSON type, stringifies anything else, and caps
    individual strings so one pathological field cannot dominate the file.
    """
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if is_secret_key(name):
                # Preserve "absent" as absent: a null/empty credential is not
                # information, and writing "[REDACTED]" there implies one was
                # present.
                redacted[name] = REDACTED if item not in (None, "", 0, False) else item
            else:
                redacted[name] = redact_secrets(item, max_string_chars=max_string_chars)
        return redacted
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item, max_string_chars=max_string_chars) for item in value]
    if isinstance(value, str):
        cleaned = redact_text(value)
        if len(cleaned) > max_string_chars:
            omitted = len(cleaned) - max_string_chars
            return f"{cleaned[:max_string_chars]}…[truncated {omitted} chars]"
        return cleaned
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        try:
            return redact_secrets(model_dump(mode="json"), max_string_chars=max_string_chars)
        except Exception:  # noqa: BLE001 - fall through to the string form
            pass
    return redact_text(str(value))


def _segment(value: Any, *, fallback: str = "unknown") -> str:
    cleaned = _SEGMENT_RE.sub("_", str(value or "").strip()).strip("._")
    return (cleaned or fallback)[:128]


def capsule_key(*, tenant: str, tool: str, run_id: str, started_at: str, prefix: str) -> str:
    """Return ``<prefix>/<tenant>/<tool>/<YYYY-MM-DD>/<run_id>.json``.

    Deterministic from data the caller already has, so a run can be located
    after the fact without reading the key back from a response.
    """
    day = str(started_at or "")[:10] or datetime.now(UTC).date().isoformat()
    base = prefix.strip("/")
    head = f"{base}/" if base else ""
    return (
        f"{head}{_segment(tenant)}/{_segment(tool)}/{_segment(day)}"
        f"/{_segment(run_id)}.json"
    )


class CapsuleSink(Protocol):
    """Where a finished capsule goes."""

    def write(self, key: str, body: bytes) -> None:
        """Persist ``body`` under ``key``. May raise; the caller contains it."""
        ...


class JsonFileSink:
    """Write capsules as JSON files under a root directory, owner-only.

    ``0600`` files in ``0700`` directories: a capsule holds request arguments,
    which commonly include customer identifiers, so "readable by the operator"
    is the intended boundary and "readable by every user on the host" is not.
    """

    def __init__(self, root: str | os.PathLike[str], *, prefix: str = "capsules") -> None:
        self.root = Path(root).expanduser()
        self.prefix = prefix

    def write(self, key: str, body: bytes) -> None:
        if key.startswith(("/", "~")) or ".." in Path(key).parts:
            # The proxy builds keys from sanitised segments, so this only fires
            # for a caller that passed its own key. Refusing is cheaper than
            # reasoning about who might.
            raise ValueError("capsule key must be a relative path without '..'")
        target = self.root / key
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # os.open with an explicit mode, not write_bytes(): the file must be
        # owner-only from creation, not chmod-ed afterwards.
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)


class CallbackSink:
    """Hand a capsule to a callable: ``callback(key, body)``.

    This is the extension point for shipping capsules to object storage, a log
    pipeline, or a test double. Exceptions are contained by
    :meth:`RunCapsule.emit_to`, like every other sink.
    """

    def __init__(self, callback: Callable[[str, bytes], None]) -> None:
        self._callback = callback

    def write(self, key: str, body: bytes) -> None:
        self._callback(key, body)


class RunCapsule:
    """In-memory recorder for one proxied tool call."""

    def __init__(
        self,
        *,
        tenant: str,
        tool: str,
        run_id: str,
        arguments: Mapping[str, Any] | None = None,
        contract_digest: str = "",
        invocation_id: str = "",
        started_at: str | None = None,
    ) -> None:
        self.tenant = str(tenant)
        self.tool = str(tool)
        self.run_id = str(run_id)
        self.contract_digest = str(contract_digest or "")
        self.invocation_id = str(invocation_id or "")
        self.arguments = dict(arguments or {})
        self.started_at = started_at or _now_iso()
        self.completed_at: str | None = None
        self.events: list[dict[str, Any]] = []
        self.retrieval_events: list[dict[str, Any]] = []
        self.validation: dict[str, Any] | None = None
        self.usage: dict[str, Any] | None = None
        self.outcome: dict[str, Any] | None = None
        self.final_result: Any = None
        self.response_metadata: dict[str, Any] | None = None
        self.dropped_records = 0

    # -- recording ---------------------------------------------------------

    def _append(self, section: list[dict[str, Any]], record: dict[str, Any]) -> None:
        if len(section) >= MAX_RECORDS_PER_SECTION:
            self.dropped_records += 1
            return
        record.setdefault("seq", len(section) + 1)
        record.setdefault("at", _now_iso())
        section.append(record)

    def record_event(self, payload: Mapping[str, Any]) -> None:
        self._append(self.events, dict(payload))

    def record_retrieval_event(self, **fields: Any) -> None:
        """Record one outbound HTTP fetch: url, status, bytes, elapsed."""
        self._append(self.retrieval_events, dict(fields))

    def record_validation(
        self,
        *,
        tool: str,
        candidates: Any,
        validated: Mapping[str, Any] | None,
    ) -> dict[str, int]:
        """Keep the validator's input and each per-candidate rejection reason.

        Returns the rejection-reason counts so a caller can publish a summary
        even when capsule writing is disabled.
        """
        validated = validated if isinstance(validated, Mapping) else {}
        candidate_list = candidates if isinstance(candidates, list) else []
        rejected = validated.get("rejected")
        rejected_list = (
            [item for item in rejected if isinstance(item, Mapping)]
            if isinstance(rejected, list)
            else []
        )
        retained = validated.get("retained")
        retained_list = retained if isinstance(retained, list) else []

        counts: dict[str, int] = {}
        for rejection in rejected_list:
            reason = str(rejection.get("reason_code") or "unknown_rejection")
            counts[reason] = counts.get(reason, 0) + 1

        rejections: list[dict[str, Any]] = []
        for rejection in rejected_list:
            index = rejection.get("index")
            candidate = (
                candidate_list[index]
                if isinstance(index, int) and 0 <= index < len(candidate_list)
                else None
            )
            rejections.append(
                {
                    "index": index,
                    "reason_code": str(rejection.get("reason_code") or "unknown_rejection"),
                    "candidate": candidate,
                }
            )
        self.validation = {
            "tool": str(tool),
            "candidate_count": len(candidate_list),
            "retained_count": len(retained_list),
            "rejected_count": sum(counts.values()),
            "rejection_reason_counts": dict(sorted(counts.items())),
            "rejections": rejections,
        }
        return dict(sorted(counts.items()))

    def finish(
        self,
        *,
        outcome: Mapping[str, Any] | None = None,
        usage: Mapping[str, Any] | None = None,
        final_result: Any = None,
        response_metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self.completed_at = _now_iso()
        self.outcome = dict(outcome) if outcome else None
        self.usage = dict(usage) if usage else None
        self.final_result = final_result
        self.response_metadata = dict(response_metadata) if response_metadata else None

    # -- serialization -----------------------------------------------------

    def key(self, *, prefix: str = "capsules") -> str:
        return capsule_key(
            tenant=self.tenant,
            tool=self.tool,
            run_id=self.run_id,
            started_at=self.started_at,
            prefix=prefix,
        )

    def to_document(self) -> dict[str, Any]:
        """The redacted capsule document. The only serialization entry point."""
        document = {
            "version": CAPSULE_VERSION,
            "run_id": self.run_id,
            "tenant": self.tenant,
            "tool": self.tool,
            "invocation_id": self.invocation_id,
            "contract_digest": self.contract_digest,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "arguments": self.arguments,
            "events": self.events,
            "retrieval_events": self.retrieval_events,
            "validation": self.validation,
            "usage": self.usage,
            "outcome": self.outcome,
            "final_result": self.final_result,
            "response_metadata": self.response_metadata,
            "dropped_records": self.dropped_records,
        }
        return redact_secrets(document)

    def to_json_bytes(self) -> bytes:
        document = self.to_document()
        body = _dumps(document)
        if len(body) <= MAX_CAPSULE_BYTES:
            return body
        # Shed the bulkiest, least human-useful section first and record that
        # the cap was applied, so a large capsule is still readable.
        document["size_cap_applied"] = True
        document["final_result"] = {"omitted": "capsule_size_cap"}
        body = _dumps(document)
        if len(body) <= MAX_CAPSULE_BYTES:
            return body
        document["retrieval_events"] = list(document.get("retrieval_events") or [])[:200]
        document["events"] = list(document.get("events") or [])[:200]
        return _dumps(document)

    def emit_to(self, sink: CapsuleSink, *, prefix: str = "capsules") -> bool:
        """Write the capsule, containing any failure.

        Returns ``True`` when the sink accepted it. A failure is logged at
        warning and never raised: observation must not fail the call it
        observes. Callers that need to know can use the return value.
        """
        try:
            sink.write(self.key(prefix=prefix), self.to_json_bytes())
            return True
        except Exception as exc:  # noqa: BLE001 - observation must not fail the run
            logger.warning("capsule write failed (%s)", type(exc).__name__)
            return False


def _dumps(document: Mapping[str, Any]) -> bytes:
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
