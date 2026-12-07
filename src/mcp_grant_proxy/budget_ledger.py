"""Atomic multi-dimensional pre-flight budget ledger for hosted MCP operations.

Provides fail-closed admission and settlement across three resource dimensions
(``usd_micros``, ``provider_calls``, ``quantity``) with zero third-party
dependencies:

1. **Pre-flight worst-case reservation** (:meth:`BudgetLedger.reserve`):
   reserves the tenant-configured worst-case quote atomically before any
   upstream network call, blocking admissions that would exceed any daily limit,
   or when ``kill_switch`` or ``circuit_breaker_open`` is active.
2. **Idempotent replay vs conflict detection**:
   re-submitting the same ``(tenant_id, idempotency_key)`` with an identical
   canonical SHA-256 fingerprint returns the existing reservation without
   consuming additional budget (even after a kill switch or deactivation);
   reusing a key for a different tool, run, or quote raises
   :class:`IdempotencyConflictError`.
3. **Explicit HTTP boundary & actual-usage settlement reconciliation**:
   :meth:`BudgetLedger.mark_attempted` marks the network boundary so an
   in-flight call can no longer be released via :meth:`release_unattempted`.
   :meth:`BudgetLedger.settle` releases the worst-case reservation and charges
   actual usage when known and ``<= quoted`` (refunding the unused delta back
   to the daily budget), or charges conservatively at ``quoted`` when actual
   usage is unknown or exceeds the quote.
4. **Timezone-aware daily rollover**:
   daily buckets key on ``(tenant_id, at.astimezone(ZoneInfo(tz)).date())`` and
   reject naive timestamps fail-closed.

Ships both :class:`BudgetLedger` (thread-safe in-memory) and
:class:`SQLiteBudgetLedger` (durable transactional SQLite using ``BEGIN IMMEDIATE``).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_TIMEZONE = "America/New_York"

__all__ = [
    "DEFAULT_TIMEZONE",
    "AdmissionDenied",
    "BudgetLedger",
    "BudgetLedgerError",
    "BudgetLimits",
    "BudgetOperation",
    "DailyBudgetSnapshot",
    "IdempotencyConflictError",
    "InvalidBindingError",
    "InvalidQuoteError",
    "LedgerIntegrityError",
    "OperationState",
    "OperationStateError",
    "ResourceQuote",
    "SQLiteBudgetLedger",
    "TenantBudgetPolicy",
    "resolve_budget_date",
]


class BudgetLedgerError(RuntimeError):
    """Base budget-ledger error carrying a stable machine-readable reason code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class AdmissionDenied(BudgetLedgerError):
    """The operation was refused before creating any reservation."""


class InvalidQuoteError(AdmissionDenied):
    """Raised when a tool quote is missing, malformed, or out of bounds."""


class IdempotencyConflictError(AdmissionDenied):
    """Raised when an idempotency key is reused with a different request fingerprint."""


class InvalidBindingError(AdmissionDenied):
    """Raised on malformed tenant, run, tool, operation, or idempotency identifiers."""


class OperationStateError(BudgetLedgerError):
    """Raised on illegal lifecycle transitions (e.g. releasing an attempted call)."""


class LedgerIntegrityError(BudgetLedgerError):
    """Raised when daily reserved counters would underflow during settlement or release."""


class OperationState(StrEnum):
    RESERVED = "reserved"
    ATTEMPTED = "attempted"
    SETTLED = "settled"
    RELEASED = "released"


def _strict_int(value: object, *, field: str, minimum: int) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{field} must be an integer >= {minimum}")
    return value


def _require_aware(at: datetime | None, *, code: str) -> datetime:
    instant = at if at is not None else datetime.now(UTC)
    if (
        not isinstance(instant, datetime)
        or instant.tzinfo is None
        or instant.tzinfo.utcoffset(instant) is None
    ):
        raise BudgetLedgerError(code, "Timestamp must be timezone-aware")
    return instant


def resolve_budget_date(at: datetime | None, timezone_name: str = DEFAULT_TIMEZONE) -> date:
    """Resolve the calendar budget date in ``timezone_name`` from an aware timestamp."""

    try:
        tz = ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise AdmissionDenied(
            "invalid_budget_configuration",
            f"Unknown budget timezone {timezone_name!r}",
        ) from exc
    instant = at if at is not None else datetime.now(UTC)
    if (
        not isinstance(instant, datetime)
        or instant.tzinfo is None
        or instant.tzinfo.utcoffset(instant) is None
    ):
        raise AdmissionDenied(
            "invalid_budget_date",
            "Admission timestamp must be timezone-aware",
        )
    return instant.astimezone(tz).date()


@dataclass(frozen=True, slots=True)
class ResourceQuote:
    """Worst-case resources reserved before an upstream MCP call."""

    usd_micros: int
    provider_calls: int
    quantity: int

    def __post_init__(self) -> None:
        try:
            _strict_int(self.usd_micros, field="usd_micros", minimum=0)
            _strict_int(self.provider_calls, field="provider_calls", minimum=1)
            _strict_int(self.quantity, field="quantity", minimum=1)
        except ValueError as exc:
            raise InvalidQuoteError("unknown_or_invalid_quote", str(exc)) from exc


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    """Daily ceilings across all three budget dimensions."""

    usd_micros: int
    provider_calls: int
    quantity: int

    def __post_init__(self) -> None:
        try:
            _strict_int(self.usd_micros, field="daily_usd_micros_limit", minimum=0)
            _strict_int(self.provider_calls, field="daily_provider_call_limit", minimum=0)
            _strict_int(self.quantity, field="daily_quantity_limit", minimum=0)
        except ValueError as exc:
            raise AdmissionDenied("invalid_budget_configuration", str(exc)) from exc

    def snapshot(self) -> dict[str, int]:
        return {
            "daily_usd_micros_limit": self.usd_micros,
            "daily_provider_call_limit": self.provider_calls,
            "daily_quantity_limit": self.quantity,
        }


@dataclass(frozen=True, slots=True)
class TenantBudgetPolicy:
    """Tenant-owned admission limits, per-tool worst-case quotes, and circuit switches."""

    limits: BudgetLimits
    tool_quotes: Mapping[str, ResourceQuote]
    kill_switch: bool = False
    circuit_breaker_open: bool = False
    active: bool = True
    timezone_name: str = DEFAULT_TIMEZONE

    def __post_init__(self) -> None:
        if type(self.kill_switch) is not bool:
            raise AdmissionDenied("invalid_budget_configuration", "kill_switch must be a boolean")
        if type(self.circuit_breaker_open) is not bool:
            raise AdmissionDenied(
                "invalid_budget_configuration", "circuit_breaker_open must be a boolean"
            )
        if type(self.active) is not bool:
            raise AdmissionDenied("invalid_budget_configuration", "active must be a boolean")
        try:
            ZoneInfo(self.timezone_name)
        except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
            raise AdmissionDenied(
                "invalid_budget_configuration",
                f"Unknown budget timezone {self.timezone_name!r}",
            ) from exc

    def quote_for_tool(self, tool: str) -> ResourceQuote:
        quote = self.tool_quotes.get(tool)
        if quote is None:
            raise InvalidQuoteError(
                "missing_tool_quote",
                f"Tool {tool!r} has no tenant-owned worst-case quote",
            )
        return quote

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> TenantBudgetPolicy:
        if not isinstance(raw, Mapping):
            raise AdmissionDenied("invalid_budget_configuration", "Policy config must be a mapping")
        for flag in ("kill_switch", "circuit_breaker_open", "active"):
            if flag in raw and type(raw[flag]) is not bool:
                raise AdmissionDenied("invalid_budget_configuration", f"{flag} must be a boolean")
        limits = BudgetLimits(
            usd_micros=raw.get("daily_usd_micros_limit"),  # type: ignore[arg-type]
            provider_calls=raw.get("daily_provider_call_limit"),  # type: ignore[arg-type]
            quantity=raw.get("daily_quantity_limit"),  # type: ignore[arg-type]
        )
        raw_quotes = raw.get("tool_quotes") or {}
        if not isinstance(raw_quotes, Mapping):
            raise InvalidQuoteError("unknown_or_invalid_quote", "tool_quotes must be a mapping")
        parsed_quotes: dict[str, ResourceQuote] = {}
        expected_quote_keys = {"usd_micros", "provider_calls", "quantity"}
        for tool_name, entry in raw_quotes.items():
            if not isinstance(entry, Mapping) or set(entry) != expected_quote_keys:
                raise InvalidQuoteError(
                    "missing_tool_quote",
                    f"Tool {tool_name!r} quote must specify usd_micros, provider_calls, quantity",
                )
            parsed_quotes[str(tool_name)] = ResourceQuote(
                usd_micros=entry["usd_micros"],
                provider_calls=entry["provider_calls"],
                quantity=entry["quantity"],
            )
        return cls(
            limits=limits,
            tool_quotes=parsed_quotes,
            kill_switch=bool(raw.get("kill_switch", False)),
            circuit_breaker_open=bool(raw.get("circuit_breaker_open", False)),
            active=bool(raw.get("active", True)),
            timezone_name=str(raw.get("timezone_name", DEFAULT_TIMEZONE)),
        )


@dataclass(frozen=True, slots=True)
class DailyBudgetSnapshot:
    """Observed daily reserved and settled counters for one ``(tenant_id, budget_date)``."""

    tenant_id: str
    budget_date: date
    timezone_name: str
    reserved_usd_micros: int = 0
    reserved_provider_calls: int = 0
    reserved_quantity: int = 0
    settled_usd_micros: int = 0
    settled_provider_calls: int = 0
    settled_quantity: int = 0

    @property
    def committed_usd_micros(self) -> int:
        return self.reserved_usd_micros + self.settled_usd_micros

    @property
    def committed_provider_calls(self) -> int:
        return self.reserved_provider_calls + self.settled_provider_calls

    @property
    def committed_quantity(self) -> int:
        return self.reserved_quantity + self.settled_quantity


@dataclass(frozen=True, slots=True)
class BudgetOperation:
    """Immutable view of one budgeted MCP operation across its lifecycle."""

    operation_id: str
    tenant_id: str
    run_id: str
    tool: str
    idempotency_key: str
    request_fingerprint: str
    budget_date: date
    timezone_name: str
    quoted: ResourceQuote
    state: OperationState
    admission_snapshot: Mapping[str, Any]
    reserved_at: datetime
    actual_usd_micros: int | None = None
    actual_provider_calls: int | None = None
    actual_quantity: int | None = None
    charged_usd_micros: int | None = None
    charged_provider_calls: int | None = None
    charged_quantity: int | None = None
    attempted_at: datetime | None = None
    settled_at: datetime | None = None
    released_at: datetime | None = None


def _validate_identifier(value: object, *, label: str, code: str, max_len: int) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > max_len:
        raise InvalidBindingError(
            code,
            f"A non-blank canonical {label} of at most {max_len} characters is required",
        )
    return value


def _validate_actual(value: int | None, *, field: str) -> int | None:
    if value is None:
        return None
    try:
        return _strict_int(value, field=field, minimum=0)
    except ValueError as exc:
        raise BudgetLedgerError("invalid_actual_usage", str(exc)) from exc


def _charge(actual: int | None, quoted: int) -> int:
    # Charge actual usage when known and <= quoted; otherwise charge conservatively at quoted.
    return actual if actual is not None and actual <= quoted else quoted


def _request_fingerprint(*, run_id: str, tool: str, quote: ResourceQuote) -> str:
    payload = {
        "run_id": run_id,
        "tool": tool,
        "quoted_usd_micros": quote.usd_micros,
        "quoted_provider_calls": quote.provider_calls,
        "quoted_quantity": quote.quantity,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class BudgetLedger:
    """Thread-safe in-memory multi-dimensional pre-flight budget ledger."""

    def __init__(self, policies: Mapping[str, TenantBudgetPolicy] | None = None) -> None:
        self._lock = threading.RLock()
        self._policies: dict[str, TenantBudgetPolicy] = dict(policies or {})
        self._daily: dict[tuple[str, date], dict[str, int]] = {}
        self._ops_by_id: dict[str, BudgetOperation] = {}
        self._ops_by_key: dict[tuple[str, str], str] = {}

    def set_policy(self, tenant_id: str, policy: TenantBudgetPolicy) -> None:
        cleaned = _validate_identifier(
            tenant_id, label="tenant_id", code="invalid_tenant_binding", max_len=128
        )
        with self._lock:
            self._policies[cleaned] = policy

    def set_kill_switch(self, tenant_id: str, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise AdmissionDenied("invalid_budget_configuration", "kill_switch must be a boolean")
        with self._lock:
            current = self._require_policy(tenant_id)
            self._policies[tenant_id] = TenantBudgetPolicy(
                limits=current.limits,
                tool_quotes=current.tool_quotes,
                kill_switch=enabled,
                circuit_breaker_open=current.circuit_breaker_open,
                active=current.active,
                timezone_name=current.timezone_name,
            )

    def set_circuit_breaker(self, tenant_id: str, open_state: bool) -> None:
        if type(open_state) is not bool:
            raise AdmissionDenied(
                "invalid_budget_configuration", "circuit_breaker_open must be a boolean"
            )
        with self._lock:
            current = self._require_policy(tenant_id)
            self._policies[tenant_id] = TenantBudgetPolicy(
                limits=current.limits,
                tool_quotes=current.tool_quotes,
                kill_switch=current.kill_switch,
                circuit_breaker_open=open_state,
                active=current.active,
                timezone_name=current.timezone_name,
            )

    def _require_policy(self, tenant_id: str) -> TenantBudgetPolicy:
        policy = self._policies.get(tenant_id)
        if policy is None:
            raise AdmissionDenied(
                "missing_budget_configuration",
                f"No budget policy configured for tenant {tenant_id!r}",
            )
        return policy

    def _counters(self, tenant_id: str, budget_date: date) -> dict[str, int]:
        key = (tenant_id, budget_date)
        bucket = self._daily.get(key)
        if bucket is None:
            bucket = {
                "reserved_usd_micros": 0,
                "reserved_provider_calls": 0,
                "reserved_quantity": 0,
                "settled_usd_micros": 0,
                "settled_provider_calls": 0,
                "settled_quantity": 0,
            }
            self._daily[key] = bucket
        return bucket

    def daily_snapshot(
        self,
        tenant_id: str,
        *,
        at: datetime | None = None,
        budget_date: date | None = None,
    ) -> DailyBudgetSnapshot:
        with self._lock:
            policy = self._require_policy(tenant_id)
            resolved_date = (
                budget_date
                if budget_date is not None
                else resolve_budget_date(at, policy.timezone_name)
            )
            bucket = self._counters(tenant_id, resolved_date)
            return DailyBudgetSnapshot(
                tenant_id=tenant_id,
                budget_date=resolved_date,
                timezone_name=policy.timezone_name,
                **bucket,
            )

    def reserve(
        self,
        *,
        tenant_id: str,
        run_id: str,
        tool: str,
        idempotency_key: str,
        quote: ResourceQuote | None = None,
        at: datetime | None = None,
    ) -> BudgetOperation:
        """Atomically reserve worst-case resources across all three budget dimensions."""

        cleaned_tenant = _validate_identifier(
            tenant_id, label="tenant_id", code="invalid_tenant_binding", max_len=128
        )
        cleaned_run = _validate_identifier(
            run_id, label="run_id", code="invalid_run_binding", max_len=128
        )
        cleaned_tool = _validate_identifier(
            tool, label="tool", code="invalid_tool_binding", max_len=128
        )
        cleaned_key = _validate_identifier(
            idempotency_key,
            label="idempotency_key",
            code="invalid_idempotency_key",
            max_len=200,
        )

        with self._lock:
            policy = self._require_policy(cleaned_tenant)
            resolved_quote = quote if quote is not None else policy.quote_for_tool(cleaned_tool)
            if not isinstance(resolved_quote, ResourceQuote):
                raise InvalidQuoteError(
                    "unknown_or_invalid_quote",
                    "A valid ResourceQuote is required before admission",
                )
            budget_date = resolve_budget_date(at, policy.timezone_name)
            reserved_at = at if at is not None else datetime.now(UTC)
            fingerprint = _request_fingerprint(
                run_id=cleaned_run, tool=cleaned_tool, quote=resolved_quote
            )

            # Existing reservations stay replayable even after kill switch or deactivation.
            existing_id = self._ops_by_key.get((cleaned_tenant, cleaned_key))
            if existing_id is not None:
                existing = self._ops_by_id[existing_id]
                if existing.request_fingerprint != fingerprint:
                    raise IdempotencyConflictError(
                        "idempotency_key_conflict",
                        "Idempotency key is already bound to a different operation",
                    )
                return existing

            if not policy.active:
                raise AdmissionDenied("inactive_tenant", "Tenant is inactive")
            if policy.kill_switch:
                raise AdmissionDenied("kill_switch_active", "Hosted MCP admission is disabled")
            if policy.circuit_breaker_open:
                raise AdmissionDenied(
                    "circuit_breaker_open", "Hosted MCP circuit breaker is open"
                )

            bucket = self._counters(cleaned_tenant, budget_date)
            proj_usd = (
                bucket["reserved_usd_micros"]
                + bucket["settled_usd_micros"]
                + resolved_quote.usd_micros
            )
            proj_calls = (
                bucket["reserved_provider_calls"]
                + bucket["settled_provider_calls"]
                + resolved_quote.provider_calls
            )
            proj_qty = (
                bucket["reserved_quantity"]
                + bucket["settled_quantity"]
                + resolved_quote.quantity
            )
            if proj_usd > policy.limits.usd_micros:
                raise AdmissionDenied(
                    "daily_usd_budget_exceeded",
                    "Daily USD budget would be exceeded",
                )
            if proj_calls > policy.limits.provider_calls:
                raise AdmissionDenied(
                    "daily_provider_call_budget_exceeded",
                    "Daily provider-call budget would be exceeded",
                )
            if proj_qty > policy.limits.quantity:
                raise AdmissionDenied(
                    "daily_quantity_budget_exceeded",
                    "Daily quantity budget would be exceeded",
                )

            op_id = str(uuid.uuid4())
            op = BudgetOperation(
                operation_id=op_id,
                tenant_id=cleaned_tenant,
                run_id=cleaned_run,
                tool=cleaned_tool,
                idempotency_key=cleaned_key,
                request_fingerprint=fingerprint,
                budget_date=budget_date,
                timezone_name=policy.timezone_name,
                quoted=resolved_quote,
                state=OperationState.RESERVED,
                admission_snapshot={
                    "budget_date_timezone": policy.timezone_name,
                    **policy.limits.snapshot(),
                },
                reserved_at=reserved_at,
            )
            bucket["reserved_usd_micros"] += resolved_quote.usd_micros
            bucket["reserved_provider_calls"] += resolved_quote.provider_calls
            bucket["reserved_quantity"] += resolved_quote.quantity
            self._ops_by_id[op_id] = op
            self._ops_by_key[(cleaned_tenant, cleaned_key)] = op_id
            return op

    def mark_attempted(
        self,
        operation_id: str,
        *,
        at: datetime | None = None,
    ) -> BudgetOperation:
        """Mark the outbound network boundary immediately before issuing the request."""

        attempted_at = _require_aware(at, code="invalid_attempt_timestamp")
        with self._lock:
            op = self._ops_by_id.get(operation_id)
            if op is None:
                raise InvalidBindingError("unknown_operation", "Operation does not exist")
            if op.state is OperationState.RESERVED:
                updated = BudgetOperation(
                    operation_id=op.operation_id,
                    tenant_id=op.tenant_id,
                    run_id=op.run_id,
                    tool=op.tool,
                    idempotency_key=op.idempotency_key,
                    request_fingerprint=op.request_fingerprint,
                    budget_date=op.budget_date,
                    timezone_name=op.timezone_name,
                    quoted=op.quoted,
                    state=OperationState.ATTEMPTED,
                    admission_snapshot=op.admission_snapshot,
                    reserved_at=op.reserved_at,
                    attempted_at=attempted_at,
                )
                self._ops_by_id[operation_id] = updated
                return updated
            if op.state in (OperationState.ATTEMPTED, OperationState.SETTLED):
                return op
            raise OperationStateError(
                "released_operation_cannot_be_attempted",
                "A released operation cannot cross the network boundary",
            )

    def settle(
        self,
        operation_id: str,
        *,
        actual_usd_micros: int | None = None,
        actual_provider_calls: int | None = None,
        actual_quantity: int | None = None,
        at: datetime | None = None,
    ) -> BudgetOperation:
        """Reconcile an attempted reservation against actual usage, refunding any unused delta."""

        act_usd = _validate_actual(actual_usd_micros, field="actual_usd_micros")
        act_calls = _validate_actual(actual_provider_calls, field="actual_provider_calls")
        act_qty = _validate_actual(actual_quantity, field="actual_quantity")
        settled_at = _require_aware(at, code="invalid_settlement_timestamp")

        with self._lock:
            op = self._ops_by_id.get(operation_id)
            if op is None:
                raise InvalidBindingError("unknown_operation", "Operation does not exist")
            if op.state is OperationState.SETTLED:
                return op
            if op.state is not OperationState.ATTEMPTED:
                raise OperationStateError(
                    "operation_not_attempted",
                    "Only an attempted operation can be settled",
                )
            bucket = self._counters(op.tenant_id, op.budget_date)
            if (
                bucket["reserved_usd_micros"] < op.quoted.usd_micros
                or bucket["reserved_provider_calls"] < op.quoted.provider_calls
                or bucket["reserved_quantity"] < op.quoted.quantity
            ):
                raise LedgerIntegrityError(
                    "ledger_reservation_underflow",
                    "Daily reserved counters are smaller than the operation reservation",
                )
            charged_usd = _charge(act_usd, op.quoted.usd_micros)
            charged_calls = _charge(act_calls, op.quoted.provider_calls)
            charged_qty = _charge(act_qty, op.quoted.quantity)

            bucket["reserved_usd_micros"] -= op.quoted.usd_micros
            bucket["reserved_provider_calls"] -= op.quoted.provider_calls
            bucket["reserved_quantity"] -= op.quoted.quantity
            bucket["settled_usd_micros"] += charged_usd
            bucket["settled_provider_calls"] += charged_calls
            bucket["settled_quantity"] += charged_qty

            updated = BudgetOperation(
                operation_id=op.operation_id,
                tenant_id=op.tenant_id,
                run_id=op.run_id,
                tool=op.tool,
                idempotency_key=op.idempotency_key,
                request_fingerprint=op.request_fingerprint,
                budget_date=op.budget_date,
                timezone_name=op.timezone_name,
                quoted=op.quoted,
                state=OperationState.SETTLED,
                admission_snapshot=op.admission_snapshot,
                reserved_at=op.reserved_at,
                attempted_at=op.attempted_at,
                settled_at=settled_at,
                actual_usd_micros=act_usd,
                actual_provider_calls=act_calls,
                actual_quantity=act_qty,
                charged_usd_micros=charged_usd,
                charged_provider_calls=charged_calls,
                charged_quantity=charged_qty,
            )
            self._ops_by_id[operation_id] = updated
            return updated

    def release_unattempted(
        self,
        operation_id: str,
        *,
        at: datetime | None = None,
    ) -> BudgetOperation:
        """Release a pre-network reservation. Refuses operations that already crossed HTTP."""

        released_at = _require_aware(at, code="invalid_release_timestamp")
        with self._lock:
            op = self._ops_by_id.get(operation_id)
            if op is None:
                raise InvalidBindingError("unknown_operation", "Operation does not exist")
            if op.state is OperationState.RELEASED:
                return op
            if op.state is not OperationState.RESERVED:
                raise OperationStateError(
                    "attempted_operation_cannot_be_released",
                    "Only an unattempted pre-network reservation can be released",
                )
            bucket = self._counters(op.tenant_id, op.budget_date)
            if (
                bucket["reserved_usd_micros"] < op.quoted.usd_micros
                or bucket["reserved_provider_calls"] < op.quoted.provider_calls
                or bucket["reserved_quantity"] < op.quoted.quantity
            ):
                raise LedgerIntegrityError(
                    "ledger_reservation_underflow",
                    "Daily reserved counters are smaller than the operation reservation",
                )
            bucket["reserved_usd_micros"] -= op.quoted.usd_micros
            bucket["reserved_provider_calls"] -= op.quoted.provider_calls
            bucket["reserved_quantity"] -= op.quoted.quantity

            updated = BudgetOperation(
                operation_id=op.operation_id,
                tenant_id=op.tenant_id,
                run_id=op.run_id,
                tool=op.tool,
                idempotency_key=op.idempotency_key,
                request_fingerprint=op.request_fingerprint,
                budget_date=op.budget_date,
                timezone_name=op.timezone_name,
                quoted=op.quoted,
                state=OperationState.RELEASED,
                admission_snapshot=op.admission_snapshot,
                reserved_at=op.reserved_at,
                released_at=released_at,
            )
            self._ops_by_id[operation_id] = updated
            return updated


class SQLiteBudgetLedger:
    """Durable SQLite-backed multi-dimensional budget ledger using ``BEGIN IMMEDIATE``."""

    def __init__(
        self,
        db_path: str | Path,
        policies: Mapping[str, TenantBudgetPolicy] | None = None,
    ) -> None:
        self._conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._policies: dict[str, TenantBudgetPolicy] = dict(policies or {})
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS daily_budgets (
                tenant_id TEXT NOT NULL,
                budget_date TEXT NOT NULL,
                timezone_name TEXT NOT NULL,
                reserved_usd_micros INTEGER NOT NULL DEFAULT 0,
                reserved_provider_calls INTEGER NOT NULL DEFAULT 0,
                reserved_quantity INTEGER NOT NULL DEFAULT 0,
                settled_usd_micros INTEGER NOT NULL DEFAULT 0,
                settled_provider_calls INTEGER NOT NULL DEFAULT 0,
                settled_quantity INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (tenant_id, budget_date)
            );
            CREATE TABLE IF NOT EXISTS budget_operations (
                operation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_fingerprint TEXT NOT NULL,
                budget_date TEXT NOT NULL,
                timezone_name TEXT NOT NULL,
                quoted_usd_micros INTEGER NOT NULL,
                quoted_provider_calls INTEGER NOT NULL,
                quoted_quantity INTEGER NOT NULL,
                state TEXT NOT NULL,
                admission_snapshot TEXT NOT NULL,
                reserved_at TEXT NOT NULL,
                actual_usd_micros INTEGER,
                actual_provider_calls INTEGER,
                actual_quantity INTEGER,
                charged_usd_micros INTEGER,
                charged_provider_calls INTEGER,
                charged_quantity INTEGER,
                attempted_at TEXT,
                settled_at TEXT,
                released_at TEXT,
                UNIQUE (tenant_id, idempotency_key)
            );
            """
        )

    def set_policy(self, tenant_id: str, policy: TenantBudgetPolicy) -> None:
        cleaned = _validate_identifier(
            tenant_id, label="tenant_id", code="invalid_tenant_binding", max_len=128
        )
        with self._lock:
            self._policies[cleaned] = policy

    def _require_policy(self, tenant_id: str) -> TenantBudgetPolicy:
        policy = self._policies.get(tenant_id)
        if policy is None:
            raise AdmissionDenied(
                "missing_budget_configuration",
                f"No budget policy configured for tenant {tenant_id!r}",
            )
        return policy

    @staticmethod
    def _row_to_op(row: sqlite3.Row) -> BudgetOperation:
        return BudgetOperation(
            operation_id=row["operation_id"],
            tenant_id=row["tenant_id"],
            run_id=row["run_id"],
            tool=row["tool"],
            idempotency_key=row["idempotency_key"],
            request_fingerprint=row["request_fingerprint"],
            budget_date=date.fromisoformat(row["budget_date"]),
            timezone_name=row["timezone_name"],
            quoted=ResourceQuote(
                usd_micros=row["quoted_usd_micros"],
                provider_calls=row["quoted_provider_calls"],
                quantity=row["quoted_quantity"],
            ),
            state=OperationState(row["state"]),
            admission_snapshot=json.loads(row["admission_snapshot"]),
            reserved_at=datetime.fromisoformat(row["reserved_at"]),
            actual_usd_micros=row["actual_usd_micros"],
            actual_provider_calls=row["actual_provider_calls"],
            actual_quantity=row["actual_quantity"],
            charged_usd_micros=row["charged_usd_micros"],
            charged_provider_calls=row["charged_provider_calls"],
            charged_quantity=row["charged_quantity"],
            attempted_at=(
                datetime.fromisoformat(row["attempted_at"]) if row["attempted_at"] else None
            ),
            settled_at=datetime.fromisoformat(row["settled_at"]) if row["settled_at"] else None,
            released_at=datetime.fromisoformat(row["released_at"]) if row["released_at"] else None,
        )

    def daily_snapshot(
        self,
        tenant_id: str,
        *,
        at: datetime | None = None,
        budget_date: date | None = None,
    ) -> DailyBudgetSnapshot:
        with self._lock:
            policy = self._require_policy(tenant_id)
            resolved_date = (
                budget_date
                if budget_date is not None
                else resolve_budget_date(at, policy.timezone_name)
            )
            row = self._conn.execute(
                "SELECT * FROM daily_budgets WHERE tenant_id = ? AND budget_date = ?",
                (tenant_id, resolved_date.isoformat()),
            ).fetchone()
            if row is None:
                return DailyBudgetSnapshot(
                    tenant_id=tenant_id,
                    budget_date=resolved_date,
                    timezone_name=policy.timezone_name,
                )
            return DailyBudgetSnapshot(
                tenant_id=tenant_id,
                budget_date=resolved_date,
                timezone_name=row["timezone_name"],
                reserved_usd_micros=row["reserved_usd_micros"],
                reserved_provider_calls=row["reserved_provider_calls"],
                reserved_quantity=row["reserved_quantity"],
                settled_usd_micros=row["settled_usd_micros"],
                settled_provider_calls=row["settled_provider_calls"],
                settled_quantity=row["settled_quantity"],
            )

    def reserve(
        self,
        *,
        tenant_id: str,
        run_id: str,
        tool: str,
        idempotency_key: str,
        quote: ResourceQuote | None = None,
        at: datetime | None = None,
    ) -> BudgetOperation:
        cleaned_tenant = _validate_identifier(
            tenant_id, label="tenant_id", code="invalid_tenant_binding", max_len=128
        )
        cleaned_run = _validate_identifier(
            run_id, label="run_id", code="invalid_run_binding", max_len=128
        )
        cleaned_tool = _validate_identifier(
            tool, label="tool", code="invalid_tool_binding", max_len=128
        )
        cleaned_key = _validate_identifier(
            idempotency_key,
            label="idempotency_key",
            code="invalid_idempotency_key",
            max_len=200,
        )
        with self._lock:
            policy = self._require_policy(cleaned_tenant)
            resolved_quote = quote if quote is not None else policy.quote_for_tool(cleaned_tool)
            budget_date = resolve_budget_date(at, policy.timezone_name)
            reserved_at = at if at is not None else datetime.now(UTC)
            fingerprint = _request_fingerprint(
                run_id=cleaned_run, tool=cleaned_tool, quote=resolved_quote
            )
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing_row = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE tenant_id = ? AND idempotency_key = ?",
                    (cleaned_tenant, cleaned_key),
                ).fetchone()
                if existing_row is not None:
                    self._conn.execute("COMMIT")
                    existing = self._row_to_op(existing_row)
                    if existing.request_fingerprint != fingerprint:
                        raise IdempotencyConflictError(
                            "idempotency_key_conflict",
                            "Idempotency key is already bound to a different operation",
                        )
                    return existing

                if not policy.active:
                    raise AdmissionDenied("inactive_tenant", "Tenant is inactive")
                if policy.kill_switch:
                    raise AdmissionDenied("kill_switch_active", "Hosted MCP admission is disabled")
                if policy.circuit_breaker_open:
                    raise AdmissionDenied(
                        "circuit_breaker_open", "Hosted MCP circuit breaker is open"
                    )

                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO daily_budgets (tenant_id, budget_date, timezone_name)
                    VALUES (?, ?, ?)
                    """,
                    (cleaned_tenant, budget_date.isoformat(), policy.timezone_name),
                )
                day = self._conn.execute(
                    "SELECT * FROM daily_budgets WHERE tenant_id = ? AND budget_date = ?",
                    (cleaned_tenant, budget_date.isoformat()),
                ).fetchone()
                assert day is not None
                projected_usd = (
                    day["reserved_usd_micros"]
                    + day["settled_usd_micros"]
                    + resolved_quote.usd_micros
                )
                if projected_usd > policy.limits.usd_micros:
                    raise AdmissionDenied(
                        "daily_usd_budget_exceeded",
                        "Daily USD budget would be exceeded",
                    )
                if (
                    day["reserved_provider_calls"]
                    + day["settled_provider_calls"]
                    + resolved_quote.provider_calls
                    > policy.limits.provider_calls
                ):
                    raise AdmissionDenied(
                        "daily_provider_call_budget_exceeded",
                        "Daily provider-call budget would be exceeded",
                    )
                if (
                    day["reserved_quantity"] + day["settled_quantity"] + resolved_quote.quantity
                    > policy.limits.quantity
                ):
                    raise AdmissionDenied(
                        "daily_quantity_budget_exceeded",
                        "Daily quantity budget would be exceeded",
                    )

                op_id = str(uuid.uuid4())
                snap = {
                    "budget_date_timezone": policy.timezone_name,
                    **policy.limits.snapshot(),
                }
                self._conn.execute(
                    """
                    INSERT INTO budget_operations (
                        operation_id, tenant_id, run_id, tool, idempotency_key,
                        request_fingerprint, budget_date, timezone_name,
                        quoted_usd_micros, quoted_provider_calls, quoted_quantity,
                        state, admission_snapshot, reserved_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        op_id,
                        cleaned_tenant,
                        cleaned_run,
                        cleaned_tool,
                        cleaned_key,
                        fingerprint,
                        budget_date.isoformat(),
                        policy.timezone_name,
                        resolved_quote.usd_micros,
                        resolved_quote.provider_calls,
                        resolved_quote.quantity,
                        OperationState.RESERVED.value,
                        json.dumps(snap, sort_keys=True),
                        reserved_at.isoformat(),
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE daily_budgets
                    SET reserved_usd_micros = reserved_usd_micros + ?,
                        reserved_provider_calls = reserved_provider_calls + ?,
                        reserved_quantity = reserved_quantity + ?
                    WHERE tenant_id = ? AND budget_date = ?
                    """,
                    (
                        resolved_quote.usd_micros,
                        resolved_quote.provider_calls,
                        resolved_quote.quantity,
                        cleaned_tenant,
                        budget_date.isoformat(),
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE operation_id = ?",
                    (op_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                assert row is not None
                return self._row_to_op(row)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def mark_attempted(
        self,
        operation_id: str,
        *,
        at: datetime | None = None,
    ) -> BudgetOperation:
        attempted_at = _require_aware(at, code="invalid_attempt_timestamp")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise InvalidBindingError("unknown_operation", "Operation does not exist")
                state = OperationState(row["state"])
                if state is OperationState.RESERVED:
                    self._conn.execute(
                        """
                        UPDATE budget_operations
                        SET state = ?, attempted_at = ?
                        WHERE operation_id = ?
                        """,
                        (OperationState.ATTEMPTED.value, attempted_at.isoformat(), operation_id),
                    )
                    row = self._conn.execute(
                        "SELECT * FROM budget_operations WHERE operation_id = ?",
                        (operation_id,),
                    ).fetchone()
                    self._conn.execute("COMMIT")
                    assert row is not None
                    return self._row_to_op(row)
                if state in (OperationState.ATTEMPTED, OperationState.SETTLED):
                    self._conn.execute("COMMIT")
                    return self._row_to_op(row)
                raise OperationStateError(
                    "released_operation_cannot_be_attempted",
                    "A released operation cannot cross the network boundary",
                )
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def settle(
        self,
        operation_id: str,
        *,
        actual_usd_micros: int | None = None,
        actual_provider_calls: int | None = None,
        actual_quantity: int | None = None,
        at: datetime | None = None,
    ) -> BudgetOperation:
        act_usd = _validate_actual(actual_usd_micros, field="actual_usd_micros")
        act_calls = _validate_actual(actual_provider_calls, field="actual_provider_calls")
        act_qty = _validate_actual(actual_quantity, field="actual_quantity")
        settled_at = _require_aware(at, code="invalid_settlement_timestamp")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise InvalidBindingError("unknown_operation", "Operation does not exist")
                state = OperationState(row["state"])
                if state is OperationState.SETTLED:
                    self._conn.execute("COMMIT")
                    return self._row_to_op(row)
                if state is not OperationState.ATTEMPTED:
                    raise OperationStateError(
                        "operation_not_attempted",
                        "Only an attempted operation can be settled",
                    )
                day = self._conn.execute(
                    "SELECT * FROM daily_budgets WHERE tenant_id = ? AND budget_date = ?",
                    (row["tenant_id"], row["budget_date"]),
                ).fetchone()
                if (
                    day is None
                    or day["reserved_usd_micros"] < row["quoted_usd_micros"]
                    or day["reserved_provider_calls"] < row["quoted_provider_calls"]
                    or day["reserved_quantity"] < row["quoted_quantity"]
                ):
                    raise LedgerIntegrityError(
                        "ledger_reservation_underflow",
                        "Daily reserved counters are smaller than the operation reservation",
                    )
                c_usd = _charge(act_usd, row["quoted_usd_micros"])
                c_calls = _charge(act_calls, row["quoted_provider_calls"])
                c_qty = _charge(act_qty, row["quoted_quantity"])
                self._conn.execute(
                    """
                    UPDATE daily_budgets
                    SET reserved_usd_micros = reserved_usd_micros - ?,
                        reserved_provider_calls = reserved_provider_calls - ?,
                        reserved_quantity = reserved_quantity - ?,
                        settled_usd_micros = settled_usd_micros + ?,
                        settled_provider_calls = settled_provider_calls + ?,
                        settled_quantity = settled_quantity + ?
                    WHERE tenant_id = ? AND budget_date = ?
                    """,
                    (
                        row["quoted_usd_micros"],
                        row["quoted_provider_calls"],
                        row["quoted_quantity"],
                        c_usd,
                        c_calls,
                        c_qty,
                        row["tenant_id"],
                        row["budget_date"],
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE budget_operations
                    SET state = ?, settled_at = ?,
                        actual_usd_micros = ?, actual_provider_calls = ?, actual_quantity = ?,
                        charged_usd_micros = ?, charged_provider_calls = ?, charged_quantity = ?
                    WHERE operation_id = ?
                    """,
                    (
                        OperationState.SETTLED.value,
                        settled_at.isoformat(),
                        act_usd,
                        act_calls,
                        act_qty,
                        c_usd,
                        c_calls,
                        c_qty,
                        operation_id,
                    ),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                assert updated is not None
                return self._row_to_op(updated)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def release_unattempted(
        self,
        operation_id: str,
        *,
        at: datetime | None = None,
    ) -> BudgetOperation:
        released_at = _require_aware(at, code="invalid_release_timestamp")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise InvalidBindingError("unknown_operation", "Operation does not exist")
                state = OperationState(row["state"])
                if state is OperationState.RELEASED:
                    self._conn.execute("COMMIT")
                    return self._row_to_op(row)
                if state is not OperationState.RESERVED:
                    raise OperationStateError(
                        "attempted_operation_cannot_be_released",
                        "Only an unattempted pre-network reservation can be released",
                    )
                day = self._conn.execute(
                    "SELECT * FROM daily_budgets WHERE tenant_id = ? AND budget_date = ?",
                    (row["tenant_id"], row["budget_date"]),
                ).fetchone()
                if (
                    day is None
                    or day["reserved_usd_micros"] < row["quoted_usd_micros"]
                    or day["reserved_provider_calls"] < row["quoted_provider_calls"]
                    or day["reserved_quantity"] < row["quoted_quantity"]
                ):
                    raise LedgerIntegrityError(
                        "ledger_reservation_underflow",
                        "Daily reserved counters are smaller than the operation reservation",
                    )
                self._conn.execute(
                    """
                    UPDATE daily_budgets
                    SET reserved_usd_micros = reserved_usd_micros - ?,
                        reserved_provider_calls = reserved_provider_calls - ?,
                        reserved_quantity = reserved_quantity - ?
                    WHERE tenant_id = ? AND budget_date = ?
                    """,
                    (
                        row["quoted_usd_micros"],
                        row["quoted_provider_calls"],
                        row["quoted_quantity"],
                        row["tenant_id"],
                        row["budget_date"],
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE budget_operations
                    SET state = ?, released_at = ?
                    WHERE operation_id = ?
                    """,
                    (OperationState.RELEASED.value, released_at.isoformat(), operation_id),
                )
                updated = self._conn.execute(
                    "SELECT * FROM budget_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                assert updated is not None
                return self._row_to_op(updated)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
