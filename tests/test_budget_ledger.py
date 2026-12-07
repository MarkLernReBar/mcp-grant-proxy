"""Tests for the atomic multi-dimensional pre-flight budget ledger."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_grant_proxy.budget_ledger import (
    AdmissionDenied,
    BudgetLedger,
    BudgetLimits,
    IdempotencyConflictError,
    InvalidQuoteError,
    OperationState,
    OperationStateError,
    ResourceQuote,
    SQLiteBudgetLedger,
    TenantBudgetPolicy,
    resolve_budget_date,
)


def _policy(**overrides: object) -> TenantBudgetPolicy:
    base = {
        "daily_usd_micros_limit": 50_000,
        "daily_provider_call_limit": 4,
        "daily_quantity_limit": 10,
        "kill_switch": False,
        "circuit_breaker_open": False,
        "timezone_name": "America/New_York",
        "tool_quotes": {
            "search": {"usd_micros": 20_000, "provider_calls": 1, "quantity": 3},
            "bulk_export": {"usd_micros": 10_000, "provider_calls": 1, "quantity": 8},
        },
    }
    base.update(overrides)
    return TenantBudgetPolicy.from_mapping(base)


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
class TestBudgetLedgerLifecycle:
    def _make_ledger(
        self, backend: str, tmp_path: Path, policy: TenantBudgetPolicy | None = None
    ) -> BudgetLedger | SQLiteBudgetLedger:
        pol = policy or _policy()
        if backend == "sqlite":
            return SQLiteBudgetLedger(tmp_path / "budget.sqlite3", policies={"acme": pol})
        return BudgetLedger(policies={"acme": pol})

    def test_reserve_attempt_settle_refunds_delta_and_blocks_over_budget(
        self, backend: str, tmp_path: Path
    ) -> None:
        ledger = self._make_ledger(backend, tmp_path)
        t0 = datetime(2026, 7, 10, 15, 0, tzinfo=UTC)  # 11:00 EDT

        op1 = ledger.reserve(
            tenant_id="acme",
            run_id="run-1",
            tool="search",
            idempotency_key="req-1",
            at=t0,
        )
        assert op1.state is OperationState.RESERVED
        snap = ledger.daily_snapshot("acme", at=t0)
        assert snap.reserved_usd_micros == 20_000
        assert snap.reserved_provider_calls == 1
        assert snap.reserved_quantity == 3

        # Idempotent replay returns same op and consumes zero additional budget.
        replay = ledger.reserve(
            tenant_id="acme",
            run_id="run-1",
            tool="search",
            idempotency_key="req-1",
            at=t0,
        )
        assert replay.operation_id == op1.operation_id
        assert ledger.daily_snapshot("acme", at=t0).reserved_usd_micros == 20_000

        # Conflicting fingerprint on same idempotency key fails closed.
        with pytest.raises(IdempotencyConflictError) as conflict:
            ledger.reserve(
                tenant_id="acme",
                run_id="run-2",
                tool="search",
                idempotency_key="req-1",
                at=t0,
            )
        assert conflict.value.code == "idempotency_key_conflict"

        # Cannot settle before marking attempted.
        with pytest.raises(OperationStateError) as not_att:
            ledger.settle(op1.operation_id, actual_usd_micros=5_000, at=t0)
        assert not_att.value.code == "operation_not_attempted"

        attempted = ledger.mark_attempted(op1.operation_id, at=t0)
        assert attempted.state is OperationState.ATTEMPTED

        # Cannot release once HTTP boundary was crossed.
        with pytest.raises(OperationStateError) as cant_rel:
            ledger.release_unattempted(op1.operation_id, at=t0)
        assert cant_rel.value.code == "attempted_operation_cannot_be_released"

        # Settle with lower actual usage refunds unused delta back to remaining daily budget!
        settled = ledger.settle(
            op1.operation_id,
            actual_usd_micros=8_000,
            actual_provider_calls=1,
            actual_quantity=2,
            at=t0,
        )
        assert settled.state is OperationState.SETTLED
        assert settled.charged_usd_micros == 8_000
        assert settled.charged_quantity == 2

        snap_after = ledger.daily_snapshot("acme", at=t0)
        assert snap_after.reserved_usd_micros == 0
        assert snap_after.settled_usd_micros == 8_000
        assert snap_after.settled_quantity == 2

        # Unknown or over-quote actual usage charges conservatively at quoted ceiling.
        op2 = ledger.reserve(
            tenant_id="acme",
            run_id="run-1",
            tool="search",
            idempotency_key="req-2",
            at=t0,
        )
        ledger.mark_attempted(op2.operation_id, at=t0)
        settled2 = ledger.settle(
            op2.operation_id,
            actual_usd_micros=999_999,  # over quote -> charged at 20_000
            actual_provider_calls=None,  # unknown -> charged at 1
            actual_quantity=3,
            at=t0,
        )
        assert settled2.charged_usd_micros == 20_000
        assert settled2.charged_provider_calls == 1

        # Remaining USD is 50_000 - 28_000 = 22_000; quantity left is 10 - 5 = 5.
        # bulk_export wants quantity 8 -> blocked by quantity dimension.
        with pytest.raises(AdmissionDenied) as qty_err:
            ledger.reserve(
                tenant_id="acme",
                run_id="run-1",
                tool="bulk_export",
                idempotency_key="req-3",
                at=t0,
            )
        assert qty_err.value.code == "daily_quantity_budget_exceeded"

    def test_release_unattempted_and_timezone_daily_rollover(
        self, backend: str, tmp_path: Path
    ) -> None:
        ledger = self._make_ledger(backend, tmp_path)
        # 2026-07-11 03:30 UTC == 2026-07-10 23:30 America/New_York (EDT, UTC-4).
        before_midnight_et = datetime(2026, 7, 11, 3, 30, tzinfo=UTC)
        # 2026-07-11 04:05 UTC == 2026-07-11 00:05 America/New_York (next budget day!).
        after_midnight_et = datetime(2026, 7, 11, 4, 5, tzinfo=UTC)

        assert (
            resolve_budget_date(before_midnight_et, "America/New_York").isoformat() == "2026-07-10"
        )
        assert (
            resolve_budget_date(after_midnight_et, "America/New_York").isoformat() == "2026-07-11"
        )

        op1 = ledger.reserve(
            tenant_id="acme",
            run_id="r1",
            tool="search",
            idempotency_key="k1",
            at=before_midnight_et,
        )
        op2 = ledger.reserve(
            tenant_id="acme",
            run_id="r1",
            tool="search",
            idempotency_key="k2",
            at=before_midnight_et,
        )
        # Third search (60k > 50k) fails before midnight ET.
        with pytest.raises(AdmissionDenied) as usd_err:
            ledger.reserve(
                tenant_id="acme",
                run_id="r1",
                tool="search",
                idempotency_key="k3",
                at=before_midnight_et,
            )
        assert usd_err.value.code == "daily_usd_budget_exceeded"

        # After midnight ET, fresh daily bucket allows reservation cleanly!
        op_next_day = ledger.reserve(
            tenant_id="acme",
            run_id="r2",
            tool="search",
            idempotency_key="k-next-day",
            at=after_midnight_et,
        )
        assert op_next_day.budget_date.isoformat() == "2026-07-11"

        # Releasing unattempted op2 restores capacity on 2026-07-10 and blocks later attempt.
        rel = ledger.release_unattempted(op2.operation_id, at=before_midnight_et)
        assert rel.state is OperationState.RELEASED
        with pytest.raises(OperationStateError) as rel_att:
            ledger.mark_attempted(op2.operation_id, at=before_midnight_et)
        assert rel_att.value.code == "released_operation_cannot_be_attempted"

        assert ledger.daily_snapshot("acme", at=before_midnight_et).reserved_usd_micros == 20_000
        assert op1.budget_date.isoformat() == "2026-07-10"


class TestKillSwitchCircuitBreakerAndValidation:
    def test_kill_switch_circuit_breaker_and_replay_after_kill(self) -> None:
        ledger = BudgetLedger(policies={"acme": _policy()})
        t0 = datetime(2026, 7, 10, 15, 0, tzinfo=UTC)

        existing = ledger.reserve(
            tenant_id="acme",
            run_id="r1",
            tool="search",
            idempotency_key="pre-kill",
            at=t0,
        )

        # Flip kill switch: new operations refuse, existing reservation still replays!
        ledger.set_kill_switch("acme", True)
        assert (
            ledger.reserve(
                tenant_id="acme",
                run_id="r1",
                tool="search",
                idempotency_key="pre-kill",
                at=t0,
            ).operation_id
            == existing.operation_id
        )
        with pytest.raises(AdmissionDenied) as ks:
            ledger.reserve(
                tenant_id="acme",
                run_id="r1",
                tool="search",
                idempotency_key="post-kill",
                at=t0,
            )
        assert ks.value.code == "kill_switch_active"

        # Clear kill switch, open circuit breaker => circuit_breaker_open.
        ledger.set_kill_switch("acme", False)
        ledger.set_circuit_breaker("acme", True)
        with pytest.raises(AdmissionDenied) as cb:
            ledger.reserve(
                tenant_id="acme",
                run_id="r1",
                tool="search",
                idempotency_key="post-cb",
                at=t0,
            )
        assert cb.value.code == "circuit_breaker_open"

    def test_rejects_naive_timestamps_unknown_tools_and_bool_limits(self) -> None:
        with pytest.raises(AdmissionDenied, match="timezone-aware"):
            resolve_budget_date(datetime(2026, 7, 10, 12, 0))
        with pytest.raises(InvalidQuoteError):
            ResourceQuote(usd_micros=True, provider_calls=1, quantity=1)  # type: ignore[arg-type]
        with pytest.raises(AdmissionDenied):
            BudgetLimits(usd_micros=-1, provider_calls=1, quantity=1)

        ledger = BudgetLedger(policies={"acme": _policy()})
        with pytest.raises(InvalidQuoteError) as missing:
            ledger.reserve(
                tenant_id="acme",
                run_id="r1",
                tool="unquoted_tool",
                idempotency_key="k1",
                at=datetime(2026, 7, 10, 15, 0, tzinfo=UTC),
            )
        assert missing.value.code == "missing_tool_quote"
