"""Grant-brokering MCP proxy: single-use grants, context budgets, run capsules.

The four modules are deliberately independent:

* :mod:`mcp_grant_proxy.grants` — mint, parse, and verify single-use
  HMAC-SHA256 grants. No I/O, injected clock, exhaustive tests.
* :mod:`mcp_grant_proxy.proxy` — the stdio MCP proxies (single-tenant and
  namespaced multi-tenant), rails, and JSONL audit log.
* :mod:`mcp_grant_proxy.capsules` — secret-redacted per-call run records with
  a local file sink and a pluggable callback sink.
* :mod:`mcp_grant_proxy.budgets` — per-page and per-turn byte budgets that
  truncate structurally instead of cutting JSON or URLs.
* :mod:`mcp_grant_proxy.budget_ledger` — atomic multi-dimensional pre-flight
  cost/call/quantity reservation, settlement reconciliation, kill-switch,
  circuit-breaker, and timezone-aware daily rollover.

Runtime dependencies: none. Everything here uses the Python standard library,
so the proxy starts from a bare interpreter with no install step.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
