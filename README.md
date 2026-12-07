# mcp-grant-proxy

**Keep zero raw API keys inside your AI agent process so prompt injection, crash dumps, and debug logs cannot exfiltrate credentials.**

`mcp-grant-proxy` is a stdio MCP proxy on Python 3.11+ with zero runtime dependencies. It holds owner-only `0600` tenant secrets outside the agent, mints a fresh single-use HMAC-SHA256 grant per upstream call, enforces context byte budgets and atomic multi-dimensional pre-flight cost/call/quantity ledgers, and records redacted `0600` run capsules.

[![CI](https://github.com/MarkLernReBar/mcp-grant-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/mcp-grant-proxy/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests: 133 passed](https://img.shields.io/badge/tests-133%20passed-brightgreen)
![Dependencies: stdlib only](https://img.shields.io/badge/deps-stdlib%20only-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

![mcp-grant-proxy demo](assets/demo.gif)

[Watch full-resolution MP4](assets/demo.mp4)

## Why standard approaches break

| Failure mode | What naive setups do | What mcp-grant-proxy guarantees mechanically |
| --- | --- | --- |
| Prompt injection exfiltrates API keys | Put static bearer tokens into MCP client JSON or agent environment variables where any tool output or crash dump can leak them. | Holds tenant secrets in `0600` files outside the agent process and refuses group- or world-readable modes at startup. The agent never sees the secret or any minted grant. |
| Captured grant replay or cross-tool escalation | Reuse one long-lived token across every tool and session so a leaked token can invoke privileged tools hours later. | Mints a single-use HMAC-SHA256 grant per upstream call bound to `(tenant, tool, run_id, contract_digest)`. Lifetime defaults to 120s and supports tighter windows such as 60s, with a 300s hard ceiling enforced by `GrantVerifier`. |
| Unauthenticated nonce-burn DoS | Check or record nonces before verifying the signature, letting an attacker replay a captured payload with a bad signature to invalidate a live grant. | `GrantVerifier.verify` validates structure, canonical base64 round-trip, tenant secret, bearer, HMAC-SHA256 signature, time window, tool binding, and contract digest before calling `NonceStore.consume` last and atomically. |
| Cross-tenant tool confusion | Pass `tenant_id` as a model argument or infer the account from chat context. | Single-tenant mode (`mcp-grant-proxy`) removes the tenant parameter completely. Multi-tenant mode (`mcp-multi-tenant-proxy`) requires an explicit `acme__tool` prefix on every call and refuses bare names (`proxy_tenant_not_named`) before hitting the network. |
| Secret leakage in logs and truncated JSON | Write raw headers to debug logs and byte-slice large tool responses, leaking credentials and producing broken JSON. | `RunCapsule` redacts secret keys and credential patterns (`Bearer`, `sk-`, `AKIA`, `xoxb-`) to `[REDACTED]` on serialization into `0600` files inside `0700` dirs while keeping `input_tokens`. `apply_page_text_budget` and `TurnBudget` cap text and turn bytes structurally without cutting URLs. |
| Runaway upstream spend or post-call accounting drift | Check soft spend counters after HTTP calls finish, allowing parallel bursts to overshoot daily caps and never releasing unused reservations. | `BudgetLedger` and `SQLiteBudgetLedger` reserve worst-case `(usd_micros, provider_calls, quantity)` atomically under `BEGIN IMMEDIATE` before network I/O, enforce kill-switches, circuit-breakers, and IANA timezone daily rollover, and reconcile unused deltas on settlement. |

## Verify in 30 seconds

Run the offline demo and full verification suite with Python 3.11+ and zero API keys:

```bash
git clone https://github.com/MarkLernReBar/mcp-grant-proxy.git
cd mcp-grant-proxy
python3 -m pip install -e ".[dev]"

# End-to-end proof: real local HTTP MCP server, stdio subprocess,
# allow-list refusal at zero upstream requests, replay rejection, and 0600 capsule
PYTHONPATH=src python3 examples/demo.py

# Full test, lint, and type-check gates
PYTHONPATH=src python3 -m pytest -q
ruff check src tests examples
mypy src --ignore-missing-imports
```

Captured output from `PYTHONPATH=src python3 examples/demo.py`:

```text
1. starting a real local MCP server that verifies grants
   upstream: http://127.0.0.1:51182/mcp
2. launching mcp-grant-proxy as a stdio subprocess
  ok    initialize identifies the proxy
  ok    initialize names the one tenant this proxy serves
3. reading the proxied catalog
  ok    catalog is the allow-list
  ok    a tool the upstream has but the proxy does not allow is hidden
  ok    startup verification really hit the network
4. running a proxied tool call
  ok    the upstream result arrives verbatim
  ok    structured content survives the proxy
  ok    the upstream saw exactly one search call
5. proving the allow-list refuses before any upstream request
  ok    a disallowed tool is refused
  ok    the refusal is typed
  ok    the refusal cost zero upstream requests
  ok    the proxy exited cleanly when stdin closed
6. proving single-use grants: the same grant presented twice
  ok    the first presentation is accepted
  ok    the replay is refused
  ok    the replay is refused as replayed_nonce
  ok    the server counted exactly one replay
7. inspecting the redacted RunCapsule
  ok    the tenant secret is NOT in the capsule
  ok    no grant header is in the capsule
  ok    the capsule file is owner-only
8. checking the audit log is metadata only
  ok    the audit log has call and denial rows
  ok    the tenant secret is NOT in the audit log
  ok    arguments are NOT in the audit log
9. proving multi-dimensional pre-flight budget ledger and settlement reconciliation
  ok    settlement refunded unused worst-case delta
  ok    daily SQLite ledger reconciled reserved -> settled atomically

DEMO PASSED: grants, proxy, allow-list, replay refusal, capsules, audit log, budget
```

Or install the two console scripts directly:

```bash
pip install "git+https://github.com/MarkLernReBar/mcp-grant-proxy.git"
mcp-grant-proxy             # one tenant, fixed at startup
mcp-multi-tenant-proxy      # every tenant in a secrets directory, namespaced by prefix
```

## Architecture

The proxy sits between the untrusted agent process and the upstream MCP server so the agent's blast radius shrinks to the allow-listed tools for that tenant until call, wall-clock, or byte caps fire.

```mermaid
flowchart LR
    A["MCP client (agent)<br/>sees: allow-listed catalog and results"]
    P["mcp-grant-proxy<br/>holds 0600 tenant secret<br/>mints single-use grants"]
    S["Upstream MCP server<br/>verifies signature, window, tool<br/>consumes nonce last"]

    A <-->|"stdio JSON-RPC"| P
    P -->|"HTTPS + Authorization + X-Mcp-Grant"| S
```

Every proxied call follows one strict verification order:

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (untrusted)
    participant P as Grant proxy (holds secret)
    participant S as Upstream MCP server

    A->>P: tools/call "search"
    Note over P: Local rails first: allow-list, call cap,<br/>wall-clock cap, and request-byte cap.<br/>Refused calls cost zero upstream bytes.
    P->>P: mint grant (tenant, tool, run_id,<br/>fresh nonce, <= 300s lifetime)
    P->>S: tools/call + Authorization + X-Mcp-Grant
    S->>S: structure, canonical base64, tenant,<br/>bearer, HMAC-SHA256, window, tool,<br/>contract digest, privileges
    S->>S: consume sha256(nonce) last, atomically
    S-->>P: result
    P->>P: write 0600 redacted capsule + metadata audit row
    P-->>A: result verbatim
    Note over P,S: A replayed grant fails as replayed_nonce.<br/>A bad-signature replay fails as bad_signature without burning the live nonce.
```

### Single-tenant and multi-tenant modes

| Property | `mcp-grant-proxy` | `mcp-multi-tenant-proxy` |
| --- | --- | --- |
| Scope | One tenant fixed at startup | Every `<tenant>.secret` file in `MCP_PROXY_SECRETS_DIR` |
| Best fit | Agent dedicated to one customer | Operator agent working across accounts |
| Client MCP entries | One entry per tenant | One entry total |
| Agent selects tenant | No, no tenant parameter exists | Yes, via `<tenant>__<tool>` on every call |
| Tool names | `search` | `acme__search`, `globex__search` |

Use `mcp-grant-proxy` whenever an agent belongs to one tenant because that process has no path to another tenant's secret or catalog. Use `mcp-multi-tenant-proxy` when an operator agent spans accounts. The `<tenant>__` prefix is mandatory on every call, never inferred from chat history, and repeated in every tool description. Startup verification probes every tenant in parallel and reports failing tenants on stderr, in `initialize` instructions, and on refusal without silently dropping them.

### Single-use HMAC-SHA256 grant format

Every upstream request carries `X-Mcp-Grant` in `<payload>.<signature>` form. `payload` is canonical UTF-8 JSON (sorted keys, compact `,` and `:` separators) encoded as URL-safe base64 without `=` padding. `signature` is the lowercase hex HMAC-SHA256 of the encoded payload string, keyed by the tenant secret.

```json
{
  "tenant": "acme",
  "run_id": "run-6f2c...",
  "tool": "search",
  "contract_digest": "sha256:0f1e...",
  "issued_at": 1767225600,
  "expires_at": 1767225720,
  "nonce": "Yk3n...",
  "privileges": []
}
```

All eight fields are required and closed. `parse_grant` re-encodes parsed claims and demands byte-for-byte equality with `payload`, rejecting alternate padding or non-canonical key order before signature verification runs. `GrantVerifier.verify` checks structure, secret lookup, bearer, signature, time window, lifetime ceiling (`MAX_GRANT_LIFETIME_SECONDS = 300`), tool binding, contract digest, and privileges before calling `NonceStore.consume` with `sha256(nonce)` last. Read [docs/security-and-protocol.md](docs/security-and-protocol.md) for the full wire specification and nonce ordering proof.

### Redacted run capsules and context byte budgets

When `MCP_PROXY_CAPSULE_DIR` is set, the proxy writes one `run-capsule-v1` JSON file per call at `<capsule_dir>/capsules/<tenant>/<tool>/<YYYY-MM-DD>/call-<id>.json`.

- **Mandatory redaction.** Serialization always passes through `redact_secrets`, which replaces secret-shaped keys (`authorization`, `api_key`, `client_secret`, `grant`) and credential values (`Bearer`, `sk-`, `AKIA`, `xoxb-`) with `[REDACTED]` while keeping non-secret counters such as `input_tokens` and `max_tokens`.
- **Private, non-blocking sinks.** `JsonFileSink` creates `0600` files inside `0700` directories, and `CallbackSink(fn)` ships capsules to custom stores. A sink failure logs and returns `False` instead of failing the tool call.
- **Per-page body cap.** `apply_page_text_budget` trims only body-text keys (`markdown`, `content`, `text`, `html`, `rawHtml`) and appends `…[content omitted for model budget, <N> chars]`. JSON remains valid and URLs, titles, and IDs stay intact.
- **Per-turn cumulative cap.** `TurnBudget` tracks UTF-8 bytes across every tool result in one model turn. Overflowing results cut on a UTF-8 boundary with `…[turn tool-result budget reached]`, and an exhausted budget returns `{"notice":"tool_result_omitted_turn_budget_exhausted"}` rather than an empty string.

### Atomic multi-dimensional budget ledger

`budget_ledger.py` enforces hard daily caps across three independent dimensions (`usd_micros`, `provider_calls`, `quantity`) before any paid upstream call leaves the host. Both `InMemoryBudgetLedger` and `SQLiteBudgetLedger` (`BEGIN IMMEDIATE` transactions) share the same contract:

- **Pre-flight worst-case reservation.** `reserve()` checks `kill_switch`, `circuit_breaker_open`, and per-tenant daily ceilings for `reserved + settled + quote` across all three dimensions before returning a `BudgetReservation`.
- **Idempotency with payload pinning.** Repeating an `idempotency_key` with matching quote and target returns the existing reservation without double-charging. Reusing a key with different parameters raises `IdempotencyConflictError`.
- **Conservative settlement and unattempted release.** `mark_attempted()` records that outbound I/O started, after which `release_unattempted()` refuses to free the reservation. `settle()` moves reserved counters to settled actual usage and refunds any unused worst-case delta (clamping over-quote actuals cleanly).
- **Timezone-aware daily rollover.** `resolve_budget_date()` computes each tenant's budget day in its configured IANA timezone (`ZoneInfo`) so midnight resets follow local billing windows instead of UTC.

### Client wiring and configuration

Create an owner-only secret file first because the proxy rejects any group- or world-readable file at startup:

```bash
mkdir -p ~/.config/mcp-proxy/tenants && chmod 700 ~/.config/mcp-proxy/tenants
printf '%s' "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  > ~/.config/mcp-proxy/tenants/acme.secret
chmod 600 ~/.config/mcp-proxy/tenants/acme.secret
```

Single-tenant MCP client entry (Claude Code, Cursor, or any stdio MCP host):

```json
{
  "mcpServers": {
    "acme-research": {
      "command": "python3",
      "args": ["-m", "mcp_grant_proxy.cli", "single"],
      "env": {
        "MCP_PROXY_TENANT": "acme",
        "MCP_PROXY_UPSTREAM_ORIGIN": "https://mcp.example.com",
        "MCP_PROXY_CONTRACT_DIGEST": "sha256:0f1e2d...",
        "MCP_PROXY_TENANT_SECRET_FILE": "/Users/you/.config/mcp-proxy/tenants/acme.secret",
        "MCP_PROXY_LOG_FILE": "/Users/you/.config/mcp-proxy/audit.jsonl",
        "MCP_PROXY_CAPSULE_DIR": "/Users/you/.config/mcp-proxy/capsules"
      }
    }
  }
}
```

Multi-tenant MCP client entry (`<tenant>.secret` files in one `0700` directory, each `0600`):

```json
{
  "mcpServers": {
    "all-tenants": {
      "command": "python3",
      "args": ["-m", "mcp_grant_proxy.cli", "multi"],
      "env": {
        "MCP_PROXY_SECRETS_DIR": "/Users/you/.config/mcp-proxy/tenants",
        "MCP_PROXY_UPSTREAM_ORIGIN": "https://mcp.example.com",
        "MCP_PROXY_CONTRACT_DIGESTS": "acme=sha256:0f1e2d...,globex=sha256:9a8b7c..."
      }
    }
  }
}
```

Configuration comes from environment variables only. No secret is accepted in `argv` because process arguments are readable by other local processes. Prefer `MCP_PROXY_TENANT_SECRET_FILE` over `MCP_PROXY_TENANT_SECRET` so credentials never sit inside client JSON files. Exit code `0` means clean shutdown, and exit code `2` means a configuration or startup failure (printing variable names, never values).

| Variable | Default | Meaning |
| --- | --- | --- |
| `MCP_PROXY_TENANT` | required (single) | Tenant served by the single-tenant proxy |
| `MCP_PROXY_SECRETS_DIR` | required (multi) | Directory of `0600` `<tenant>.secret` files |
| `MCP_PROXY_CONTRACT_DIGESTS` | required (multi) | `acme=<digest>,globex=<digest>` mapping |
| `MCP_PROXY_UPSTREAM_ORIGIN` | required | HTTPS origin (`http` allowed for localhost only) |
| `MCP_PROXY_UPSTREAM_PATH` | `/mcp` | Upstream endpoint path |
| `MCP_PROXY_TENANT_SECRET` | required (one of two) | Inline tenant secret |
| `MCP_PROXY_TENANT_SECRET_FILE` | required (one of two) | `0600` file holding the tenant secret |
| `MCP_PROXY_CONTRACT_DIGEST` | required (single) | Public contract digest for the tenant |
| `MCP_PROXY_ALLOWED_TOOLS` | `think,search,fetch,list_documents,read_document` | Comma-separated tool allow-list |
| `MCP_PROXY_MAX_CALLS` | `500` | Per-session tool-call cap |
| `MCP_PROXY_MAX_SESSION_SECONDS` | `7200` | Per-session wall-clock cap |
| `MCP_PROXY_MAX_REQUEST_BYTES` | `65536` | Serialized `tools/call` byte cap |
| `MCP_PROXY_GRANT_LIFETIME_SECONDS` | `120` | Grant lifetime in seconds (hard ceiling `300`) |
| `MCP_PROXY_UPSTREAM_TIMEOUT_SECONDS` | `180` | Per-request HTTP timeout in seconds |
| `MCP_PROXY_LOG_FILE` | unset | Metadata-only JSONL audit log path |
| `MCP_PROXY_CAPSULE_DIR` | unset | Directory for `0600` redacted run capsules |
| `MCP_PROXY_VERIFY_ATTEMPTS` | `2` | Startup verification attempts per tenant |

### Security model and refusal codes

Local rails execute before any upstream request and return structured MCP `isError` payloads with stable codes:

| Rail | `error_code` |
| --- | --- |
| Tool not on the allow-list | `proxy_tool_not_allowed` |
| Tool absent from upstream catalog | `tool_not_enabled_for_tenant` |
| Call cap reached | `proxy_call_cap_exceeded` |
| Wall-clock cap reached | `proxy_session_expired` |
| Request exceeds byte limit | `proxy_request_too_large` |
| Upstream unreachable or failing | `proxy_upstream_unavailable` |
| Unnamespaced tool in multi-tenant mode | `proxy_tenant_not_named` |
| Tenant failed startup check in multi-tenant mode | `proxy_tenant_unavailable` |

Two boundaries are explicit by design. First, the proxy limits what the agent reaches through MCP but does not sandbox the host OS, so store secret files outside directories readable by the agent. Second, the proxy never retries upstream calls because hidden proxy retries mask credential revocations and duplicate side effects. Full threat model and disclosure policy live in [docs/security-and-protocol.md](docs/security-and-protocol.md) and [SECURITY.md](SECURITY.md).

### Layout

```text
src/mcp_grant_proxy/
  py.typed      PEP 561 typed marker
  grants.py     mint, parse, and verify single-use HMAC-SHA256 grants (no I/O, injected clock)
  proxy.py      single- and multi-tenant stdio MCP proxies, rails, JSONL audit log
  capsules.py      redacted 0600 run capsules, file and callback sinks
  budgets.py       per-page text and per-turn UTF-8 byte budgets
  budget_ledger.py atomic 3D pre-flight cost/call/quantity ledger (memory + SQLite)
  cli.py           mcp-grant-proxy and mcp-multi-tenant-proxy entry points
examples/
  demo.py           end-to-end proof (local HTTP server + real stdio subprocess)
  mock_mcp_server.py local MCP server verifying bearer + grants
tests/          133 tests covering grants, replay, 0600 checks, routing, redaction, budgets, and ledger
.github/workflows/ci.yml   ruff, mypy, pytest, demo, and wheel build on Python 3.11-3.14
CHANGELOG.md    release history
SECURITY.md     threat model, nonce ordering invariant, 0600 rule, redaction scope
```

Verify wheel packaging with `python3 -m pip wheel . --no-deps`, which bundles `py.typed` and both console scripts.

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 2. Zero-secret security, streams, and verified actions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [outbound-claim-guard](https://github.com/MarkLernReBar/outbound-claim-guard) | Zero-LLM fail-closed prompt-leak and span-based numeric claim-grounding firewall for AI outbound copy |
| [crm-effect-dag](https://github.com/MarkLernReBar/crm-effect-dag) | Compile-approve-execute DAG planner for multi-object CRM mutations with leases, schema-tolerant batching, and zero-PII readbacks |
| [agent-mandate-gateway](https://github.com/MarkLernReBar/agent-mandate-gateway) | Bounded autonomous-agent pilot mandates, unforgeable capability gateway, cursor-pinned discovery, and two-phase usage accounting |
| [webhook-floor-auth](https://github.com/MarkLernReBar/webhook-floor-auth) | Zero-dependency downgrade-proof multi-scheme webhook signature verifier with monotonic security floors |
| [federated-tenant-auth-edge](https://github.com/MarkLernReBar/federated-tenant-auth-edge) | Unicode-proven federated SSO domain admission, host-tenant anti-loop pinning, and pure custom-auth MFA state machine |
| **mcp-grant-proxy** (this repo) | Zero-secret multi-tenant stdio MCP proxy with single-use HMAC grants and 3D pre-flight cost reservation |
| [tool-refusal-boundary](https://github.com/MarkLernReBar/tool-refusal-boundary) | Zero-echo structural tool validation refusals and Unicode 15.1 secret admission |
| [agui-replay-ledger](https://github.com/MarkLernReBar/agui-replay-ledger) | HMAC-signed resume cursors and hash-chained SQLite AG-UI stream ledger |
| [django-tenant-outbox](https://github.com/MarkLernReBar/django-tenant-outbox) | Multi-tenant Django outbox with pre-effect authority, two-phase idempotency, DLQ reconciliation, cadence algebra, and RLS reaping |
| [verified-agent-actions](https://github.com/MarkLernReBar/verified-agent-actions) | SHA-256 pinned approved copy and closed-loop destination readback verification |
| [slack-agent-surface](https://github.com/MarkLernReBar/slack-agent-surface) | Zero-dep TypeScript Slack Block Kit validator, double-tap firewall, and session streaming |
| [scene-cue-video](https://github.com/MarkLernReBar/scene-cue-video) | Contract-bound narrated video scene prop resolver, TTS cue alignment, and TypeScript offscreen measurement runtime |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->

## License

MIT. See [LICENSE](LICENSE).
