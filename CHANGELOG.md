# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.1.0] — 2026-12-03

First public release: a stdio MCP proxy that brokers single-use, tool-bound,
short-lived HMAC grants so the agent process never holds a tenant secret.

### Added

- **Grants** (`mcp_grant_proxy.grants`) — mint, parse, and verify eight-field
  HMAC-SHA256 grants in a canonical `payload.signature` wire format. Signing the
  encoded payload makes "parse then re-encode" equality a real integrity check.
  No I/O, injected clock, exhaustive tests.
- **Single use** — each grant carries a nonce; only its SHA-256 hash is stored,
  and it is consumed only after signature, time window, tool binding, contract
  digest, and privileges all pass. A corrupted replay returns `bad_signature`
  without burning the legitimate holder's nonce.
- **Two proxy shapes** — `mcp-grant-proxy` (one tenant fixed at startup, no
  tenant parameter anywhere on the surface) and `mcp-multi-tenant-proxy`
  (`acme__search`-style prefixes, one MCP entry for every tenant with a secret
  file).
- **Rails** — tool allow-list, upstream catalog intersection, call caps,
  wall-clock caps, and request-size caps, all enforced before the upstream
  request is made. Typed `error_code` refusals for each.
- **Context budgets** (`mcp_grant_proxy.budgets`) — per-page and per-turn byte
  budgets that truncate structurally rather than cutting JSON or URLs.
- **Run capsules** (`mcp_grant_proxy.capsules`) — redacted per-call records with
  a file sink (`0600` in `0700`) and a pluggable callback sink. Redaction runs
  in the single serialization entry point, so no unredacted write path exists.
- **Metadata-only audit log** — a fixed field set (never headers, grants,
  argument values, or result bodies) written as JSONL.
- **`0600` secret-file enforcement** — startup refuses secrets readable by
  group or world instead of warning; a misconfigured proxy must not look like a
  working one.
- `examples/demo.py` — end-to-end proof with a real HTTP server, a real stdio
  subprocess, a proxied call, a refused replay, and a redacted capsule.
- `docs/security-and-protocol.md` — trust model, canonicalization proof,
  verification order, nonce protection, redaction rules, and threat summary.

### Packaging

- `py.typed` (PEP 561) shipped as package data, so downstream mypy runs
  actually check the package instead of skipping it as untyped.
- `dev` extra: `pytest`, `mypy`, `ruff`.
- CI on Python 3.11–3.14: `ruff check`, `mypy`, `pytest`, the demo, and a wheel
  build.

[v0.1.0]: https://github.com/MarkLernReBar/mcp-grant-proxy/releases/tag/v0.1.0
