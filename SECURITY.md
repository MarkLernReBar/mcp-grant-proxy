# Security policy

## Reporting a vulnerability

Report privately through GitHub's **Security → Report a vulnerability** form on
this repository, or by email to the maintainer listed in `pyproject.toml`. Do not
open a public issue for a suspected vulnerability.

Include the affected version or commit, the deployment shape (single-tenant or
multi-tenant), and the smallest reproduction you can give. Expect an
acknowledgement within a few business days; this is a small, unstaffed project,
so a fix may take longer than a funded product's SLA.

## Supported versions

Only the latest release on `main` is supported. `0.1.x` is the first public line
and receives security fixes; older commits do not.

---

## Trust model

The agent (the MCP client process) is **untrusted**. It loads third-party tools
and runs whatever a model decides to call, so anything it can read, a
prompt-injected tool call can exfiltrate.

The proxy is **trusted**: it holds the tenant secret, mints grants, and enforces
rails. The upstream MCP server is trusted to verify grants with the same format
(`docs/security-and-protocol.md` §6).

What the client can see: the tool catalog intersected with the allow-list, the
tool results, and typed proxy refusals. What it can never see: the tenant
secret, any grant (each is minted per call and discarded), another tenant's data
(single-tenant shape), or the result of a call outside the allow-list — rails run
before the upstream request, so a refused call costs zero bytes.

### In scope

- Grant forgery, replay, cross-tool reuse, cross-tenant reuse.
- Rails that can be bypassed (allow-list, catalog intersection, call cap,
  wall-clock cap, request-size cap).
- Secret disclosure through capsules, the audit log, stderr, refusal messages,
  or process arguments.
- `0600` enforcement that can be talked into accepting a weaker mode.

### Out of scope

- **Host sandboxing.** The proxy constrains what the agent can reach *through
  the proxy*. A client running as your OS user can still read any file you can
  read. Keep the secret file outside any directory the agent can read.
- Compromise of the upstream MCP server, or of the machine running the proxy.
- Denial of service by a caller who can already make unlimited calls (the caps
  bound cost, not availability).
- Anything an agent's own tool result legitimately contained: a secret the
  upstream server *returned* is redaction's job (below), not the proxy's rail.

---

## Nonce ordering invariant

**A nonce is consumed last, and only after every other check passes.**

Verification order, fixed in `GrantVerifier.verify` and documented in
`docs/security-and-protocol.md` §3:

1. structure → tenant resolution → bearer → signature (cheap rejections first;
   a bad signature never reaches the nonce store);
2. time window and lifetime ceiling (`MAX_GRANT_LIFETIME_SECONDS = 300`);
3. tool binding and authorization;
4. contract digest;
5. privileges;
6. **nonce consumption**, atomically, via `NonceStore.consume`.

Why this order is a security property, not a style choice: if a grant's nonce
were burned before its signature was checked, any unauthenticated caller could
kill a legitimate grant by replaying a captured payload with a corrupted
signature — a denial of service against the real holder that costs the attacker
nothing. With the nonce consumed last, that request fails `bad_signature` and the
holder's grant still works. The regression test is
`tests/test_grants.py::test_a_failed_signature_does_not_burn_the_nonce`.

Two further invariants belong to the same store:

- Only `sha256(nonce)` is stored, never the nonce, so a snapshot of the store
  cannot be turned back into a usable grant.
- `consume` must be an atomic compare-and-set under concurrency. A store that
  admits a duplicate under a race is not a nonce store. `MemoryNonceStore` uses a
  lock; a shared implementation must use a single atomic operation with a TTL at
  or after the grant's expiry.

Grants are single-use **by nonce**, not by `run_id`: two grants minted with the
same nonce collide. `mint_grant` always generates fresh nonce and run id and
offers no convenient path to reuse either.

---

## `0600` secret-file enforcement

Every tenant secret file must satisfy all three checks at startup
(`docs/security-and-protocol.md` §5):

```
stat.S_ISREG(mode)                 # regular file, not a directory or FIFO
stat.S_IMODE(mode) & 0o077 == 0    # no group bits, no world bits
content.strip() != ""              # not empty
```

`0o600` and `0o400` pass. `0o640`, `0o604`, `0o660`, `0o644`, `0o666` fail
startup with a message that names the file and tells the operator to
`chmod 600`. Directories, FIFOs, and missing files fail with their own message.

**This is a hard failure, never a warning.** A secret readable by a group or by
every user on the host is readable by every process on the host, including the
agent this proxy exists to keep it away from. Accepting that with a warning
would make the documented guarantee — "the agent never holds the secret" — false
in exactly the deployment most likely to be attacked.

Also enforced:

- The secret is never accepted in `argv` (process arguments are world-readable
  on many systems); environment or file only.
- `MCP_PROXY_TENANT_SECRET` and `MCP_PROXY_TENANT_SECRET_FILE` are mutually
  exclusive, and exactly one is required.
- The secret is read once into process memory and is never written to the audit
  log, a capsule, a temp file, or a refusal message.
- A startup failure exits `2` naming variables only. A misconfigured proxy must
  not look like a working one with fewer tools.

---

## Redaction scope

Two surfaces are redacted, for different reasons. Both rules live in
`docs/security-and-protocol.md` §7 and in code, and the code is the contract.

### Run capsules (`capsules.py`)

Capsules hold request arguments — the most likely accidental home of a
credential. Redaction runs inside `to_document()`, the **only** serialization
entry point, so there is no unredacted write path.

- **Secret keys**, matched case-insensitively after stripping `-`, `_`, and
  spaces: `authorization`, `proxyauthorization`, `x-api-key`,
  `x-amz-security-token`, `api_key`, `access_token`, `session_token`,
  `refresh_token`, `bearer_token`, `aws_access_key_id`, `aws_secret_access_key`,
  `aws_session_token`, `aws_bearer_token_bedrock`, `secret`, `password`,
  `client_secret`, `grant`, `bearer`; plus the suffixes `_api_key`, `_apikey`,
  `_secret`, `_password`, `_token`, `_secret_access_key`, `_session_token`.
- **Token counts are not secrets.** `input_tokens`, `output_tokens`,
  `max_tokens`, `total_tokens` survive; only the singular `_token` suffix names
  a credential. Redacting usage counters would break the cost analysis capsules
  exist for.
- **Absent stays absent.** `""`, `null`, `0`, and `false` are preserved instead
  of becoming `[REDACTED]`, because `[REDACTED]` there implies a credential was
  present.
- **Secret values**, wherever they appear inside a string: `Bearer <token> →
  Bearer [REDACTED]`; `sk-…` / `sk-ant-…`, `AKIA…` / `ASIA…`,
  `xoxb-/xoxp-/xoxa-/xoxr-/xoxs-`, `ghp_…` → `[REDACTED]`;
  `authorization: <value>`, `api_key=<value>`, `client_secret`, and similar →
  the value replaced with `[REDACTED]`.
- **Emails are not redacted by default** — they are frequently the payload of a
  research call. `redact_emails=True` opts in.
- Per-string truncation at 200,000 characters, and a whole-document cap (8 MiB)
  that drops the bulkiest, least useful section first and records
  `size_cap_applied: true`.
- Capsule files are written `0600` inside `0700` directories for the same reason
  secret files are.

### Audit log (`proxy.py`)

Metadata only, by construction — a fixed field set, not a filtered dict:

```
ts  kind  session  tenant  tool  is_error  reason_code
result_bytes  request_bytes  duration_ms  detail  visible_tools  capsule
```

It never contains headers, grants, argument values, or result bodies. `detail`
carries a rail outcome or a failure class, never a payload. `reason_code` is
redacted as a single extracted field, never by logging the surrounding payload.

### Out of scope for redaction

Redaction is pattern-based. It catches credential-shaped data, not a secret an
upstream server invented in a shape nothing here recognizes, and not a secret
split across two strings or encoded (base64, hex) before it reached the capsule.
Treat capsules as least-privilege records, not as a guarantee that arbitrary
upstream payloads are safe to publish.
`