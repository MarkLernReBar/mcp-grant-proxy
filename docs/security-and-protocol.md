# Security and protocol reference

This document is the normative description of the grant format, the replay
protection, the secret-directory contract, and the redaction rules. The code is
the authority where the two disagree; the tests are the authority on the code.

---

## 1. Trust model

Three parties:

| Party | Holds | Trusted for |
|---|---|---|
| MCP client (the agent) | nothing | assembling tool calls |
| Proxy | one secret per served tenant | *being* the tenant to the upstream |
| Upstream MCP server | all tenant secrets | enforcing the grant |

The proxy is the credential holder. The client is not trusted with a secret, a
grant, or a choice of tenant. The upstream trusts only a correctly signed,
unexpired, unseen grant.

Consequences worth stating plainly:

* The proxy is a **single point of authority**, and that is the point. An
  attacker who compromises the proxy has the tenant's authority; an attacker who
  compromises the client has one session's worth of proxied calls.
* The proxy **cannot verify anything the upstream does not also enforce**. In
  the supported deployment the same process mints and the same process's
  counterpart verifies, which is why the format parity tests exist.
* The nonce store is **in-process** (`MemoryNonceStore`). It is correct for one
  proxy process and insufficient for several hosts sharing one tenant secret.
  A multi-host deployment must implement `NonceStore` on shared storage.

---

## 2. Grant format

```
encoded = base64url_unpadded(canonical_json(payload)) + "." + hex(hmac_sha256(secret, base64_part))
```

### 2.1 Payload

Exactly these eight fields, no others:

| Field | Type | Meaning |
|---|---|---|
| `tenant` | non-empty string | the tenant the grant speaks for |
| `run_id` | non-empty string | correlates one grant with one operation |
| `tool` | non-empty string | the **one** tool this grant may invoke |
| `contract_digest` | non-empty string | the model/behaviour contract in force; a public digest |
| `issued_at` | integer | Unix seconds |
| `expires_at` | integer | Unix seconds |
| `nonce` | non-empty string | single-use value, ≥256 bits of entropy |
| `privileges` | array of non-empty strings | extra capabilities, e.g. `danger:write` |

`issued_at` and `expires_at` must be genuine integers — booleans are rejected,
because `True` is an `int` in Python and `"expires_at": true` must not be read as
`1`.

### 2.2 Canonicalization

```
json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

then UTF-8 encoded. Sorted keys and compact separators remove every degree of
freedom an encoder could otherwise have, which is what makes the next check
possible.

### 2.3 Why the signature covers the *encoded* form

A verifier that signs `json.dumps(payload)` re-serializes attacker-supplied
structure. Two problems follow: different JSON encoders disagree about key order
and escaping, and a verifier that re-serializes can be made to sign something
subtly different from what the sender signed.

Encoding first, then signing the encoded string, plus a re-encode equality check
at parse time:

```
if base64url_unpadded(canonical_json(parsed)) != payload_b64:
    reject as malformed
```

means the verifier has proof that the byte string it is about to HMAC is the one
the sender produced. Alternate padding, key reordering, and Unicode-escaped
variants all fail here, before any cryptographic comparison.

### 2.4 Signature comparison

`hmac.compare_digest`, never `==`. Constant-time comparison is cheap and `==`
leaks a prefix-match timing signal.

---

## 3. Verification order, and why it is this order

```
1. presence and structure        → missing_grant / malformed_grant
2. tenant resolves to a secret   → unknown_tenant
3. bearer matches that secret    → bad_bearer
4. signature matches payload     → bad_signature
5. run_id, if the caller binds it→ wrong_run
6. not issued in the future      → issued_in_future
7. not expired                   → expired
8. lifetime within the ceiling   → lifetime_exceeded
9. tool binding, if requested    → wrong_tool
10. tool allow-list              → tool_not_authorized
11. required privilege           → missing_privilege
12. contract digest              → contract_mismatch
13. NONCE CONSUMPTION            → replayed_nonce
```

Two rules carry most of the weight.

**Cheap and unauthenticated checks come first.** Structural validation and tenant
lookup cost nothing and cannot be used to exhaust a shared resource.

**Nonce consumption is last, after every other check passes.** This is the rule
that is easy to get wrong and expensive when wrong. If the nonce were consumed
before signature verification, anyone holding a *captured* grant could present it
with a mangled signature and permanently burn it — turning replay protection into
a denial-of-service primitive against the legitimate holder. Consuming last means
a failed attempt leaves the grant usable:

```python
# tests/test_grants.py::test_a_failed_signature_does_not_burn_the_nonce
with pytest.raises(GrantError):
    verifier.verify(encoded_grant=encoded, bearer="wrong-bearer")
assert len(store) == 0          # nothing consumed
verifier.verify(encoded_grant=encoded, bearer=SECRET)   # still works
```

### 3.1 Time window

* `issued_at > now` → refused. Clock skew is not accepted as an excuse; a grant
  from the future means the signer's clock is wrong or the grant is forged with a
  stolen key.
* `expires_at <= now` → refused.
* `expires_at - issued_at` must be in `1 … 300`. The upper bound is a rail, not a
  preference: a correctly signed ten-year grant is a session token wearing a
  grant's clothes.

### 3.2 Tool binding

A grant names exactly one tool. The proxy mints one per request, using the called
tool's name — or a designated no-side-effect tool (default `think`) for catalog
reads. A grant for `search` presented against a `tools/call` for `delete_all` is
`wrong_tool`, refused before the upstream sees a request.

### 3.3 Contract digest

`contract_digest` binds a grant to a specific model/behaviour contract. When the
verifier is configured with an expected digest per tenant, a mismatch is refused.
This catches a proxy still running against a contract the deployment retired —
a silent-failure mode otherwise, since the calls would keep working.

### 3.4 Privileges

Tools listed as privileged require a named privilege in the grant's `privileges`
array. A grant for such a tool without the privilege is `missing_privilege`, not
"authorized but restricted": the grant either carries the capability or it does
not.

---

## 4. Replay and nonce protection

```python
nonce_hash = sha256(nonce).hexdigest()
if not store.consume(nonce_hash, expires_at=grant.expires_at):
    raise GrantError("replayed_nonce")
```

* The **hash** is stored, never the nonce, so a snapshot of the store cannot be
  used to reconstruct grants.
* `consume` must be atomic. `MemoryNonceStore` uses a lock and prunes entries past
  their grant's expiry: an expired nonce can never be accepted again, so keeping
  it only grows the process.
* Grants are single-use *by nonce*, not by `run_id`. Two grants minted with the
  same nonce collide — which is why `mint_grant` generates a nonce and a run id on
  every call and offers no convenient way to reuse either.

A shared-store implementation must preserve both properties: atomic compare-and-set
on the key, and a TTL at or after the grant's expiry. A store that admits a
duplicate under a race is not a nonce store.

---

## 5. The `0600` secret-directory contract

Single-tenant: `MCP_PROXY_TENANT_SECRET_FILE` and `MCP_PROXY_TENANT_SECRET` are
mutually exclusive, and exactly one is required.

Multi-tenant: `MCP_PROXY_SECRETS_DIR` contains one `<tenant>.secret` file per
served tenant. **The filenames enumerate the tenants this process may act as** —
the served set is something you can `ls`, not something you have to read out of a
config file.

Every secret file must satisfy:

```
stat.S_ISREG(mode)                      # a regular file
stat.S_IMODE(mode) & 0o077 == 0         # no group bits, no world bits
content.strip() != ""                   # not empty
```

`0o600` and `0o400` pass. `0o640`, `0o604`, `0o660`, `0o644`, `0o666` fail
startup with a message naming the file and telling the operator to `chmod 600`.
Directories, FIFOs, and missing files fail with their own message.

Why this is a hard failure rather than a warning: a tenant secret readable by a
group or by every user on the host is readable by every process on the host,
including the agent this proxy exists to keep it away from. Accepting it with a
warning would mean the documented guarantee — "the agent never holds the
secret" — is false in exactly the deployment most likely to be attacked.

Minting and verifying both require the secret. The proxy writes no copy of it:
not to the audit log, not to a capsule, not to a temp file.

---

## 6. Lockstep verification

There is one implementation of the format, and both sides of every conversation
in this repository use it. The property that "the minter and the verifier cannot
drift" is established four ways:

1. **Byte-for-byte re-encode equality.** `parse_grant` re-encodes the parsed
   payload and requires the result to equal the sender's base64 exactly. A minter
   that changed its encoding is rejected by the verifier immediately.
2. **Independent HMAC in the test.** `test_signature_is_hmac_sha256_over_the_encoded_payload`
   recomputes the signature from scratch with `hmac`/`hashlib` rather than calling
   the library's own helper.
3. **Round-trip equality.** `parse_grant(encode_grant(grant)) == grant` for every
   field, so a field added to `Grant` but not to the wire format fails.
4. **A real server, not a stub.** `examples/mock_mcp_server.py` verifies the
   proxy's minted grants over a real socket with `GrantVerifier`, and the
   integration tests drive a real stdio subprocess against it. Format drift shows
   up as a 401 in the integration test, not as a unit test that mocks the
   verifier.

The practical consequence: upgrading one side without the other is caught by
`pytest`, not by a production 401.

---

## 7. Redaction rules

Two surfaces are redacted, for different reasons.

### 7.1 Run capsules

Capsules hold request arguments, which are the most likely place for a
credential to appear by accident (a header map, a connection string, a pasted
key). Redaction runs in `to_document()`, the only serialization entry point, so
there is no unredacted write path.

**Secret keys** — matched case-insensitively after stripping `-`, `_`, and spaces:

```
authorization  proxyauthorization  x-api-key      x-amz-security-token
api_key        access_token        session_token  refresh_token
bearer_token   aws_access_key_id   aws_secret_access_key
aws_session_token   aws_bearer_token_bedrock   secret   password
client_secret  grant               bearer
```

plus the suffixes `_api_key`, `_apikey`, `_secret`, `_password`, `_token`,
`_secret_access_key`, `_session_token`.

Token *counts* are not secrets: `input_tokens`, `output_tokens`,
`max_tokens`, `total_tokens` all survive, because only the singular `_token`
suffix names a credential. Redacting usage counters would make capsules useless
for cost analysis, which is one of the reasons they exist.

An absent credential stays absent: `""`, `null`, `0`, and `false` are preserved
rather than replaced with `[REDACTED]`, because writing `[REDACTED]` there
implies a credential was present.

**Secret values** — pattern-matched inside any string:

| Pattern | Replaced with |
|---|---|
| `Bearer <token>` | `Bearer [REDACTED]` |
| `sk-…` / `sk-ant-…` | `[REDACTED]` |
| `AKIA…` / `ASIA…` | `[REDACTED]` |
| `xoxb-`/`xoxp-`/`xoxa-`/`xoxr-`/`xoxs-` | `[REDACTED]` |
| `ghp_…` | `[REDACTED]` |
| `authorization: <value>`, `api_key=<value>`, … | `…= [REDACTED]` |

Emails are **not** redacted by default (they are frequently the payload of a
research call); `redact_emails=True` is opt-in.

Per-string truncation at 200,000 characters, and a whole-document cap (8 MiB)
that drops the bulkiest, least human-useful section first and records
`size_cap_applied: true`. A capsule that is too large to write is worse than a
capsule that says what it dropped.

### 7.2 Audit log

The audit log is metadata only, by construction — a fixed field set, not a
filtered dict:

```
ts  kind  session  tenant  tool  is_error  reason_code
result_bytes  request_bytes  duration_ms  detail  visible_tools  capsule
```

It never contains headers, grants, argument values, or result bodies. `detail`
carries a rail outcome or a failure class, never a payload. That is what makes
it safe to keep permanently, and what makes it usable as an objective record:
pass/fail scoring reads the log, not the agent's self-report.

Redaction is applied to `reason_code` only as a single extracted field, never by
logging the surrounding payload.

---

## 8. What the proxy will not do

| Refused | Why |
|---|---|
| Retry an upstream call | Hides credential rotation or revocation behind silent duplication. The caller may retry once, explicitly. |
| Forward an arbitrary JSON-RPC method | A proxy that forwards anything has a rail list that is a lie. Only `initialize`, `tools/list`, `tools/call`, and `ping` are served. |
| Accept a secret in `argv` | Process arguments are world-readable on many systems. Environment only. |
| Serve a degraded session | A startup failure exits `2` with variable names only. A misconfigured proxy must not look like a working one with fewer tools. |
| Infer the tenant | On the multi-tenant proxy, the prefix is typed by the caller. A wrong inference is a call billed to the wrong account that still returns plausible results. |
| Load a group/world-readable secret | See §5. |
| Swallow a sink failure | The capsule sink's failure is reported (`False`, plus a log line); it is never silently treated as success. |

---

## 9. Threat summary

| Threat | Control |
|---|---|
| Agent process compromised | It holds no secret and no grant; it can only make proxied calls, capped. |
| Grant captured in transit/log | Single-use nonce, ≤300 s lifetime, bound to one tool and one tenant. |
| Replay of a captured request | `replayed_nonce`, refused after every other check passes. |
| Wrong tenant receives a call | Explicit prefix + grant signed with that tenant's secret + audit row naming the tenant. |
| Secret leaked through a capsule | Redacted on serialization; tests assert the secret is absent from the written file. |
| Secret leaked through a log | Fixed metadata-only audit fields; refusal messages name variables, not values. |
| Secret on disk readable by others | `0600` enforced at startup, hard failure otherwise. |
| Model context blown by one huge page | Structural per-page truncation preserving URLs and JSON validity. |
| Model reads "empty" as "no results" | Exhaustion is a typed notice, never an empty string. |
| Contract drift between proxy and verifier | Byte-for-byte re-encode check + a real server in the integration test. |