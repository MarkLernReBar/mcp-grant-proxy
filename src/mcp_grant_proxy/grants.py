"""Single-use HMAC-SHA256 grants: minting, parsing, and verification.

The grant is the whole security story of this repository, so it is a small,
dependency-free module with no I/O and no clock of its own (a clock is
injected). Everything here is pure enough to test exhaustively.

Wire format
-----------

    <payload>.<signature>

``payload`` is canonical JSON — sorted keys, ``,``/``:`` separators, UTF-8 —
encoded with URL-safe base64 and all ``=`` padding stripped. ``signature`` is
the lowercase hex HMAC-SHA256 of the *encoded payload string*, keyed by the
tenant secret.

Signing the encoded form (not the raw JSON) is what makes "parse then
re-encode" equality a meaningful check: a verifier can reject a grant whose
base64 was not produced by the same encoder, including alternate-padding or
non-canonical-key-order variants. See :func:`parse_grant`.

The eight payload fields are fixed. A payload with any extra or missing field
is malformed — never "accepted with defaults" — because a field the verifier
does not understand is a claim it cannot check.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

__all__ = [
    "GRANT_FIELDS",
    "MAX_GRANT_LIFETIME_SECONDS",
    "GrantError",
    "Grant",
    "VerifiedGrant",
    "MemoryNonceStore",
    "NonceStore",
    "GrantVerifier",
    "canonical_payload",
    "encode_grant",
    "parse_grant",
    "mint_grant",
    "grant_fingerprint",
]

MAX_GRANT_LIFETIME_SECONDS = 300
"""Hard ceiling on ``expires_at - issued_at``. A longer-lived grant is refused
even when correctly signed: a leaked long-lived grant is indistinguishable
from a working one, so lifetime is a rail, not a preference."""

GRANT_FIELDS = frozenset(
    {
        "tenant",
        "run_id",
        "tool",
        "contract_digest",
        "issued_at",
        "expires_at",
        "nonce",
        "privileges",
    }
)

# Machine-readable failure reasons. Callers branch on these; the human message
# is for an operator's log line and is never shown to a model verbatim.
REASON_MISSING_GRANT = "missing_grant"
REASON_MALFORMED_GRANT = "malformed_grant"
REASON_UNKNOWN_TENANT = "unknown_tenant"
REASON_BAD_BEARER = "bad_bearer"
REASON_BAD_SIGNATURE = "bad_signature"
REASON_WRONG_RUN = "wrong_run"
REASON_ISSUED_IN_FUTURE = "issued_in_future"
REASON_EXPIRED = "expired"
REASON_LIFETIME_EXCEEDED = "lifetime_exceeded"
REASON_WRONG_TOOL = "wrong_tool"
REASON_TOOL_NOT_AUTHORIZED = "tool_not_authorized"
REASON_MISSING_PRIVILEGE = "missing_privilege"
REASON_CONTRACT_MISMATCH = "contract_mismatch"
REASON_REPLAYED = "replayed_nonce"


class GrantError(Exception):
    """A grant failed verification.

    ``reason`` is stable and machine-readable; ``str(exc)`` is a short,
    value-free description safe to log. Neither ever contains the secret, the
    nonce, or the encoded grant.
    """

    def __init__(self, reason: str, message: str | None = None) -> None:
        self.reason = reason
        self.message = message or reason.replace("_", " ")
        super().__init__(f"{reason}: {self.message}")


@dataclass(frozen=True)
class Grant:
    """The claims one grant makes. Immutable: a grant is a statement, not state."""

    tenant: str
    run_id: str
    tool: str
    contract_digest: str
    issued_at: int
    expires_at: int
    nonce: str
    privileges: tuple[str, ...] = ()

    @property
    def lifetime_seconds(self) -> int:
        return self.expires_at - self.issued_at

    def is_expired(self, now: float) -> bool:
        return self.expires_at <= now

    def to_payload(self) -> dict[str, Any]:
        # Field order here is irrelevant: canonical_payload sorts keys.
        return {
            "tenant": self.tenant,
            "run_id": self.run_id,
            "tool": self.tool,
            "contract_digest": self.contract_digest,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "privileges": list(self.privileges),
        }

    def __repr__(self) -> str:
        # The nonce is single-use state; it must not reach a log line through
        # an accidental repr() in a traceback.
        return (
            f"Grant(tenant={self.tenant!r}, tool={self.tool!r}, "
            f"issued_at={self.issued_at}, expires_at={self.expires_at}, nonce='***')"
        )


@dataclass(frozen=True)
class VerifiedGrant:
    """What a caller may rely on after :meth:`GrantVerifier.verify` returns."""

    tenant: str
    run_id: str
    tool: str
    contract_digest: str
    nonce_hash: str
    privileges: tuple[str, ...] = field(default=())


def canonical_payload(grant: Grant) -> bytes:
    """The exact bytes that get signed: compact, key-sorted UTF-8 JSON."""
    return json.dumps(
        grant.to_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _sign(payload_b64: str, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
    ).hexdigest()


def encode_grant(grant: Grant, *, secret: str) -> str:
    """Mint the wire form of ``grant``. The secret is only ever a signing key."""
    if not secret:
        raise ValueError("secret must be a non-empty string")
    payload_b64 = _b64encode(canonical_payload(grant))
    return f"{payload_b64}.{_sign(payload_b64, secret)}"


def parse_grant(encoded: str | None) -> tuple[Grant, str, str]:
    """Split and structurally validate a grant. Does **not** check the signature.

    Returns ``(grant, payload_b64, signature)`` so the caller can verify the
    signature against the exact bytes the sender signed, rather than against a
    re-serialization that might differ.
    """
    if not encoded:
        raise GrantError(REASON_MISSING_GRANT, "no grant was supplied")
    if not isinstance(encoded, str):
        raise GrantError(REASON_MALFORMED_GRANT, "grant is not a string")
    try:
        payload_b64, signature = encoded.split(".")
        if not payload_b64 or len(signature) != 64:
            raise ValueError
        int(signature, 16)  # must be hex
        padding = "=" * (-len(payload_b64) % 4)
        raw = base64.b64decode(payload_b64 + padding, altchars=b"-_", validate=True)
        payload = json.loads(raw)
        if not isinstance(payload, dict) or set(payload) != GRANT_FIELDS:
            raise ValueError
        for name in ("tenant", "run_id", "tool", "contract_digest", "nonce"):
            if not isinstance(payload[name], str) or not payload[name]:
                raise ValueError
        # bool is an int subclass: an explicit type check keeps `true` from
        # passing as a timestamp.
        if type(payload["issued_at"]) is not int or type(payload["expires_at"]) is not int:
            raise ValueError
        privileges = payload["privileges"]
        if not isinstance(privileges, list) or any(
            not isinstance(item, str) or not item for item in privileges
        ):
            raise ValueError
        grant = Grant(
            tenant=payload["tenant"],
            run_id=payload["run_id"],
            tool=payload["tool"],
            contract_digest=payload["contract_digest"],
            issued_at=payload["issued_at"],
            expires_at=payload["expires_at"],
            nonce=payload["nonce"],
            privileges=tuple(privileges),
        )
        # Re-encoding must reproduce the sender's base64 byte-for-byte. This
        # rejects alternate padding and any non-canonical key order before the
        # HMAC comparison, so "the bytes I signed" and "the bytes I verified"
        # are provably the same string.
        if _b64encode(canonical_payload(grant)) != payload_b64:
            raise ValueError
    except GrantError:
        raise
    except (
        ValueError,
        TypeError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        binascii.Error,
        KeyError,
    ):
        raise GrantError(REASON_MALFORMED_GRANT, "grant payload is not well formed") from None
    return grant, payload_b64, signature


def mint_grant(
    *,
    tenant: str,
    tool: str,
    contract_digest: str,
    secret: str,
    lifetime_seconds: int = 120,
    issued_at: int | None = None,
    nonce: str | None = None,
    run_id: str | None = None,
    privileges: tuple[str, ...] = (),
) -> tuple[str, Grant]:
    """Mint a fresh grant and return ``(encoded, grant)``.

    A new nonce and run id are generated on every call. Reusing either across
    two grants is the one mistake that makes replay protection worthless, so
    there is no parameter-free way to do it here.
    """
    if lifetime_seconds < 1 or lifetime_seconds > MAX_GRANT_LIFETIME_SECONDS:
        raise ValueError(
            f"lifetime_seconds must be between 1 and {MAX_GRANT_LIFETIME_SECONDS}"
        )
    now = int(time.time() if issued_at is None else issued_at)
    grant = Grant(
        tenant=tenant,
        run_id=run_id or f"run-{uuid.uuid4()}",
        tool=tool,
        contract_digest=contract_digest,
        issued_at=now,
        expires_at=now + lifetime_seconds,
        nonce=nonce or secrets.token_urlsafe(32),
        privileges=tuple(privileges),
    )
    return encode_grant(grant, secret=secret), grant


def grant_fingerprint(encoded: str) -> str:
    """A stable, non-reversible id for one grant, safe to log.

    Auditors need to correlate "the same grant was presented twice" without the
    log holding anything that could be replayed. The payload half is signed
    data the server already saw, but it contains a nonce, so it is hashed.
    """
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:32]


def _mapping_secret_lookup(mapping: Mapping[str, str]) -> Callable[[str], str | None]:
    """Adapt a ``Mapping`` to the ``tenant -> secret`` callable shape.

    A named helper rather than ``mapping.get``, because ``Mapping.get`` is an
    overloaded function and assigning it to a plain ``Callable`` attribute is
    not type-checkable (mypy reads back the overload set, not one signature).
    """

    def lookup(tenant: str) -> str | None:
        return mapping.get(tenant)

    return lookup


class NonceStore(Protocol):
    """Single-use registry. ``consume`` must be atomic under concurrency."""

    def consume(self, nonce_hash: str, *, expires_at: int) -> bool:
        """Record the nonce, returning ``False`` when it was already used."""
        ...


class MemoryNonceStore:
    """In-process nonce registry with lazy expiry.

    Correct for one proxy process, which is the supported deployment: the proxy
    is the credential holder and the only signer, so it is also the only
    verifier. A multi-host deployment needs a shared store (Redis, DynamoDB,
    Postgres) behind the same :class:`NonceStore` protocol — the in-memory store
    cannot see another host's consumptions.

    Expired entries are dropped rather than kept forever: a nonce past its
    grant's expiry can never be accepted again anyway, and holding them turns a
    long-lived process into an unbounded memory leak.
    """

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._expires_by_hash: dict[str, int] = {}

    def consume(self, nonce_hash: str, *, expires_at: int) -> bool:
        now = self._clock()
        with self._lock:
            self._sweep(now)
            previous = self._expires_by_hash.get(nonce_hash)
            if previous is not None and previous > now:
                return False
            self._expires_by_hash[nonce_hash] = expires_at
            return True

    def _sweep(self, now: float) -> None:
        # Called with the lock held. Amortized O(n) per N consumptions; the
        # registry only holds grants that are still live (minutes).
        if len(self._expires_by_hash) < 64:
            return
        for key in [k for k, exp in self._expires_by_hash.items() if exp <= now]:
            del self._expires_by_hash[key]

    def __len__(self) -> int:
        with self._lock:
            return len(self._expires_by_hash)


class GrantVerifier:
    """Verify a grant against a secret, a clock, a nonce store, and a policy.

    The check order matters and is deliberate:

    1. structure, then tenant resolution, then bearer, then signature — cheap
       rejections first, and a bad signature never reaches the nonce store;
    2. time window and lifetime ceiling;
    3. tool binding and authorization;
    4. contract digest;
    5. **nonce consumption last**, and only after everything else passed.

    Step 5 last is what stops an unauthenticated caller from burning a
    legitimate grant's nonce: an attacker who replays a captured grant with a
    corrupted signature gets ``bad_signature`` and the real holder's grant still
    works.
    """

    def __init__(
        self,
        *,
        secrets: Mapping[str, str] | Callable[[str], str | None],
        nonce_store: NonceStore,
        clock: Callable[[], float] = time.time,
        max_lifetime_seconds: int = MAX_GRANT_LIFETIME_SECONDS,
        privileged_tools: Mapping[str, str] | None = None,
        authorized_tools: frozenset[str] | set[str] | None = None,
        contract_digests: Mapping[str, str] | None = None,
    ) -> None:
        self._secret_for: Callable[[str], str | None] = (
            _mapping_secret_lookup(secrets) if isinstance(secrets, Mapping) else secrets
        )
        self._nonce_store = nonce_store
        self._clock = clock
        self._max_lifetime = max_lifetime_seconds
        self._privileged_tools = dict(privileged_tools or {})
        self._authorized_tools = frozenset(authorized_tools) if authorized_tools else None
        self._contract_digests = dict(contract_digests or {})

    def verify(
        self,
        *,
        encoded_grant: str | None,
        bearer: str | None,
        requested_tool: str | None = None,
        requested_run_id: str | None = None,
    ) -> VerifiedGrant:
        grant, payload_b64, supplied_signature = parse_grant(encoded_grant)

        secret = self._secret_for(grant.tenant)
        if not secret:
            raise GrantError(REASON_UNKNOWN_TENANT, "no secret for this tenant")

        if not bearer:
            raise GrantError(REASON_BAD_BEARER, "no bearer credential was supplied")
        if not hmac.compare_digest(bearer, secret):
            raise GrantError(REASON_BAD_BEARER, "bearer does not match the tenant secret")

        if not hmac.compare_digest(supplied_signature, _sign(payload_b64, secret)):
            raise GrantError(REASON_BAD_SIGNATURE, "signature does not match the payload")

        if requested_run_id is not None and not hmac.compare_digest(
            grant.run_id, requested_run_id
        ):
            raise GrantError(REASON_WRONG_RUN, "grant belongs to a different run")

        now = self._clock()
        if grant.issued_at > now:
            raise GrantError(REASON_ISSUED_IN_FUTURE, "grant was issued in the future")
        if grant.is_expired(now):
            raise GrantError(REASON_EXPIRED, "grant has expired")
        lifetime = grant.lifetime_seconds
        if lifetime <= 0 or lifetime > self._max_lifetime:
            raise GrantError(
                REASON_LIFETIME_EXCEEDED,
                f"grant lifetime must be between 1 and {self._max_lifetime} seconds",
            )

        if requested_tool is not None and not hmac.compare_digest(grant.tool, requested_tool):
            raise GrantError(REASON_WRONG_TOOL, "grant is bound to a different tool")

        if self._authorized_tools is not None and grant.tool not in self._authorized_tools:
            raise GrantError(REASON_TOOL_NOT_AUTHORIZED, "tool is not on the allow-list")
        required_privilege = self._privileged_tools.get(grant.tool)
        if required_privilege is not None and required_privilege not in grant.privileges:
            raise GrantError(REASON_MISSING_PRIVILEGE, "grant carries no privilege for this tool")

        expected_digest = self._contract_digests.get(grant.tenant)
        if expected_digest is not None and not hmac.compare_digest(
            grant.contract_digest, expected_digest
        ):
            raise GrantError(REASON_CONTRACT_MISMATCH, "contract digest does not match")

        nonce_hash = hashlib.sha256(grant.nonce.encode("utf-8")).hexdigest()
        if not self._nonce_store.consume(nonce_hash, expires_at=grant.expires_at):
            raise GrantError(REASON_REPLAYED, "grant nonce was already used")

        return VerifiedGrant(
            tenant=grant.tenant,
            run_id=grant.run_id,
            tool=grant.tool,
            contract_digest=grant.contract_digest,
            nonce_hash=nonce_hash,
            privileges=grant.privileges,
        )
