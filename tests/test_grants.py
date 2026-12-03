"""Grant minting, parsing, and verification — the security core."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest
from support import DIGEST, SECRET

from mcp_grant_proxy import grants


def _mint(**overrides: object) -> tuple[str, grants.Grant]:
    kwargs: dict[str, object] = {
        "tenant": "acme",
        "tool": "search",
        "contract_digest": DIGEST,
        "secret": SECRET,
        "lifetime_seconds": 60,
        "issued_at": 1_000,
    }
    kwargs.update(overrides)
    return grants.mint_grant(**kwargs)  # type: ignore[arg-type]


def _verifier(*, clock=lambda: 1_030, secrets=None, **kwargs) -> grants.GrantVerifier:
    return grants.GrantVerifier(
        secrets=secrets if secrets is not None else {"acme": SECRET},
        nonce_store=grants.MemoryNonceStore(clock=clock),
        clock=clock,
        **kwargs,
    )


# -- format ----------------------------------------------------------------


def test_mint_then_parse_round_trips_every_field() -> None:
    encoded, grant = _mint()
    parsed, payload_b64, signature = grants.parse_grant(encoded)

    assert parsed == grant
    assert payload_b64 and len(signature) == 64
    # The encoded payload is the URL-safe, unpadded base64 of canonical JSON.
    assert "=" not in payload_b64
    decoded = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
    assert decoded["tenant"] == "acme"
    assert decoded["tool"] == "search"
    assert decoded["contract_digest"] == DIGEST
    assert decoded["expires_at"] - decoded["issued_at"] == 60


def test_signature_is_hmac_sha256_over_the_encoded_payload() -> None:
    encoded, _grant = _mint()
    payload_b64, signature = encoded.split(".")
    expected = hmac.new(
        SECRET.encode(), payload_b64.encode("ascii"), hashlib.sha256
    ).hexdigest()
    assert signature == expected


def test_each_mint_gets_a_fresh_nonce_and_run_id() -> None:
    first, first_grant = _mint()
    second, second_grant = _mint()
    assert first_grant.nonce != second_grant.nonce
    assert first_grant.run_id != second_grant.run_id
    assert first != second


def test_canonical_payload_is_key_sorted_and_compact() -> None:
    _encoded, grant = _mint()
    payload = grants.canonical_payload(grant).decode()
    assert " " not in payload
    assert payload.startswith('{"contract_digest":')
    assert json.loads(payload)["nonce"] == grant.nonce


def test_grant_repr_hides_the_nonce() -> None:
    _encoded, grant = _mint()
    assert grant.nonce not in repr(grant)
    assert "***" in repr(grant)


# -- verification happy paths ---------------------------------------------


def test_verify_accepts_a_fresh_grant() -> None:
    encoded, grant = _mint()
    verified = _verifier().verify(
        encoded_grant=encoded, bearer=SECRET, requested_tool="search"
    )
    assert verified.tenant == "acme"
    assert verified.tool == "search"
    assert verified.run_id == grant.run_id
    assert verified.nonce_hash == hashlib.sha256(grant.nonce.encode()).hexdigest()


def test_verify_binds_the_run_id_when_asked() -> None:
    encoded, grant = _mint()
    verified = _verifier().verify(
        encoded_grant=encoded, bearer=SECRET, requested_run_id=grant.run_id
    )
    assert verified.run_id == grant.run_id


def test_verify_accepts_an_owner_only_secret_resolver_callable() -> None:
    encoded, _grant = _mint()
    verifier = grants.GrantVerifier(
        secrets=lambda tenant: SECRET if tenant == "acme" else None,
        nonce_store=grants.MemoryNonceStore(),
        clock=lambda: 1_030,
    )
    assert verifier.verify(encoded_grant=encoded, bearer=SECRET).tenant == "acme"


# -- single use ------------------------------------------------------------


def test_same_grant_twice_is_a_replay() -> None:
    encoded, _grant = _mint()
    verifier = _verifier()
    verifier.verify(encoded_grant=encoded, bearer=SECRET)
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_REPLAYED


def test_a_failed_signature_does_not_burn_the_nonce() -> None:
    """A bad-signature attempt must not be able to deny the real holder."""
    encoded, _grant = _mint()
    store = grants.MemoryNonceStore()
    verifier = grants.GrantVerifier(
        secrets={"acme": SECRET}, nonce_store=store, clock=lambda: 1_030
    )
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=encoded, bearer="wrong-bearer")
    assert caught.value.reason == grants.REASON_BAD_BEARER
    assert len(store) == 0
    # The legitimate presentation still works afterwards.
    assert verifier.verify(encoded_grant=encoded, bearer=SECRET).tenant == "acme"


def test_two_grants_with_the_same_nonce_collide() -> None:
    """Nonce reuse across grants is refused, which is why minting generates one."""
    first, _ = _mint(nonce="shared-nonce")
    second, _ = _mint(nonce="shared-nonce")
    verifier = _verifier()
    verifier.verify(encoded_grant=first, bearer=SECRET)
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=second, bearer=SECRET)
    assert caught.value.reason == grants.REASON_REPLAYED


def test_nonce_store_forgets_expired_entries() -> None:
    now = [1_000.0]
    store = grants.MemoryNonceStore(clock=lambda: now[0])
    assert store.consume("hash", expires_at=1_010) is True
    assert store.consume("hash", expires_at=1_010) is False
    now[0] = 1_011.0
    assert store.consume("hash", expires_at=1_020) is True


# -- refusals --------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda: {"bearer": "not-the-secret"}, grants.REASON_BAD_BEARER),
        (lambda: {"bearer": ""}, grants.REASON_BAD_BEARER),
        (lambda: {"requested_tool": "fetch"}, grants.REASON_WRONG_TOOL),
        (lambda: {"requested_run_id": "run-other"}, grants.REASON_WRONG_RUN),
    ],
)
def test_verify_refusals_are_typed(mutate, reason) -> None:
    encoded, _grant = _mint()
    with pytest.raises(grants.GrantError) as caught:
        _verifier().verify(encoded_grant=encoded, **{"bearer": SECRET, **mutate()})
    assert caught.value.reason == reason


def test_wrong_secret_is_bad_signature_not_accepted() -> None:
    encoded, _grant = _mint()
    verifier = _verifier(secrets={"acme": "a-different-secret"})
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=encoded, bearer="a-different-secret")
    assert caught.value.reason == grants.REASON_BAD_SIGNATURE


def test_unknown_tenant_is_refused_before_the_signature() -> None:
    encoded, _grant = _mint(tenant="globex")
    with pytest.raises(grants.GrantError) as caught:
        _verifier().verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_UNKNOWN_TENANT


def test_expired_grant_is_refused() -> None:
    encoded, _grant = _mint(lifetime_seconds=30)
    with pytest.raises(grants.GrantError) as caught:
        _verifier(clock=lambda: 1_031).verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_EXPIRED


def test_future_dated_grant_is_refused() -> None:
    encoded, _grant = _mint(issued_at=2_000)
    with pytest.raises(grants.GrantError) as caught:
        _verifier(clock=lambda: 1_030).verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_ISSUED_IN_FUTURE


def test_lifetime_over_the_ceiling_is_refused_even_when_signed() -> None:
    # Hand-built, because mint_grant refuses to create one: the check must hold
    # against a *correctly signed* grant, not merely against our own minter.
    grant = grants.Grant(
        tenant="acme",
        run_id="run-long",
        tool="search",
        contract_digest=DIGEST,
        issued_at=1_000,
        expires_at=1_000 + grants.MAX_GRANT_LIFETIME_SECONDS + 1,
        nonce="nonce-long",
    )
    encoded = grants.encode_grant(grant, secret=SECRET)
    with pytest.raises(grants.GrantError) as caught:
        _verifier(clock=lambda: 1_001).verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_LIFETIME_EXCEEDED


def test_mint_refuses_a_lifetime_over_the_ceiling() -> None:
    with pytest.raises(ValueError):
        _mint(lifetime_seconds=grants.MAX_GRANT_LIFETIME_SECONDS + 1)


def test_contract_digest_mismatch_is_refused() -> None:
    encoded, _grant = _mint(contract_digest="sha256:stale")
    verifier = _verifier(contract_digests={"acme": DIGEST})
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_CONTRACT_MISMATCH


def test_tool_allow_list_is_enforced() -> None:
    encoded, _grant = _mint(tool="admin_delete")
    verifier = _verifier(authorized_tools={"search", "fetch"})
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_TOOL_NOT_AUTHORIZED


def test_privileged_tool_requires_the_privilege() -> None:
    encoded, _grant = _mint(tool="danger")
    verifier = _verifier(privileged_tools={"danger": "danger:write"})
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=encoded, bearer=SECRET)
    assert caught.value.reason == grants.REASON_MISSING_PRIVILEGE

    granted, _ = _mint(tool="danger", privileges=("danger:write",))
    verified = _verifier(privileged_tools={"danger": "danger:write"}).verify(
        encoded_grant=granted, bearer=SECRET
    )
    assert verified.privileges == ("danger:write",)


def test_tampered_payload_fails_as_bad_signature() -> None:
    encoded, grant = _mint()
    tampered = grants.Grant(
        tenant="globex",  # a different tenant, same signature
        run_id=grant.run_id,
        tool=grant.tool,
        contract_digest=grant.contract_digest,
        issued_at=grant.issued_at,
        expires_at=grant.expires_at,
        nonce=grant.nonce,
        privileges=grant.privileges,
    )
    payload_b64 = (
        base64.urlsafe_b64encode(grants.canonical_payload(tampered))
        .rstrip(b"=")
        .decode("ascii")
    )
    signature = encoded.split(".")[1]
    forged = f"{payload_b64}.{signature}"
    verifier = _verifier(secrets={"acme": SECRET, "globex": SECRET})
    with pytest.raises(grants.GrantError) as caught:
        verifier.verify(encoded_grant=forged, bearer=SECRET)
    # globex resolves to the same secret here, so the signature cannot match:
    # the point is that the fields are covered by the HMAC.
    assert caught.value.reason == grants.REASON_BAD_SIGNATURE


@pytest.mark.parametrize(
    "encoded",
    [
        None,
        "",
        "not-a-grant",
        "abc.def",
        "abc." + "0" * 64,
        "!!!." + "0" * 64,
        # Valid base64, valid hex signature length, but not our field set.
        base64.urlsafe_b64encode(b'{"tenant":"acme"}').rstrip(b"=").decode() + "." + "0" * 64,
    ],
)
def test_malformed_grants_are_refused(encoded) -> None:
    with pytest.raises(grants.GrantError) as caught:
        grants.parse_grant(encoded)
    assert caught.value.reason in {grants.REASON_MISSING_GRANT, grants.REASON_MALFORMED_GRANT}


def test_non_canonical_payload_encoding_is_refused() -> None:
    """Re-encoding must reproduce the sender's base64 exactly."""
    encoded, grant = _mint()
    payload_b64, signature = encoded.split(".")
    # Unicode-escaped JSON is valid JSON with the same fields but different bytes.
    non_canonical = json.dumps(grant.to_payload(), sort_keys=False).encode()
    alternate = base64.urlsafe_b64encode(non_canonical).rstrip(b"=").decode()
    with pytest.raises(grants.GrantError) as caught:
        grants.parse_grant(f"{alternate}.{signature}")
    assert caught.value.reason == grants.REASON_MALFORMED_GRANT


def test_grant_fingerprint_is_stable_and_hides_the_grant() -> None:
    encoded, _grant = _mint()
    first = grants.grant_fingerprint(encoded)
    assert first == grants.grant_fingerprint(encoded)
    assert len(first) == 32
    assert encoded[:20] not in first
