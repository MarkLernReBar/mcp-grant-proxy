"""Namespaced multi-tenant routing: the prefix is the contract."""

from __future__ import annotations

from pathlib import Path

import pytest
from support import DIGEST, OTHER_DIGEST, OTHER_SECRET, SECRET

from mcp_grant_proxy import proxy


def _config(upstream, tenant: str, *, secret: str = SECRET, digest: str = DIGEST):
    return proxy.ProxyConfig(
        tenant=tenant,
        origin=upstream.origin,
        path="/mcp",
        secret=secret,
        contract_digest=digest,
        allowed_tools=frozenset({"think", "search", "fetch"}),
    )


def _multi(upstream, **overrides) -> proxy.MultiTenantProxy:
    configs = {
        "acme": _config(upstream, "acme"),
        "globex": _config(upstream, "globex", secret=OTHER_SECRET, digest=OTHER_DIGEST),
    }
    configs.update(overrides)
    multi = proxy.MultiTenantProxy(configs)
    multi.startup_verify()
    return multi


def test_startup_verifies_every_tenant_and_namespaces_its_tools(upstream) -> None:
    multi = _multi(upstream)
    try:
        names = sorted(tool["name"] for tool in multi.list_tools())
        assert names == sorted(
            [
                "acme__think",
                "acme__search",
                "acme__fetch",
                "globex__think",
                "globex__search",
                "globex__fetch",
            ]
        )
        assert multi.unavailable == {}
        assert multi.available == ["acme", "globex"]
    finally:
        multi.close()


def test_namespaced_description_names_the_tenant(upstream) -> None:
    """An agent picking between near-identical tools reads the description."""
    multi = _multi(upstream)
    try:
        tool = next(t for t in multi.list_tools() if t["name"] == "acme__search")
        assert tool["description"].startswith("[tenant: acme]")
        assert tool["title"].startswith("acme · ")
    finally:
        multi.close()


def test_routing_reaches_the_named_tenant(upstream) -> None:
    multi = _multi(upstream)
    try:
        result = multi.call_tool("globex__search", {"query": "routing"})
        assert result.get("isError") is False
        assert upstream.calls[-1] == "search"
        # The upstream saw a globex grant, not an acme one.
        assert upstream.grant_tools[-1] == "search"
    finally:
        multi.close()


def test_a_bare_tool_name_is_refused_with_the_shape(upstream) -> None:
    multi = _multi(upstream)
    try:
        before = upstream.requests
        refusal = multi.call_tool("search", {"query": "x"})
        assert refusal["isError"] is True
        assert refusal["structuredContent"]["reason_code"] == "proxy_tenant_not_named"
        assert "__" in refusal["content"][0]["text"]
        assert "acme" in refusal["content"][0]["text"]
        assert upstream.requests == before, "a refusal must cost zero upstream requests"
    finally:
        multi.close()


def test_an_unknown_tenant_prefix_is_refused(upstream) -> None:
    multi = _multi(upstream)
    try:
        refusal = multi.call_tool("initech__search", {"query": "x"})
        assert refusal["isError"] is True
        assert refusal["structuredContent"]["reason_code"] == "proxy_tenant_not_named"
    finally:
        multi.close()


def test_the_allow_list_still_applies_inside_a_namespace(upstream) -> None:
    multi = _multi(upstream)
    try:
        refusal = multi.call_tool("acme__admin_delete", {})
        assert refusal["isError"] is True
        assert refusal["structuredContent"]["error"]["error_code"] == "proxy_tool_not_allowed"
    finally:
        multi.close()


def test_a_bad_tenant_is_reported_unavailable_not_silently_missing(upstream) -> None:
    """One broken tenant must not kill a connection that can serve the rest."""
    configs = {
        "acme": _config(upstream, "acme"),
        "globex": _config(upstream, "globex", secret="wrong-secret", digest=OTHER_DIGEST),
    }
    multi = proxy.MultiTenantProxy(configs, verify_attempts=1)
    try:
        catalogs = multi.startup_verify()
        assert sorted(catalogs) == ["acme"]
        assert "globex" in multi.unavailable
        assert "globex" not in multi.available

        refusal = multi.call_tool("globex__search", {"query": "x"})
        assert refusal["isError"] is True
        assert refusal["structuredContent"]["reason_code"] == "proxy_tenant_unavailable"

        # The healthy tenant is still served.
        assert multi.call_tool("acme__search", {"query": "x"}).get("isError") is False
    finally:
        multi.close()


def test_unavailable_tenant_is_named_in_the_instructions(upstream) -> None:
    configs = {
        "acme": _config(upstream, "acme"),
        "globex": _config(upstream, "globex", secret="wrong-secret", digest=OTHER_DIGEST),
    }
    multi = proxy.MultiTenantProxy(configs, verify_attempts=1)
    try:
        multi.startup_verify()
        instructions = multi.instructions()
        assert "globex" in instructions
        assert "NOT available" in instructions
        assert "acme" in instructions
    finally:
        multi.close()


def test_no_tenant_verifying_is_fatal(upstream) -> None:
    configs = {
        "acme": _config(upstream, "acme", secret="wrong-secret"),
        "globex": _config(upstream, "globex", secret="also-wrong", digest=OTHER_DIGEST),
    }
    multi = proxy.MultiTenantProxy(configs, verify_attempts=1)
    try:
        with pytest.raises(proxy.UpstreamError) as caught:
            multi.startup_verify()
        message = str(caught.value)
        assert "no tenant verified" in message
        assert "wrong-secret" not in message
        assert "also-wrong" not in message
    finally:
        multi.close()


def test_instructions_teach_the_naming_rule_before_a_mistake(upstream) -> None:
    multi = _multi(upstream)
    try:
        instructions = multi.instructions()
        assert "acme__<tool>" in instructions
        assert "each call names exactly one" in instructions
        assert "ask before calling" in instructions
    finally:
        multi.close()


def test_a_tenant_config_with_the_separator_in_its_name_is_unaddressable(tmp_path: Path) -> None:
    """``a__b__tool`` cannot be parsed unambiguously, so the separator is banned."""
    (tmp_path / "acme__x.secret").write_text(SECRET, encoding="utf-8")
    (tmp_path / "acme__x.secret").chmod(0o600)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(
            {
                "MCP_PROXY_SECRETS_DIR": str(tmp_path),
                "MCP_PROXY_UPSTREAM_ORIGIN": "https://mcp.example.test",
                "MCP_PROXY_CONTRACT_DIGESTS": f"acme__x={DIGEST}",
            }
        )
    assert "namespace separator" in str(caught.value)
