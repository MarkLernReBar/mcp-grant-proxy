"""End-to-end: a real local HTTP MCP server, a real stdio proxy subprocess.

Nothing here is mocked at the boundary that matters. The upstream is an HTTP
server on a loopback socket that verifies bearer credentials and single-use HMAC
grants; the proxy is ``python -m mcp_grant_proxy.cli`` launched the way an MCP
client would launch it, configured only through environment variables.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from support import (
    DIGEST,
    OTHER_DIGEST,
    OTHER_SECRET,
    ROOT,
    SECRET,
    ProxyProcess,
    post_raw,
    proxy_env,
    write_secret,
)

from mcp_grant_proxy import grants


def _single_env(upstream, secret_file: Path, **overrides: str) -> dict[str, str]:
    env = proxy_env(
        MCP_PROXY_TENANT="acme",
        MCP_PROXY_UPSTREAM_ORIGIN=upstream.origin,
        MCP_PROXY_UPSTREAM_PATH="/mcp",
        MCP_PROXY_TENANT_SECRET_FILE=str(secret_file),
        MCP_PROXY_CONTRACT_DIGEST=DIGEST,
        MCP_PROXY_ALLOWED_TOOLS="think,search,fetch",
    )
    env.update(overrides)
    return env


def test_proxied_call_end_to_end(upstream, acme_secret_file: Path, tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    capsules_dir = tmp_path / "capsules"
    env = _single_env(
        upstream,
        acme_secret_file,
        MCP_PROXY_LOG_FILE=str(audit),
        MCP_PROXY_CAPSULE_DIR=str(capsules_dir),
    )
    with ProxyProcess(env) as probe:
        init = probe.initialize()
        assert init["serverInfo"]["name"] == "mcp-grant-proxy"
        assert init["protocolVersion"] == "2025-06-18"
        assert "acme" in init["instructions"]

        names = sorted(tool["name"] for tool in probe.request("tools/list")["tools"])
        assert names == ["fetch", "search", "think"]

        result = probe.call("search", {"query": "single use grants"})
        assert result["isError"] is False
        payload = json.loads(result["content"][0]["text"])
        assert payload["query"] == "single use grants"
        assert result["structuredContent"]["hit_count"] == 3

        code, stderr = probe.finish()

    assert code == 0, stderr
    assert "serving tenant 'acme'" in stderr

    # The audit log records the call as metadata, and no argument text.
    rows = [json.loads(line) for line in audit.read_text().splitlines() if line.strip()]
    assert {row["kind"] for row in rows} >= {"startup", "catalog", "call"}
    stress = [row for row in rows if row["kind"] == "call"]
    assert stress and stress[0]["tool"] == "search"
    assert stress[0]["is_error"] is False
    assert stress[0]["tenant"] == "acme"
    assert "single use grants" not in audit.read_text()

    # One capsule for the one call, redacted and owner-only.
    written = sorted(capsules_dir.rglob("*.json"))
    assert len(written) == 1
    capsule = json.loads(written[0].read_text())
    assert capsule["arguments"]["query"] == "single use grants"
    assert SECRET not in written[0].read_text()
    assert written[0].stat().st_mode & 0o777 == 0o600


def test_allow_list_refusal_costs_zero_upstream_requests(
    upstream, acme_secret_file: Path
) -> None:
    env = _single_env(upstream, acme_secret_file)
    with ProxyProcess(env) as probe:
        probe.initialize()
        before = upstream.requests
        refusal = probe.call("admin_delete", {})
        assert refusal["isError"] is True
        assert refusal["structuredContent"]["error"]["error_code"] == "proxy_tool_not_allowed"
        assert upstream.requests == before
        assert "admin_delete" not in [call for call in upstream.calls]
        probe.finish()


def test_request_size_cap_is_typed_and_free(upstream, acme_secret_file: Path) -> None:
    env = _single_env(upstream, acme_secret_file, MCP_PROXY_MAX_REQUEST_BYTES="1024")
    with ProxyProcess(env) as probe:
        probe.initialize()
        before = upstream.requests
        refusal = probe.call("search", {"query": "q" * 4000})
        assert refusal["isError"] is True
        assert refusal["structuredContent"]["error"]["error_code"] == "proxy_request_too_large"
        assert upstream.requests == before
        probe.finish()


def test_wrong_secret_fails_loudly_at_startup_and_leaks_nothing(tmp_path: Path) -> None:
    from mock_mcp_server import MockMcpServer

    with MockMcpServer(
        secrets={"acme": SECRET}, contract_digests={"acme": DIGEST}
    ) as upstream:
        wrong = write_secret(tmp_path / "acme.secret", "the-wrong-secret-value")
        env = _single_env(upstream, wrong)
        probe = ProxyProcess(env)
        code, stderr = probe.finish()

    assert code == 2
    assert "STARTUP FAILED" in stderr
    assert "MCP_PROXY_TENANT_SECRET" in stderr  # variable names, not values
    assert "the-wrong-secret-value" not in stderr
    assert SECRET not in stderr


def test_world_readable_secret_file_is_refused_before_startup(
    upstream, tmp_path: Path
) -> None:
    loose = tmp_path / "acme.secret"
    loose.write_text(SECRET, encoding="utf-8")
    loose.chmod(0o644)
    probe = ProxyProcess(_single_env(upstream, loose))
    code, stderr = probe.finish()
    assert code == 2
    assert "CONFIG ERROR" in stderr
    assert "chmod 600" in stderr
    assert SECRET not in stderr


def test_upstream_outage_is_reported_as_a_typed_non_retryable_error(
    upstream, acme_secret_file: Path
) -> None:
    """A dead upstream must never look like a successful empty result."""
    env = _single_env(upstream, acme_secret_file)
    with ProxyProcess(env) as probe:
        probe.initialize()
        upstream.stop()  # the server is gone; the proxy is still running
        refusal = probe.call("search", {"query": "after the outage"})
        assert refusal["isError"] is True
        assert (
            refusal["structuredContent"]["error"]["error_code"]
            == "proxy_upstream_unavailable"
        )
        # The session survives: the next call is answered, not dropped.
        again = probe.call("think", {"note": "still here"})
        assert again["isError"] is True
        assert probe.finish()[0] == 0


def test_replay_is_refused_by_the_upstream(upstream) -> None:
    encoded, _grant = grants.mint_grant(
        tenant="acme",
        tool="think",
        contract_digest=DIGEST,
        secret=SECRET,
        lifetime_seconds=60,
    )
    first_status, _first = post_raw(
        upstream.endpoint, bearer=SECRET, grant=encoded, tool="think"
    )
    second_status, second = post_raw(
        upstream.endpoint, bearer=SECRET, grant=encoded, tool="think"
    )
    assert first_status == 200
    assert second_status == 401
    assert second["error"]["message"] == grants.REASON_REPLAYED
    assert upstream.replays == 1


def test_a_grant_is_bound_to_its_tool(upstream) -> None:
    encoded, _grant = grants.mint_grant(
        tenant="acme",
        tool="think",
        contract_digest=DIGEST,
        secret=SECRET,
        lifetime_seconds=60,
    )
    status, body = post_raw(upstream.endpoint, bearer=SECRET, grant=encoded, tool="search")
    assert status == 401
    assert body["error"]["message"] == grants.REASON_WRONG_TOOL


def test_multi_tenant_subprocess_routes_by_namespace(
    upstream, tenants_dir: Path, tmp_path: Path
) -> None:
    audit = tmp_path / "multi-audit.jsonl"
    env = proxy_env(
        MCP_PROXY_SECRETS_DIR=str(tenants_dir),
        MCP_PROXY_UPSTREAM_ORIGIN=upstream.origin,
        MCP_PROXY_UPSTREAM_PATH="/mcp",
        MCP_PROXY_CONTRACT_DIGESTS=f"acme={DIGEST},globex={OTHER_DIGEST}",
        MCP_PROXY_ALLOWED_TOOLS="think,search",
        MCP_PROXY_LOG_FILE=str(audit),
    )
    with ProxyProcess(env, mode="multi") as probe:
        init = probe.initialize()
        assert init["serverInfo"]["name"] == "mcp-multi-tenant-proxy"
        assert "acme__<tool>" in init["instructions"]

        names = sorted(tool["name"] for tool in probe.request("tools/list")["tools"])
        assert names == ["acme__search", "acme__think", "globex__search", "globex__think"]

        acme_result = probe.call("acme__search", {"query": "acme work"})
        assert acme_result["isError"] is False
        assert json.loads(acme_result["content"][0]["text"])["query"] == "acme work"

        globex_result = probe.call("globex__think", {"note": "globex work"})
        assert "globex work" in globex_result["content"][0]["text"]

        bare = probe.call("search", {"query": "unattributed"})
        assert bare["isError"] is True
        assert bare["structuredContent"]["reason_code"] == "proxy_tenant_not_named"

        unknown = probe.call("initech__search", {"query": "x"})
        assert unknown["isError"] is True
        assert unknown["structuredContent"]["reason_code"] == "proxy_tenant_not_named"

        code, stderr = probe.finish()

    assert code == 0, stderr
    assert OTHER_SECRET not in audit.read_text()
    assert SECRET not in audit.read_text()
    tenants = {json.loads(line)["tenant"] for line in audit.read_text().splitlines() if line}
    assert tenants == {"acme", "globex"}


def test_help_and_version_do_not_require_configuration() -> None:
    for flag in ("--help", "--version"):
        completed = subprocess.run(
            [sys.executable, "-m", "mcp_grant_proxy.cli", flag],
            capture_output=True,
            text=True,
            env=proxy_env(),
            cwd=str(ROOT),
            timeout=30,
        )
        assert completed.returncode == 0, completed.stderr
        assert completed.stdout.strip()


def test_an_argument_is_refused_because_config_never_comes_from_argv() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "mcp_grant_proxy.cli", "--tenant", "acme"],
        capture_output=True,
        text=True,
        env=proxy_env(),
        cwd=str(ROOT),
        timeout=30,
    )
    assert completed.returncode == 2
    assert "environment, not from arguments" in completed.stderr


@pytest.mark.parametrize("method", ["tools/call"])
def test_malformed_tool_call_is_a_protocol_error(
    upstream, acme_secret_file: Path, method: str
) -> None:
    env = _single_env(upstream, acme_secret_file)
    with ProxyProcess(env) as probe:
        probe.initialize()
        probe.send({"jsonrpc": "2.0", "id": 99, "method": method, "params": {"name": ""}})
        response = probe.receive()
        assert response["error"]["code"] == -32602
        probe.finish()


def test_unknown_method_is_refused_rather_than_forwarded(upstream, acme_secret_file: Path) -> None:
    env = _single_env(upstream, acme_secret_file)
    with ProxyProcess(env) as probe:
        probe.initialize()
        before = upstream.requests
        probe.send({"jsonrpc": "2.0", "id": 42, "method": "resources/list", "params": {}})
        response = probe.receive()
        assert response["error"]["code"] == -32601
        assert upstream.requests == before
        probe.finish()
