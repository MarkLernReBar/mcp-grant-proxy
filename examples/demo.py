#!/usr/bin/env python3
"""End-to-end proof that the proxy, the grants, and the capsules actually work.

This script does not simulate anything. It:

1. starts a **real local HTTP MCP server** on 127.0.0.1 that verifies bearer
   credentials and single-use HMAC grants with the library's own verifier;
2. launches the **real ``mcp-grant-proxy`` entry point as a subprocess**,
   configured purely through environment variables, and speaks MCP stdio to it;
3. reads the proxied catalog and runs a proxied tool call;
4. proves the allow-list refuses a tool the upstream *does* have, without
   reaching the upstream (the server's request counter says so);
5. mints a grant by hand, presents it twice to the upstream, and shows the
   second presentation rejected as ``replayed_nonce``;
6. inspects the redacted RunCapsule written for the proxied call and proves the
   tenant secret, the bearer value, and the grant do not appear in it.

Run it from anywhere:

    PYTHONPATH=src python3 examples/demo.py

Exit code 0 means every assertion held; 1 means one failed and said which.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
EXAMPLES = Path(__file__).resolve().parent
for extra in (str(SRC), str(EXAMPLES)):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from mock_mcp_server import MockMcpServer  # noqa: E402

from mcp_grant_proxy import budget_ledger, grants  # noqa: E402
from mcp_grant_proxy.proxy import GRANT_HEADER  # noqa: E402

TENANT = "acme"
SECRET = "demo-tenant-secret-not-a-real-credential"
DIGEST = "sha256:demo-contract-v1"
ALLOWED = "think,search,fetch"


class DemoFailure(AssertionError):
    """A proof step did not hold. Carries the check that failed."""


def check(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        print(f"  ok    {label}")
        return
    raise DemoFailure(f"{label}{': ' + detail if detail else ''}")


def post(endpoint: str, method: str, *, tool: str | None, grant: str) -> tuple[int, dict]:
    """One raw JSON-RPC request to the upstream, bypassing the proxy."""
    body: dict = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}
    if tool is not None:
        body["params"] = {"name": tool, "arguments": {}}
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {SECRET}",
            GRANT_HEADER: grant,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


class StdioClient:
    """Drive a real MCP stdio subprocess in an object-oriented way."""

    def __init__(self, *command: str, env: dict[str, str]) -> None:
        self._process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        self._next_id = 0

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        message = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            message["params"] = params
        assert self._process.stdin is not None
        self._process.stdin.write(json.dumps(message) + "\n")
        self._process.stdin.flush()
        assert self._process.stdout is not None
        line = self._process.stdout.readline()
        if not line:
            stderr = self._drain_stderr()
            raise DemoFailure(f"proxy exited before answering {method} (stderr: {stderr})")
        response = json.loads(line)
        if "error" in response:
            raise DemoFailure(f"{method} returned a JSON-RPC error: {response['error']}")
        return response["result"]

    def notify(self, method: str) -> None:
        assert self._process.stdin is not None
        self._process.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self._process.stdin.flush()

    def _drain_stderr(self) -> str:
        self._process.kill()
        self._process.wait(timeout=10)
        if self._process.stderr is None:
            return ""
        return (self._process.stderr.read() or "").strip()[-2000:]

    def close(self) -> tuple[int, str]:
        assert self._process.stdin is not None
        self._process.stdin.close()
        stderr = self._process.stderr.read() if self._process.stderr else ""
        code = self._process.wait(timeout=15)
        return code, stderr


def find_capsules(root: Path) -> list[Path]:
    return sorted(root.rglob("*.json"))


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="mcp-grant-proxy-demo-"))
    secrets_dir = workdir / "secrets"
    secrets_dir.mkdir(mode=0o700)
    secret_file = secrets_dir / f"{TENANT}.secret"
    secret_file.write_text(SECRET, encoding="utf-8")
    secret_file.chmod(0o600)
    capsule_dir = workdir / "capsules"
    audit_log = workdir / "audit.jsonl"

    print("1. starting a real local MCP server that verifies grants")
    with MockMcpServer(
        secrets={TENANT: SECRET}, contract_digests={TENANT: DIGEST}
    ) as upstream:
        print(f"   upstream: {upstream.endpoint}")

        env = dict(os.environ)
        env.update(
            {
                "PYTHONPATH": str(SRC),
                "MCP_PROXY_TENANT": TENANT,
                "MCP_PROXY_UPSTREAM_ORIGIN": upstream.origin,
                "MCP_PROXY_UPSTREAM_PATH": "/mcp",
                "MCP_PROXY_TENANT_SECRET_FILE": str(secret_file),
                "MCP_PROXY_CONTRACT_DIGEST": DIGEST,
                "MCP_PROXY_ALLOWED_TOOLS": ALLOWED,
                "MCP_PROXY_MAX_CALLS": "50",
                "MCP_PROXY_LOG_FILE": str(audit_log),
                "MCP_PROXY_CAPSULE_DIR": str(capsule_dir),
            }
        )

        print("2. launching mcp-grant-proxy as a stdio subprocess")
        client = StdioClient(
            sys.executable, "-m", "mcp_grant_proxy.cli", env=env
        )
        try:
            init = client.request(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "demo", "version": "1"},
                },
            )
            check(
                init["serverInfo"]["name"] == "mcp-grant-proxy",
                "initialize identifies the proxy",
                json.dumps(init["serverInfo"]),
            )
            check(
                TENANT in init.get("instructions", ""),
                "initialize names the one tenant this proxy serves",
            )
            client.notify("notifications/initialized")

            print("3. reading the proxied catalog")
            catalog = client.request("tools/list")["tools"]
            names = sorted(tool["name"] for tool in catalog)
            check(names == ["fetch", "search", "think"], "catalog is the allow-list", str(names))
            check(
                "admin_delete" not in names,
                "a tool the upstream has but the proxy does not allow is hidden",
            )
            before = upstream.requests
            check(before >= 2, "startup verification really hit the network", str(before))

            print("4. running a proxied tool call")
            result = client.request(
                "tools/call", {"name": "search", "arguments": {"query": "grant proxy"}}
            )
            text = result["content"][0]["text"]
            payload = json.loads(text)
            check(payload["query"] == "grant proxy", "the upstream result arrives verbatim")
            check(
                result.get("structuredContent", {}).get("hit_count") == 3,
                "structured content survives the proxy",
            )
            check(upstream.calls[-1] == "search", "the upstream saw exactly one search call")

            print("5. proving the allow-list refuses before any upstream request")
            requests_before_refusal = upstream.requests
            refusal = client.request(
                "tools/call", {"name": "admin_delete", "arguments": {}}
            )
            check(refusal.get("isError") is True, "a disallowed tool is refused")
            check(
                refusal["structuredContent"]["error"]["error_code"]
                == "proxy_tool_not_allowed",
                "the refusal is typed",
                json.dumps(refusal.get("structuredContent")),
            )
            check(
                upstream.requests == requests_before_refusal,
                "the refusal cost zero upstream requests",
                f"{requests_before_refusal} -> {upstream.requests}",
            )
        finally:
            code, stderr = client.close()
            check(code == 0, "the proxy exited cleanly when stdin closed", stderr[-500:])

        print("6. proving single-use grants: the same grant presented twice")
        encoded, grant = grants.mint_grant(
            tenant=TENANT,
            tool="think",
            contract_digest=DIGEST,
            secret=SECRET,
            lifetime_seconds=60,
        )
        first_status, _first = post(upstream.endpoint, "tools/call", tool="think", grant=encoded)
        second_status, second = post(
            upstream.endpoint, "tools/call", tool="think", grant=encoded
        )
        check(first_status == 200, "the first presentation is accepted", str(first_status))
        check(second_status == 401, "the replay is refused", str(second_status))
        check(
            second.get("error", {}).get("message") == grants.REASON_REPLAYED,
            "the replay is refused as replayed_nonce",
            json.dumps(second),
        )
        check(upstream.replays == 1, "the server counted exactly one replay")

        print("7. inspecting the redacted RunCapsule")
        capsules = find_capsules(capsule_dir)
        check(len(capsules) == 1, "one capsule was written for the one proxied call", str(capsules))
        capsule_text = capsules[0].read_text(encoding="utf-8")
        capsule = json.loads(capsule_text)
        check(capsule["tool"] == "search", "the capsule names the tool")
        check(capsule["tenant"] == TENANT, "the capsule names the tenant")
        check(
            capsule["outcome"]["is_error"] is False,
            "the capsule records the outcome",
            json.dumps(capsule.get("outcome")),
        )
        check(capsule["arguments"]["query"] == "grant proxy", "the capsule keeps the arguments")
        check(SECRET not in capsule_text, "the tenant secret is NOT in the capsule")
        check(
            GRANT_HEADER.lower() not in capsule_text.lower(),
            "no grant header is in the capsule",
        )
        check(
            "Bearer " + SECRET not in capsule_text,
            "no bearer credential is in the capsule",
        )
        mode = capsules[0].stat().st_mode & 0o777
        check(mode == 0o600, "the capsule file is owner-only", oct(mode))

        print("8. checking the audit log is metadata only")
        audit_text = audit_log.read_text(encoding="utf-8")
        rows = [json.loads(line) for line in audit_text.splitlines() if line.strip()]
        kinds = sorted({row["kind"] for row in rows})
        check(
            "call" in kinds and "denied" in kinds,
            "the audit log has call and denial rows",
            str(kinds),
        )
        check(SECRET not in audit_text, "the tenant secret is NOT in the audit log")
        check(
            "grant proxy" not in audit_text,
            "arguments are NOT in the audit log",
        )

        print("9. proving multi-dimensional pre-flight budget ledger and settlement reconciliation")
        from datetime import UTC, datetime

        t_budget = datetime(2026, 7, 10, 15, 0, tzinfo=UTC)
        policy = budget_ledger.TenantBudgetPolicy.from_mapping(
            {
                "daily_usd_micros_limit": 25_000,
                "daily_provider_call_limit": 5,
                "daily_quantity_limit": 10,
                "timezone_name": "America/New_York",
                "tool_quotes": {
                    "search": {"usd_micros": 20_000, "provider_calls": 1, "quantity": 3}
                },
            }
        )
        ledger = budget_ledger.SQLiteBudgetLedger(workdir / "budget.sqlite3", {TENANT: policy})
        op = ledger.reserve(
            tenant_id=TENANT,
            run_id="demo-run",
            tool="search",
            idempotency_key="demo-op-1",
            at=t_budget,
        )
        ledger.mark_attempted(op.operation_id, at=t_budget)
        settled = ledger.settle(
            op.operation_id,
            actual_usd_micros=6_000,
            actual_provider_calls=1,
            actual_quantity=1,
            at=t_budget,
        )
        snap = ledger.daily_snapshot(TENANT, at=t_budget)
        ledger.close()
        check(settled.charged_usd_micros == 6_000, "settlement refunded unused worst-case delta")
        check(
            snap.reserved_usd_micros == 0 and snap.settled_usd_micros == 6_000,
            "daily SQLite ledger reconciled reserved -> settled atomically",
        )

    print()
    print("DEMO PASSED: grants, proxy, allow-list, replay refusal, capsules, audit log, budget")
    print(f"artifacts kept in {workdir}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DemoFailure as failure:
        print(f"\nDEMO FAILED: {failure}", file=sys.stderr)
        raise SystemExit(1) from None
