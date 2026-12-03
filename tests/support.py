"""Test support: paths, secret files, a mock upstream, and a proxy subprocess."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for extra in (str(ROOT / "src"), str(ROOT / "examples")):
    if extra not in sys.path:
        sys.path.insert(0, extra)

SECRET = "test-tenant-secret-value"  # noqa: S105 - a fixture, not a credential
OTHER_SECRET = "test-other-tenant-secret"  # noqa: S105
DIGEST = "sha256:test-contract-v1"
OTHER_DIGEST = "sha256:test-contract-v2"


def write_secret(path: Path, value: str = SECRET, mode: int = 0o600) -> Path:
    path.write_text(value, encoding="utf-8")
    path.chmod(mode)
    return path


def proxy_env(**overrides: str) -> dict[str, str]:
    """A clean environment for the proxy: no inherited MCP_PROXY_* leakage."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("MCP_PROXY_")
        and key not in {"PYTHONPATH", "PYTHONSTARTUP"}
    }
    env["PYTHONPATH"] = str(ROOT / "src")
    env.update(overrides)
    return env


class ProxyProcess:
    """A real ``mcp_grant_proxy.cli`` subprocess speaking MCP over stdio."""

    def __init__(
        self,
        env: Mapping[str, str],
        *,
        module: str = "mcp_grant_proxy.cli",
        mode: str | None = None,
    ) -> None:
        command = [sys.executable, "-m", module]
        if mode is not None:
            command.append(mode)
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=dict(env),
            cwd=str(ROOT),
        )
        self._next_id = 0

    # -- conversation ------------------------------------------------------

    def send(self, payload: Mapping[str, Any]) -> None:
        assert self._process.stdin is not None
        self._process.stdin.write(json.dumps(payload) + "\n")
        self._process.stdin.flush()

    def receive(self) -> dict[str, Any]:
        assert self._process.stdout is not None
        line = self._process.stdout.readline()
        if not line:
            raise AssertionError(f"proxy closed stdout (stderr: {self._stderr_now()})")
        return json.loads(line)

    def request(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            message["params"] = dict(params)
        self.send(message)
        response = self.receive()
        assert "error" not in response, f"{method} failed: {response.get('error')}"
        return response["result"]

    def notify(self, method: str) -> None:
        self.send({"jsonrpc": "2.0", "method": method})

    def initialize(self) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1"},
            },
        )
        self.notify("notifications/initialized")
        return result

    def call(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return self.request(
            "tools/call", {"name": name, "arguments": dict(arguments or {})}
        )

    # -- teardown ----------------------------------------------------------

    def finish(self) -> tuple[int, str]:
        assert self._process.stdin is not None
        try:
            self._process.stdin.close()
        except (BrokenPipeError, OSError):
            # The child may already have exited (a startup failure). Nothing to
            # report: its exit code and stderr are read below.
            pass
        stderr = self._process.stderr.read() if self._process.stderr else ""
        code = self._process.wait(timeout=30)
        return code, stderr

    def _stderr_now(self) -> str:
        if self._process.poll() is None:
            self._process.kill()
        self._process.wait(timeout=10)
        return (self._process.stderr.read() if self._process.stderr else "").strip()[-2000:]

    def __enter__(self) -> ProxyProcess:
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._process.poll() is None:
            self._process.kill()
            self._process.wait(timeout=10)


def post_raw(
    endpoint: str,
    *,
    bearer: str,
    grant: str,
    method: str = "tools/call",
    tool: str = "think",
    arguments: Mapping[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """One JSON-RPC request straight to the upstream, bypassing the proxy."""
    import urllib.error
    import urllib.request

    from mcp_grant_proxy.proxy import GRANT_HEADER

    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": {"name": tool, "arguments": dict(arguments or {})},
    }
    if method == "tools/list":
        body["params"] = {}
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {bearer}",
            GRANT_HEADER: grant,
        },
    )
    import urllib.error

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8") or "{}"
        return exc.code, json.loads(payload)
