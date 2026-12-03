"""A real, local HTTP MCP server that enforces single-use grants.

This exists so the demo and the integration tests exercise the *whole* chain
over real sockets and a real stdio subprocess — not a mock of it. The server:

* verifies the bearer credential and the HMAC grant with
  :class:`mcp_grant_proxy.grants.GrantVerifier` (the same code the proxy signs
  with, so format drift is impossible);
* refuses a replayed nonce with a 401 and reason ``replayed_nonce``;
* answers ``tools/list`` and ``tools/call`` as newline-free JSON-RPC, exactly
  like a stateless MCP endpoint.

It also keeps counters, because "the call succeeded" is a weaker claim than
"the server saw one authorized request and one replay attempt".
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from mcp_grant_proxy.proxy import LIST_GRANT_TOOL

__all__ = ["MockMcpServer", "TOOLS"]

# A small, generic catalog: enough shape to prove proxying, filtering, typed
# errors, and page-text budgets without implying any particular domain.
TOOLS: list[dict[str, Any]] = [
    {
        "name": "think",
        "description": "Record a thought without side effects.",
        "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}},
    },
    {
        "name": "search",
        "description": "Search the corpus and return ranked hits.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["query"],
        },
    },
    {
        "name": "fetch",
        "description": "Fetch one document as page text plus metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "read_document",
        "description": "Read a stored document by id.",
        "inputSchema": {
            "type": "object",
            "properties": {"document_id": {"type": "string"}},
            "required": ["document_id"],
        },
    },
    {
        # Deliberately absent from the proxy's allow-list in the demo: this is
        # what proves the allow-list rail refuses before any upstream request.
        "name": "admin_delete",
        "description": "Delete everything. Not exposed through the proxy.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

TOOL_NAMES = frozenset(tool["name"] for tool in TOOLS)


class MockMcpServer:
    """A threaded local MCP endpoint with a real grant verifier."""

    def __init__(
        self,
        *,
        secrets: Mapping[str, str],
        contract_digests: Mapping[str, str],
        host: str = "127.0.0.1",
    ) -> None:
        from mcp_grant_proxy.grants import GrantVerifier, MemoryNonceStore

        self._secrets = dict(secrets)
        self._digests = dict(contract_digests)
        self.verifier = GrantVerifier(
            secrets=self._secrets,
            nonce_store=MemoryNonceStore(),
            authorized_tools=TOOL_NAMES,
            contract_digests=self._digests,
        )
        self.lock = threading.Lock()
        self.requests = 0
        self.authorized = 0
        self.replays = 0
        self.rejections: list[str] = []
        self.calls: list[str] = []
        self.grant_tools: list[str] = []
        self._httpd = ThreadingHTTPServer((host, 0), _make_handler(self))
        self._httpd.daemon_threads = True
        self._thread: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def endpoint(self) -> str:
        return f"{self.origin}/mcp"

    def start(self) -> str:
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="mock-mcp", daemon=True
        )
        self._thread.start()
        return self.endpoint

    def stop(self) -> None:
        if getattr(self, "_stopped", False):
            return
        self._stopped = True
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> MockMcpServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    # -- dispatch ----------------------------------------------------------

    def handle(self, body: dict[str, Any], headers: Any) -> tuple[int, dict[str, Any]]:
        with self.lock:
            self.requests += 1
        method = body.get("method")
        rpc_id = body.get("id")
        params = body.get("params")
        params = params if isinstance(params, dict) else {}

        requested = LIST_GRANT_TOOL
        if method == "tools/call":
            requested = str(params.get("name") or "")

        authorization = headers.get("Authorization") or ""
        bearer = authorization[len("Bearer ") :] if authorization.startswith("Bearer ") else ""
        encoded_grant = headers.get("X-Mcp-Grant") or ""

        from mcp_grant_proxy.grants import REASON_REPLAYED, GrantError

        try:
            verified = self.verifier.verify(
                encoded_grant=encoded_grant,
                bearer=bearer,
                requested_tool=requested,
            )
        except GrantError as exc:
            with self.lock:
                self.rejections.append(exc.reason)
                if exc.reason == REASON_REPLAYED:
                    self.replays += 1
            return 401, _rpc_error(rpc_id, -32001, exc.reason)

        with self.lock:
            self.authorized += 1
            self.grant_tools.append(verified.tool)

        if method == "tools/list":
            return 200, _rpc_result(rpc_id, {"tools": TOOLS})
        if method != "tools/call":
            return 200, _rpc_error(rpc_id, -32601, f"method not found: {method}")
        with self.lock:
            self.calls.append(requested)
        return 200, _rpc_result(rpc_id, _run_tool(requested, params.get("arguments") or {}))


def _run_tool(name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    if name == "think":
        return {
            "content": [{"type": "text", "text": f"noted: {arguments.get('note', '')}"}],
            "isError": False,
        }
    if name == "search":
        query = str(arguments.get("query") or "")
        hits = [
            {
                "url": f"https://example.test/article/{index}",
                "title": f"Result {index} for {query}",
                "markdown": ("body text " * 400),
            }
            for index in range(1, 4)
        ]
        return {
            "content": [{"type": "text", "text": json.dumps({"query": query, "hits": hits})}],
            "structuredContent": {"query": query, "hit_count": len(hits)},
            "isError": False,
        }
    if name == "fetch":
        url = str(arguments.get("url") or "https://example.test/")
        page = "x" * 5000
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {
                            "url": url,
                            "title": "Example page",
                            "status": 200,
                            "markdown": page,
                            "links": ["https://example.test/a", "https://example.test/b"],
                        }
                    ),
                }
            ],
            "structuredContent": {"url": url, "status": 200},
            "isError": False,
        }
    if name == "read_document":
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {"document_id": arguments.get("document_id"), "text": "short document"}
                    ),
                }
            ],
            "isError": False,
        }
    if name == "admin_delete":
        return {
            "content": [{"type": "text", "text": "deleted"}],
            "isError": False,
        }
    # A typed error, delivered as JSON text, exactly like a real server's
    # non-retryable refusal. The proxy must pass it through verbatim.
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {"reason_code": "unknown_tool", "message": f"no such tool: {name}"}
                ),
            }
        ],
        "isError": True,
    }


def _rpc_result(rpc_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


def _rpc_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


def _make_handler(server: MockMcpServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:  # noqa: N802 - http.server API
            if urlsplit(self.path).path not in ("/mcp", "/mcp-stateless"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._respond(400, _rpc_error(None, -32700, "parse error"))
                return
            if not isinstance(body, dict):
                self._respond(400, _rpc_error(None, -32600, "not a JSON-RPC object"))
                return
            status, payload = server.handle(body, self.headers)
            self._respond(status, payload)

        def _respond(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            """Silence per-request logging: the demo prints its own evidence."""
            return

    return Handler
