"""Stdio MCP proxies that broker single-use grants on the caller's behalf.

Two shapes, one set of rails:

* :class:`GrantProxy` — one upstream tenant, fixed at startup. The agent cannot
  name a tenant because no tenant parameter exists anywhere on the surface.
* :class:`MultiTenantProxy` — many tenants, namespaced as
  ``<tenant>__<tool>``. The tenant is visible in the tool name on every call,
  is checked against the secret actually used, and is recorded in the audit
  row, so "which tenant did this bill to" is answerable from the transcript.

Why a proxy at all
------------------
An MCP client runs as an arbitrary local process. Handing it a bearer secret
means every prompt-injected tool call, every crash dump, and every verbose log
line is a credential-exfiltration path. A proxy inverts that: it holds the
secret, and it mints a fresh, single-use, tool-bound, short-lived grant per
upstream request. The client's blast radius becomes "the tools this proxy
exposes, for this tenant, until the caps are hit".

Transport
---------
Newline-delimited JSON-RPC 2.0 (the MCP stdio framing) on stdin/stdout, logs on
stderr. Requests are handled one at a time: a stdio proxy is a single client's
serial pipe, and serial handling keeps the call-cap arithmetic honest.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, TextIO
from urllib.parse import urlsplit

from . import grants
from .capsules import JsonFileSink, RunCapsule
from .grants import MAX_GRANT_LIFETIME_SECONDS

__all__ = [
    "PROXY_NAME",
    "MULTI_TENANT_PROXY_NAME",
    "MCP_PROTOCOL_VERSION",
    "SEPARATOR",
    "DEFAULT_ALLOWED_TOOLS",
    "ProxyConfig",
    "ProxyConfigError",
    "UpstreamError",
    "AuditRow",
    "AuditLog",
    "HttpUpstream",
    "GrantProxy",
    "MultiTenantProxy",
    "JsonRpcServer",
    "serve_stdio",
    "load_config",
    "load_configs",
    "mint_grant_headers",
]

PROXY_NAME = "mcp-grant-proxy"
MULTI_TENANT_PROXY_NAME = "mcp-multi-tenant-proxy"
PROXY_VERSION = "0.1.0"
MCP_PROTOCOL_VERSION = "2025-06-18"
SEPARATOR = "__"
GRANT_HEADER = "X-Mcp-Grant"

# A deliberately generic default: this library has no opinion about your
# domain, so the default allow-list is the smallest useful set and operators
# are expected to set their own.
DEFAULT_ALLOWED_TOOLS: tuple[str, ...] = (
    "think",
    "search",
    "fetch",
    "list_documents",
    "read_document",
)

# Every non-``tools/call`` request is bound to one tool name by the grant
# format. ``think`` is the conventional choice for a catalog read: it is
# side-effect free and cheap enough to authorize unconditionally.
LIST_GRANT_TOOL = "think"

LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_UPSTREAM_PATH = "/mcp"
USER_AGENT = f"{PROXY_NAME}/{PROXY_VERSION}"

ENV_TENANT = "MCP_PROXY_TENANT"
ENV_ORIGIN = "MCP_PROXY_UPSTREAM_ORIGIN"
ENV_PATH = "MCP_PROXY_UPSTREAM_PATH"
ENV_SECRET = "MCP_PROXY_TENANT_SECRET"
ENV_SECRET_FILE = "MCP_PROXY_TENANT_SECRET_FILE"
ENV_CONTRACT_DIGEST = "MCP_PROXY_CONTRACT_DIGEST"
ENV_ALLOWED_TOOLS = "MCP_PROXY_ALLOWED_TOOLS"
ENV_MAX_CALLS = "MCP_PROXY_MAX_CALLS"
ENV_MAX_SESSION_SECONDS = "MCP_PROXY_MAX_SESSION_SECONDS"
ENV_MAX_REQUEST_BYTES = "MCP_PROXY_MAX_REQUEST_BYTES"
ENV_GRANT_LIFETIME = "MCP_PROXY_GRANT_LIFETIME_SECONDS"
ENV_LOG_FILE = "MCP_PROXY_LOG_FILE"
ENV_CAPSULE_DIR = "MCP_PROXY_CAPSULE_DIR"
ENV_UPSTREAM_TIMEOUT = "MCP_PROXY_UPSTREAM_TIMEOUT_SECONDS"
ENV_SECRETS_DIR = "MCP_PROXY_SECRETS_DIR"
ENV_TENANTS = "MCP_PROXY_TENANTS"
ENV_CONTRACT_DIGESTS = "MCP_PROXY_CONTRACT_DIGESTS"
ENV_VERIFY_ATTEMPTS = "MCP_PROXY_VERIFY_ATTEMPTS"

SECRET_SUFFIX = ".secret"

_MAX_VERIFY_WORKERS = 8


class ProxyConfigError(ValueError):
    """A startup rail failed. Messages name variables, never values."""


class UpstreamError(RuntimeError):
    """The upstream call failed at the transport, HTTP, or JSON-RPC layer.

    Safe to show a model: it carries a status or an exception class name, never
    headers, never a body, never the secret.
    """


class _SecretStr(str):
    """A string whose ``repr`` hides its value.

    Defense in depth: a traceback or an f-string that formats the config must
    not print the secret. The value is still readable with ``str()``, which is
    what the HMAC and the Authorization header need.
    """

    def __repr__(self) -> str:
        return "***"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProxyConfig:
    """Everything one tenant's proxy needs, resolved at startup."""

    tenant: str
    origin: str
    path: str
    secret: str
    contract_digest: str
    allowed_tools: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_ALLOWED_TOOLS))
    max_calls: int = 500
    max_session_seconds: float = 7200.0
    max_request_bytes: int = 65536
    grant_lifetime_seconds: int = 120
    upstream_timeout_seconds: float = 180.0
    log_file: Path | None = None
    capsule_dir: Path | None = None

    @property
    def endpoint(self) -> str:
        return self.origin + self.path

    def redacted(self) -> dict[str, Any]:
        """A dict safe to print: everything except the secret."""
        view = dataclasses.asdict(self)
        view["secret"] = "***"
        view["allowed_tools"] = sorted(self.allowed_tools)
        view["log_file"] = str(self.log_file) if self.log_file else None
        view["capsule_dir"] = str(self.capsule_dir) if self.capsule_dir else None
        return view


def _require_env(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value:
        raise ProxyConfigError(f"required environment variable {name} is not set")
    return value


def _parse_origin(env: Mapping[str, str], name: str = ENV_ORIGIN) -> str:
    raw = env.get(name, "")
    parsed = urlsplit(raw)
    if parsed.scheme == "https" and parsed.hostname:
        if parsed.query or parsed.fragment or parsed.username:
            raise ProxyConfigError(f"{name} must be a bare origin, got extra URL parts")
        return f"https://{parsed.netloc}"
    if parsed.scheme == "http" and parsed.hostname in LOCALHOST_HOSTS:
        return f"http://{parsed.netloc}"
    raise ProxyConfigError(
        f"{name} must be an https origin (http is allowed only for localhost); "
        f"got scheme={parsed.scheme or 'none'!r}"
    )


def _parse_int_env(
    env: Mapping[str, str],
    name: str,
    default: int,
    *,
    minimum: int,
    maximum: int | None = None,
) -> int:
    raw = env.get(name, "")
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ProxyConfigError(f"{name} is not an integer") from None
    if value < minimum:
        raise ProxyConfigError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ProxyConfigError(f"{name} must be <= {maximum}, got {value}")
    return value


def _validate_tenant(tenant: str, *, name: str = ENV_TENANT) -> str:
    stripped = tenant.replace("_", "").replace("-", "")
    if not stripped or not stripped.isalnum():
        raise ProxyConfigError(f"{name} is not a valid tenant id (letters, digits, - and _ only)")
    if SEPARATOR in tenant:
        raise ProxyConfigError(
            f"{name} must not contain {SEPARATOR!r} (it is the namespace separator)"
        )
    return tenant


def read_secret_file(path: Path, *, name: str) -> str:
    """Load a secret file, refusing anything but an owner-only regular file.

    ``0600`` is not a style preference. A tenant secret in a group- or
    world-readable file under a shared home is readable by every process on the
    host, which defeats the entire point of keeping it out of the agent's
    environment. The check is on the mode bits, not on the owner: the operator
    is the owner by construction.
    """
    try:
        info = path.stat()
    except OSError as exc:
        raise ProxyConfigError(f"{name}={path} is not readable: {type(exc).__name__}") from None
    if not stat.S_ISREG(info.st_mode):
        raise ProxyConfigError(f"{name}={path} is not a regular file")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ProxyConfigError(
            f"{name}={path} must be readable by its owner only; "
            "refusing to load a group- or world-readable secret file (chmod 600 it)"
        )
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ProxyConfigError(f"{name}={path} could not be read: {type(exc).__name__}") from None
    if not value:
        raise ProxyConfigError(f"{name}={path} is empty")
    return value


def _resolve_secret(env: Mapping[str, str]) -> str:
    inline = env.get(ENV_SECRET, "")
    file_value = env.get(ENV_SECRET_FILE, "")
    if bool(inline) == bool(file_value):
        raise ProxyConfigError(
            f"exactly one of {ENV_SECRET} or {ENV_SECRET_FILE} must be set "
            "(names only; no value is ever printed)"
        )
    if inline:
        return inline
    return read_secret_file(Path(file_value).expanduser(), name=ENV_SECRET_FILE)


def _allowed_tools(env: Mapping[str, str]) -> frozenset[str]:
    raw = env.get(ENV_ALLOWED_TOOLS, "")
    if not raw.strip():
        return frozenset(DEFAULT_ALLOWED_TOOLS)
    allowed = frozenset(part.strip() for part in raw.split(",") if part.strip())
    if not allowed:
        raise ProxyConfigError(f"{ENV_ALLOWED_TOOLS} resolved to an empty allow-list")
    return allowed


def _common_caps(env: Mapping[str, str]) -> dict[str, Any]:
    """The caps every proxy shape shares. One place, so the two cannot drift."""
    log_raw = env.get(ENV_LOG_FILE, "").strip()
    capsule_raw = env.get(ENV_CAPSULE_DIR, "").strip()
    return {
        "max_calls": _parse_int_env(env, ENV_MAX_CALLS, 500, minimum=1),
        "max_session_seconds": float(
            _parse_int_env(env, ENV_MAX_SESSION_SECONDS, 7200, minimum=1)
        ),
        "max_request_bytes": _parse_int_env(env, ENV_MAX_REQUEST_BYTES, 65536, minimum=1024),
        "grant_lifetime_seconds": _parse_int_env(
            env,
            ENV_GRANT_LIFETIME,
            120,
            minimum=1,
            maximum=MAX_GRANT_LIFETIME_SECONDS,
        ),
        "upstream_timeout_seconds": float(
            _parse_int_env(env, ENV_UPSTREAM_TIMEOUT, 180, minimum=5)
        ),
        "log_file": Path(log_raw).expanduser() if log_raw else None,
        "capsule_dir": Path(capsule_raw).expanduser() if capsule_raw else None,
    }


def _upstream_path(env: Mapping[str, str]) -> str:
    path = env.get(ENV_PATH, "").strip() or DEFAULT_UPSTREAM_PATH
    if not path.startswith("/"):
        raise ProxyConfigError(f"{ENV_PATH} must be an absolute path, got {path!r}")
    return path


def load_config(env: Mapping[str, str] | None = None) -> ProxyConfig:
    """Build the single-tenant config from the environment (never from argv).

    Environment-only is a security property, not a convenience: process
    arguments are world-readable in a process listing on many systems.
    """
    env = os.environ if env is None else env
    return ProxyConfig(
        tenant=_validate_tenant(_require_env(env, ENV_TENANT)),
        origin=_parse_origin(env),
        path=_upstream_path(env),
        secret=_SecretStr(_resolve_secret(env)),
        contract_digest=_require_env(env, ENV_CONTRACT_DIGEST),
        allowed_tools=_allowed_tools(env),
        **_common_caps(env),
    )


def _discover_tenants(root: Path, requested: list[str]) -> list[str]:
    available = sorted(
        path.name[: -len(SECRET_SUFFIX)] for path in root.glob(f"*{SECRET_SUFFIX}")
    )
    if not available:
        raise ProxyConfigError(
            f"{ENV_SECRETS_DIR} contains no *{SECRET_SUFFIX} files; expected one "
            "owner-only file per tenant, named <tenant>.secret"
        )
    if not requested:
        return available
    unknown = sorted(set(requested) - set(available))
    if unknown:
        raise ProxyConfigError(
            f"{ENV_TENANTS} names tenants with no secret file in {ENV_SECRETS_DIR}: "
            f"{', '.join(unknown)}"
        )
    return requested


def _parse_assignments(env: Mapping[str, str], name: str) -> dict[str, str]:
    """Parse ``key=value,key=value``. Used for contract digests."""
    raw = env.get(name, "").strip()
    out: dict[str, str] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ProxyConfigError(f"{name} entries must be key=value, got {part!r}")
        key, value = part.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            raise ProxyConfigError(f"{name} has an empty key or value in {part!r}")
        out[key] = value
    return out


def load_configs(env: Mapping[str, str] | None = None) -> dict[str, ProxyConfig]:
    """Build one config per tenant for the namespaced multi-tenant proxy.

    The secret *filenames* enumerate the tenants this process may act as, which
    makes the served set something you can `ls` rather than something you read
    out of a config file.
    """
    env = os.environ if env is None else env
    root_raw = _require_env(env, ENV_SECRETS_DIR)
    root = Path(root_raw).expanduser()
    if not root.is_dir():
        raise ProxyConfigError(f"{ENV_SECRETS_DIR} is not a directory: {root}")

    requested = [part.strip() for part in env.get(ENV_TENANTS, "").split(",") if part.strip()]
    tenants = _discover_tenants(root, requested)
    origin = _parse_origin(env)
    path = _upstream_path(env)
    allowed = _allowed_tools(env)
    caps = _common_caps(env)
    digests = _parse_assignments(env, ENV_CONTRACT_DIGESTS)

    missing = [tenant for tenant in tenants if tenant not in digests]
    if missing:
        raise ProxyConfigError(
            f"{ENV_CONTRACT_DIGESTS} has no entry for: {', '.join(missing)} "
            "(one <tenant>=<digest> per served tenant)"
        )

    configs: dict[str, ProxyConfig] = {}
    for tenant in tenants:
        _validate_tenant(tenant, name=f"{ENV_TENANTS} entry")
        secret_path = root / f"{tenant}{SECRET_SUFFIX}"
        configs[tenant] = ProxyConfig(
            tenant=tenant,
            origin=origin,
            path=path,
            secret=_SecretStr(read_secret_file(secret_path, name=ENV_SECRETS_DIR)),
            contract_digest=digests[tenant],
            allowed_tools=allowed,
            **caps,
        )
    return configs


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuditRow:
    """One JSONL audit row: metadata only.

    Never headers, arguments, grant strings, or result bodies. ``extra`` is
    forbidden by construction (a fixed field list), so adding a column is a
    deliberate contract change rather than an accident.
    """

    ts: str
    kind: str  # startup | catalog | call | denied | upstream_error
    session: str
    tenant: str = ""
    tool: str = ""
    is_error: bool | None = None
    reason_code: str | None = None
    result_bytes: int | None = None
    request_bytes: int | None = None
    duration_ms: int | None = None
    detail: str | None = None
    visible_tools: list[str] | None = None
    capsule: str | None = None

    def to_json(self) -> str:
        return json.dumps(dataclasses.asdict(self), separators=(",", ":"), sort_keys=True)


class AuditLog:
    """Append-only JSONL writer, opened lazily and owner-only."""

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._handle: TextIO | None = None
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self._path is not None

    def append(self, row: AuditRow) -> None:
        if self._path is None:
            return
        with self._lock:
            if self._handle is None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(
                    self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
                )
                self._handle = os.fdopen(fd, "a", encoding="utf-8")
            self._handle.write(row.to_json() + "\n")
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            if self._handle is not None:
                self._handle.close()
                self._handle = None


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---------------------------------------------------------------------------
# Upstream client
# ---------------------------------------------------------------------------


class UpstreamClient(Protocol):
    """What a proxy needs from the thing it fronts.

    Kept narrow on purpose: ``list_tools`` and ``call_tool`` are the only two
    operations this proxy will ever forward, and a wider protocol would be an
    invitation to forward something else.
    """

    session: str

    def list_tools(self) -> list[dict[str, Any]]: ...

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]: ...

    def close(self) -> None: ...


def mint_grant_headers(config: ProxyConfig, *, tool: str, now: int | None = None) -> dict[str, str]:
    """Build the headers for exactly one upstream request.

    A fresh grant every call: new nonce, new run id, ``expires_at`` in the
    configured future. Reusing a grant across requests would turn a
    single-use credential into a session token with extra steps.
    """
    encoded, _grant = grants.mint_grant(
        tenant=config.tenant,
        tool=tool,
        contract_digest=config.contract_digest,
        secret=config.secret,
        lifetime_seconds=config.grant_lifetime_seconds,
        issued_at=now,
    )
    return {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        # Pinned rather than inherited: a front door's rules can be
        # User-Agent sensitive, and a client upgrade that changed the default
        # would turn a working proxy into an HTML error page with no code change.
        "User-Agent": USER_AGENT,
        "Authorization": f"Bearer {config.secret}",
        GRANT_HEADER: encoded,
    }


class HttpUpstream:
    """Forward one JSON-RPC call upstream, with a fresh grant per request."""

    def __init__(self, config: ProxyConfig, *, session: str | None = None) -> None:
        self._config = config
        self._rpc_id = 0
        self.session = session or f"session-{uuid.uuid4()}"

    def close(self) -> None:
        """Nothing to release: urllib keeps no pooled connections."""

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._post("tools/list", {}, grant_tool=LIST_GRANT_TOOL)
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise UpstreamError(
                "upstream tools/list returned no tools array "
                f"(keys: {', '.join(sorted(result)) or 'none'})"
            )
        return [tool for tool in tools if isinstance(tool, dict)]

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        return self._post(
            "tools/call", {"name": name, "arguments": dict(arguments)}, grant_tool=name
        )

    def _post(
        self, method: str, params: Mapping[str, Any], *, grant_tool: str
    ) -> dict[str, Any]:
        self._rpc_id += 1
        body = json.dumps(
            {"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": dict(params)},
            separators=(",", ":"),
        ).encode("utf-8")
        request = urllib.request.Request(
            self._config.endpoint,
            data=body,
            headers=mint_grant_headers(self._config, tool=grant_tool),
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self._config.upstream_timeout_seconds
            ) as response:
                status = getattr(response, "status", 200)
                content_type = response.headers.get("content-type", "") or ""
                raw = response.read()
        except urllib.error.HTTPError as exc:
            # Never echo the body: it is upstream-controlled text and may quote
            # the credential we sent.
            raise UpstreamError(f"upstream answered HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            raise UpstreamError(f"upstream was unreachable ({type(exc.reason).__name__})") from None
        except TimeoutError:
            raise UpstreamError("upstream request timed out") from None
        if status != 200:
            raise UpstreamError(f"upstream answered HTTP {status}")
        return _decode_rpc_body(raw, content_type, self._rpc_id)


def _decode_rpc_body(raw: bytes, content_type: str, rpc_id: int) -> dict[str, Any]:
    """Decode a JSON-RPC result from either a JSON or an SSE response body."""
    if content_type.startswith("text/event-stream"):
        frame: dict[str, Any] | None = None
        for line in raw.decode("utf-8", errors="replace").splitlines():
            if not line.startswith("data:"):
                continue
            try:
                candidate = json.loads(line[len("data:") :].strip())
            except json.JSONDecodeError:
                raise UpstreamError("upstream SSE stream carried a malformed JSON frame") from None
            if isinstance(candidate, dict) and candidate.get("id") == rpc_id:
                frame = candidate
                break
        if frame is None:
            raise UpstreamError("upstream SSE stream had no frame for this request id")
    else:
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise UpstreamError("upstream returned a body that is not JSON") from None
        if not isinstance(decoded, dict):
            raise UpstreamError("upstream returned a non-object JSON-RPC frame")
        frame = decoded

    error = frame.get("error")
    if error is not None:
        code = error.get("code") if isinstance(error, dict) else None
        message = error.get("message") if isinstance(error, dict) else "unknown"
        raise UpstreamError(f"upstream JSON-RPC error {code}: {message}")
    result = frame.get("result")
    if not isinstance(result, dict):
        raise UpstreamError("upstream JSON-RPC frame has no result object")
    return result


# ---------------------------------------------------------------------------
# Result shaping
# ---------------------------------------------------------------------------


def _text_result(
    message: str, *, structured: Mapping[str, Any] | None = None, is_error: bool = False
) -> dict[str, Any]:
    result: dict[str, Any] = {"content": [{"type": "text", "text": message}]}
    if structured is not None:
        result["structuredContent"] = dict(structured)
    if is_error:
        result["isError"] = True
    return result


def _rail_error(error_code: str, message: str, *, tenant: str, detail: str) -> dict[str, Any]:
    """A refusal a model can act on: typed, readable, and non-retryable."""
    return _text_result(
        message,
        structured={
            "error": {
                "error_code": error_code,
                "source": PROXY_NAME,
                "tenant": tenant,
                "detail": detail,
            }
        },
        is_error=True,
    )


def _serialized_request_size(name: str, arguments: Mapping[str, Any]) -> int:
    return len(
        json.dumps({"name": name, "arguments": dict(arguments)}, separators=(",", ":")).encode(
            "utf-8"
        )
    )


def _reason_code_from_content(content: Any) -> str | None:
    """Pull ``reason_code`` out of a text block carrying a typed error.

    Metadata only: one field, never the payload. Typed errors delivered as JSON
    text are otherwise invisible in the audit log, which under-counts friction.
    """
    if not isinstance(content, list):
        return None
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "text":
            continue
        text = block.get("text") or ""
        if not isinstance(text, str) or not text.startswith("{"):
            continue
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            reason = payload.get("reason_code")
            if isinstance(reason, str) and reason:
                return reason
    return None


# ---------------------------------------------------------------------------
# Single-tenant proxy
# ---------------------------------------------------------------------------


class GrantProxy:
    """One tenant, one upstream, every rail applied before every request."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        upstream: UpstreamClient | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._monotonic = monotonic
        self._started_at = monotonic()
        self._calls_made = 0
        self._catalog: dict[str, dict[str, Any]] = {}
        self._upstream = upstream
        self._audit = AuditLog(config.log_file)
        self._capsule_sink = (
            JsonFileSink(config.capsule_dir) if config.capsule_dir is not None else None
        )

    # -- accessors ---------------------------------------------------------

    @property
    def config(self) -> ProxyConfig:
        return self._config

    @property
    def tenant(self) -> str:
        return self._config.tenant

    @property
    def calls_made(self) -> int:
        return self._calls_made

    @property
    def catalog(self) -> dict[str, dict[str, Any]]:
        return dict(self._catalog)

    @property
    def session_id(self) -> str:
        return self._upstream.session if self._upstream is not None else "unstarted"

    def instructions(self) -> str:
        return (
            f"MCP proxy for tenant '{self._config.tenant}'. Every call is executed "
            "against that one tenant; there is no way to select another. Tools "
            "outside this proxy's allow-list are refused with a non-retryable "
            "error, and results are returned verbatim from the upstream server."
        )

    # -- lifecycle ---------------------------------------------------------

    def startup_verify(self) -> list[str]:
        """Prove the whole chain before serving anything.

        One real ``tools/list`` with a real grant: if the secret, the contract
        digest, the grant format, or the tool policy is wrong, it fails here,
        loudly, instead of presenting a model with a catalog it cannot use.
        """
        if self._upstream is None:
            self._upstream = HttpUpstream(self._config)
        tools = self._upstream.list_tools()
        self._catalog = {
            tool["name"]: tool for tool in tools if isinstance(tool.get("name"), str)
        }
        upstream_names = sorted(self._catalog)
        allowed_absent = sorted(set(self._config.allowed_tools) - set(self._catalog))
        self._audit.append(
            AuditRow(
                ts=_utc_now(),
                kind="startup",
                session=self.session_id,
                tenant=self._config.tenant,
                detail=(
                    f"ok; upstream catalog={len(upstream_names)}; "
                    f"allowed tools absent upstream: {', '.join(allowed_absent) or 'none'}"
                ),
            )
        )
        return upstream_names

    def close(self) -> None:
        if self._upstream is not None:
            self._upstream.close()
        self._audit.close()

    # -- rails -------------------------------------------------------------

    def _session_rail(self) -> dict[str, Any] | None:
        elapsed = self._monotonic() - self._started_at
        if self._calls_made >= self._config.max_calls:
            return _rail_error(
                "proxy_call_cap_exceeded",
                (
                    f"This proxy session has reached its call cap "
                    f"({self._config.max_calls} calls). This is an operator-set "
                    "safety rail, not an outage: stop and report it, rather than "
                    "retrying — the cap does not move on its own."
                ),
                tenant=self._config.tenant,
                detail=f"calls_made={self._calls_made}",
            )
        if elapsed > self._config.max_session_seconds:
            return _rail_error(
                "proxy_session_expired",
                (
                    "This proxy session has run longer than its wall-clock cap "
                    f"({int(self._config.max_session_seconds)} seconds). This is an "
                    "operator-set safety rail, not an outage: stop and report it."
                ),
                tenant=self._config.tenant,
                detail=f"elapsed_seconds={int(elapsed)}",
            )
        return None

    # -- MCP surface -------------------------------------------------------

    def list_tools(self) -> list[dict[str, Any]]:
        """The upstream catalog intersected with the allow-list."""
        if self._upstream is None:
            raise UpstreamError("proxy has not completed startup verification")
        started = self._monotonic()
        tools = self._upstream.list_tools()
        self._catalog = {
            tool["name"]: tool for tool in tools if isinstance(tool.get("name"), str)
        }
        visible: list[dict[str, Any]] = []
        for name in sorted(self._catalog):
            if name not in self._config.allowed_tools:
                continue
            raw = self._catalog[name]
            schema = raw.get("inputSchema")
            entry: dict[str, Any] = {
                "name": name,
                "description": raw.get("description") or "",
                "inputSchema": schema if isinstance(schema, dict) else {"type": "object"},
            }
            if raw.get("title"):
                entry["title"] = raw["title"]
            visible.append(entry)
        self._audit.append(
            AuditRow(
                ts=_utc_now(),
                kind="catalog",
                session=self.session_id,
                tenant=self._config.tenant,
                result_bytes=len(json.dumps(tools)),
                duration_ms=int((self._monotonic() - started) * 1000),
                detail=f"upstream={len(tools)} visible={len(visible)}",
                visible_tools=[tool["name"] for tool in visible],
            )
        )
        return visible

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if self._upstream is None:
            raise UpstreamError("proxy has not completed startup verification")
        started = self._monotonic()
        arguments = dict(arguments or {})

        rail = self._session_rail()
        if rail is not None:
            self._audit.append(
                AuditRow(
                    ts=_utc_now(),
                    kind="denied",
                    session=self.session_id,
                    tenant=self._config.tenant,
                    tool=name,
                    detail="session rail",
                    request_bytes=_serialized_request_size(name, arguments),
                )
            )
            return rail

        if name not in self._config.allowed_tools:
            self._audit.append(
                AuditRow(
                    ts=_utc_now(),
                    kind="denied",
                    session=self.session_id,
                    tenant=self._config.tenant,
                    tool=name,
                    detail="allow-list",
                    request_bytes=_serialized_request_size(name, arguments),
                )
            )
            return _rail_error(
                "proxy_tool_not_allowed",
                (
                    f"Tool '{name}' is not on this proxy's allow-list for tenant "
                    f"'{self._config.tenant}'. This proxy exposes only: "
                    f"{', '.join(sorted(self._config.allowed_tools))}. This is a fixed "
                    "operator configuration: do not retry, and do not try to reach "
                    "other tools or tenants through this proxy."
                ),
                tenant=self._config.tenant,
                detail="allow-list",
            )

        request_bytes = _serialized_request_size(name, arguments)
        if request_bytes > self._config.max_request_bytes:
            self._audit.append(
                AuditRow(
                    ts=_utc_now(),
                    kind="denied",
                    session=self.session_id,
                    tenant=self._config.tenant,
                    tool=name,
                    request_bytes=request_bytes,
                    detail="request size cap",
                )
            )
            return _rail_error(
                "proxy_request_too_large",
                (
                    f"Request too large: {request_bytes} bytes exceeds this proxy's "
                    f"{self._config.max_request_bytes}-byte cap. Split the batch into "
                    "smaller calls and retry."
                ),
                tenant=self._config.tenant,
                detail=f"request_bytes={request_bytes}",
            )

        if name not in self._catalog:
            self._refresh_catalog(name)
        if name not in self._catalog:
            self._audit.append(
                AuditRow(
                    ts=_utc_now(),
                    kind="denied",
                    session=self.session_id,
                    tenant=self._config.tenant,
                    tool=name,
                    request_bytes=request_bytes,
                    detail="absent from upstream catalog",
                )
            )
            return _rail_error(
                "tool_not_enabled_for_tenant",
                (
                    f"Tool '{name}' is not enabled for tenant '{self._config.tenant}': "
                    "the upstream catalog does not list it. This is a configuration "
                    "state, not an outage and not something you can fix: report it and "
                    "continue with the tools you do have. Do not retry."
                ),
                tenant=self._config.tenant,
                detail="absent from upstream catalog",
            )

        self._calls_made += 1
        capsule = self._begin_capsule(name, arguments)
        try:
            result = self._upstream.call_tool(name, arguments)
        except UpstreamError as exc:
            self._audit.append(
                AuditRow(
                    ts=_utc_now(),
                    kind="upstream_error",
                    session=self.session_id,
                    tenant=self._config.tenant,
                    tool=name,
                    request_bytes=request_bytes,
                    duration_ms=int((self._monotonic() - started) * 1000),
                    detail=str(exc),
                )
            )
            self._finish_capsule(
                capsule, outcome={"error": str(exc), "kind": "upstream_error"}, started=started
            )
            # One retry is the caller's decision, not the proxy's: retrying here
            # would hide a credential rotation behind silent duplication.
            return _rail_error(
                "proxy_upstream_unavailable",
                (
                    f"The upstream server did not answer this call ({exc}). A "
                    "transport error may be retried once with identical inputs; if it "
                    "repeats, stop and report the tool name and this message. The "
                    "proxy never retries on its own."
                ),
                tenant=self._config.tenant,
                detail=str(exc),
            )

        is_error = bool(result.get("isError"))
        structured = result.get("structuredContent")
        reason_code = None
        if isinstance(structured, dict):
            reason = structured.get("reason_code")
            if isinstance(reason, str):
                reason_code = reason
        if reason_code is None:
            reason_code = _reason_code_from_content(result.get("content"))

        duration_ms = int((self._monotonic() - started) * 1000)
        self._audit.append(
            AuditRow(
                ts=_utc_now(),
                kind="call",
                session=self.session_id,
                tenant=self._config.tenant,
                tool=name,
                is_error=is_error,
                reason_code=reason_code,
                result_bytes=len(json.dumps(result, separators=(",", ":"))),
                request_bytes=request_bytes,
                duration_ms=duration_ms,
                capsule=capsule.key() if capsule is not None else None,
            )
        )
        self._finish_capsule(
            capsule,
            outcome={
                "is_error": is_error,
                "reason_code": reason_code,
                "result_bytes": len(json.dumps(result, separators=(",", ":"))),
                "duration_ms": duration_ms,
            },
            started=started,
            final_result=result,
        )
        # Verbatim pass-through: the upstream result reaches the client
        # unchanged, including typed errors, so the upstream error taxonomy
        # keeps its meaning through the proxy.
        return result

    def _refresh_catalog(self, name: str) -> None:
        """One fresh catalog read, so an enablement change mid-session is seen."""
        try:
            self.list_tools()
        except UpstreamError as exc:
            self._audit.append(
                AuditRow(
                    ts=_utc_now(),
                    kind="upstream_error",
                    session=self.session_id,
                    tenant=self._config.tenant,
                    tool=name,
                    detail=f"catalog refresh: {exc}",
                )
            )

    # -- capsules ----------------------------------------------------------

    def _begin_capsule(self, name: str, arguments: Mapping[str, Any]) -> RunCapsule | None:
        if self._capsule_sink is None:
            return None
        return RunCapsule(
            tenant=self._config.tenant,
            tool=name,
            run_id=f"call-{uuid.uuid4()}",
            arguments=arguments,
            contract_digest=self._config.contract_digest,
            invocation_id=self.session_id,
        )

    def _finish_capsule(
        self,
        capsule: RunCapsule | None,
        *,
        outcome: Mapping[str, Any],
        started: float,
        final_result: Any = None,
    ) -> None:
        if capsule is None or self._capsule_sink is None:
            return
        capsule.finish(
            outcome=outcome,
            final_result=final_result,
            response_metadata={
                "duration_ms": int((self._monotonic() - started) * 1000),
                "endpoint": self._config.endpoint,
            },
        )
        capsule.emit_to(self._capsule_sink)


# ---------------------------------------------------------------------------
# Namespaced multi-tenant proxy
# ---------------------------------------------------------------------------


class MultiTenantProxy:
    """One stdio server, many tenants, namespaced tool names.

    Wraps one :class:`GrantProxy` per tenant, so every per-tenant rail still
    applies unchanged. The only new decision here is *routing*, and it is made
    by an explicit prefix that the caller must type — never inferred from the
    conversation, the repository, or a previous call. A call attributed to the
    wrong tenant is often plausible, so nothing downstream will flag it.
    """

    def __init__(
        self,
        configs: Mapping[str, ProxyConfig],
        *,
        verify_attempts: int = 2,
    ) -> None:
        if not configs:
            raise ProxyConfigError("multi-tenant proxy needs at least one tenant")
        self._configs = dict(configs)
        self._proxies: dict[str, GrantProxy] = {}
        self._tool_cache: dict[str, list[dict[str, Any]]] = {}
        self._unavailable: dict[str, str] = {}
        self._verify_attempts = max(1, int(verify_attempts))

    # -- accessors ---------------------------------------------------------

    @property
    def tenants(self) -> list[str]:
        return sorted(self._configs)

    @property
    def available(self) -> list[str]:
        return sorted(tenant for tenant in self._configs if tenant not in self._unavailable)

    @property
    def unavailable(self) -> dict[str, str]:
        return dict(self._unavailable)

    def instructions(self) -> str:
        roster = ", ".join(self.available) or "(none)"
        example = f"{self.available[0]}{SEPARATOR}<tool>" if self.available else "<tenant>__<tool>"
        text = (
            "MCP proxy for an operator who runs agents for several tenants. Every "
            f"tool is namespaced by tenant as '{example}': the tenant is the first "
            "half of the name.\n\n"
            f"Tenants available on this connection: {roster}.\n\n"
            "Name the tenant deliberately on every call. The prefix decides whose "
            "account the work is billed to and whose records it is filed against, "
            "and the proxy does not infer it from the conversation, the repository, "
            "or the previous call. A bare tool name is refused, and so is a tenant "
            "that is not on the roster: do not retry those names.\n\n"
            "If it is not clear which tenant the task belongs to, ask before "
            "calling rather than guessing. You may work across several tenants in "
            "one session, but each call names exactly one."
        )
        if self._unavailable:
            detail = ", ".join(
                f"{name} ({reason})" for name, reason in sorted(self._unavailable.items())
            )
            text += (
                "\n\nConfigured but NOT available on this connection right now "
                f"(do not call these, and do not retry them): {detail}."
            )
        return text

    # -- lifecycle ---------------------------------------------------------

    def _proxy(self, tenant: str) -> GrantProxy:
        proxy = self._proxies.get(tenant)
        if proxy is None:
            proxy = GrantProxy(self._configs[tenant])
            self._proxies[tenant] = proxy
        return proxy

    def _namespace(self, tenant: str, tool: Mapping[str, Any]) -> dict[str, Any]:
        bare = str(tool.get("name") or "")
        entry = dict(tool)
        entry["name"] = f"{tenant}{SEPARATOR}{bare}"
        entry["title"] = f"{tenant} · {tool.get('title') or bare}"
        entry["description"] = f"[tenant: {tenant}] {tool.get('description') or bare}"
        return entry

    def _read_tools(self, tenant: str) -> list[dict[str, Any]]:
        proxy = self._proxy(tenant)
        proxy.startup_verify()
        return [self._namespace(tenant, tool) for tool in proxy.list_tools()]

    def _verify_one(self, tenant: str) -> tuple[list[dict[str, Any]] | None, str]:
        reason = "not attempted"
        for _attempt in range(self._verify_attempts):
            self._discard(tenant)
            try:
                return self._read_tools(tenant), ""
            except Exception as exc:  # noqa: BLE001 - recorded, never fatal per tenant
                reason = f"{type(exc).__name__}: {str(exc)[:160]}"
        return None, reason

    def _discard(self, tenant: str) -> None:
        proxy = self._proxies.pop(tenant, None)
        if proxy is not None:
            proxy.close()

    def startup_verify(self) -> dict[str, list[str]]:
        """Verify every tenant before serving, in parallel.

        Parallel because the latency that matters is the *slowest* tenant, not
        the sum: N sequential round trips make a client's startup budget the sum
        of N draws from a bursty distribution.

        A tenant that still fails after its retries is recorded unavailable and
        named everywhere that matters, rather than killing a connection that can
        serve the others. Only "nothing verified" is fatal.
        """
        tenants = self.tenants
        workers = min(_MAX_VERIFY_WORKERS, len(tenants))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="verify") as pool:
            outcomes = list(pool.map(self._verify_one, tenants))
        catalogs: dict[str, list[str]] = {}
        for tenant, (tools, reason) in zip(tenants, outcomes, strict=True):
            if tools is None:
                self._unavailable[tenant] = reason
                continue
            self._tool_cache[tenant] = tools
            self._unavailable.pop(tenant, None)
            catalogs[tenant] = [str(tool["name"]) for tool in tools]
        if not catalogs:
            detail = "; ".join(f"{t}: {r}" for t, r in sorted(self._unavailable.items()))
            raise UpstreamError(f"no tenant verified ({detail})")
        return catalogs

    # -- MCP surface -------------------------------------------------------

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for tenant in self.available:
            tools.extend(self._tool_cache.get(tenant, []))
        return tools

    def _split(self, name: str) -> tuple[str, str] | None:
        tenant, separator, tool = name.partition(SEPARATOR)
        if not separator or not tenant or not tool:
            return None
        if tenant not in self._configs:
            return None
        return tenant, tool

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        parts = self._split(name)
        if parts is None:
            return self._unknown_tool(name)
        tenant, tool = parts
        reason = self._unavailable.get(tenant)
        if reason is not None:
            return self._unavailable_tool(tenant, reason)
        return self._proxy(tenant).call_tool(tool, arguments)

    def _unknown_tool(self, name: str) -> dict[str, Any]:
        tenants = self.tenants
        example = f"{tenants[0]}{SEPARATOR}<tool>" if tenants else "<tenant>__<tool>"
        return _text_result(
            (
                f"Tool '{name}' is not addressable. Every tool on this proxy is "
                f"namespaced by tenant, as '{example}'. Available tenants: "
                f"{', '.join(tenants) or '(none)'}. Pick the tenant whose work this is "
                "and call the namespaced name: the tenant is a deliberate choice here, "
                "not something the proxy infers, because a call attributed to the wrong "
                "tenant is billed to the wrong account and filed against the wrong "
                "party. Do not retry this exact name."
            ),
            structured={"reason_code": "proxy_tenant_not_named", "tool": name},
            is_error=True,
        )

    def _unavailable_tool(self, tenant: str, reason: str) -> dict[str, Any]:
        return _text_result(
            (
                f"Tenant '{tenant}' is configured on this connection but did not "
                f"answer its startup check, so its tools are not served ({reason}). "
                "This is a connection state, not something a retry fixes: report "
                "which tenant is missing and use a tenant that is available."
            ),
            structured={"reason_code": "proxy_tenant_unavailable", "tenant": tenant},
            is_error=True,
        )

    def close(self) -> None:
        for proxy in self._proxies.values():
            proxy.close()
        self._proxies.clear()


# ---------------------------------------------------------------------------
# JSON-RPC / MCP stdio transport
# ---------------------------------------------------------------------------


class ProxySurface(Protocol):
    """The part of a proxy the JSON-RPC layer needs."""

    def instructions(self) -> str: ...

    def list_tools(self) -> list[dict[str, Any]]: ...

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]: ...

    def close(self) -> None: ...


def _rpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _rpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


class JsonRpcServer:
    """Turn JSON-RPC messages into proxy operations.

    Only three methods are served: ``initialize``, ``tools/list``, and
    ``tools/call``. Everything else is refused — a proxy that forwards
    arbitrary methods is a proxy whose rail list is a lie.
    """

    def __init__(
        self,
        surface: ProxySurface,
        *,
        name: str = PROXY_NAME,
        stderr: TextIO | None = None,
    ) -> None:
        self._surface = surface
        self._name = name
        self._stderr = stderr or sys.stderr

    def handle(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _rpc_error(None, -32600, "message is not JSON-RPC 2.0")
        method = message.get("method")
        if not isinstance(method, str):
            return _rpc_error(message.get("id"), -32600, "message has no method")
        is_notification = "id" not in message
        msg_id = message.get("id")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}

        if is_notification:
            # ``notifications/initialized`` and friends need no reply. Returning
            # None keeps the writer silent, which is the correct stdio behaviour.
            return None

        if method == "initialize":
            return _rpc_result(msg_id, self._initialize_result(params))
        if method == "ping":
            return _rpc_result(msg_id, {})
        if method == "tools/list":
            try:
                tools = self._surface.list_tools()
            except Exception as exc:  # noqa: BLE001 - reported as a protocol error
                return _rpc_error(msg_id, -32603, f"tools/list failed: {type(exc).__name__}")
            return _rpc_result(msg_id, {"tools": tools})
        if method == "tools/call":
            return self._call_tool(msg_id, params)
        return _rpc_error(msg_id, -32601, f"method not found: {method}")

    def _initialize_result(self, params: Mapping[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if isinstance(requested, str) and requested else MCP_PROTOCOL_VERSION
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self._name, "version": PROXY_VERSION},
            "instructions": self._surface.instructions(),
        }

    def _call_tool(self, msg_id: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return _rpc_error(msg_id, -32602, "tools/call requires a tool name")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _rpc_error(msg_id, -32602, "tools/call arguments must be an object")
        try:
            result = self._surface.call_tool(name, arguments)
        except Exception as exc:  # noqa: BLE001 - keep the session alive, fail typed
            print(
                f"[{self._name}] internal error on tools/call {name}: {type(exc).__name__}",
                file=self._stderr,
            )
            return _rpc_result(
                msg_id,
                _text_result(
                    f"The proxy failed internally on this call ({type(exc).__name__}). "
                    "This is a proxy bug, not a retryable condition: report it.",
                    structured={"error": {"error_code": "proxy_internal_error"}},
                    is_error=True,
                ),
            )
        return _rpc_result(msg_id, result)


def serve_stdio(
    surface: ProxySurface,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO | None = None,
    name: str = PROXY_NAME,
    max_messages: int | None = None,
) -> int:
    """Serve newline-delimited JSON-RPC until stdin closes.

    ``max_messages`` exists for tests and for a bounded rehearsal; production
    runs until the client closes the pipe.
    """
    stderr = stderr or sys.stderr
    server = JsonRpcServer(surface, name=name, stderr=stderr)
    served = 0
    for line in stdin:
        served += 1
        if max_messages is not None and served > max_messages:
            break
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            _write(stdout, _rpc_error(None, -32700, "parse error"))
            continue
        try:
            response = server.handle(message)
        except Exception as exc:  # noqa: BLE001 - one bad message must not end the session
            print(f"[{name}] message failed: {type(exc).__name__}", file=stderr)
            response = _rpc_error(message.get("id") if isinstance(message, dict) else None,
                                  -32603, "internal error")
        if response is not None:
            _write(stdout, response)
    return 0


def _write(stdout: TextIO, payload: Mapping[str, Any]) -> None:
    stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n")
    stdout.flush()
