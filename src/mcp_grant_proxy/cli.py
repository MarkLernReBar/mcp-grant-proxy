"""Console entry points.

Two entry points, one per proxy shape::

    mcp-grant-proxy            # one tenant, fixed at startup
    mcp-multi-tenant-proxy     # every tenant with a secret file, namespaced

Neither accepts configuration on the command line. That is deliberate: process
arguments are visible to other users of the host on many systems, and a secret
passed as an argument is a secret leaked. The only arguments parsed are
``--help`` and ``--version``.

Exit codes are part of the contract:

* ``0`` — clean shutdown (the client closed stdin)
* ``2`` — configuration or startup failure; the message on stderr names
  variables and tenants, never values, and nothing was served
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import TextIO

from . import __version__
from .proxy import (
    MULTI_TENANT_PROXY_NAME,
    PROXY_NAME,
    GrantProxy,
    MultiTenantProxy,
    ProxyConfigError,
    UpstreamError,
    load_config,
    load_configs,
    serve_stdio,
)

__all__ = ["main_grant_proxy", "main_multi_tenant_proxy", "main"]

EXIT_OK = 0
EXIT_CONFIG = 2

_USAGE_SINGLE = """\
mcp-grant-proxy — a stdio MCP proxy that brokers single-use grants for one tenant.

Configuration is read from the environment; no secret is ever accepted as a
command-line argument.

Required:
  MCP_PROXY_TENANT                     tenant id this process serves
  MCP_PROXY_UPSTREAM_ORIGIN            https origin of the upstream MCP server
  MCP_PROXY_CONTRACT_DIGEST            the tenant's contract digest (public)
  MCP_PROXY_TENANT_SECRET              the tenant secret (inline)
    or MCP_PROXY_TENANT_SECRET_FILE     ... from an owner-only (0600) file

Optional:
  MCP_PROXY_UPSTREAM_PATH              default /mcp
  MCP_PROXY_ALLOWED_TOOLS              comma list; default think,search,fetch,...
  MCP_PROXY_MAX_CALLS                  default 500
  MCP_PROXY_MAX_SESSION_SECONDS        default 7200
  MCP_PROXY_MAX_REQUEST_BYTES          default 65536
  MCP_PROXY_GRANT_LIFETIME_SECONDS     default 120, ceiling 300
  MCP_PROXY_UPSTREAM_TIMEOUT_SECONDS   default 180
  MCP_PROXY_LOG_FILE                   JSONL audit log path
  MCP_PROXY_CAPSULE_DIR                write one redacted capsule per call

Flags:
  --help, -h      show this help
  --version       print the version

Run from a checkout as ``python -m mcp_grant_proxy.cli single``.
"""

_USAGE_MULTI = """\
mcp-multi-tenant-proxy — a stdio MCP proxy serving every tenant, namespaced.

Configuration is read from the environment; secrets are read only from
owner-only (0600) files.

Required:
  MCP_PROXY_SECRETS_DIR                directory of <tenant>.secret files
  MCP_PROXY_UPSTREAM_ORIGIN            https origin of the upstream MCP server
  MCP_PROXY_CONTRACT_DIGESTS           <tenant>=<digest>,<tenant>=<digest>

Optional:
  MCP_PROXY_TENANTS                    serve a subset of the secret directory
  MCP_PROXY_VERIFY_ATTEMPTS            default 2 per tenant
  (all single-tenant caps apply)

Flags:
  --help, -h      show this help
  --version       print the version

Run from a checkout as ``python -m mcp_grant_proxy.cli multi``.
"""


def _configure_streams(stdin: TextIO, stdout: TextIO) -> None:
    """Force UTF-8 on the stdio pipes; MCP frames are UTF-8 by specification."""
    for stream in (stdin, stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):  # pragma: no cover - exotic stream
                pass


def _handle_meta_flags(argv: Sequence[str], usage: str, *, name: str) -> int | None:
    if any(arg in ("-h", "--help") for arg in argv):
        print(usage, end="")
        return EXIT_OK
    if "--version" in argv:
        print(f"{name} {__version__}")
        return EXIT_OK
    unknown = [arg for arg in argv if not arg.startswith("-")]
    if unknown:
        print(
            f"{name}: configuration comes from the environment, not from arguments "
            f"(unexpected: {unknown[0]!r}). Use --help.",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    return None


def main_grant_proxy(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``mcp-grant-proxy``."""
    args = list(sys.argv[1:] if argv is None else argv)
    handled = _handle_meta_flags(args, _USAGE_SINGLE, name=PROXY_NAME)
    if handled is not None:
        return handled

    try:
        config = load_config()
    except ProxyConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    proxy = GrantProxy(config)
    try:
        upstream_names = proxy.startup_verify()
    except UpstreamError as exc:
        # Variable names and tenant, never values. A misconfigured proxy must
        # never reach a model as a half-working catalog.
        print(
            f"STARTUP FAILED (tenant {config.tenant}, endpoint {config.endpoint}): "
            f"the upstream server rejected the first tools/list ({exc}). Check "
            "MCP_PROXY_TENANT_SECRET / MCP_PROXY_TENANT_SECRET_FILE, "
            "MCP_PROXY_CONTRACT_DIGEST, and that the tenant is enabled upstream. "
            "Variable names only; no values were read or printed.",
            file=sys.stderr,
        )
        proxy.close()
        return EXIT_CONFIG

    print(
        f"[{PROXY_NAME}] serving tenant '{config.tenant}' -> {config.endpoint}; "
        f"upstream catalog: {len(upstream_names)} tools; allowed: "
        f"{', '.join(sorted(config.allowed_tools))}; caps: {config.max_calls} calls / "
        f"{int(config.max_session_seconds)}s / {config.max_request_bytes}B per request",
        file=sys.stderr,
    )
    _configure_streams(sys.stdin, sys.stdout)
    try:
        return serve_stdio(proxy, stdin=sys.stdin, stdout=sys.stdout, name=PROXY_NAME)
    finally:
        proxy.close()


def main_multi_tenant_proxy(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``mcp-multi-tenant-proxy``."""
    args = list(sys.argv[1:] if argv is None else argv)
    handled = _handle_meta_flags(args, _USAGE_MULTI, name=MULTI_TENANT_PROXY_NAME)
    if handled is not None:
        return handled

    try:
        configs = load_configs()
        attempts = int(_env_or("MCP_PROXY_VERIFY_ATTEMPTS", "2"))
    except (ProxyConfigError, ValueError) as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    proxy = MultiTenantProxy(configs, verify_attempts=attempts)
    try:
        catalogs = proxy.startup_verify()
    except UpstreamError as exc:
        print(
            "STARTUP FAILED: no tenant completed its first tools/list "
            f"({exc}). Check each tenant's secret file, its contract digest, and "
            "that it is enabled upstream. Names only; no values were printed.",
            file=sys.stderr,
        )
        proxy.close()
        return EXIT_CONFIG

    total = sum(len(names) for names in catalogs.values())
    print(
        f"[{MULTI_TENANT_PROXY_NAME}] serving {len(catalogs)} tenant(s): "
        f"{', '.join(sorted(catalogs))}; {total} namespaced tools "
        f"(namespaced as <tenant>{'__'}<tool>)",
        file=sys.stderr,
    )
    for tenant, reason in sorted(proxy.unavailable.items()):
        # Loud, because a tenant that is configured but not served is the one
        # failure an operator cannot see from the tool list alone.
        print(
            f"[{MULTI_TENANT_PROXY_NAME}] UNAVAILABLE tenant '{tenant}' after "
            f"{attempts} attempt(s): {reason}",
            file=sys.stderr,
        )
    _configure_streams(sys.stdin, sys.stdout)
    try:
        return serve_stdio(
            proxy, stdin=sys.stdin, stdout=sys.stdout, name=MULTI_TENANT_PROXY_NAME
        )
    finally:
        proxy.close()


def _env_or(name: str, default: str) -> str:
    import os

    value = os.environ.get(name, "").strip()
    return value or default


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch on the invoked program name, or on an explicit subcommand.

    ``python -m mcp_grant_proxy.cli multi`` exists because the installed console
    scripts are not available to an in-repo run; the mode word is a selector,
    never configuration.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    program = sys.argv[0].rsplit("/", 1)[-1]
    mode = ""
    if args and args[0] in ("single", "multi"):
        mode = args.pop(0)
    if mode == "multi" or (not mode and program.startswith("mcp-multi-tenant-proxy")):
        return main_multi_tenant_proxy(args)
    return main_grant_proxy(args)


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess
    raise SystemExit(main())
