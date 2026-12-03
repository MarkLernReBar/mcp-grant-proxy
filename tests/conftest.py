"""Shared fixtures."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from support import DIGEST, OTHER_DIGEST, OTHER_SECRET, SECRET, write_secret


@pytest.fixture
def acme_secret_file(tmp_path: Path) -> Path:
    """An owner-only secret file for tenant ``acme``."""
    directory = tmp_path / "secrets"
    directory.mkdir(mode=0o700)
    return write_secret(directory / "acme.secret", SECRET)


@pytest.fixture
def tenants_dir(tmp_path: Path) -> Path:
    """A secrets directory serving two tenants, both owner-only."""
    directory = tmp_path / "tenants"
    directory.mkdir(mode=0o700)
    write_secret(directory / "acme.secret", SECRET)
    write_secret(directory / "globex.secret", OTHER_SECRET)
    return directory


@pytest.fixture
def upstream() -> Iterator[object]:
    """A real local MCP server that enforces single-use grants for two tenants."""
    from mock_mcp_server import MockMcpServer

    server = MockMcpServer(
        secrets={"acme": SECRET, "globex": OTHER_SECRET},
        contract_digests={"acme": DIGEST, "globex": OTHER_DIGEST},
    )
    server.start()
    try:
        yield server
    finally:
        server.stop()
