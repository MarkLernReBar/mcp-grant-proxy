"""Configuration rails: the 0600 secret-directory contract and env parsing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from support import DIGEST, OTHER_DIGEST, OTHER_SECRET, SECRET, write_secret

from mcp_grant_proxy import proxy


def _single_env(secret_file: Path | None, **overrides: str) -> dict[str, str]:
    env = {
        "MCP_PROXY_TENANT": "acme",
        "MCP_PROXY_UPSTREAM_ORIGIN": "https://mcp.example.test",
        "MCP_PROXY_CONTRACT_DIGEST": DIGEST,
    }
    if secret_file is not None:
        env["MCP_PROXY_TENANT_SECRET_FILE"] = str(secret_file)
    env.update(overrides)
    return env


# -- secret file permissions ------------------------------------------------


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_owner_only_secret_files_are_accepted(tmp_path: Path, mode: int) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET, mode=mode)
    config = proxy.load_config(_single_env(path))
    assert config.secret == SECRET
    assert "***" in repr(config.secret)
    assert config.redacted()["secret"] == "***"
    assert SECRET not in repr(config.redacted())


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o666, 0o601])
def test_group_or_world_readable_secret_files_are_refused(tmp_path: Path, mode: int) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET, mode=mode)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(path))
    message = str(caught.value)
    assert "owner only" in message or "owner-only" in message
    assert SECRET not in message  # the refusal never quotes the value


def test_secret_directory_is_refused_as_a_secret_file(tmp_path: Path) -> None:
    directory = tmp_path / "not-a-file.secret"
    directory.mkdir()
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(directory))
    assert "not a regular file" in str(caught.value)


def test_missing_secret_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(tmp_path / "absent.secret"))
    assert "not readable" in str(caught.value)


def test_empty_secret_file_is_refused(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", "   ")
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(path))
    assert "empty" in str(caught.value)


def test_exactly_one_secret_source_is_required(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    both = _single_env(path, MCP_PROXY_TENANT_SECRET=SECRET)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(both)
    assert "exactly one" in str(caught.value)

    neither = _single_env(None)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(neither)
    assert "exactly one" in str(caught.value)


def test_inline_secret_is_supported_for_operator_owned_hosts(tmp_path: Path) -> None:
    env = _single_env(None, MCP_PROXY_TENANT_SECRET=SECRET)
    assert proxy.load_config(env).secret == SECRET


# -- origin handling --------------------------------------------------------


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        ("https://mcp.example.test", "https://mcp.example.test"),
        ("https://mcp.example.test/ignored", "https://mcp.example.test"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("http://localhost:9000", "http://localhost:9000"),
    ],
)
def test_origins_are_normalised(origin: str, expected: str, tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    config = proxy.load_config(_single_env(path, MCP_PROXY_UPSTREAM_ORIGIN=origin))
    assert config.origin == expected


@pytest.mark.parametrize(
    "origin",
    [
        "http://mcp.example.test",  # plaintext to a remote host
        "https://user:pass@mcp.example.test",  # credentials in the origin
        "https://mcp.example.test?x=1",
        "ftp://mcp.example.test",
        "mcp.example.test",
    ],
)
def test_bad_origins_are_refused(origin: str, tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    with pytest.raises(proxy.ProxyConfigError):
        proxy.load_config(_single_env(path, MCP_PROXY_UPSTREAM_ORIGIN=origin))


# -- caps -------------------------------------------------------------------


def test_caps_have_documented_defaults(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    config = proxy.load_config(_single_env(path))
    assert config.max_calls == 500
    assert config.max_session_seconds == 7200
    assert config.max_request_bytes == 65536
    assert config.grant_lifetime_seconds == 120
    assert config.upstream_timeout_seconds == 180
    assert config.allowed_tools == frozenset(proxy.DEFAULT_ALLOWED_TOOLS)


def test_grant_lifetime_cannot_exceed_the_verifier_ceiling(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(path, MCP_PROXY_GRANT_LIFETIME_SECONDS="301"))
    assert "300" in str(caught.value)


def test_empty_allow_list_is_refused(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(path, MCP_PROXY_ALLOWED_TOOLS=" , "))
    assert "empty allow-list" in str(caught.value)


def test_tenant_ids_are_validated(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "acme.secret", SECRET)
    with pytest.raises(proxy.ProxyConfigError):
        proxy.load_config(_single_env(path, MCP_PROXY_TENANT="acme/../globex"))
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_config(_single_env(path, MCP_PROXY_TENANT="acme__globex"))
    assert "namespace separator" in str(caught.value)


# -- multi-tenant configuration --------------------------------------------


def _multi_env(tenants_dir: Path, **overrides: str) -> dict[str, str]:
    env = {
        "MCP_PROXY_SECRETS_DIR": str(tenants_dir),
        "MCP_PROXY_UPSTREAM_ORIGIN": "https://mcp.example.test",
        "MCP_PROXY_CONTRACT_DIGESTS": f"acme={DIGEST},globex={OTHER_DIGEST}",
    }
    env.update(overrides)
    return env


def test_multi_tenant_configs_are_discovered_from_filenames(tenants_dir: Path) -> None:
    configs = proxy.load_configs(_multi_env(tenants_dir))
    assert sorted(configs) == ["acme", "globex"]
    assert configs["acme"].secret == SECRET
    assert configs["globex"].secret == OTHER_SECRET
    assert configs["globex"].contract_digest == OTHER_DIGEST


def test_multi_tenant_subset_selection(tenants_dir: Path) -> None:
    configs = proxy.load_configs(_multi_env(tenants_dir, MCP_PROXY_TENANTS="globex"))
    assert sorted(configs) == ["globex"]


def test_multi_tenant_unknown_requested_tenant(tenants_dir: Path) -> None:
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(_multi_env(tenants_dir, MCP_PROXY_TENANTS="initech"))
    assert "initech" in str(caught.value)


def test_multi_tenant_requires_a_digest_per_tenant(tenants_dir: Path) -> None:
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(_multi_env(tenants_dir, MCP_PROXY_CONTRACT_DIGESTS=f"acme={DIGEST}"))
    assert "globex" in str(caught.value)


def test_multi_tenant_refuses_a_world_readable_secret(tenants_dir: Path) -> None:
    os.chmod(tenants_dir / "globex.secret", 0o644)
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(_multi_env(tenants_dir))
    assert "owner" in str(caught.value)
    assert OTHER_SECRET not in str(caught.value)


def test_multi_tenant_requires_a_secrets_directory(tmp_path: Path) -> None:
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(_multi_env(tmp_path / "absent"))
    assert "not a directory" in str(caught.value)


def test_empty_secrets_directory_is_refused(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(_multi_env(empty))
    assert "no *.secret files" in str(caught.value)


def test_malformed_digest_assignment_is_refused(tenants_dir: Path) -> None:
    with pytest.raises(proxy.ProxyConfigError) as caught:
        proxy.load_configs(_multi_env(tenants_dir, MCP_PROXY_CONTRACT_DIGESTS="acme"))
    assert "key=value" in str(caught.value)
