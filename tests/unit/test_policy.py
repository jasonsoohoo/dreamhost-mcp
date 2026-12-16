from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from dreamhost_mcp import configuration, credentials, server
from dreamhost_mcp.configuration import Settings


@pytest.mark.parametrize(
    "values",
    [
        dict(domains=["../example.com"]),
        dict(servers=["example-server/restart"]),
        dict(timeout=float("nan")),
        dict(retries=4),
        dict(discover_servers="false"),
        dict(profile="../example-user"),
        dict(extra=True),
    ],
)
def test_strict(values):
    with pytest.raises(ValidationError):
        Settings(**values)


def test_private_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(configuration, "ROOT", tmp_path)
    assert not configuration.settings().discover_servers
    (tmp_path / "config.toml").write_text('profile="example-user"')
    assert configuration.settings().profile == "example-user"


def test_vault(monkeypatch):
    store = Mock()
    store.get_password.return_value = None
    monkeypatch.setattr(credentials, "vault", lambda: store)
    monkeypatch.setattr(credentials.sys, "stdin", Mock(isatty=lambda: True))
    monkeypatch.setattr(credentials, "getpass", lambda _: "example-user")
    assert credentials.manage("setup", "default") == "Configured"
    store.set_password.assert_called_once_with("dreamhost-mcp", "default", "example-user")
    store.get_password.return_value = "example-user"
    assert credentials.manage("status", "default") == "Configured"
    credentials.manage("rotate", "default")
    credentials.manage("remove", "default")
    store.delete_password.assert_called_once_with("dreamhost-mcp", "default")


def test_no_insecure_fallback(monkeypatch):
    monkeypatch.setattr(credentials, "BACKENDS", {})
    monkeypatch.setattr(server, "settings", Settings)
    assert server.invoke("dreamhost_get_identity", {}) == {"error": "credential_unavailable"}


@pytest.mark.parametrize(
    ("name", "args", "code"),
    [
        ("list_servers", {}, "local_denial"),
        ("list_websites", {}, "local_denial"),
        ("get_dns_records", dict(domain="example.com"), "local_denial"),
        ("get_server", dict(server="example-server"), "local_denial"),
        ("get_website", dict(domain="example.com/../me"), "invalid_request"),
        ("list_servers", dict(limit=True), "invalid_request"),
        ("get_identity", dict(method="POST"), "invalid_request"),
        ("restart", {}, "invalid_request"),
    ],
)
def test_deny_before_vault(monkeypatch, name, args, code):
    monkeypatch.setattr(server, "settings", Settings)
    monkeypatch.setattr(credentials, "read", lambda _: pytest.fail("unexpected vault read"))
    assert server.invoke("dreamhost_" + name, args) == {"error": code}
