import string

import pytest
from privacy_scan import Scan, destination, findings, unsafe


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("C" + ":/" + "Users/example-user", "absolute-path"),
        ("/" + "home/example-user", "absolute-path"),
        ("/" + "Users/example-user", "absolute-path"),
        (chr(92) * 2 + "example-server" + chr(92) + "share", "absolute-path"),
        ("example-user" + "@example.org", "email"),
        ("192.0.2." + "11", "ip-address"),
        ("2001:db8:" + ":2", "ip-address"),
        ("example-server" + "." + "net", "domain"),
        ("DESKTOP-" + "123456", "machine-id"),
        ("Authorization" + ": " + "example-user", "authentication"),
        ("-----BEGIN " + "PRIVATE KEY-----", "private-key"),
        ("EXAMPLE" + "=local", "environment"),
        (string.ascii_letters, "entropy"),
        ('"apiKey"' + ":{}", "response-dump"),
    ],
)
def test_rules(value, rule):
    assert rule in findings(value)


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        "local.db",
        "config.toml",
        "vault.pem",
        "denylist.txt",
        "response.json",
        "cookies.txt",
        "local.sqlite3",
    ],
)
def test_filenames(path):
    assert unsafe(path)


def test_report(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("privacy_scan.denylist", lambda: ("example-user",))
    scan = Scan(tmp_path)
    scan.inspect("first\nEXAMPLE-USER")
    report = capsys.readouterr().err
    assert scan.failed and "metadata:2: private-identifier" in report
    assert "example-user" not in report.lower()


def test_public():
    assert not findings("example.org 192.0.2.10 2001:db8::1 https://developers.dreamhost.com/")
    assert not destination("https://example.org/dreamhost-mcp.git")
