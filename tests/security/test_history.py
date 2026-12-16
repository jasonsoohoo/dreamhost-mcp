"""Exercise object scanning without a checkout or a real Git identity."""

import privacy_scan as policy
import pytest
from privacy_scan import run


def test_deleted_blob(tmp_path, monkeypatch, capsys):
    # The tip is empty, but the parent contained a private value.
    objects = {
        ("rev-parse", "--is-shallow-repository"): b"false",
        ("rev-list", "--all"): b"new\nold\n",
        ("cat-file", "commit", "new"): b"tree new\n\nremove file",
        ("cat-file", "commit", "old"): b"tree old\n\nadd file",
        ("ls-tree", "-rz", "new"): b"",
        ("ls-tree", "-rz", "old"): b"100644 blob prior\ttest_policy.py\0",
        ("cat-file", "blob", "prior"): b"example-user",
    }
    monkeypatch.setattr(policy, "git", lambda *args: objects[args])
    monkeypatch.setattr(policy, "denylist", lambda: ("example-user",))
    scan = policy.Scan(tmp_path)
    scan.history("--all")
    assert scan.failed and "example-user" not in capsys.readouterr().err


def test_wrong_remote(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "denylist", tuple)
    monkeypatch.setattr(
        policy, "git", lambda *args: b"https://github.com/example-user/dreamhost-mcp.git"
    )
    with pytest.raises(ValueError):
        policy.Scan(tmp_path).push("origin", "https://example.org/dreamhost-mcp.git")


def test_missing_tool(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "denylist", tuple)
    monkeypatch.setattr(policy.Scan, "tree", lambda self: None)
    monkeypatch.setattr(policy.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError):
        run(["staged"])


def test_bad_attribution(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "denylist", tuple)
    with pytest.raises(ValueError):
        policy.Scan(tmp_path).attribution("example-user <example-user" + "@example.org>")
