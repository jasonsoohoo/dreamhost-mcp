import re
import sys
import warnings
from getpass import GetPassWarning, getpass
from importlib import import_module

from keyring.backend import KeyringBackend

from .configuration import PROFILE

SERVICE = "dreamhost-mcp"
BACKENDS = {
    "win32": "Windows.WinVaultKeyring",
    "darwin": "macOS.Keyring",
    "linux": "SecretService.Keyring",
}


def vault() -> KeyringBackend:
    module, name = BACKENDS[sys.platform].split(".")
    backend: KeyringBackend = getattr(import_module("keyring.backends." + module), name)()
    if backend.priority <= 0:
        raise RuntimeError
    return backend


def valid(value: str) -> str:
    if not (value and value.isascii() and value.isprintable() and " " not in value):
        raise ValueError
    return value


def read(profile: str) -> str:
    return valid(vault().get_password(SERVICE, profile) or "")


def manage(action: str, profile: str) -> str:
    if not re.fullmatch(PROFILE, profile):
        raise ValueError
    store = vault()
    exists = store.get_password(SERVICE, profile) is not None
    if action == "status":
        return "Configured" if exists else "Not configured"
    if action == "remove":
        if exists:
            store.delete_password(SERVICE, profile)
        return "Not configured"
    if action not in {"setup", "rotate"} or exists != (action == "rotate"):
        raise ValueError
    if not sys.stdin.isatty():
        raise RuntimeError
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        value = valid(getpass("DreamHost API key: "))
    store.set_password(SERVICE, profile, value)
    return "Configured"
