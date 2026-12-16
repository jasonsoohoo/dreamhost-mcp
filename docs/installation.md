# Installation

Use Python 3.11+ and an accessible Windows Credential Manager, macOS Keychain,
or Linux Secret Service session with an unlocked collection. From the source
root use `uv tool install .` or `pipx install .`. No registry release is required.
Alternatively use a dedicated virtual environment, `python -m pip install .`,
and replace the CLI name below with `python -m dreamhost_mcp`.

Create a dedicated key with only the scopes in [Tools](tools.md) that you need.
Run `dreamhost-mcp auth setup` in an interactive terminal. Use
`dreamhost-mcp auth status` to check storage, not validity.
Use `dreamhost-mcp auth rotate` to replace an existing key, then revoke the
old key at DreamHost. `dreamhost-mcp auth remove` deletes only the local copy.
All four commands accept `--profile example-user` after the action.

Configure an MCP client to launch `dreamhost-mcp serve` with no environment
overrides. For Codex: `codex mcp add dreamhost-readonly -- dreamhost-mcp serve`.
Restart the client to refresh available tools. Use the same OS user and vault
session for setup and execution.

After [configuration](configuration.md), run `dreamhost-mcp check` privately.
It performs live GETs, reporting only operation names and status codes.
It checks identity, permissions, capabilities, enabled discovery and the first
allowed domain (website and DNS) and server. Disabled resources are skipped.
Never run this command in CI or publish its output.
