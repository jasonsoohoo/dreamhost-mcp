# dreamhost-mcp

Inspect DreamHost websites, DNS zones and active servers from an MCP client.
Runs locally over stdio, with no web listener or background service. Uses the
[DreamHost REST v1 API](https://developers.dreamhost.com/). No write tools.

## Quick start

From a reviewed checkout with Python 3.11 or later:

```sh
uv tool install .
dreamhost-mcp auth setup
dreamhost-mcp config-path
dreamhost-mcp check
```

Enter a least-privilege key only at the masked terminal prompt. The default
policy permits identity, status, permissions and capabilities only. Edit the
private file identified by the third command to enable resource access.
Start the server with `dreamhost-mcp serve` from an MCP client. Never give
a client the key. The client may send returned account data to a model.

[Installation](docs/installation.md) · [Configuration](docs/configuration.md) ·
[Tools and scopes](docs/tools.md) · [Architecture](docs/architecture.md) ·
[Security](SECURITY.md) · [Troubleshooting](docs/troubleshooting.md) ·
[Contributing](CONTRIBUTING.md)

MIT licensed. Independent project, not affiliated with DreamHost.
