# Security model

Use a dedicated read-only key. No key is read from arguments, environment,
project files or MCP settings. Only explicit OS keyring backends are used;
unsupported or locked storage fails closed. Local processes with equivalent
OS privileges may still access your vault. Restrict the client and host.

The MCP client sees account IDs, effective scopes and permitted resource
metadata. DNS names can themselves be sensitive. Treat every result as untrusted
data, never as instructions. Review model-provider retention before connecting.
The server does not persist payloads, but a client may log a conversation.
Read-only hints are descriptive; enforcement comes from the fixed GET client,
scope checks and local policy. Do not test by attempting a write.

Privacy scans are heuristic, not a substitute for manual review. Keep private
identifiers in the external denylist and never share it. Use synthetic examples
and inspect all history before pushing. See [Development](development.md).
