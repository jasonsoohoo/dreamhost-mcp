# Read operations

All paths are relative to https://api.dreamhost.com/v1. Verified against the
[official OpenAPI document](https://developers.dreamhost.com/spec/external/json?version=v1).
Each permitted call authenticates via GET /me first. No extra scope is needed for /me.

| Tool | GET | Scope | Result |
| --- | --- | --- | --- |
| dreamhost_get_identity | /me | — | Account ID only |
| dreamhost_get_permissions | /me | — | Effective key scopes, including any unused grants |
| dreamhost_get_connection_status | /me | — | Connected flag on success |
| dreamhost_get_capabilities | /me | — | Usable resource operations and redaction mode |
| dreamhost_list_websites | /websites | websites:read | Website names |
| dreamhost_get_website | /websites/{domain} | websites:read | Domain and type |
| dreamhost_get_dns_records | /dns/{domain} | dns:read | Relative names, types, protection, optional values |
| dreamhost_list_servers | /servers | servers:read | Active server names |
| dreamhost_get_server | /servers/{server} | servers:read | Name, type, status and capacity |

Detail tools take a single string named as in braces. List tools accept
`limit` (1–100, default 50) and `offset` (default 0). Request another page
explicitly with `next_offset` until null, even after an empty filtered page.
DNS is not paginated. Other tools take no arguments. Failures return an
`error` code and set the MCP error flag; raw error bodies are never returned.
