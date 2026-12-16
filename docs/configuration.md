# Private policy

Run `dreamhost-mcp config-path`. Create the indicated parent directory outside
any checkout with access restricted to your OS user, then create the TOML file.
Missing file means defaults; invalid values and unknown keys fail closed.
The server reloads policy for each call. Never put a key in this file.

Synthetic opt-in example:

```toml
profile = "default"
domains = ["example.com"]
servers = ["example-server"]
discover_websites = false
discover_servers = false
timeout = 10
retries = 1
redact_dns = true
logging = "off"
```

Both lists default to empty. Detail requires an exact entry, even with discovery
enabled. Use lowercase ASCII or Punycode without a trailing dot. Server names
are lowercase letters, digits, underscores or hyphens starting with an
alphanumeric (32 characters maximum); profiles follow the same rule up to 48.
Discovery is independent for each list. **Enabling discovery with an empty
list exposes all names of that kind.** A nonempty list filters returned names;
the API may still send other names to this local process. Paging offsets can
reveal that more resources exist. Policies apply to the selected profile;
review both lists before switching accounts.

Timeout is 1–30 seconds per network operation. Retries range from 0 to 3.
Setting `redact_dns = false` exposes non-TXT record values to the MCP client.
TXT values and structured record fields are never returned. Logging can be
`"off"` or `"errors"` (static error codes to stderr only).
