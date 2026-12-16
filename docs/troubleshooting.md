# Troubleshooting

* Credential unavailable: check the current profile, OS vault session and
  terminal masking. Setup requires an absent entry; rotation requires an existing one.
* Configuration error: compare against the [schema example](configuration.md).
* Local denial: review discovery flags or the exact allowlist; a scope alone is insufficient.
* Unauthorized, forbidden or permission denied: check key validity and scopes privately.
* Rate limited: wait before retrying. Network errors: check TLS and direct connectivity.
* Invalid response: the API may have changed or a field exceeded a safety bound.
  Compare with the official schema, not with a published account capture.
* Empty list: check the next offset. Server reads cover active servers only.
