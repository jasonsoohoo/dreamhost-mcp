# Boundaries

The official Python MCP SDK handles stdio. Strict input models reject extra
keys and invalid identifiers before vault access. A fixed operation table,
local gates and effective scope checks precede resource reads. The HTTP client
constructs only allowlisted v1 paths with HTTP authentication (Bearer), certificate
verification, no ambient proxy configuration, no redirects and no shared cookies.

Transient transport errors, 429 and selected 5xx statuses use bounded backoff.
Integer Retry-After delays up to five seconds are honored; longer or unsupported
delays stop the request. Responses are capped at two million bytes. Strict
models validate consumed fields; unknown fields are dropped, not passed through.
Filtering and projections happen in memory. No list item, URL, DNS value or
pagination hint causes a follow-up request. The client must request each page.
No persistent cache, listener, database or live fixture collection is used.
