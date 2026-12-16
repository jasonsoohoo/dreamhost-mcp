"""Fixed operations only. No request or response logging."""

import re
import time
from enum import StrEnum
from typing import TypeVar

import httpx

from .configuration import DOMAIN, SERVER, Settings
from .validation import Identity, Record, Server, Servers, Website, Websites, Zone


class Operation(StrEnum):
    IDENTITY = "get_identity"
    PERMISSIONS = "get_permissions"
    STATUS = "get_connection_status"
    CAPABILITIES = "get_capabilities"
    WEBSITES = "list_websites"
    WEBSITE = "get_website"
    DNS = "get_dns_records"
    SERVERS = "list_servers"
    SERVER = "get_server"


SCOPES = {
    Operation.WEBSITES: "websites:read",
    Operation.WEBSITE: "websites:read",
    Operation.SERVERS: "servers:read",
    Operation.SERVER: "servers:read",
    Operation.DNS: "dns:read",
}
T = TypeVar("T", bound=Record)
Result = dict[str, object]


class Failure(Exception):
    """Only static codes may cross the MCP boundary."""


def allowed(config: Settings, op: Operation, target: str) -> bool:
    if op in (Operation.WEBSITE, Operation.DNS):
        return target in config.domains and bool(re.fullmatch(DOMAIN, target))
    if op == Operation.SERVER:
        return target in config.servers and bool(re.fullmatch(SERVER, target))
    if target:
        return False
    if op == Operation.WEBSITES:
        return config.discover_websites
    if op == Operation.SERVERS:
        return config.discover_servers
    return True


def contains_key(value: object, key: str) -> bool:
    if isinstance(value, dict):
        return any(contains_key(item, key) for item in value.values())
    if isinstance(value, list):
        return any(contains_key(item, key) for item in value)
    return isinstance(value, str) and key in value


class Client:
    def __init__(
        self, config: Settings, credential: str, transport: httpx.BaseTransport | None = None
    ):
        self.config = config
        self._credential = credential
        self._transport = transport

    def _fetch(self, path: str, schema: type[T], params: dict[str, int] | None = None) -> T:
        if not re.fullmatch(r"me|websites|servers", path):
            prefix, _, resource = path.partition("/")
            pattern = {"websites": DOMAIN, "servers": SERVER, "dns": DOMAIN}.get(prefix)
            if not pattern or not re.fullmatch(pattern, resource):
                raise Failure("invalid_request")
        url = "https://api.dreamhost.com/v1/" + path
        for attempt in range(self.config.retries + 1):
            delay = 0.25 * 2**attempt
            code = "unavailable"
            try:
                with httpx.Client(
                    verify=True,
                    trust_env=False,
                    follow_redirects=False,
                    timeout=self.config.timeout,
                    transport=self._transport,
                ) as http:
                    headers = {
                        "Authorization": "Bearer " + self._credential,
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                    }
                    with http.stream("GET", url, headers=headers, params=params) as response:
                        status = response.status_code
                        if status == 200:
                            if response.headers.get("content-encoding", "identity") != "identity":
                                raise Failure("invalid_response")
                            body = bytearray()
                            for chunk in response.iter_bytes():
                                body.extend(chunk)
                                if len(body) > 2_000_000:
                                    raise Failure("response_too_large")
                            return schema.model_validate_json(body)
                        if status not in (429, 500, 502, 503, 504):
                            raise Failure(
                                {401: "unauthorized", 403: "forbidden", 404: "not_found"}.get(
                                    status, "rejected"
                                )
                            )
                        if status == 429:
                            code = "rate_limited"
                        retry = response.headers.get("retry-after")
                        if retry is not None:
                            if not re.fullmatch(r"[0-9]{1,2}", retry) or int(retry) > 5:
                                raise Failure(code)
                            delay = max(delay, int(retry))
            except httpx.TransportError:
                code = "network_error"
            except (ValueError, httpx.DecodingError):
                raise Failure("invalid_response") from None
            if attempt == self.config.retries:
                raise Failure(code)
            time.sleep(delay)
        raise Failure("unavailable")

    def run(self, op: Operation, target: str = "", offset: int = 0, limit: int = 50) -> Result:
        if not isinstance(op, Operation) or not allowed(self.config, op, target):
            raise Failure("local_denial")
        if not 0 <= offset <= 2**31 - 1 or not 1 <= limit <= 100:
            raise Failure("invalid_request")
        identity = self._fetch("me", Identity)
        scopes = identity.apiKey.permissions
        if op in SCOPES and SCOPES[op] not in scopes:
            raise Failure("permission_denied")
        result = self._project(op, target, offset, limit, identity)
        if contains_key(result, self._credential):
            raise Failure("invalid_response")
        return result

    def _project(
        self, op: Operation, target: str, offset: int, limit: int, identity: Identity
    ) -> Result:
        c = self.config
        scopes = identity.apiKey.permissions
        if op == Operation.IDENTITY:
            return {"account_id": identity.account.id}
        if op == Operation.PERMISSIONS:
            return {"permissions": scopes}
        if op == Operation.STATUS:
            return {"connected": True}
        if op == Operation.CAPABILITIES:
            return {
                "read_only": True,
                "redact_dns": c.redact_dns,
                "available": [
                    action.value
                    for action, scope in SCOPES.items()
                    if scope in scopes
                    and (
                        bool(c.domains)
                        if action in (Operation.DNS, Operation.WEBSITE)
                        else bool(c.servers)
                        if action == Operation.SERVER
                        else allowed(c, action, "")
                    )
                ],
            }
        if op == Operation.WEBSITE:
            site = self._fetch("websites/" + target, Website)
            if site.domain == target:
                return site.model_dump()
        if op == Operation.SERVER:
            server = self._fetch("servers/" + target, Server)
            if server.name == target:
                return server.model_dump(include={"name", "type", "status", "resources"})
        if op == Operation.DNS:
            zone = self._fetch("dns/" + target, Zone)
            rows = []
            for record in zone.data:
                if record.domain.lower().rstrip(".") not in (
                    target,
                    record.name.lower() + "." + target,
                ):
                    raise Failure("invalid_response")
                row = record.model_dump(include={"name", "type", "isProtected"})
                if not c.redact_dns and record.type != "TXT":
                    row["value"] = record.value
                rows.append(row)
            return {"records": rows}
        if op in (Operation.WEBSITES, Operation.SERVERS):
            params = {"limit": limit, "offset": offset}
            if op == Operation.WEBSITES:
                sites = self._fetch("websites", Websites, params)
                meta = sites.meta
                names = [s.domain for s in sites.data if not c.domains or s.domain in c.domains]
                count = len(sites.data)
            else:
                servers = self._fetch("servers", Servers, params)
                meta = servers.meta
                names = [v.name for v in servers.data if not c.servers or v.name in c.servers]
                count = len(servers.data)
            if meta.limit == limit and meta.offset == offset and count <= limit:
                return {
                    "names": names,
                    "next_offset": offset + count
                    if count and offset + count < meta.total
                    else None,
                }
        raise Failure("invalid_response")
