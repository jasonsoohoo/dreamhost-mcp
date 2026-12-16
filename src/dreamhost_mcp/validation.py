from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress

from .configuration import Domain, ServerName

Kind = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")]


class Record(BaseModel):
    model_config = ConfigDict(strict=True)


class Account(Record):
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")


class KeyInfo(Record):
    name: str
    createdAt: AwareDatetime
    permissions: list[Annotated[str, Field(pattern=r"^[a-zA-Z0-9_:-]{1,100}$")]]


class Identity(Record):
    account: Account
    apiKey: KeyInfo


class Website(Record):
    domain: Domain
    type: Kind


class Resources(Record):
    cpuCount: int | None = Field(ge=0)
    ramBytes: int | None = Field(ge=0)
    diskBytes: int | None = Field(ge=0)


class Server(Record):
    name: ServerName
    type: Kind
    status: Literal["up"]
    serviceInstanceId: str = Field(pattern=r"^[1-9][0-9]{0,18}$")
    ip: IPvAnyAddress | None
    location: str | None
    resources: Resources


class Meta(Record):
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    total: int = Field(ge=0)


class Websites(Record):
    data: list[Website]
    meta: Meta


class Servers(Record):
    data: list[Server]
    meta: Meta


class DNSRecord(Record):
    name: str = Field(pattern=r"^[a-zA-Z0-9_.@*-]{1,253}$")
    domain: str
    value: str
    type: Literal["A", "AAAA", "CNAME", "MX", "NAPTR", "PTR", "SRV", "TXT", "NS", "ALIAS", "CAA"]
    fields: dict[str, object]
    isProtected: bool
    managedBy: str | None


class Zone(Record):
    data: list[DNSRecord]
