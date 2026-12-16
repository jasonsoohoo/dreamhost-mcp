import tomllib
from typing import Annotated, Literal

from platformdirs import user_config_path
from pydantic import BaseModel, ConfigDict, Field

ROOT = user_config_path("dreamhost-mcp", appauthor=False)
PROFILE = r"^[a-z0-9][a-z0-9_-]{0,47}$"
SERVER = r"^[a-z0-9][a-z0-9_-]{0,31}$"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = rf"^(?:{LABEL}\.)+[a-z]([a-z0-9-]{{0,61}}[a-z0-9])?$"
Domain = Annotated[str, Field(pattern=DOMAIN, max_length=253)]
ServerName = Annotated[str, Field(pattern=SERVER)]


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    profile: str = Field(default="default", pattern=PROFILE)
    domains: list[Domain] = Field(default_factory=list)
    servers: list[ServerName] = Field(default_factory=list)
    discover_websites: bool = False
    discover_servers: bool = False
    redact_dns: bool = True
    timeout: float = Field(default=10, ge=1, le=30)
    retries: int = Field(default=1, ge=0, le=3)
    logging: Literal["off", "errors"] = "off"


def settings() -> Settings:
    try:
        with (ROOT / "config.toml").open("rb") as stream:
            return Settings.model_validate(tomllib.load(stream))
    except FileNotFoundError:
        return Settings()
