import argparse
import asyncio
import logging
import sys
from typing import Never

from . import credentials
from .configuration import ROOT, settings
from .server import invoke, serve


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid arguments. See --help.\n")


def check() -> int:
    cfg = settings()
    checks: dict[str, dict[str, str]] = {
        "get_connection_status": {},
        "get_identity": {},
        "get_permissions": {},
        "get_capabilities": {},
    }
    if cfg.discover_websites:
        checks["list_websites"] = {}
    if cfg.discover_servers:
        checks["list_servers"] = {}
    if cfg.domains:
        for name in ("get_website", "get_dns_records"):
            checks[name] = {"domain": cfg.domains[0]}
    if cfg.servers:
        checks["get_server"] = {"server": cfg.servers[0]}
    success = True
    for name, args in checks.items():
        result = invoke("dreamhost_" + name, args)
        print(name, result.get("error", "ok"))
        if "error" in result:
            success = False
            if name == "get_connection_status":
                return 1
    return int(not success)


def main() -> int:
    logging.disable(logging.CRITICAL)
    parser = Parser(prog="dreamhost-mcp", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command")
    auth = commands.add_parser("auth", allow_abbrev=False)
    auth.add_argument("action", choices=["setup", "status", "rotate", "remove"])
    auth.add_argument("--profile")
    commands.add_parser("config-path")
    commands.add_parser("check", help="Run live read checks under local policy")
    commands.add_parser("serve")
    args = parser.parse_args()
    try:
        if args.command == "auth":
            print(credentials.manage(args.action, args.profile or settings().profile))
        elif args.command == "config-path":
            print(ROOT / "config.toml")
        elif args.command == "check":
            return check()
        else:
            asyncio.run(serve())
    except (Exception, KeyboardInterrupt):
        print("Operation failed. Check configuration, profile state and OS vault.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
