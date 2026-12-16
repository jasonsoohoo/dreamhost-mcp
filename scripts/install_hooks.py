"""Pin a reviewed origin and activate only repository-local hooks."""

import subprocess
import sys

from privacy_scan import destination, git


def install(url: str) -> None:
    if not destination(url) or git("remote", "get-url", "--push", "origin").decode().strip() != url:
        sys.exit("Expected the reviewed HTTPS origin for dreamhost-mcp.")
    for key, value in (
        ("core.hooksPath", ".githooks"),
        ("dreamhost.destination", url),
        ("user.useConfigOnly", "true"),
    ):
        subprocess.run(["git", "config", "--local", key, value], check=True)


if __name__ == "__main__":
    install(sys.argv[1])
