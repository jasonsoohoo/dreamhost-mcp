"""Inspect Git objects, not working-tree copies. Never print matching text."""

import ipaddress
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from platformdirs import user_config_path
from publicsuffixlist import PublicSuffixList

SUFFIXES = PublicSuffixList(accept_unknown=False)
PUBLIC = {
    "example.com",
    "example.net",
    "example.org",
    "api.dreamhost.com",
    "developers.dreamhost.com",
    "github.com",
    "pypi.org",
    "users.noreply.github.com",
}
DOCUMENTATION = {"192.0.2.10", "198.51.100.10", "203.0.113.10", "2001:db8::1"}
RULES = {
    "absolute-path": r"(?i)(?:\b[a-z]:[\\/]|(?<!\w)\\\\[a-z0-9._-]+\\|(?<![:/a-z0-9])/(?:home|users|root|mnt|opt|var|private|tmp|work|workspace|projects|dev|srv|source|code|volumes)/)",
    "email": r"(?i)[\w.+-]+@[\w.-]+\.[a-z]{2,}",
    "machine-id": r"(?i)\b(?:S-1-5-21-\d+|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|(?:desktop|laptop)-[a-z0-9]{5,})\b",
    "private-key": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    "authentication": r"""(?i)(?:\b(?:authorization|cookie|set-cookie)\s*:\s*\S|\bbearer\s+[a-z0-9._~+/=-]{5,}|(?:api[_-]?key|password|secret|token)\s*[:=]\s*["']?[a-z0-9+/_-]{8,})""",
    "environment": r"(?m)^(?:export\s+)?[A-Z][A-Z0-9_]{2,}=\S",
    "response-dump": r'(?i)"(?:apiKey|serviceInstanceId|isProtected|requestId|createdAt|data)"\s*:',
    "unsafe-control": r"[\x00-\x08\x0b\x0c\x0e-\x1f\u202a-\u202e\u2066-\u2069]",
}
HOST = re.compile(r"(?i)(?<![\w-])(?:[a-z0-9][-a-z0-9]*\.)+[a-z][-a-z0-9]*\b")
SENSITIVE = re.compile(
    r"(?i)(?:^|/)(?:\.env.*|\.aws|\.ssh|\.vscode|\.idea|\.venv|config\.toml|denylist.*|\.?mcp\.json|id_rsa.*|id_ed25519.*|.*(?:credentials?|secrets?|keyring|cookies?|response|dump|token).*|.*\.(?:db|sqlite3?|key|pem|pfx|p12|log|har|kdbx|crt|env|bak|zip|exe))(?:/|$)"
)
NOREPLY = re.compile(r"(?i)(?:\d+\+)?([a-z0-9-]+(?:\[bot\])?)@users\.noreply\.github\.com")
OID = re.compile(r"[0-9a-f]{40,64}")
# Known code attributes and project filenames that are also public suffixes.
TECHNICAL = {
    "user.name",
    "user.email",
    "request.url.host",
    "pytest.fail",
    "agents.md",
    "contributing.md",
    "security.md",
    "readme.md",
    "changelog.md",
    "installation.md",
    "development.md",
    "configuration.md",
    "architecture.md",
    "troubleshooting.md",
    "tools.md",
    "client.py",
    "server.py",
    "configuration.py",
    "validation.py",
    "credentials.py",
    "hatchling.build",
    "sensitive.search",
    "match.group",
    "re.search",
    "cfg.domains",
    "operation.website",
    "c.domains",
    "config.domains",
    "http.stream",
    "identity.account.id",
    "meta.total",
    "servers.data",
    "sites.data",
    "v.name",
    "zone.data",
    "credentials.read",
    "app.run",
    "asyncio.run",
    "subprocess.run",
    "client.run",
    "server.name",
    "record.name",
    "account.id",
    "sys.platform",
    "os.name",
    "path.name",
    "response.status_code",
    "sys.stdin",
    "args.command",
    "args.action",
    "args.profile",
    "sys.exit",
    "project.scripts",
    "sys.argv",
}


def findings(line: str, private: tuple[str, ...] = ()) -> set[str]:
    rules = {label for label, pattern in RULES.items() if re.search(pattern, line)}
    if any(term in line.casefold() for term in private):
        rules.add("private-identifier")
    for candidate in re.findall(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<!\w)[a-fA-F0-9:]*:[a-fA-F0-9:]+:[a-fA-F0-9:]*(?!\w)",
        line,
    ):
        try:
            if str(ipaddress.ip_address(candidate)) not in DOCUMENTATION:
                rules.add("ip-address")
        except ValueError:
            pass
    for match in HOST.finditer(line):
        host = match.group().lower()
        if (
            host in PUBLIC
            or (host in TECHNICAL and not line[: match.start()].endswith("://"))
            or host.endswith((".example.com", ".example.net", ".example.org"))
        ):
            continue
        if (
            SUFFIXES.publicsuffix(host)
            or line[: match.start()].endswith("://")
            or host.endswith((".local", ".internal", ".lan"))
        ):
            rules.add("domain")
    # Only the hash field of a pinned public action or verified archive.
    line = re.sub(r"(?<=actions/checkout@)[0-9a-f]{40}(?= # v)", "", line)
    line = re.sub(r"(?<=actions/setup-python@)[0-9a-f]{40}(?= # v)", "", line)
    line = re.sub(r'(?<=echo ")[0-9a-f]{64}(?=  \$RUNNER_TEMP/gl\.tgz")', "", line)
    for word in re.findall(r"[A-Za-z0-9+/=_-]{24,}", line):
        entropy = -sum(n / len(word) * math.log2(n / len(word)) for n in Counter(word).values())
        if entropy >= 4.2 or re.fullmatch(r"[0-9a-fA-F]{32,}", word):
            rules.add("entropy")
    return rules


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def denylist() -> tuple[str, ...]:
    path = (user_config_path("dreamhost-mcp", appauthor=False) / "denylist.txt").resolve()
    if path.is_relative_to(Path.cwd().resolve()):
        raise ValueError
    try:
        return tuple(
            s.strip().casefold()
            for s in path.read_text(encoding="utf-8-sig").splitlines()
            if s.strip()
        )
    except FileNotFoundError:
        return ()


def unsafe(path: str) -> bool:
    if path == "src/dreamhost_mcp/credentials.py":
        return False
    return (
        bool(SENSITIVE.search(path))
        or not re.fullmatch(r"[\w./-]+", path)
        or not (
            path.endswith((".py", ".md", ".yaml", ".yml"))
            or path
            in {
                ".gitattributes",
                ".gitignore",
                "pyproject.toml",
                "LICENSE",
                ".githooks/pre-commit",
                ".githooks/commit-msg",
                ".githooks/pre-push",
            }
        )
    )


class Scan:
    def __init__(self, folder: Path):
        self.folder = folder
        self.private = denylist()
        self.failed = False
        self.seen: set[str] = set()
        self.count = 0

    def inspect(self, content: str, label: str = "metadata") -> None:
        self.count += 1
        (self.folder / f"{self.count}.txt").write_bytes(content.encode())
        for number, line in enumerate(content.split("\n"), 1):
            for rule in sorted(findings(line, self.private)):
                print(f"{label}:{number}: {rule}", file=sys.stderr)
                self.failed = True

    def tree(self, rev: str | None = None) -> None:
        entries = git("ls-tree", "-rz", rev) if rev else git("ls-files", "--stage", "-z")
        for entry in entries.decode().split("\0")[:-1]:
            info, path = entry.split("\t", 1)
            mode, second, third = info.split()
            blob = third if rev else second
            if mode not in ("100644", "100755") or (not rev and third != "0"):
                raise ValueError
            self.inspect(path, "filename")
            if unsafe(path):
                print("filename:1: sensitive-file", file=sys.stderr)
                self.failed = True
            if blob not in self.seen:
                data = git("cat-file", "blob", blob)
                self.inspect(
                    data.decode(),
                    "file-" + str(self.count)
                    if findings(path, self.private) or unsafe(path)
                    else path,
                )
                self.seen.add(blob)

    def attribution(self, ident: str) -> None:
        if ident == "GitHub <noreply" + "@github.com>":
            return
        name, sep, address = ident.rpartition(" <")
        match = NOREPLY.fullmatch(address.removesuffix(">"))
        if not sep or not match or name != match[1]:
            raise ValueError("attribution")
        self.inspect(name, "attribution")

    def history(self, tip: str) -> None:
        if git("rev-parse", "--is-shallow-repository").strip() != b"false":
            raise ValueError
        revisions = git("rev-list", tip).decode().splitlines()
        if not revisions:
            raise ValueError
        for rev in revisions:
            raw = git("cat-file", "commit", rev).decode()
            headers, message = raw.split("\n\n", 1)
            for line in headers.splitlines():
                if line.startswith(("author ", "committer ")):
                    self.attribution(line.split(" ", 1)[1].rsplit(" ", 2)[0])
                elif not line.startswith(("tree ", "parent ", "gpgsig ", " ")):
                    self.inspect(line)
            self.inspect(message)
            self.tree(rev)

    def push(self, remote: str, url: str) -> None:
        expected = git("config", "--local", "--get", "dreamhost.destination").decode().strip()
        if (
            remote != "origin"
            or url != expected
            or not destination(url)
            or git("remote", "get-url", "--push", "origin").decode().strip() != url
        ):
            raise ValueError
        for update in sys.stdin:
            source, oid, target, _ = update.split()
            self.inspect(source)
            self.inspect(target)
            if not OID.fullmatch(oid) or not target.startswith(("refs/heads/", "refs/tags/")):
                raise ValueError
            if git("cat-file", "-t", oid).strip() == b"tag":
                tag = git("cat-file", "tag", oid).decode()
                head, body = tag.split("\n\n", 1)
                if not head.splitlines()[1] == "type commit":
                    raise ValueError
                for line in head.splitlines()[2:]:
                    if line.startswith("tagger "):
                        self.attribution(line[7:].rsplit(" ", 2)[0])
                    else:
                        self.inspect(line)
                self.inspect(body)
            self.history(oid + "^{commit}")


def destination(url: str) -> bool:
    return bool(re.fullmatch(r"https://github\.com/[a-zA-Z0-9-]+/dreamhost-mcp\.git", url))


def run(args: list[str]) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        scan = Scan(Path(tmp))
        match args:
            case ["staged"]:
                scan.tree()
            case ["message", filename]:
                scan.inspect(Path(filename).read_text(encoding="utf-8"))
                for role in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
                    scan.attribution(git("var", role).decode().strip().rsplit(" ", 2)[0])
            case ["history"]:
                scan.inspect(git("for-each-ref", "--format=%(refname)").decode())
                scan.history("--all")
            case ["push", remote, url]:
                scan.push(remote, url)
            case _:
                raise ValueError
        exe = shutil.which("gitleaks")
        if not exe:
            raise RuntimeError
        result = subprocess.run(
            [exe, "dir", "--redact", "--ignore-gitleaks-allow", "--no-banner", "."],
            cwd=tmp,
            env={k: v for k, v in os.environ.items() if not k.upper().startswith("GITLEAKS_")},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode:
            print("Gitleaks blocked publication", file=sys.stderr)
            return 1
        if scan.failed:
            return 1
        print(f"Privacy and Gitleaks passed ({len(scan.seen)} unique blobs)")
        return 0


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except Exception:
        sys.exit("Scan incomplete: check tools, destination, history, attribution and input.")
