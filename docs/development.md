# Development

Use a fresh checkout with an HTTPS origin ending in `/dreamhost-mcp.git`.
Create and activate a virtual environment named `.venv`. Install
`python -m pip install -e ".[dev]"` and a verified Gitleaks 8.30.1 executable
on PATH. Set repository-local Git user.name to your GitHub login and user.email
to the matching approved GitHub noreply address. Review the destination
independently, then run `python scripts/install_hooks.py <reviewed-origin-url>`.
This pins the destination locally and activates the versioned hooks; do not
replace them with generated hooks.

Optionally put one private literal per line in `denylist.txt` next to the file
reported by `dreamhost-mcp config-path`. Matching is case insensitive. Keep
the file private and outside the checkout. Never add its contents to CI.

Stage only intended changes. Review filenames, content, messages, attribution
and refs across all revisions. Run:

```sh
pre-commit run --all-files
ruff format --check .
mypy
python -m pytest
python -m build
python -m pip_audit --skip-editable
python scripts/privacy_scan.py history
```

The index, commit message and outgoing history are checked separately. The
scanner reads Git objects including deleted revisions, rejects unexpected
formats and runs Gitleaks on temporary copies with neutral filenames. Use a
private temporary directory. Missing tools, shallow history or failed scans
block publication. Fix findings at their source before retrying. Only use a
complete clone. Never add exceptions for private material. Public CI runs
mock-only tests. No automatic package publication.
