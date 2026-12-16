# Public development rules

Read this file before changing anything. Treat every revision, ref, filename,
message, log, issue and artifact as public, including deleted files.

* Never include personal or organizational details, real infrastructure, local
  paths, machine fingerprints, account data, developer configuration, credentials,
  live payloads or authentication results. Only required GitHub ownership and
  approved noreply attribution belong in metadata. Use relative paths,
  platformdirs, example.com and documentation addresses for synthetic examples.
* Keep keys in a supported OS vault only. Never request them in chat or pass
  them through arguments, files, environment, CI, logs or errors. Fail closed.
* Maintain local stdio and GET only. Verify paths, scopes and response shapes
  against https://developers.dreamhost.com/ before changes. Never forward
  arbitrary requests, follow links or redirects, execute returned text, or
  expand local access based on remote data. Keep discovery separate from detail.
* Mock HTTP and vault interactions. Construct fixtures from published schemas;
  never derive them from customer responses. No live tests in CI. Keep any
  authorized live verification local and do not record results here.
* Keep dependencies minimal, maintained, audited and portable. Update user
  guides, security notes, tests and changelog with behavior changes.
* Install local hooks as described in CONTRIBUTING.md. Use generic branch names,
  GitHub noreply attribution and pull requests. Check destination, review the
  full diff and history, run tests, lint, typing, build, audit, privacy checks and
  Gitleaks before publication. Never skip checks. Stop on findings, correct
  unpublished history and rescan. Never change global Git settings.
* Do not publish packages, release artifacts or disclose private findings.
  Obtain authorization before external publication. Follow SECURITY.md.
