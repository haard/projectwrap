# Contributing to pwrap

Thanks for considering a contribution. pwrap is a security tool, so the bar for changes is
"reviewable and obviously correct" rather than "convenient". Please read this before opening an
issue or pull request.

## Goals

- **Limit blast radius** — isolate each project's filesystem and environment so a compromised
  dependency or tool cannot reach credentials or other projects.
- **Zero runtime dependencies** — Python standard library only. Changes that add a pip runtime
  dependency will not be accepted.
- **Reviewable** — a small codebase anyone can read before running it. No magic.
- **Fail fast** — invalid config is an error, not a warning.
- **Explicit over convenient** — no implicit defaults that hide security decisions.
- **Init scripts as the extension point** — venv activation, aliases and project setup belong in
  init scripts, not in pwrap.

## Non-goals

See also "Doesn't do" in the [README](README.md#status).

- General-purpose container isolation: cgroups, resource limits, broad seccomp profiles. Narrow
  rules that close a specific escape are in scope, e.g.
  [#85](https://github.com/haard/projectwrap/issues/85).
- Package management or dependency resolution.
- Protecting you from your own misconfiguration, or from `root`.
- Features that an init script can already do.
- Defaults that silently weaken isolation, even if they are more convenient.

If you are unsure whether an idea fits, open an issue before writing code.

## Current limitations

- Network access is all-or-nothing today (`unshare_net`). Egress allowlisting is tracked in
  [#27](https://github.com/haard/projectwrap/issues/27).

## Before you start

- **Small fixes** (typos, obvious bugs): a pull request is fine.
- **Anything else**: open an issue first so we can agree on the approach.
- **Changes to sandboxing or vault code** (`build_bwrap_args()` in `core.py`, `vault.py`,
  `pty_runner.py`) get extra scrutiny. Explain the security impact in the pull request, and
  read the security sections of the [README](README.md) and [AGENTS.md](AGENTS.md) first.
- **Security vulnerabilities**: do not open a public issue. See [SECURITY.md](SECURITY.md).

## Development

Setup, code style and test conventions are documented in [AGENTS.md](AGENTS.md). In short:

```bash
poetry install
poetry run pytest
poetry run ruff check .
poetry run mypy src/project_wrap tests
```

All three checks must pass. New behaviour needs tests; validation errors are tested with
`pytest.raises(SystemExit)`.

## Commits and pull requests

- **Signed commits are required** — `main` rejects unsigned commits. GPG and SSH signing both
  work; see GitHub's guide on
  [signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
- Keep commits focused, with short one-line messages describing the change.
- Update [CHANGELOG.md](CHANGELOG.md) for user-facing changes.
- One topic per pull request.

## AI-assisted contributions

AI-assisted contributions are welcome, but you are responsible for the change: you must
understand it, have run it, and be able to answer review questions about it. [AGENTS.md](AGENTS.md)
is the context file for coding agents.
