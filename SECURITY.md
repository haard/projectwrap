# Security policy

## Reporting a vulnerability

Please **do not** report security issues in public issues, pull requests or discussions.

Report them privately via GitHub's
[private vulnerability reporting](https://github.com/haard/projectwrap/security/advisories/new).
Include the pwrap version, your kernel and bubblewrap versions, a redacted config, and steps to
reproduce.

pwrap is maintained by one person; responses are best effort.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope, for example:

- Escaping the sandbox, or reaching paths that the config hides (blacklist, `~/.config/pwrap`).
- Writing to paths that should be read-only.
- Reaching a docker socket or other host sockets from inside the sandbox.
- Reaching host services through channels that bypass namespaces (e.g. AF_VSOCK).
- Vault passwords leaking to the command line, environment, disk or other processes.
- Decrypted vault contents being reachable from outside the sandbox.
- Config validation that can be bypassed (path traversal, permission checks).

Out of scope:

- The non-goals listed in [CONTRIBUTING.md](CONTRIBUTING.md#non-goals), such as resource limits,
  misconfiguration by the user, and attacks from `root`.
- Outbound network access when `unshare_net = false`. That is the documented default, not a bug.
