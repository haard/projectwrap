# pwrap

pwrap wraps project shell environments in bubblewrap sandboxes, and aims to
_limit the blast radius_ of e.g. supply chain attacks and protect your production
infrastructure from your sloppy side project.



### Why ###

I got tired of my ad-hoc fish bwrap scripts, I'm increasingly worried about supply chain attacks, 
and Claude Code "auto mode" is just not made to run without isolation.

If every side project feels like a potential vector — one [npm|pip|cargo] install away from pwned AWS credentials,
and custom-wrapping with bwrap and some vault product feels too fragile or too much work, pwrap might help.

### Status ###

pwrap _works_ but has not been tested by anyone but me, and has not been
reviewed/audited by anyone except Opus 4.6 and codestral. pwrap comes with
_absolutely no warranty_.


**Does:**
- Launches sandboxed shells with per-project filesystem isolation
- Hides sensitive paths (credentials, configs, SSH keys) via tmpfs overlays
- Exposes only what each project needs (whitelisting)
- Mounts gocryptfs encrypted volumes inside isolated namespaces
- Runs init scripts for venv activation, aliases, setup

**Doesn't do:**
- Network filtering (it's all-or-nothing via `unshare_net`)
- Container-level isolation (no cgroups, no seccomp, no resource limits)
- Package management or dependency resolution
- Protect you from your own misconfiguration
- Protect you from `root`

**Dependencies:** Python 3.11+ (stdlib only, no pip dependencies),
[bubblewrap](https://github.com/containers/bubblewrap) ≥ 0.4 for sandboxing
(encrypted volumes need `--unshare-user` / `--uid` support to drop back to
the real uid inside the sandbox),
[gocryptfs](https://nuetzlich.net/gocryptfs/) for encrypted volumes.

**Design principles:**
- **Reviewable** — small codebase, no pip dependencies, no magic
- **Fail fast** — invalid config is an error, not a warning
- **Explicit over convenient** — no implicit defaults that hide security decisions
- **Init scripts as the extension point** — venv, aliases, setup

#### Installation ####

pwrap has no pip dependencies — only the standard library. 
Installing from source lets you see what you are running and is preferred:

```bash
git clone https://github.com/haard/projectwrap
cd projectwrap
# this is where you can still safely review the code before running
pip install --no-deps .
```

Or from PyPI if you prefer convenience: `pipx install projectwrap`

Check optional dependencies with `pwrap --check-deps`.

#### Quick Start ####

```bash
pwrap --guide ~/projects/myproject  # guided setup: answer questions, get a working config
pwrap myproject                     # launch sandboxed shell
```

Or use the template-based approach:

```bash
pwrap --new ~/projects/myproject    # creates config + init script
# edit ~/.config/pwrap/myproject/project.toml and init script
pwrap myproject                     # launch sandboxed shell
```

On first run, `--new` creates editable templates in `~/.config/pwrap/`. Edit them
to set your defaults, then run `--new` again.

#### Guided Setup ####

`pwrap --guide <dir>` walks you through converting an existing folder into a
pwrap config. It auto-detects project features (venv, Docker, `.env` files,
git, language) and asks targeted questions:

- Project name and shell
- Sandbox on/off
- Docker access (auto-detects the socket on your host; on WSL2 the question
  is always asked since Docker Desktop may not be running yet)
- Network isolation
- **WSL detection** — asks about Windows drive access (`/mnt`), and
  auto-whitelists `/mnt/wsl/resolv.conf` for DNS when network is not isolated
- Clean environment
- Encrypted vault for secrets (`.env` files, shell history, Claude state)
- **HOME inside the vault** — set `HOME` to `vault/.home` so all shell/tool
  state is encrypted at rest
- Home paths to whitelist (shell config, git, SSH, etc.)
- Venv activation in the init script

```bash
pwrap --guide ~/projects/myproject
# Detected: Python venv (.venv/), Docker (compose/Dockerfile), env files (.env)
#   Project name [myproject]:
#   Shell [/usr/bin/fish]:
#   Enable sandbox isolation? [Y/n]:
#   Need access to Docker? (exposes docker socket = root on host) [y/N]:
#   Isolate network? (no internet access in sandbox) [y/N]:
#   → WSL detected.
#   Need access to Windows drives (/mnt/c, /mnt/d, ...)? [y/N]:
#   → Whitelisting /mnt/wsl/resolv.conf for DNS resolution.
#   Clean environment? (only PATH/HOME/USER/SHELL/TERM/LANG pass through) [Y/n]:
#   Use encrypted vault (gocryptfs) for secrets? [y/N]:
#   ...
# Created: ~/.config/pwrap/myproject/project.toml
# Launch with: pwrap myproject
```

You can also pass the name and shell non-interactively:

```bash
pwrap --guide ~/projects/myproject myproject --shell /bin/bash
```

#### Examples ####

##### Basic sandboxed project #####

`~/.config/pwrap/myproject/project.toml`:
```toml
[project]
name = "myproject"
dir = "~/projects/myproject"
shell = "/usr/bin/fish"

[sandbox]
enabled = true
blacklist = [  # can't be accessed at all from the sandbox
    "~",                      # deny-by-default home (default template)
    "/mnt",                   # WSL Windows drives (default template)
    "~/projects/",            # hide all other projects
]
whitelist = [  # read-only exceptions to the blacklist
    "~/.config/fish",         # shell config
    "~/.gitconfig",
    "~/.kube/myproject",      # per-project kubeconfig
    "~/.ssh/myproject_ed25519",
    "~/.ssh/known_hosts",
]
```

`~/.config/pwrap/myproject/init.fish`:
```fish
source .venv/bin/activate.fish
set -gx KUBECONFIG ~/.kube/myproject/config
set -gx GIT_SSH_COMMAND "ssh -i ~/.ssh/myproject_ed25519 -o IdentitiesOnly=yes"
```

The config directory (`~/.config/pwrap`) is always blacklisted automatically — code
inside the sandbox cannot read own or other project configs. The project directory
is always whitelisted and writable, even if a parent is blacklisted; only paths listed
in `readonly` (see [Protect `.git` from an agent](#protect-git-from-an-agent)) are
read-only inside it.

##### Encrypted AI chat history #####

Keep aichat/Claude chat history encrypted at rest, decrypted only inside the
sandbox.

**Setup:**
```bash
mkdir -p ~/.config/pwrap/myproject/encrypted
gocryptfs -init ~/.config/pwrap/myproject/encrypted
```

**Config** (`project.toml`):
```toml
[project]
name = "myproject"
dir = "~/projects/myproject"
shell = "/usr/bin/fish"

[sandbox]
enabled = true

[encrypted]
cipherdir = "encrypted"
mountpoint = "~/projects/myproject/vault"

# Big Hammer approach to move history files, nvm envs etc:
# Note: XDG_DATA_HOME can only affect the shell itself if set here
# not in init script
[env]
XDG_DATA_HOME = "vault/.config"
```

**Init script** (`init.fish`):
```fish
set -gx AICHAT_CONFIG_DIR vault/aichat

```

##### Claude Code in sandbox #####

Claude Code writes state to several paths under `~/` (`~/.claude`,
`~/.claude.json.lock`, `~/.local/state/claude`, `~/.cache/claude-cli-nodejs`,
`~/.npm`). Rather than making each of these writable, redirect all of Claude's
state into the project directory:

```toml
[env]
CLAUDE_CONFIG_DIR = "vault/claude"   # or any writable path inside the sandbox
```

This gives each project its own Claude state (settings, history, MCP logs) —
no leakage between sandboxed projects. With an `[encrypted]` volume, Claude's
state is encrypted at rest.

##### Clipboard in sandbox (tmux) #####

Do not expose the tmux socket (`/tmp/tmux-<uid>`) to the sandbox: anything
that can reach it can run commands in your other panes, outside the sandbox.
Without the socket, apps that see `$TMUX` set (such as Claude Code) try to
use it and hang, so clear the variables instead:

```toml
[env]
TMUX = ""
TMUX_PANE = ""
```

TUI apps then copy by writing an OSC 52 escape sequence to the terminal.
pwrap relays it unchanged, but tmux's default `set-clipboard external` drops
OSC 52 from applications. To let copies reach the system clipboard:

```
# ~/.tmux.conf
set -g set-clipboard on
```

This lets any program in any pane, including code inside a sandbox, write to
the system clipboard, which opens the door to clipboard poisoning (a planted
command pasted into a host shell). Keep `get-clipboard` at `off` or `buffer`
so panes cannot read the clipboard back.

##### AI agent with isolated home #####

AI agents write to many paths under `~/` that change between versions. Instead of whitelisting each
path individually, set `HOME` to a fake home directory inside the project:

```toml
[project]
name = "agent-project"
dir = "~/projects/agent-project"
shell = "/usr/bin/fish"

[sandbox]
enabled = true
writable = [
    "/tmp/.X11-unix",             # X11 socket (if needed)
]

[env]
HOME = "~/projects/agent-project/.home"
TMUX = ""                         # see "Clipboard in sandbox (tmux)"
TMUX_PANE = ""
```

The fake home must exist and be inside a writable path (the project dir is always writable). Create
it before first run:

```bash
mkdir -p ~/projects/agent-project/.home
```

Then install agent tooling inside the sandbox so it sets up in the fake home:

```bash
pwrap agent-project
curl -fsSL https://claude.ai/install.sh | sh   # installs to ~/.local/bin inside fake home
```

To migrate existing agent config (conversation history, settings):

```bash
cp -r ~/.claude ~/projects/agent-project/.home/.claude
```

For encrypted agent state, place the fake home inside a vault:

```toml
[sandbox]
enabled = true

[encrypted]
cipherdir = "encrypted"
mountpoint = "~/projects/agent-project/vault"

[env]
HOME = "~/projects/agent-project/vault/.home"
```

Now all agent data is encrypted at rest and automatically locked when the sandbox exits.

##### Protect `.git` from an agent #####

Some paths in a checkout hold code that later runs in your own, unsandboxed shell, and git does
not show changes to them: `.git/config` (`core.hooksPath`, `core.fsmonitor`, aliases, filter
drivers), `.git/hooks`, husky's `.husky/`, `node_modules/` or a venv inside the project. The
project dir is writable, so code in the sandbox can change them. `readonly` binds paths inside
the project dir (or inside a `writable` entry) read-only:

```toml
[sandbox]
enabled = true
readonly = [
    "~/projects/myproject/.git",
    "~/projects/myproject/.husky",
]
```

Protect all of `.git`: a mountpoint can't be renamed, so this also stops the sandbox from
renaming `.git` away and creating a new one. `git commit` then fails inside the sandbox; commit
from your own shell. Listing only `.git/config` and `.git/hooks` does **not** protect them: the
sandbox can rename `.git` (the binds move with it) and create a new `.git` with its own config
and hooks.

Entries must exist and be absolute paths strictly under the project dir or a `writable` entry,
with no symlinks between that dir and the entry (anything there is writable from the sandbox, so
a symlink may have been planted by an earlier session). Entries under the `[encrypted]`
mountpoint are not supported: the vault is mounted after the sandbox is set up. An entry must
not contain a `writable` entry or the vault mountpoint either, since the read-only bind would
cover it. Any violation aborts the launch, and so does a missing entry: `pwrap --new` and
`pwrap unpack` never comment out `readonly` entries.

`readonly` stops writes from the sandbox from then on; it does not vet what is already there.
Content an earlier session changed stays as it is, and two kinds of link keep a protected path
writable:

- a symlink inside the entry pointing at a writable file (e.g.
  `.git/hooks/pre-commit -> ../../scripts/pc`): the sandbox edits the target;
- a hardlink to a protected file elsewhere in the project (`ln .git/config notes.txt`): the
  read-only bind covers the path, not the file, so writing `notes.txt` changes `.git/config`.

Add `readonly` on a fresh checkout, or check first:

```bash
find ~/projects/myproject/.git -type l                  # symlinks
find ~/projects/myproject/.git -type f -links +1        # hardlinked files
```

`git clone --local` hardlinks `.git/objects` to the source repo; that's harmless when the source
is outside the sandbox.

This only protects the paths you list. Other files that your own tools act on, such as `.envrc`
(direnv), `mise.toml`/`.tool-versions`, and `.vscode/` or `.idea/` settings, stay writable
unless listed. The checks run before bwrap starts, so a sandbox session of the same project that
is already running could swap a checked path for a symlink in between.

##### Encrypted vault, minimal sandbox rules #####

Minimal sandbox configuration — no custom blacklists or whitelists, no
`clean_env`. The goal is to keep secrets (kubeconfig, shell history, LLM
chat logs) encrypted at rest and isolated per project, without locking down
the rest of the environment.

```toml
[project]
name = "myproject"
dir = "~/projects/myproject"
shell = "/usr/bin/fish"

[sandbox]
enabled = true

[encrypted]
cipherdir = "encrypted"
mountpoint = "~/projects/myproject/vault"

[env]
KUBECONFIG = "vault/kubeconfig"
CLAUDE_CONFIG_DIR = "vault/claude"
XDG_DATA_HOME = "vault/.config"   # fish history, tool state
```

`init.fish`:
```fish
source .venv/bin/activate.fish
```

`[sandbox] enabled = true` still applies the security defaults below: home
is bound read-only, the config dir is blacklisted, the docker socket is
masked, `/tmp` is a tmpfs, and PID/IPC namespaces are isolated. With no
custom blacklist/whitelist/writable entries, the only writable paths are
the project directory and the vault mountpoint — reads from anywhere else
under home still work, but writes outside those two paths fail. Add entries
to `writable` to poke rw holes in the read-only home if you need them. The
encrypted vault holds project-specific secrets and history that disappear
when the shell exits; `vault/` lives inside the project directory so it's
writable by default.

##### Maximum isolation #####

Default-deny for both filesystem and environment. Nothing is visible or set
unless explicitly allowed.

```toml
[project]
name = "myproject"
dir = "~/projects/myproject"
shell = "/usr/bin/fish"

[sandbox]
enabled = true
clean_env = true                  # only PATH/HOME/USER/SHELL/TERM/LANG
blacklist = [
    "~",                          # hide all dotfiles and home contents
    "/mnt",                       # WSL: hide Windows drives
]
whitelist = [
    "~/.config/fish",             # shell config (read-only)
    "~/.pyenv",                   # python versions (read-only)
]

[env]
XDG_DATA_HOME = ".config"        # fish history, tool state → project dir
```

The project directory is always writable regardless of blacklist. With
`XDG_DATA_HOME` pointing inside it, fish history and XDG-aware tools write
their state there instead of the (hidden) home directory.

##### GUI apps in sandbox #####

To run emacs or other GUI apps inside the sandbox on WSL2:

```toml
[sandbox]
writable = [
    "/tmp/.X11-unix",           # X11 display socket
    "/mnt/wslg/runtime-dir",   # Wayland + PulseAudio
]
```

#### Configuration ####

`pwrap --new` generates a `project.toml` template with all options documented.
The config sections:

| Section | Purpose |
|---|---|
| `[project]` | name, dir, shell |
| `[sandbox]` | blacklist, whitelist, writable, readonly, namespace options |
| `[env]` | environment variables, set before the shell starts |
| `[encrypted]` | gocryptfs cipherdir, mountpoint, shared mode |

`[env]` values are injected via bwrap `--setenv` (sandboxed) or `os.environ`
(non-sandboxed), so the shell sees them from the start — unlike init scripts
which run after the shell is already up. Values starting with `~/` are
expanded. Use `[env]` for variables that tools read at startup (e.g.
`XDG_DATA_HOME`), and init scripts for everything else.

Init scripts (`init.fish` or `init.sh`) run inside the sandbox for venv
activation, aliases, and tool version switching.

##### Encrypted volumes #####

On launch, gocryptfs prompts for the password, mounts the decrypted volume
inside an isolated mount namespace, and launches the sandboxed shell. The
decrypted files are invisible to host processes and disappear when the shell
exits. If you enter the wrong password, gocryptfs exits immediately (no
retry) and pwrap aborts without launching the sandbox. Re-run to try again.

**Environment variables**: `PWRAP_VAULT_DIR` is exported inside any sandbox
with an `[encrypted]` section, pointing at the mountpoint. Use it from init
scripts or app configs to redirect history/state into the vault without
hardcoding paths per project.

**If `id -u` reports 0 inside the sandbox**, your bubblewrap is too old —
run `pwrap --check-deps`. Encrypted vaults need `--unshare-user` / `--uid`
support (bubblewrap ≥ 0.4) to drop back to your real uid.

**Multiple terminals** (`shared = false`, default): each terminal gets an
independent gocryptfs mount. Writes to different files merge on next
session; writes to the same file from two sessions may lose one session's
changes. pwrap warns and prompts for confirmation when a concurrent session
is detected.

**Shared mode** (`shared = true`): the first terminal becomes the
**primary** session. It mounts gocryptfs and stays in the foreground (no
background daemon). Additional terminals prompt for the gocryptfs password
again and attach as children. The primary keeps only a per-session scrypt
verifier of the password in memory — it is never printed, stored, or exposed
inside the sandbox, so it cannot leak out and be re-used from the outside.
When the primary exits, all attached terminals are terminated and the mount
is released.

#### Moving projects between machines ####

```bash
pwrap pack myproject                       # → myproject.pwrap.tar.gz
pwrap pack myproject -o backup.tar.gz      # choose the output path
# ... copy the archive to the other workstation ...
pwrap unpack myproject.pwrap.tar.gz ~/projects/myproject
```

`pack` bundles the project folder, the config (`project.toml` + init scripts),
and the encrypted vault if `[encrypted]` is configured. The vault cipherdir is
ciphertext, so it is safe to move; the gocryptfs password is never stored in
the archive. If the vault is currently mounted, its decrypted contents are
excluded from the project files. `[env]` values are stored in plaintext —
pack prints a warning if your config has any.

`unpack` installs the config into `~/.config/pwrap/<name>/`, unpacks the
project into the given path, and rewrites every config path that pointed
inside the old project directory (`dir`, blacklist/whitelist/writable entries,
`[encrypted]` paths, `[env]` values) to the new location. The rewritten config
is validated before anything is installed: schema errors abort the unpack, and
blacklist/writable entries that don't exist on the new host are commented out
(same behavior as `pwrap --new`). Existing configs or non-empty target
directories are refused unless you pass `--force`.

#### Usage ####

```bash
pwrap                                      # list projects
pwrap myproject                            # launch project
pwrap -v myproject                         # verbose output
pwrap myproject -- make test               # run one command instead of a shell
pwrap --guide ~/projects/myproject         # guided setup for existing folder
pwrap --new ~/projects/myproject           # create config (name = dir basename)
pwrap --new --shell /bin/bash ~/projects/x # specify shell
pwrap pack myproject                       # pack project into an archive
pwrap unpack myproject.pwrap.tar.gz ~/projects/myproject  # unpack on another machine
pwrap --check-deps                         # check optional dependencies
pwrap --version                            # show version
```

##### Running a command #####

`pwrap myproject -- <command> [args...]` runs one command in the project's
sandbox instead of an interactive shell, for scripts, CI jobs and agents
started by other tools. stdin and stdout pass straight through, and the exit
code is the command's.

- It is the same sandbox as the shell: same mounts, same `clean_env` and
  `[env]`. Nothing from the calling environment gets in that wouldn't get
  into the shell. A project without `[sandbox] enabled = true` runs the
  command on the host, as it would the shell; the stderr banner says
  `(sandboxed)` only when it is.
- If the project shell is fish, the command runs from `fish -c`, which reads
  your fish config as usual (keep its output inside `status is-interactive`,
  or it lands on the command's stdout) and then sources `init.fish`. Otherwise it runs
  from bash, which sources `init.bash` or `init.sh`; a project with only
  another shell's init script (say `init.zsh`) is refused rather than run
  without its setup.
- If `cd` or the init script fails, the command does not run: pwrap prints
  `pwrap: init script failed (exit N), command not run` (or the same for
  `cd`) on stderr and exits with that status. In fish, `set`
  keeps the status of the command before it, so an `init.fish` whose last
  real command failed counts as failed even when it ends in `set` lines.
- The command is exec'd, so it must be a program: functions and aliases
  defined in the init script are not available to it, and a command name
  starting with `-` is refused.
- An init script must not `exit`: that ends the shell before the command
  runs, with the init script's exit code.
- stdout belongs to the command: pwrap's messages and init script output go
  to stderr.
- In a sandbox, `--new-session` is always on, whatever the config says, to
  close the TIOCSTI hole for commands started by other tools. The command
  then has no controlling terminal, so interactive programs lose job control;
  use the shell for those.
- `[encrypted]` projects are refused: the vault needs a password typed at a
  terminal.
- To start in a subdirectory, let the command change into it:
  `pwrap myproject -- env -C src make`.

#### Security Defaults ####

When sandboxing is enabled:

- Home is **bound read-only**; only the project directory is writable, except
  paths listed in `readonly` (opt-in, see
  [Protect `.git` from an agent](#protect-git-from-an-agent))
- Config directory (`~/.config/pwrap`) is always blacklisted
- Container engine sockets masked: docker at `/run/docker.sock`,
  `/var/run/docker.sock`, `/run/docker-cli.sock`,
  `~/.docker/desktop/docker-cli.sock`, `~/.docker/run/docker.sock` and the
  WSL Docker Desktop paths under `/mnt/wsl/docker-desktop*`; rootful podman,
  containerd, CRI-O and BuildKit at `/run/podman/podman.sock`,
  `/run/containerd/containerd.sock`, `/run/crio/crio.sock` and
  `/run/buildkit/buildkitd.sock`. Where one of these is accessible to you, it
  is a full escape to root. Binding a socket read-only does not help, since
  `connect()` still works on it, so pwrap binds `/dev/null` over it instead
  (`connect()` then fails with `ENOTSOCK`). Rootless sockets under
  `/run/user/<uid>` are hidden with the XDG runtime dir. Override via
  `writable` to enable docker access.
- WSL interop masked on WSL: `/run/WSL` (the interop sockets) is hidden,
  `/init` is replaced with `/dev/null` and `WSL_INTEROP` is unset. A Windows
  program started from the sandbox runs as your Windows user, outside bwrap,
  and can access the distro's files through `\\wsl.localhost`, bypassing the
  blacklist. Blacklisting
  `/mnt` does not prevent this. Set `wsl_interop = true` to allow it
- Default template uses **deny-by-default home**: `blacklist = ["~", "/mnt"]`
  hides every dotfile and WSL Windows drives, and `whitelist` binds shell
  config and `~/.gitconfig` back read-only. Add paths to `whitelist` (ro)
  or `writable` (rw) for what your project needs
- Default template sets `clean_env = true` — host env is cleared except for
  `PATH/HOME/USER/SHELL/TERM/LANG`; pass others through with `[env]` to
  prevent accidental leakage of `ANTHROPIC_API_KEY`, `AWS_*`, `GH_TOKEN`, etc.
- PID and IPC namespaces are isolated
- Interactive launches run on a pty allocated by pwrap itself: terminal
  resizes (e.g. tmux window resizes) propagate into the sandbox immediately
  (`stty size` and full-screen TUIs stay in sync). The sandbox only sees
  pwrap's own pty — host `/dev` and `/dev/pts` are never bound in, so host
  pty nodes (TIOCSTI injection targets) stay unreachable
- TIOCSTI injection blocked automatically on kernels < 6.2
- XDG runtime directory isolated (D-Bus, Wayland, keyring sockets)
- Sandbox dies with parent process
- Encrypted volumes mount in isolated namespace (invisible on host)
- Writable, blacklist and readonly paths must exist on the host; missing entries
  abort with a single aggregated error listing every missing path

##### WSL users #####

`/etc/resolv.conf` on WSL is a symlink into `/mnt/wsl`, so blacklisting
`/mnt` breaks DNS inside the sandbox. Fix it with a **narrow** whitelist:

```toml
whitelist = [
    "/mnt/wsl/resolv.conf",
]
```

**Do not** whitelist the whole `/mnt/wsl` tree — it contains the Docker
Desktop engine socket at `/mnt/wsl/docker-desktop-bind-mounts/<distro>/docker.sock`
and various `shared-sockets/*.sock`, all reachable with `curl --unix-socket`
once they're visible inside the sandbox. A reachable docker socket is a full
root escape. The socket mask covers these paths by default, but only if
you don't re-expose them writable via `/mnt/wsl`.

Windows programs (`code .`, `explorer.exe`, `clip.exe`) don't start inside the
sandbox unless you set `wsl_interop = true` in `[sandbox]`. That also restores
`wslpath`, which is a symlink to `/init`. Only enable it for projects that need
it: anything in the sandbox can then run code as your Windows user, outside the
sandbox. Binding `/run/WSL` or `/init` via `whitelist`/`writable` without it is
an error.

Run your editor from inside the sandbox if it has any capacity to run
linters, hooks, or anything else from the project environment. A
super-protected terminal does nothing if a malicious `.pth` can escape
via your linter.

**Snap-packaged tools won't run inside the sandbox.** `snap-confine` is setuid
and requires Linux capabilities (`cap_dac_override` and friends) that bwrap
strips. You'll see errors like `required permitted capability cap_dac_override
not found in current capabilities`. Prefer apt or upstream installs — e.g. for
`gh`, use [GitHub's apt repo](https://github.com/cli/cli/blob/trunk/docs/install_linux.md)
rather than `snap install gh`. Same applies to any snap binary (VS Code,
Firefox, etc.) you want to use inside a pwrap shell.

#### Shell Completions ####

```bash
# Fish
cp completions/project.fish ~/.config/fish/completions/pwrap.fish
# Bash
cp completions/project.bash /etc/bash_completion.d/pwrap
# Zsh
cp completions/_project ~/.local/share/zsh/site-functions/_pwrap
```

#### Development ####

```bash
poetry install              # install with dev dependencies
poetry run pytest           # run tests
poetry run ruff check src/  # lint
poetry run mypy src/        # type check
```

#### License ####

MIT
