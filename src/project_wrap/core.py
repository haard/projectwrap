"""Core functionality for project-wrap."""

from __future__ import annotations

import glob
import os
import shlex
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .deps import require_dep
from .validate import (
    check_config_permissions,
    tiocsti_vulnerable,
    validate_config,
    validate_project_name,
    validate_shell,
)
from .vault import VaultConfig


@dataclass
class ProjectExec:
    """Everything needed to exec into a project environment."""

    display_name: str
    program: str
    argv: list[str]
    is_sandboxed: bool = False
    verbose_info: str | None = None
    vault_config: VaultConfig | None = None


_DOCKER_SOCKET_CANDIDATES = [
    "/run/docker.sock",
    "/var/run/docker.sock",
    "~/.docker/desktop/docker-cli.sock",
    "~/.docker/run/docker.sock",
    # WSL: Docker Desktop exposes the engine under /mnt/wsl, reachable whenever
    # the user whitelists /mnt/wsl (e.g. for resolv.conf). Wildcard matches the
    # distro-named subdir (Ubuntu, Debian, ...) and every shared-socket.
    "/mnt/wsl/docker-desktop-bind-mounts/*/docker.sock",
    "/mnt/wsl/docker-desktop/shared-sockets/*.sock",
]

# WSL interop: binfmt_misc hands Windows executables (MZ magic) to /init, which
# asks the Windows side over a /run/WSL/*_interop socket to start them. The
# Windows process runs as the Windows user, outside bwrap. Hiding /run/WSL is
# what blocks it; masking /init also breaks wslpath (a symlink to /init).
_WSL_INTEROP_DIR = "/run/WSL"
_WSL_INIT = "/init"


def wsl_interop_paths() -> list[Path]:
    """Return the WSL interop paths that exist on this host (empty off WSL)."""
    try:
        osrelease = Path("/proc/sys/kernel/osrelease").read_text().lower()
    except OSError:
        osrelease = ""
    interop_dir = Path(_WSL_INTEROP_DIR)
    if "microsoft" not in osrelease and not interop_dir.is_dir():
        return []
    return [p for p in (interop_dir, Path(_WSL_INIT)) if p.exists()]


def get_config_dir() -> Path:
    """Get the project configuration directory."""
    # Support XDG, fall back to ~/.config
    xdg_config = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config:
        base = Path(xdg_config)
    else:
        base = Path.home() / ".config"
    return base / "pwrap"


def expand_path(path: str) -> Path:
    """Expand ~ and environment variables in path."""
    return Path(os.path.expandvars(os.path.expanduser(path)))



def load_config(name: str) -> dict[str, Any]:
    """Load project configuration."""
    validate_project_name(name)
    config_dir = get_config_dir()
    project_path = config_dir / name

    if not project_path.is_dir():
        raise SystemExit(f"Unknown project: {name}")

    config_file = project_path / "project.toml"
    if not config_file.exists():
        raise SystemExit(f"Missing config: {config_file}")

    check_config_permissions(config_file)

    with open(config_file, "rb") as f:
        config: dict[str, Any] = tomllib.load(f)

    validate_config(config)
    config["_config_dir"] = project_path
    return config



def _readonly_binds(
    entries: list[str],
    roots: list[tuple[Path, Path]],
    vault_mounts: list[Path],
) -> tuple[list[Path], list[Path], list[str]]:
    """Check [sandbox] readonly entries and map them to the paths to ro-bind.

    Args:
        entries: Raw readonly config values
        roots: (path as configured, path it is bound at) for the project dir
            and each writable entry; a readonly entry must be strictly under one
        vault_mounts: Encrypted mountpoints, not mounted yet when this runs; a
            readonly entry must be neither under nor above one

    Returns:
        (paths to ro-bind, missing paths, problem descriptions)
    """
    binds: list[Path] = []
    missing: list[Path] = []
    problems: list[str] = []
    rw_paths = [bound.resolve() for _, bound in roots] + vault_mounts
    for raw in entries:
        p = expand_path(raw)
        if not p.is_absolute():
            problems.append(f"{raw}: must be absolute")
            continue
        if ".." in p.parts:
            problems.append(f"{p}: must not contain '..'")
            continue
        resolved = p.resolve()
        if any(resolved == m or m in resolved.parents for m in vault_mounts):
            problems.append(
                f"{p}: under the encrypted mountpoint, which is not supported "
                f"(the vault is mounted after the sandbox is set up)"
            )
            continue
        if not p.exists():
            missing.append(p)
            continue
        under = [(configured, bound) for configured, bound in roots if configured in p.parents]
        if not under:
            problems.append(f"{p}: not under the project dir or a writable entry")
            continue
        # Innermost root, so a symlinked writable entry inside the project dir
        # is not itself reported as a symlink.
        configured, bound = max(under, key=lambda root: len(root[0].parts))
        rel = p.relative_to(configured)
        # Anything under a root is writable from inside the sandbox, so a
        # symlink here may have been planted by an earlier session: following
        # it would protect the wrong path.
        prefixes = [configured.joinpath(*rel.parts[: i + 1]) for i in range(len(rel.parts))]
        link = next((prefix for prefix in prefixes if prefix.is_symlink()), None)
        if link is not None:
            problems.append(f"{p}: {link} is a symlink")
            continue
        target = bound / rel
        # A ro-bind is recursive: it would silently turn a writable entry or
        # the vault mountpoint below it read-only.
        covered = [rw for rw in rw_paths if target.resolve() in rw.parents]
        if covered:
            problems.append(f"{p}: contains {covered[0]}, which is bound writable")
            continue
        binds.append(target)
    return binds, missing, problems


def build_bwrap_args(
    sandbox: dict[str, Any],
    project_dir: Path,
    init_script: Path | None = None,
    ro_bind_extra: list[Path] | None = None,
    rw_bind_extra: list[Path] | None = None,
) -> list[str]:
    """Build bubblewrap command arguments.

    Args:
        sandbox: Sandbox configuration dict
        project_dir: Project working directory
        init_script: Optional init script to bind-mount read-only into sandbox
        ro_bind_extra: Additional paths to bind-mount read-only
        rw_bind_extra: Additional paths to bind-mount read-write (e.g. encrypted mountpoint)

    Returns:
        List of bwrap arguments
    """
    # When device passthrough is needed, use --dev-bind for full /dev to get
    # proper device access. Otherwise use minimal --dev for better isolation.
    devices_enabled = sandbox.get("devices", False)

    args = [
        "bwrap",
        # Base filesystem (read-only root, read-only home, writable project dir)
        "--ro-bind",
        "/",
        "/",
    ]
    if devices_enabled:
        args.extend(["--dev-bind", "/dev", "/dev"])
        # Mask dangerous devices that come along with full /dev bind.
        # Directories: hide with tmpfs
        for dev_dir in ["/dev/input"]:
            if Path(dev_dir).is_dir():
                args.extend(["--tmpfs", dev_dir])
        # Block/char devices: hide with /dev/null
        # - Disk devices (raw block access bypasses fs permissions)
        # - /dev/kvm (VM escape vector)
        # - /dev/mem, /dev/kmem (kernel memory)
        masked_patterns = [
            "/dev/sd[a-z]*", "/dev/nvme*", "/dev/vd[a-z]*", "/dev/xvd[a-z]*",
            "/dev/kvm", "/dev/mem", "/dev/kmem",
        ]
        for pattern in masked_patterns:
            for match in glob.glob(pattern):
                if Path(match).exists():
                    args.extend(["--ro-bind", "/dev/null", match])
    else:
        args.extend(["--dev", "/dev"])
    args.extend([
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(Path.home()),
        str(Path.home()),
        # Hardening
        "--die-with-parent",
        "--unshare-ipc",
    ])

    # Isolate XDG runtime dir (D-Bus, Wayland, SSH/GPG agent sockets)
    uid = os.getuid()
    args.extend(["--tmpfs", f"/run/user/{uid}"])

    # Validate blacklist and writable up front so the user sees every missing
    # path in one error, rather than one-per-run. Whitelist is "exception to
    # blacklist" and silently skips missing entries by design.
    missing: list[tuple[str, Path]] = []
    blacklist_expanded: list[Path] = []
    for path in sandbox.get("blacklist", []):
        p = expand_path(path)
        if not p.exists():
            missing.append(("blacklist", p))
        else:
            blacklist_expanded.append(p)
    writable_expanded: list[Path] = []
    for path in sandbox.get("writable", []):
        p = expand_path(path)
        if not p.exists():
            missing.append(("writable", p))
        else:
            writable_expanded.append(p)
    readonly_roots = [(project_dir, project_dir)] + [(p, p.resolve()) for p in writable_expanded]
    readonly_paths, readonly_missing, readonly_problems = _readonly_binds(
        sandbox.get("readonly", []), readonly_roots, list(rw_bind_extra or [])
    )
    missing += [("readonly", p) for p in readonly_missing]
    if missing:
        lines = "\n".join(f"  [{kind}] {p}" for kind, p in missing)
        raise SystemExit(
            f"Config references paths that do not exist on this host:\n{lines}\n"
            f"Fix your config (comment out the missing entries or adjust the paths)."
        )
    if readonly_problems:
        lines = "\n".join(f"  {problem}" for problem in readonly_problems)
        raise SystemExit(
            f"Invalid [sandbox] readonly entries:\n{lines}\n"
            f"readonly paths must be absolute, strictly under the project dir or a "
            f"writable entry, with no symlinks below it, and must not contain a "
            f"writable entry or the vault mountpoint."
        )

    # The config directory is always hidden in the sandbox (tmpfs'd after
    # every bind below). Binding anything at or under it would either expose
    # other projects' configs or be silently shadowed, so refuse it.
    config_dir_resolved = get_config_dir().resolve()
    bind_requests: list[tuple[str, Path]] = [("dir", project_dir)]
    bind_requests += [("whitelist", expand_path(p)) for p in sandbox.get("whitelist", [])]
    bind_requests += [("writable", p) for p in writable_expanded]
    bind_requests += [("encrypted mountpoint", p) for p in rw_bind_extra or []]
    bind_requests += [("readonly", p) for p in readonly_paths]
    inside_config = [
        (kind, p)
        for kind, p in bind_requests
        if p.resolve() == config_dir_resolved or config_dir_resolved in p.resolve().parents
    ]
    if inside_config:
        lines = "\n".join(f"  [{kind}] {p}" for kind, p in inside_config)
        raise SystemExit(
            f"Config binds paths inside the pwrap config directory "
            f"({config_dir_resolved}), which is always hidden in the sandbox:\n{lines}"
        )

    # WSL interop is masked unless explicitly allowed. A bind at or under a
    # masked path would be silently shadowed, so refuse it and name the key.
    wsl_interop = sandbox.get("wsl_interop", False)
    wsl_masks = [] if wsl_interop else wsl_interop_paths()
    inside_wsl = [
        (kind, p)
        for kind, p in bind_requests
        for m in wsl_masks
        if p.resolve() == m or m in p.resolve().parents
    ]
    if inside_wsl:
        lines = "\n".join(f"  [{kind}] {p}" for kind, p in inside_wsl)
        raise SystemExit(
            f"Config binds WSL interop paths, which are masked in the sandbox:\n{lines}\n"
            f"Set wsl_interop = true in [sandbox] to allow running Windows programs."
        )

    # Resolve blacklist now so the docker-socket loop can skip sockets that
    # the user's blacklist will already hide. Two reasons:
    #   1. Avoids redundant binds.
    #   2. Avoids bwrap failing to ro-bind /dev/null over a destination whose
    #      parent doesn't propagate into the sandbox (e.g. WSL's dynamic
    #      mounts under /mnt/wsl/docker-desktop-bind-mounts/<distro>/ do not
    #      come along on `--ro-bind / /`).
    blacklist_resolved = [p.resolve() for p in blacklist_expanded]

    # Mask docker sockets — connect() works on ro-bound sockets, so any
    # accessible socket is a sandbox escape to root if docker is running.
    # Candidates may include wildcards (WSL Docker Desktop paths vary by
    # distro name). Resolve to canonical paths and dedupe: /var/run is a
    # symlink to /run on modern Linux, and bwrap can't bind through a
    # symlink destination. Override via `writable`.
    seen_socks: set[str] = set()
    for sock in _DOCKER_SOCKET_CANDIDATES:
        pattern = str(expand_path(sock))
        for match in glob.glob(pattern):
            sock_real = os.path.realpath(match)
            if sock_real in seen_socks:
                continue
            sock_real_path = Path(sock_real)
            if any(
                sock_real_path == bl or bl in sock_real_path.parents
                for bl in blacklist_resolved
            ):
                continue
            seen_socks.add(sock_real)
            args.extend(["--ro-bind", "/dev/null", sock_real])

    # Blacklist paths by overlaying with tmpfs (dirs) or /dev/null (files).
    # bwrap can't mount tmpfs over symlinks — uses the canonical resolved
    # paths computed above.
    blacklist_paths: list[Path] = []
    for mount_path in blacklist_resolved:
        if mount_path.is_file():
            args.extend(["--ro-bind", "/dev/null", str(mount_path)])
        else:
            args.extend(["--tmpfs", str(mount_path)])
        blacklist_paths.append(mount_path)

    # Whitelist paths by binding them back read-only (must be under a
    # blacklisted path). Use `writable` for an rw exception.
    for path in sandbox.get("whitelist", []):
        p = expand_path(path)
        if not p.exists():
            continue
        # Resolve once to prevent symlink TOCTOU
        resolved = p.resolve()
        if not any(resolved == bl or bl in resolved.parents for bl in blacklist_paths):
            raise SystemExit(
                f"Whitelist path {p} is not under any blacklisted path. "
                f"Blacklisted: {[str(bl) for bl in blacklist_paths]}"
            )
        args.extend(["--ro-bind", str(resolved), str(resolved)])

    # Extra writable paths (e.g. ~/.pyenv/shims, ~/.keychain)
    for p in writable_expanded:
        mount_path = p.resolve()
        args.extend(["--bind", str(mount_path), str(mount_path)])

    # Project dir writable (after blacklist/whitelist so it's not overwritten)
    args.extend(["--bind", str(project_dir), str(project_dir)])

    # Bind-mount extra read-only paths (e.g. secrets identity file)
    for path in ro_bind_extra or []:
        args.extend(["--ro-bind", str(path), str(path)])

    # Bind-mount extra read-write paths (e.g. writeback archive)
    for path in rw_bind_extra or []:
        args.extend(["--bind", str(path), str(path)])

    # Read-only paths inside the project dir or a writable entry. bwrap applies
    # mounts in argument order, so this must come after every writable bind
    # above, which would otherwise cover them.
    for path in readonly_paths:
        args.extend(["--ro-bind", str(path), str(path)])

    # Always hide the config directory (prevents reading other project configs
    # or modifying sandbox rules from inside the sandbox). bwrap applies mounts
    # in argument order, so this must come after every bind above: a bind of an
    # ancestor (writable "~/.config", project dir "~") would otherwise cover it.
    if config_dir_resolved.exists():
        args.extend(["--tmpfs", str(config_dir_resolved)])

    # Mask WSL interop, also after every bind (a writable /run would cover it)
    for m in wsl_masks:
        if m.is_dir():
            args.extend(["--tmpfs", str(m)])
        else:
            args.extend(["--ro-bind", "/dev/null", str(m)])
    if wsl_masks:
        args.extend(["--unsetenv", "WSL_INTEROP"])

    # Bind-mount init script read-only, after the config-dir tmpfs it lives under
    if init_script is not None:
        args.extend(["--ro-bind", str(init_script), str(init_script)])

    # TIOCSTI protection (--new-session breaks fish TTY, so only enable when needed)
    vulnerable = tiocsti_vulnerable()
    new_session_cfg = sandbox.get("new_session")
    if new_session_cfg is True:
        args.append("--new-session")
    elif new_session_cfg is None and vulnerable:
        # Default: auto-enable on vulnerable kernels
        args.append("--new-session")
    elif new_session_cfg is False and vulnerable:
        import sys

        print(
            "Warning: new_session disabled but kernel is vulnerable to TIOCSTI "
            f"(Linux {os.uname().release}). Upgrade to 6.2+ or set "
            "new_session = true.",
            file=sys.stderr,
        )

    # Network isolation
    if sandbox.get("unshare_net", False):
        args.append("--unshare-net")

    # PID namespace isolation (default: on)
    if sandbox.get("unshare_pid", True):
        args.append("--unshare-pid")

    # Clean environment: clear everything, pass through essentials
    if sandbox.get("clean_env", False):
        args.append("--clearenv")
        for var in ("PATH", "HOME", "USER", "SHELL", "TERM", "LANG"):
            val = os.environ.get(var)
            if val is not None:
                args.extend(["--setenv", var, val])

    # Set environment variables
    args.extend(["--setenv", "PROJECT_WRAP", "1"])

    # Set working directory
    args.extend(["--chdir", str(project_dir)])

    return args


def get_init_script(config_dir: Path, shell: str) -> Path | None:
    """Find shell-specific init script.

    Looks for init.{shell} (e.g., init.fish) then falls back to init.sh.
    """
    shell_name = Path(shell).name

    candidates = [
        config_dir / f"init.{shell_name}",
        config_dir / "init.sh",
    ]

    for candidate in candidates:
        if candidate.exists():
            return candidate

    return None


def _quote_for_shell(value: str, shell_name: str) -> str:
    """Quote a literal word for the selected shell."""
    quoted = shlex.quote(value)
    if shell_name == "fish":
        # shlex puts words containing backslashes in single quotes, where fish
        # still treats backslash-backslash and backslash-quote as escapes.
        quoted = quoted.replace("\\", "\\\\")
    return quoted


def _build_init_commands(
    project_dir: Path,
    config_dir: Path,
    shell: str,
) -> list[str]:
    """Build setup commands (cd, init script sourcing).

    Returns list of shell commands — does NOT include the final exec/shell launch.
    """
    commands: list[str] = []
    shell_name = Path(shell).name

    commands.append(f"cd {_quote_for_shell(str(project_dir), shell_name)}")

    # Custom init script
    if init_script := get_init_script(config_dir, shell):
        commands.append(f"source {_quote_for_shell(str(init_script), shell_name)}")

    return commands


def build_shell_argv(
    project_dir: Path,
    config_dir: Path,
    shell: str,
) -> list[str]:
    """Build the full argv to launch an interactive shell with project setup.

    Uses shell-specific mechanisms so setup runs inside the interactive shell:
    - fish: --init-command (runs after config.fish, before prompt)
    - other shells: -c "setup; exec shell"
    """
    commands = _build_init_commands(project_dir, config_dir, shell)
    shell_name = Path(shell).name

    if shell_name == "fish":
        return [shell, "--init-command", "; ".join(commands)]

    commands.append(f"exec {shlex.quote(shell)}")
    return [shell, "-c", "; ".join(commands)]


# Commands run from fish when that is the profile shell, so init.fish works
# as is, and otherwise from bash, so that one init.sh works for every caller
RUN_SHELL = "/bin/bash"


def _run_step_guard(shell_name: str, step: str) -> str:
    """Shell code that reports a failed setup step on stderr and exits with its status."""
    fmt = _quote_for_shell("pwrap: %s failed (exit %d), command not run\\n", shell_name)
    step = _quote_for_shell(step, shell_name)
    if shell_name == "fish":
        return (
            "; or begin; set -l _pwrap_rc $status;"
            f" printf {fmt} {step} $_pwrap_rc >&2; exit $_pwrap_rc; end"
        )
    return f' || {{ _pwrap_rc=$?; printf {fmt} {step} "$_pwrap_rc" >&2; exit "$_pwrap_rc"; }}'


def build_run_argv(
    shell: str,
    project_dir: Path,
    init_script: Path | None,
    command: list[str],
) -> list[str]:
    """Build the argv to run one command with project setup.

    A failing cd or init script stops the command instead of running it
    anyway: pwrap says which step failed on stderr and exits with that
    step's status. Init output goes to stderr, leaving stdout to the command.
    The command is passed as arguments, so it is never quoted into the
    script. Init sees no arguments (as in the shell), so a stray `shift` or
    `set --` in bash, or `set argv` in fish, does not change the command:
    - fish: `source` gives the init script its own empty $argv
    - bash: the command is set aside while init runs
    Init runs in the same shell as the command, so it can still replace the
    command on purpose (assigning `_pwrap_cmd` in bash, `set -g argv` in
    fish). It is the project's own config, so this is not a boundary.
    """
    shell_name = Path(shell).name
    quoted_dir = _quote_for_shell(str(project_dir), shell_name)
    steps = [f"cd {quoted_dir}" + _run_step_guard(shell_name, f"cd to {project_dir}")]
    init_step = (
        f"source {_quote_for_shell(str(init_script), shell_name)} >&2"
        + _run_step_guard(shell_name, "init script")
        if init_script is not None
        else None
    )
    if shell_name == "fish":
        if init_step is not None:
            steps.append(init_step)
        steps.append("exec $argv")
        return [shell, "-c", "\n".join(steps), *command]

    if init_step is None:
        steps.append('exec -- "$@"')
    else:
        steps += [
            '_pwrap_cmd=("$@")',
            "set --",
            init_step,
            'exec -- "${_pwrap_cmd[@]}"',
        ]
    return [shell, "-c", "\n".join(steps), "pwrap", *command]


def redact_bwrap_args(args: list[str]) -> list[str]:
    """Redact --setenv values from bwrap args for display."""
    redacted = list(args)
    i = 0
    while i < len(redacted):
        if redacted[i] == "--setenv" and i + 2 < len(redacted):
            redacted[i + 2] = "***"
            i += 3
        else:
            i += 1
    return redacted


def rename_tmux_window(name: str, *, env: dict[str, str] | None = None) -> None:
    """Rename the tmux window using the original pane and environment."""
    tmux_env = os.environ if env is None else env
    if tmux_env.get("TMUX"):
        argv = ["tmux", "rename-window"]
        if pane := tmux_env.get("TMUX_PANE"):
            argv.extend(["-t", pane])
        argv.append(name)
        subprocess.run(
            argv,
            capture_output=True,
            env=env,
        )


def prepare_project(
    name: str, verbose: bool = False, command: list[str] | None = None,
) -> ProjectExec:
    """Prepare a project environment for execution.

    Loads config and returns everything needed to exec into the project shell.
    When `command` is given it runs instead of the shell, under fish if that
    is the profile shell and RUN_SHELL otherwise, with `new_session` forced
    on; `[encrypted]` projects are refused.
    """
    if command is not None and not command:
        raise SystemExit("No command to run")
    # fish's exec takes a leading - as its own option, so refuse it up front
    if command and command[0].startswith("-"):
        raise SystemExit(f"Command must not start with '-': {command[0]}")

    config = load_config(name)

    # Extract config sections
    project_cfg = config.get("project", {})
    sandbox_cfg = config.get("sandbox", {})
    encrypted_cfg = config.get("encrypted", {})
    env_cfg: dict[str, str] = config.get("env", {})
    config_dir: Path = config["_config_dir"]

    # Resolve settings
    display_name = project_cfg.get("name", name)
    project_dir = expand_path(project_cfg.get("dir", f"~/projects/{name}"))
    shell = project_cfg.get("shell", os.environ.get("SHELL", "/bin/bash"))
    validate_shell(shell)
    sandbox_enabled = sandbox_cfg.get("enabled", False)

    # Verify project directory exists
    if not project_dir.exists():
        raise SystemExit(f"Project directory does not exist: {project_dir}")

    # Encrypted volumes require sandbox
    if encrypted_cfg and not sandbox_enabled:
        raise SystemExit(
            "[encrypted] requires sandbox to be enabled"
        )

    # The vault asks for its password on the terminal, which a command run
    # from a script or pipe may not have
    if encrypted_cfg and command is not None:
        raise SystemExit("Running a command is not supported for [encrypted] projects")

    # Resolve encrypted volume config
    vault_config: VaultConfig | None = None
    if encrypted_cfg:
        require_dep("gocryptfs")

        cipherdir_raw = encrypted_cfg["cipherdir"]
        cipherdir_path = expand_path(cipherdir_raw)
        if not cipherdir_path.is_absolute():
            cipherdir_path = config_dir / cipherdir_raw
        cipherdir = cipherdir_path.resolve()

        if not cipherdir.is_dir():
            raise SystemExit(
                f"Encrypted cipherdir does not exist: {cipherdir}\n"
                f"Initialize it with: mkdir -p '{cipherdir}' && "
                f"gocryptfs -init '{cipherdir}'"
            )

        mountpoint = expand_path(encrypted_cfg["mountpoint"])
        mountpoint.mkdir(parents=True, exist_ok=True)

        vault_config = VaultConfig(
            cipherdir=cipherdir,
            mountpoint=mountpoint.resolve(),
            project_name=name,
            shared=encrypted_cfg.get("shared", False),
        )

    # Resolve init script and build shell argv
    if command is None:
        init_script = get_init_script(config_dir, shell)
        shell_argv = build_shell_argv(project_dir, config_dir, shell)
        program = shell
    else:
        run_shell = shell if Path(shell).name == "fish" else RUN_SHELL
        validate_shell(run_shell)
        init_script = get_init_script(config_dir, run_shell)
        if init_script is None and get_init_script(config_dir, shell) is not None:
            raise SystemExit(
                f"Running a command sources init.sh, but {config_dir} only has "
                f"init.{Path(shell).name}"
            )
        shell_argv = build_run_argv(run_shell, project_dir, init_script, command)
        program = run_shell
        # Commands are often started by other tools, so always close the
        # TIOCSTI hole. This also drops job control for interactive commands.
        sandbox_cfg = {**sandbox_cfg, "new_session": True}

    # Expand ~/... in env values
    resolved_env: dict[str, str] = {}
    for k, v in env_cfg.items():
        resolved_env[k] = str(expand_path(v)) if v.startswith("~/") else v

    # Non-sandboxed execution
    if not sandbox_enabled:
        for k, v in resolved_env.items():
            os.environ[k] = v
        return ProjectExec(
            display_name=display_name,
            program=program,
            argv=shell_argv,
        )

    # Sandboxed execution - verify bwrap is available
    require_dep("bwrap")

    # If encrypted volume, bind the mountpoint into the sandbox
    rw_bind_extra: list[Path] = []
    if vault_config:
        rw_bind_extra = [vault_config.mountpoint]

    bwrap_args = build_bwrap_args(
        sandbox_cfg, project_dir,
        init_script=init_script, rw_bind_extra=rw_bind_extra,
    )
    bwrap_args.extend(["--setenv", "PWRAP_PROJECT", name])
    if vault_config:
        bwrap_args.extend(["--setenv", "PWRAP_VAULT_DIR", str(vault_config.mountpoint)])
    for k, v in resolved_env.items():
        bwrap_args.extend(["--setenv", k, v])
    bwrap_args.extend(shell_argv)

    verbose_info = None
    if verbose:
        verbose_info = f"Exec: {' '.join(redact_bwrap_args(bwrap_args))}"

    return ProjectExec(
        display_name=display_name,
        program="bwrap",
        argv=bwrap_args,
        is_sandboxed=True,
        verbose_info=verbose_info,
        vault_config=vault_config,
    )


def run_project(name: str, verbose: bool = False, command: list[str] | None = None) -> None:
    """Load and run a project environment.

    Interactive launches (stdin is a tty) run the exec chain on a pty
    allocated by pwrap itself, so terminal resizes propagate into the
    sandbox (see pty_runner). Non-interactive launches (piped stdin) keep
    the plain exec behaviour. Neither path returns on success: it execs
    into the shell, or into `command`. When running a command, pwrap's own
    messages go to stderr so that stdout is the command's alone, and the
    pty is used only when stdout is a terminal too, so redirected output
    is never mixed with stderr.
    """
    from .vault import run_vault

    tmux_env = dict(os.environ)
    result = prepare_project(name, verbose, command)
    out = sys.stdout if command is None else sys.stderr

    label = result.display_name
    if result.is_sandboxed:
        label += " (sandboxed)"
        if result.vault_config is not None:
            if result.vault_config.shared:
                label += " (shared vault)"
            else:
                label += " (vault)"
    print(f"Loading {label}", file=out, flush=True)

    if result.verbose_info:
        print(result.verbose_info, file=out, flush=True)

    def _launch() -> None:
        if command is None:
            rename_tmux_window(result.display_name, env=tmux_env)
        if result.vault_config:
            sys.exit(run_vault(result.vault_config, result.argv))
        os.execvp(result.program, result.argv)

    if os.isatty(0) and (command is None or os.isatty(1)):
        from .pty_runner import run_on_pty

        sys.exit(run_on_pty(_launch))
    _launch()



def list_projects() -> None:
    """List all available projects."""
    config_dir = get_config_dir()

    if not config_dir.exists():
        print(f"No projects configured. Create configs in: {config_dir}")
        return

    print("Projects:")

    items = sorted(config_dir.iterdir())
    if not items:
        print("  (none)")
        return

    for item in items:
        if item.name.startswith("."):
            continue

        if item.is_dir():
            # Check for valid config
            config_file = item / "project.toml"
            if config_file.exists():
                # Try to load to show name
                try:
                    with open(config_file, "rb") as f:
                        cfg = tomllib.load(f)
                    display_name = cfg.get("project", {}).get("name", item.name)
                    sandboxed = cfg.get("sandbox", {}).get("enabled", False)
                    marker = " [sandboxed]" if sandboxed else ""
                    print(f"  {item.name}/{marker}")
                    if display_name != item.name:
                        print(f"      → {display_name}")
                except Exception:
                    print(f"  {item.name}/ (invalid config)")
            else:
                print(f"  {item.name}/ (missing project.toml)")


