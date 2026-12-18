"""Unit tests for vault concurrency handling and attach-password verification."""

from __future__ import annotations

import fcntl
import multiprocessing
import os
import time
from pathlib import Path

import pytest

from project_wrap import vault
from project_wrap.vault import _check_password, _password_verifier


@pytest.fixture
def runtime_dir(tmp_path, monkeypatch):
    """Redirect vault runtime dir (lockfiles, sockets) to a pytest tmp dir."""
    monkeypatch.setattr(vault, "_runtime_dir", lambda: tmp_path)
    return tmp_path


def _hold_lock(lock_path: str, ready_fd: int, release_fd: int) -> None:
    """Child helper: acquire LOCK_EX, signal ready, wait for release."""
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    os.write(ready_fd, b"x")
    os.close(ready_fd)
    os.read(release_fd, 1)
    os.close(release_fd)
    os.close(fd)


def test_check_concurrent_does_not_deadlock_on_consent(runtime_dir, monkeypatch):
    """After user confirms, _check_concurrent must return without blocking.

    Regression: previously the consent branch called flock(LOCK_SH) which
    blocks forever because the primary holds LOCK_EX.
    """
    project = "deadlock-probe"
    lock_path = str(runtime_dir / f"{project}.lock")

    ready_r, ready_w = os.pipe()
    release_r, release_w = os.pipe()

    ctx = multiprocessing.get_context("fork")
    holder = ctx.Process(target=_hold_lock, args=(lock_path, ready_w, release_r))
    holder.start()
    os.close(ready_w)
    os.close(release_r)

    try:
        # Wait for the child to acquire LOCK_EX.
        assert os.read(ready_r, 1) == b"x"
        os.close(ready_r)

        monkeypatch.setattr("builtins.input", lambda _prompt="": "")

        start = time.monotonic()
        fd = vault._check_concurrent(project)
        elapsed = time.monotonic() - start

        assert fd is not None
        assert elapsed < 1.0, f"_check_concurrent blocked for {elapsed:.2f}s"
        os.close(fd)
    finally:
        os.write(release_w, b"x")
        os.close(release_w)
        holder.join(timeout=2)
        if holder.is_alive():
            holder.terminate()
            holder.join()


def test_check_concurrent_returns_fd_when_uncontended(runtime_dir):
    """Uncontested path still returns an fd holding LOCK_EX."""
    fd = vault._check_concurrent("uncontested")
    try:
        assert fd is not None
        # LOCK_EX held — LOCK_EX | LOCK_NB from another fd must fail.
        other = os.open(
            str(runtime_dir / "uncontested.lock"),
            os.O_CREAT | os.O_RDWR,
            0o600,
        )
        try:
            with pytest.raises(OSError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(other)
    finally:
        if fd is not None:
            os.close(fd)


def test_check_concurrent_abort_returns_none(runtime_dir, monkeypatch):
    """Ctrl-C at the prompt aborts without returning an fd."""
    project = "abort-probe"
    lock_path = str(runtime_dir / f"{project}.lock")

    ready_r, ready_w = os.pipe()
    release_r, release_w = os.pipe()

    ctx = multiprocessing.get_context("fork")
    holder = ctx.Process(target=_hold_lock, args=(lock_path, ready_w, release_r))
    holder.start()
    os.close(ready_w)
    os.close(release_r)

    try:
        assert os.read(ready_r, 1) == b"x"
        os.close(ready_r)

        def _raise(_prompt: str = "") -> str:
            raise KeyboardInterrupt

        monkeypatch.setattr("builtins.input", _raise)

        assert vault._check_concurrent(project) is None
    finally:
        os.write(release_w, b"x")
        os.close(release_w)
        holder.join(timeout=2)
        if holder.is_alive():
            holder.terminate()
            holder.join()


class TestPasswordVerifier:
    """Tests for the per-session scrypt verifier used by shared vaults."""

    def test_correct_password_accepted(self):
        salt, digest = _password_verifier("hunter2")
        assert _check_password("hunter2", salt, digest)

    def test_wrong_password_rejected(self):
        salt, digest = _password_verifier("hunter2")
        assert not _check_password("hunter3", salt, digest)

    def test_empty_password_round_trips(self):
        salt, digest = _password_verifier("")
        assert _check_password("", salt, digest)
        assert not _check_password("x", salt, digest)

    def test_verifier_is_salted_per_session(self):
        salt_a, digest_a = _password_verifier("same-password")
        salt_b, digest_b = _password_verifier("same-password")
        assert salt_a != salt_b
        assert digest_a != digest_b

    def test_unicode_password_round_trips(self):
        salt, digest = _password_verifier("pässwörd- секрет")
        assert _check_password("pässwörd- секрет", salt, digest)

    def test_lone_surrogate_rejected_not_raised(self):
        # A lone surrogate cannot be encoded to UTF-8; the check must reject
        # it instead of raising into the serve accept loop.
        salt, digest = _password_verifier("hunter2")
        assert not _check_password("\ud800", salt, digest)

    def test_cost_matches_gocryptfs_default(self):
        # The verifier must not be cheaper to brute-force than the cipherdir.
        assert vault._SCRYPT_N >= 65536

    def test_plaintext_not_derivable_from_verifier(self):
        # The verifier must not contain the password itself.
        salt, digest = _password_verifier("hunter2")
        assert b"hunter2" not in salt + digest


class TestRuntimeDir:
    """The runtime dir (locks, sockets) must be ours alone."""

    def test_uses_xdg_runtime_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        d = vault._runtime_dir()
        assert d == tmp_path / "pwrap"
        assert (d.stat().st_mode & 0o777) == 0o700

    def test_falls_back_to_tmp(self, tmp_path, monkeypatch):
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        monkeypatch.setattr(vault, "_TMP_DIR", tmp_path)
        assert vault._runtime_dir() == tmp_path / f"pwrap-{os.getuid()}"

    def test_relative_xdg_runtime_dir_ignored(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", "relative/dir")
        monkeypatch.setattr(vault, "_TMP_DIR", tmp_path)
        assert vault._runtime_dir() == tmp_path / f"pwrap-{os.getuid()}"

    def test_tmp_fallback_checked_too(self, tmp_path, monkeypatch):
        # The /tmp case is the one another local user can pre-create.
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        monkeypatch.setattr(vault, "_TMP_DIR", tmp_path)
        d = tmp_path / f"pwrap-{os.getuid()}"
        d.mkdir()
        d.chmod(0o777)
        with pytest.raises(SystemExit, match="mode 777"):
            vault._runtime_dir()

    def test_existing_dir_reused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        (tmp_path / "pwrap").mkdir(mode=0o700)
        assert vault._runtime_dir() == tmp_path / "pwrap"

    def test_loose_mode_refused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        d = tmp_path / "pwrap"
        d.mkdir()
        d.chmod(0o755)
        with pytest.raises(SystemExit, match="mode 755"):
            vault._runtime_dir()

    def test_symlink_refused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        target = tmp_path / "elsewhere"
        target.mkdir(mode=0o700)
        (tmp_path / "pwrap").symlink_to(target)
        with pytest.raises(SystemExit, match="not a directory"):
            vault._runtime_dir()

    def test_other_owner_refused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        (tmp_path / "pwrap").mkdir(mode=0o700)
        other_uid = os.getuid() + 1
        monkeypatch.setattr(os, "getuid", lambda: other_uid)
        with pytest.raises(SystemExit, match="owned by uid"):
            vault._runtime_dir()


class TestVaultWatcherScript:
    """Pin the security-relevant shape of the single-mode teardown snippet."""

    def test_closes_lock_fd(self):
        # The sandbox must not inherit the project lock fd (bwrap does not
        # close inherited fds).
        script = vault._vault_watcher_script("/mnt/vault", 3)
        assert "exec 3>&-" in script

    def test_ignores_terminal_signals(self):
        # The watcher must survive the signals that kill the main process.
        script = vault._vault_watcher_script("/mnt/vault", 3)
        assert "trap '' HUP INT TERM" in script

    def test_unmounts_and_kills_daemon_by_mount_ns(self):
        # Graceful unmount first, then kill the daemon found via its mount
        # namespace (concurrent sessions live in other namespaces).
        script = vault._vault_watcher_script("/mnt/vault", 3)
        assert "fusermount -u /mnt/vault" in script
        assert 'readlink "$d/ns/mnt"' in script
        assert 'kill "${d#/proc/}"' in script

    def test_quotes_mountpoint(self):
        script = vault._vault_watcher_script("/mnt/my vault", 3)
        assert "fusermount -u '/mnt/my vault'" in script


class TestSharedModeLockFdLeak:
    """The lock fd must not leak into the sandbox in shared mode.

    serve() holds the lock fd across the exec chain. When it forks children
    that exec bwrap via _pty_proxy, bwrap inherits all fds (it does not close
    inherited fds). Without explicit closing, the lock survives serve's death
    as long as any sandbox process is alive — the exact bug class fixed for
    single mode in F3.
    """

    def test_exec_primary_serve_passes_lock_fd(self, monkeypatch):
        """_exec_primary_serve must pass --lock-fd so serve can close it in children."""
        captured = {}

        def fake_execvp(_prog, argv):
            captured["argv"] = argv
            raise SystemExit(0)

        monkeypatch.setattr(os, "execvp", fake_execvp)
        monkeypatch.setattr(os, "set_inheritable", lambda *_: None)
        monkeypatch.setattr(vault, "_sock_path", lambda _: Path("/tmp/test.sock"))

        config = vault.VaultConfig(
            cipherdir=Path("/cipher"),
            mountpoint=Path("/mnt"),
            project_name="test",
            shared=True,
        )
        with pytest.raises(SystemExit):
            vault._exec_primary_serve(config, ["bwrap", "true"], lock_fd=3)

        argv = captured["argv"]
        idx = argv.index("--lock-fd")
        assert argv[idx + 1] == "3"

    def test_pty_proxy_closes_lock_fd(self, monkeypatch, tmp_path):
        """_pty_proxy must close close_fds before pty.fork so bwrap never sees them."""
        # Create a real fd to close
        lock_file = tmp_path / "test.lock"
        lock_file.write_text("")
        lock_fd = os.open(str(lock_file), os.O_RDWR)

        closed_fds = []
        real_close = os.close

        def tracking_close(fd):
            closed_fds.append(fd)
            real_close(fd)

        monkeypatch.setattr(os, "close", tracking_close)

        # Mock pty.fork to avoid actually forking — capture the child path
        def fake_pty_fork():
            # In the child path, verify the lock fd is closed
            try:
                os.fstat(lock_fd)
                raise AssertionError("lock fd should be closed before pty.fork")
            except OSError:
                pass
            raise SystemExit(0)

        monkeypatch.setattr("pty.fork", fake_pty_fork)

        # Mock select to avoid blocking
        monkeypatch.setattr("select.select", lambda *_: ([], [], []))

        with pytest.raises(SystemExit):
            vault._pty_proxy(
                ["bwrap", "true"],
                [0, 1, 2],
                close_fds=[lock_fd],
            )

        assert lock_fd in closed_fds
