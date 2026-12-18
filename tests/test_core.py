"""Tests for core module."""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from project_wrap.core import (
    RUN_SHELL,
    ProjectExec,
    build_bwrap_args,
    build_run_argv,
    build_shell_argv,
    expand_path,
    get_config_dir,
    get_init_script,
    load_config,
    prepare_project,
    redact_bwrap_args,
    rename_tmux_window,
    run_project,
)
from project_wrap.deps import MissingDependencyError
from project_wrap.validate import (
    check_config_permissions,
    validate_config,
    validate_project_name,
    validate_shell,
)


class TestExpandPath:
    """Tests for path expansion."""

    def test_expands_tilde(self):
        result = expand_path("~/projects")
        assert result == Path.home() / "projects"

    def test_expands_env_vars(self, monkeypatch):
        monkeypatch.setenv("MY_VAR", "/custom/path")
        result = expand_path("$MY_VAR/subdir")
        assert result == Path("/custom/path/subdir")


class TestGetConfigDir:
    """Tests for config directory resolution."""

    def test_default_config_dir(self, monkeypatch):
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        result = get_config_dir()
        assert result == Path.home() / ".config" / "pwrap"

    def test_xdg_config_dir(self, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", "/custom/config")
        result = get_config_dir()
        assert result == Path("/custom/config/pwrap")


class TestLoadConfig:
    """Tests for config loading."""

    def test_load_directory_config(self, tmp_path, monkeypatch):
        config_dir = tmp_path / "project"
        project_dir = config_dir / "myproject"
        project_dir.mkdir(parents=True)

        config_file = project_dir / "project.toml"
        config_file.write_text("""
[project]
name = "My Project"
dir = "~/projects/myproject"

[sandbox]
enabled = true
""")

        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)

        result = load_config("myproject")

        assert result["project"]["name"] == "My Project"
        assert result["sandbox"]["enabled"] is True

    def test_load_unknown_project(self, tmp_path, monkeypatch):
        config_dir = tmp_path / "project"
        config_dir.mkdir()

        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)

        with pytest.raises(SystemExit, match="Unknown project"):
            load_config("nonexistent")

    def test_load_missing_toml(self, tmp_path, monkeypatch):
        config_dir = tmp_path / "project"
        project_dir = config_dir / "myproject"
        project_dir.mkdir(parents=True)

        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)

        with pytest.raises(SystemExit, match="Missing config"):
            load_config("myproject")


class TestBuildBwrapArgs:
    """Tests for bubblewrap argument building."""

    def test_basic_args(self, tmp_path):
        result = build_bwrap_args({}, tmp_path)

        assert result[0] == "bwrap"
        assert "--ro-bind" in result
        assert "--dev" in result
        assert "--proc" in result

    def test_home_readonly_project_writable(self, tmp_path):
        result = build_bwrap_args({}, tmp_path)
        home = str(Path.home())

        # Home should be ro-bind: --ro-bind <home> <home>
        home_idx = result.index(home)
        assert result[home_idx - 1] == "--ro-bind"
        assert result[home_idx + 1] == home

        # Project dir should be writable bind: --bind <proj> <proj>
        proj_str = str(tmp_path)
        proj_idx = result.index(proj_str, home_idx + 1)
        assert result[proj_idx - 1] == "--bind"
        assert result[proj_idx + 1] == proj_str

    def test_hardening_flags(self, tmp_path):
        result = build_bwrap_args({}, tmp_path)

        assert "--die-with-parent" in result
        assert "--unshare-ipc" in result

    def test_new_session_explicit_true(self, tmp_path):
        result = build_bwrap_args({"new_session": True}, tmp_path)
        assert "--new-session" in result

    def test_new_session_explicit_false(self, tmp_path, monkeypatch):
        monkeypatch.setattr("project_wrap.core.tiocsti_vulnerable", lambda: False)
        result = build_bwrap_args({"new_session": False}, tmp_path)
        assert "--new-session" not in result

    def test_new_session_auto_on_vulnerable(self, tmp_path, monkeypatch):
        monkeypatch.setattr("project_wrap.core.tiocsti_vulnerable", lambda: True)
        result = build_bwrap_args({}, tmp_path)
        assert "--new-session" in result

    def test_new_session_auto_off_safe_kernel(self, tmp_path, monkeypatch):
        monkeypatch.setattr("project_wrap.core.tiocsti_vulnerable", lambda: False)
        result = build_bwrap_args({}, tmp_path)
        assert "--new-session" not in result

    def test_new_session_false_vulnerable_warns(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr("project_wrap.core.tiocsti_vulnerable", lambda: True)
        build_bwrap_args({"new_session": False}, tmp_path)
        assert "TIOCSTI" in capsys.readouterr().err

    def test_runtime_dir_isolated(self, tmp_path):
        result = build_bwrap_args({}, tmp_path)
        uid = os.getuid()
        runtime_dir = f"/run/user/{uid}"
        idx = result.index(runtime_dir)
        assert result[idx - 1] == "--tmpfs"

    def test_docker_socket_masked_when_present(self, tmp_path, monkeypatch):
        sock = tmp_path / "docker.sock"
        sock.touch()
        absent = tmp_path / "nonexistent.sock"

        monkeypatch.setattr(
            "project_wrap.core._DOCKER_SOCKET_CANDIDATES",
            [str(sock), str(absent)],
        )
        result = build_bwrap_args({}, tmp_path)

        idx = result.index(str(sock))
        assert result[idx - 1] == "/dev/null"
        assert result[idx - 2] == "--ro-bind"
        assert str(absent) not in result

    def test_docker_socket_glob_expansion(self, tmp_path, monkeypatch):
        shared = tmp_path / "shared-sockets"
        shared.mkdir()
        sock_a = shared / "backend.sock"
        sock_b = shared / "filesystem.sock"
        sock_a.touch()
        sock_b.touch()
        other = shared / "not-a-socket.txt"
        other.touch()

        monkeypatch.setattr(
            "project_wrap.core._DOCKER_SOCKET_CANDIDATES",
            [str(shared / "*.sock")],
        )
        result = build_bwrap_args({}, tmp_path)

        for expected in (sock_a, sock_b):
            resolved = os.path.realpath(str(expected))
            idx = result.index(resolved)
            assert result[idx - 1] == "/dev/null"
            assert result[idx - 2] == "--ro-bind"
        assert os.path.realpath(str(other)) not in result

    def test_docker_socket_skipped_when_under_blacklist(self, tmp_path, monkeypatch):
        # Regression: bwrap can't ro-bind /dev/null over a destination whose
        # parent doesn't propagate (WSL dynamic mounts under /mnt/wsl/...).
        # If the user already blacklists the parent, the mask is redundant
        # AND breaks bwrap because the destination doesn't exist in the
        # staging filesystem.
        mnt = tmp_path / "mnt"
        sock_dir = mnt / "wsl" / "docker-desktop-bind-mounts" / "Ubuntu"
        sock_dir.mkdir(parents=True)
        sock = sock_dir / "docker.sock"
        sock.touch()

        monkeypatch.setattr(
            "project_wrap.core._DOCKER_SOCKET_CANDIDATES",
            [str(sock)],
        )
        result = build_bwrap_args({"blacklist": [str(mnt)]}, tmp_path)

        assert os.path.realpath(str(sock)) not in result

    def test_docker_socket_dedup_via_symlink(self, tmp_path, monkeypatch):
        real_dir = tmp_path / "run"
        real_dir.mkdir()
        sock = real_dir / "docker.sock"
        sock.touch()
        link_dir = tmp_path / "var_run"
        link_dir.symlink_to(real_dir)
        via_link = link_dir / "docker.sock"

        monkeypatch.setattr(
            "project_wrap.core._DOCKER_SOCKET_CANDIDATES",
            [str(sock), str(via_link)],
        )
        result = build_bwrap_args({}, tmp_path)

        resolved = os.path.realpath(str(sock))
        assert result.count(resolved) == 1
        assert str(via_link) not in result

    def test_blacklist_args(self, tmp_path):
        blacklist_dir = tmp_path / "secret"
        blacklist_dir.mkdir()

        result = build_bwrap_args(
            {"blacklist": [str(blacklist_dir)]},
            tmp_path,
        )

        idx = result.index(str(blacklist_dir))
        assert result[idx - 1] == "--tmpfs"

    def test_blacklist_nonexistent_path_raises(self, tmp_path):
        nonexistent = tmp_path / "does_not_exist"

        with pytest.raises(SystemExit, match=r"(?s)paths that do not exist.*\[blacklist\]"):
            build_bwrap_args(
                {"blacklist": [str(nonexistent)]},
                tmp_path,
            )

    def test_whitelist_under_blacklist_ok(self, tmp_path):
        parent = tmp_path / "parent"
        parent.mkdir()
        child = parent / "child"
        child.mkdir()

        result = build_bwrap_args(
            {"blacklist": [str(parent)], "whitelist": [str(child)]},
            tmp_path,
        )

        idx = result.index(str(child))
        assert result[idx - 1] == "--ro-bind"
        assert result[idx + 1] == str(child)

    def test_whitelist_not_under_blacklist_raises(self, tmp_path):
        orphan = tmp_path / "orphan"
        orphan.mkdir()

        with pytest.raises(SystemExit, match="not under any blacklisted path"):
            build_bwrap_args(
                {"whitelist": [str(orphan)]},
                tmp_path,
            )

    def test_whitelist_with_no_blacklist_raises(self, tmp_path):
        some_dir = tmp_path / "somedir"
        some_dir.mkdir()

        with pytest.raises(SystemExit, match="not under any blacklisted path"):
            build_bwrap_args(
                {"whitelist": [str(some_dir)]},
                tmp_path,
            )

    def test_project_wrap_env_always_set(self, tmp_path):
        result = build_bwrap_args({}, tmp_path)

        idx = result.index("PROJECT_WRAP")
        assert result[idx - 1] == "--setenv"
        assert result[idx + 1] == "1"

    def test_blacklist_symlink_resolves(self, tmp_path):
        target = tmp_path / "real_dir"
        target.mkdir()
        link = tmp_path / "link"
        link.symlink_to(target)

        result = build_bwrap_args(
            {"blacklist": [str(link)]},
            tmp_path,
        )

        # Should use resolved path, not the symlink
        assert str(target) in result
        idx = result.index(str(target))
        assert result[idx - 1] == "--tmpfs"

    def test_writable_paths(self, tmp_path):
        writable_dir = tmp_path / "shims"
        writable_dir.mkdir()

        result = build_bwrap_args(
            {"writable": [str(writable_dir)]},
            tmp_path,
        )

        resolved = str(writable_dir.resolve())
        idx = result.index(resolved)
        assert result[idx - 1] == "--bind"
        assert result[idx + 1] == resolved

    def test_writable_nonexistent_raises(self, tmp_path):
        nope = tmp_path / "nope"
        with pytest.raises(SystemExit, match=r"(?s)paths that do not exist.*\[writable\]"):
            build_bwrap_args({"writable": [str(nope)]}, tmp_path)
        assert not nope.exists()  # must not be created on host

    def test_missing_paths_aggregated(self, tmp_path):
        miss_bl = tmp_path / "miss_bl"
        miss_wr = tmp_path / "miss_wr"
        with pytest.raises(SystemExit) as exc:
            build_bwrap_args(
                {"blacklist": [str(miss_bl)], "writable": [str(miss_wr)]},
                tmp_path,
            )
        msg = str(exc.value)
        assert f"[blacklist] {miss_bl}" in msg
        assert f"[writable] {miss_wr}" in msg

    def test_writable_resolves_symlinks(self, tmp_path):
        target = tmp_path / "real"
        target.mkdir()
        link = tmp_path / "link"
        link.symlink_to(target)

        result = build_bwrap_args(
            {"writable": [str(link)]},
            tmp_path,
        )

        resolved = str(target.resolve())
        idx = result.index(resolved)
        assert result[idx - 1] == "--bind"

    def test_devices_uses_dev_bind(self, tmp_path):
        """When devices is true, use --dev-bind /dev for full device access."""
        result = build_bwrap_args(
            {"devices": True},
            tmp_path,
        )

        # Should use --dev-bind /dev /dev instead of --dev /dev
        idx = result.index("/dev")
        assert result[idx - 1] == "--dev-bind"
        assert result[idx + 1] == "/dev"

    def test_no_devices_uses_minimal_dev(self, tmp_path):
        """Without devices config, use minimal devtmpfs."""
        result = build_bwrap_args({}, tmp_path)

        # Should have --dev /dev
        idx = result.index("/dev")
        assert result[idx - 1] == "--dev"

    def test_devices_false_uses_minimal_dev(self, tmp_path):
        """When devices is explicitly false, use minimal devtmpfs."""
        result = build_bwrap_args({"devices": False}, tmp_path)

        idx = result.index("/dev")
        assert result[idx - 1] == "--dev"

    def test_devices_masks_dangerous_devs(self, tmp_path, monkeypatch):
        """Dangerous devices are masked when using full /dev bind."""
        # Mock /dev/input existing as a directory
        real_is_dir = Path.is_dir
        def mock_is_dir(self):
            if str(self) == "/dev/input":
                return True
            return real_is_dir(self)
        monkeypatch.setattr(Path, "is_dir", mock_is_dir)

        result = build_bwrap_args(
            {"devices": True},
            tmp_path,
        )

        # /dev/input should be masked with tmpfs
        if "/dev/input" in result:
            idx = result.index("/dev/input")
            assert result[idx - 1] == "--tmpfs"

    def test_unshare_net(self, tmp_path):
        result = build_bwrap_args(
            {"unshare_net": True},
            tmp_path,
        )

        assert "--unshare-net" in result

    def test_unshare_pid_default_true(self, tmp_path):
        result = build_bwrap_args({}, tmp_path)
        assert "--unshare-pid" in result

    def test_unshare_pid_opt_out(self, tmp_path):
        result = build_bwrap_args({"unshare_pid": False}, tmp_path)
        assert "--unshare-pid" not in result

    def test_init_script_bind_mounted(self, tmp_path):
        init_file = tmp_path / "init.fish"
        init_file.write_text("# init")

        result = build_bwrap_args({}, tmp_path, init_script=init_file)

        idx = result.index(str(init_file))
        assert result[idx - 1] == "--ro-bind"
        assert result[idx + 1] == str(init_file)

    def test_no_init_script(self, tmp_path):
        result = build_bwrap_args({}, tmp_path, init_script=None)
        # Should not contain any ro-bind for init scripts
        # (only the root and home ro-binds)
        ro_bind_count = result.count("--ro-bind")
        assert ro_bind_count == 2  # root + home


class TestGetInitScript:
    """Tests for init script discovery."""

    def test_finds_shell_specific(self, tmp_path):
        (tmp_path / "init.fish").write_text("# fish init")

        result = get_init_script(tmp_path, "/usr/bin/fish")

        assert result == tmp_path / "init.fish"

    def test_falls_back_to_sh(self, tmp_path):
        (tmp_path / "init.sh").write_text("# bash init")

        result = get_init_script(tmp_path, "/bin/bash")

        assert result == tmp_path / "init.sh"

    def test_returns_none_if_missing(self, tmp_path):
        result = get_init_script(tmp_path, "/bin/bash")
        assert result is None


class TestBuildShellArgv:
    """Tests for shell argv building."""

    def test_fish_uses_init_command(self, tmp_path):
        result = build_shell_argv(
            project_dir=tmp_path / "project",
            config_dir=tmp_path / "config",
            shell="/usr/bin/fish",
        )

        assert result[0] == "/usr/bin/fish"
        assert result[1] == "--init-command"
        assert f"cd {shlex.quote(str(tmp_path / 'project'))}" in result[2]

    def test_bash_uses_exec_fallback(self, tmp_path):
        result = build_shell_argv(
            project_dir=tmp_path / "project",
            config_dir=tmp_path / "config",
            shell="/bin/bash",
        )

        assert result[0] == "/bin/bash"
        assert result[1] == "-c"
        assert "exec" in result[2]
        assert f"cd {shlex.quote(str(tmp_path / 'project'))}" in result[2]

    def test_zsh_uses_exec_fallback(self, tmp_path):
        result = build_shell_argv(
            project_dir=tmp_path / "project",
            config_dir=tmp_path / "config",
            shell="/bin/zsh",
        )

        assert result[0] == "/bin/zsh"
        assert result[1] == "-c"
        assert "exec" in result[2]

    def test_includes_init_script(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()
        (config_dir / "init.fish").write_text("# custom init")

        result = build_shell_argv(
            project_dir=tmp_path / "project",
            config_dir=config_dir,
            shell="/usr/bin/fish",
        )

        assert "init.fish" in result[2]

    def test_paths_with_spaces_quoted(self, tmp_path):
        project_dir = tmp_path / "my project"
        project_dir.mkdir()

        result = build_shell_argv(
            project_dir=project_dir,
            config_dir=tmp_path / "config",
            shell="/usr/bin/fish",
        )

        assert shlex.quote(str(project_dir)) in result[2]


class TestValidateProjectName:
    """Tests for project name validation."""

    def test_rejects_empty_name(self):
        with pytest.raises(SystemExit, match="cannot be empty"):
            validate_project_name("")

    def test_rejects_whitespace_only(self):
        with pytest.raises(SystemExit, match="cannot be empty"):
            validate_project_name("   ")

    def test_rejects_slash(self):
        with pytest.raises(SystemExit, match="contains '/'"):
            validate_project_name("foo/bar")

    def test_rejects_dotdot(self):
        with pytest.raises(SystemExit, match="contains '..'"):
            validate_project_name("..")

    def test_rejects_dotdot_traversal(self):
        with pytest.raises(SystemExit, match="contains '..'"):
            validate_project_name("..secret")

    def test_rejects_null_byte(self):
        with pytest.raises(SystemExit, match="null byte"):
            validate_project_name("foo\x00bar")

    def test_rejects_leading_dash(self):
        with pytest.raises(SystemExit, match="starts with '-'"):
            validate_project_name("-verbose")

    def test_accepts_valid_name(self):
        validate_project_name("my-project")  # Should not raise

    def test_rejects_single_dot(self):
        with pytest.raises(SystemExit, match="'.'"):
            validate_project_name(".")

    def test_accepts_dotfile_name(self):
        validate_project_name(".myproject")  # Single dot is fine

    def test_load_config_validates_name(self, tmp_path, monkeypatch):
        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: tmp_path)
        with pytest.raises(SystemExit, match="contains '/'"):
            load_config("../../etc")


class TestCheckConfigPermissions:
    """Tests for config file permission checking."""

    def test_rejects_world_writable(self, tmp_path):
        config = tmp_path / "project.toml"
        config.write_text("[project]\n")
        config.chmod(0o666)

        with pytest.raises(SystemExit, match="world-writable.*chmod"):
            check_config_permissions(config)

    def test_rejects_group_writable(self, tmp_path):
        config = tmp_path / "project.toml"
        config.write_text("[project]\n")
        config.chmod(0o664)

        with pytest.raises(SystemExit, match="group-writable.*chmod"):
            check_config_permissions(config)

    def test_accepts_secure_permissions(self, tmp_path):
        config = tmp_path / "project.toml"
        config.write_text("[project]\n")
        config.chmod(0o600)

        check_config_permissions(config)  # Should not raise

    def test_accepts_owner_read_only(self, tmp_path):
        config = tmp_path / "project.toml"
        config.write_text("[project]\n")
        config.chmod(0o644)

        check_config_permissions(config)  # Should not raise


class TestValidateConfig:
    """Tests for config schema validation."""

    def test_rejects_unknown_top_level_key(self):
        with pytest.raises(SystemExit, match="Unknown config sections"):
            validate_config({"sandox": {"enabled": True}})

    def test_rejects_unknown_sandbox_key(self):
        with pytest.raises(SystemExit, match="unknown keys.*enbled"):
            validate_config({"sandbox": {"enbled": True}})

    def test_rejects_wrong_type(self):
        with pytest.raises(SystemExit, match="expected bool, got str"):
            validate_config({"sandbox": {"enabled": "true"}})

    def test_rejects_blacklist_non_string_items(self):
        with pytest.raises(SystemExit, match="all items must be strings"):
            validate_config({"sandbox": {"blacklist": [1, 2]}})

    def test_accepts_readonly_list(self):
        validate_config({"sandbox": {"readonly": ["~/proj/.git"]}})

    def test_rejects_readonly_non_list(self):
        with pytest.raises(SystemExit, match=r"readonly: expected list"):
            validate_config({"sandbox": {"readonly": "~/proj/.git"}})

    def test_rejects_non_table_section(self):
        with pytest.raises(SystemExit, match="must be a table"):
            validate_config({"project": "not a table"})

    def test_accepts_valid_full_config(self):
        validate_config({
            "project": {"name": "test", "dir": "~/test", "shell": "/bin/bash"},
            "sandbox": {"enabled": True, "blacklist": ["~/.aws"], "whitelist": []},
            "encrypted": {
                "cipherdir": "encrypted",
                "mountpoint": "~/.local/share/myapp",
                "shared": False,
            },
        })

    def test_accepts_empty_config(self):
        validate_config({})

    def test_accepts_partial_sections(self):
        validate_config({"project": {"name": "test"}})

    def test_ignores_internal_keys(self):
        validate_config({"_config_dir": "/some/path", "project": {"name": "test"}})

    def test_integration_load_config_validates(self, tmp_path, monkeypatch):
        config_dir = tmp_path / "project"
        project_dir = config_dir / "myproject"
        project_dir.mkdir(parents=True)
        config_file = project_dir / "project.toml"
        config_file.write_text('[sandox]\nenabled = true\n')

        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)

        with pytest.raises(SystemExit, match="Unknown config sections"):
            load_config("myproject")


class TestRedactBwrapArgs:
    """Tests for bwrap argument redaction."""

    def test_redacts_setenv_value(self):
        args = ["bwrap", "--setenv", "SECRET", "supersecret123"]
        result = redact_bwrap_args(args)

        assert result[2] == "SECRET"
        assert result[3] == "***"

    def test_redacts_multiple_setenv(self):
        args = ["bwrap", "--setenv", "A", "val1", "--setenv", "B", "val2"]
        result = redact_bwrap_args(args)

        assert result[3] == "***"
        assert result[6] == "***"
        assert result[2] == "A"
        assert result[5] == "B"

    def test_preserves_non_setenv_args(self):
        args = ["bwrap", "--bind", "/src", "/dst", "--tmpfs", "/tmp"]
        result = redact_bwrap_args(args)
        assert result == args

    def test_does_not_mutate_original(self):
        args = ["bwrap", "--setenv", "KEY", "secret"]
        redact_bwrap_args(args)
        assert args[3] == "secret"

    def test_handles_trailing_setenv(self):
        args = ["bwrap", "--setenv", "KEY"]
        result = redact_bwrap_args(args)
        assert result == ["bwrap", "--setenv", "KEY"]


class TestBlacklistErrors:
    """Tests for blacklist path validation."""

    def test_rejects_nonexistent_blacklist(self, tmp_path):
        nonexistent = tmp_path / "does_not_exist"

        with pytest.raises(SystemExit, match=r"(?s)paths that do not exist.*\[blacklist\]"):
            build_bwrap_args(
                {"blacklist": [str(nonexistent)]},
                tmp_path,
            )

    def test_accepts_existing_blacklist(self, tmp_path):
        existing = tmp_path / "existing"
        existing.mkdir()

        result = build_bwrap_args(
            {"blacklist": [str(existing)]},
            tmp_path,
        )

        idx = result.index(str(existing))
        assert result[idx - 1] == "--tmpfs"


class TestValidateShell:
    """Tests for shell validation."""

    def test_rejects_relative_path(self):
        with pytest.raises(SystemExit, match="absolute path"):
            validate_shell("bash")

    def test_rejects_nonexistent_shell(self, tmp_path):
        with pytest.raises(SystemExit, match="does not exist"):
            validate_shell(str(tmp_path / "noshell"))

    def test_rejects_shell_not_in_etc_shells(self, tmp_path, monkeypatch):
        fake_shell = tmp_path / "fakeshell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc_shells = tmp_path / "shells"
        fake_etc_shells.write_text("/bin/bash\n/bin/sh\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc_shells)

        with pytest.raises(SystemExit, match="not in /etc/shells"):
            validate_shell(str(fake_shell))

    def test_accepts_valid_shell(self, tmp_path, monkeypatch):
        fake_shell = tmp_path / "goodshell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc_shells = tmp_path / "shells"
        fake_etc_shells.write_text(f"{fake_shell}\n/bin/bash\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc_shells)

        validate_shell(str(fake_shell))  # Should not raise


class TestWhitelistSymlinkResolution:
    """Tests for symlink resolution in whitelist containment check."""

    def test_rejects_symlink_escaping_blacklist(self, tmp_path):
        parent = tmp_path / "parent"
        parent.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        sneaky = parent / "sneaky"
        sneaky.symlink_to(outside)

        with pytest.raises(SystemExit, match="not under any blacklisted path"):
            build_bwrap_args(
                {"blacklist": [str(parent)], "whitelist": [str(sneaky)]},
                tmp_path,
            )


class TestBuildRunArgv:
    """Tests for the argv that runs one command in a project."""

    def test_setup_steps_guarded_and_command_positional(self, tmp_path):
        project_dir = tmp_path / "my project"
        init_script = tmp_path / "config" / "init.sh"

        result = build_run_argv(RUN_SHELL, project_dir, init_script, ["echo", "a b", "$HOME"])

        assert result[:2] == [RUN_SHELL, "-c"]
        lines = result[2].split("\n")
        assert lines[0].startswith(f"cd {shlex.quote(str(project_dir))} || {{ ")
        assert lines[1:3] == ['_pwrap_cmd=("$@")', "set --"]
        assert lines[3].startswith(f"source {shlex.quote(str(init_script))} >&2 || {{ ")
        assert lines[4] == 'exec -- "${_pwrap_cmd[@]}"'
        # $0 is a label; the command follows untouched, never quoted into the script
        assert result[3:] == ["pwrap", "echo", "a b", "$HOME"]

    def test_without_init_script(self, tmp_path):
        result = build_run_argv(RUN_SHELL, tmp_path, None, ["true"])

        lines = result[2].split("\n")
        assert len(lines) == 2
        assert lines[0].startswith(f"cd {shlex.quote(str(tmp_path))} || ")
        assert lines[1] == 'exec -- "$@"'

    @pytest.mark.parametrize("init", ["false", "return 3", "echo hi; (exit 7)"])
    def test_failing_init_is_reported_and_command_not_run(self, tmp_path, init):
        init_script = tmp_path / "init.sh"
        init_script.write_text(f"{init}\n")
        marker = tmp_path / "ran"

        result = subprocess.run(
            build_run_argv(RUN_SHELL, tmp_path, init_script, ["touch", str(marker)]),
            capture_output=True, text=True,
        )

        status = {"false": 1, "return 3": 3}.get(init, 7)
        assert result.returncode == status
        assert result.stdout == ""
        assert result.stderr.endswith(
            f"pwrap: init script failed (exit {status}), command not run\n"
        )
        assert not marker.exists()

    def test_failing_cd_is_reported_and_command_not_run(self, tmp_path):
        missing = tmp_path / "100% gone"
        marker = tmp_path / "ran"

        result = subprocess.run(
            build_run_argv(RUN_SHELL, missing, None, ["touch", str(marker)]),
            capture_output=True, text=True,
        )

        assert result.returncode == 1
        assert result.stderr.endswith(
            f"pwrap: cd to {missing} failed (exit 1), command not run\n"
        )
        assert not marker.exists()

    @pytest.mark.parametrize("init", ["shift || true", "set -- echo replaced", 'echo "args:$#"'])
    def test_init_sees_no_args_and_cannot_change_the_command(self, tmp_path, init):
        init_script = tmp_path / "init.sh"
        init_script.write_text(f"{init}\n")

        result = subprocess.run(
            build_run_argv(RUN_SHELL, tmp_path, init_script, ["printf", "%s|", "a b", "c"]),
            capture_output=True, text=True,
        )

        assert result.stdout == "a b|c|"
        if "$#" in init:
            assert result.stderr == "args:0\n"

    def test_command_starting_with_dash_is_not_an_exec_option(self, tmp_path):
        # Without "exec --", bash would take -c as exec's own option and clear the env
        result = subprocess.run(
            build_run_argv(RUN_SHELL, tmp_path, None, ["-c"]), capture_output=True, text=True,
        )

        assert result.returncode == 127
        assert "exec: -c: not found" in result.stderr

    def test_fish_sources_init_and_execs_argv(self, tmp_path):
        init_script = tmp_path / "init.fish"

        result = build_run_argv("/usr/bin/fish", tmp_path, init_script, ["make", "a b"])

        assert result[:2] == ["/usr/bin/fish", "-c"]
        lines = result[2].split("\n")
        assert lines[0].startswith(f"cd {shlex.quote(str(tmp_path))}; or begin; ")
        assert lines[1].startswith(f"source {shlex.quote(str(init_script))} >&2; or begin; ")
        assert lines[2] == "exec $argv"
        assert result[3:] == ["make", "a b"]

    @pytest.mark.skipif(not shutil.which("fish"), reason="fish not on PATH")
    @pytest.mark.parametrize(
        "init", ["set -e argv[1]", "set argv replaced", "echo args:(count $argv)"]
    )
    def test_fish_init_sees_no_args_and_cannot_change_the_command(self, tmp_path, init):
        init_script = tmp_path / "init.fish"
        init_script.write_text(f"{init}\n")
        fish = shutil.which("fish")
        assert fish is not None

        result = subprocess.run(
            build_run_argv(fish, tmp_path, init_script, ["printf", "%s|", "a b", "c"]),
            capture_output=True, text=True,
        )

        assert result.stdout == "a b|c|"
        if "count" in init:
            assert result.stderr == "args:0\n"

    @pytest.mark.skipif(not shutil.which("fish"), reason="fish not on PATH")
    def test_fish_failing_init_is_reported_and_command_not_run(self, tmp_path):
        init_script = tmp_path / "init.fish"
        init_script.write_text("echo hi\nfalse\nset -gx FOO bar\n")
        marker = tmp_path / "ran"
        fish = shutil.which("fish")
        assert fish is not None

        result = subprocess.run(
            build_run_argv(fish, tmp_path, init_script, ["touch", str(marker)]),
            capture_output=True, text=True,
        )

        assert result.returncode == 1
        assert result.stdout == ""
        assert result.stderr.endswith("pwrap: init script failed (exit 1), command not run\n")
        assert not marker.exists()

    @pytest.mark.skipif(not shutil.which("fish"), reason="fish not on PATH")
    def test_fish_failing_cd_is_reported_and_command_not_run(self, tmp_path):
        missing = tmp_path / "100% gone"
        marker = tmp_path / "ran"
        fish = shutil.which("fish")
        assert fish is not None

        result = subprocess.run(
            build_run_argv(fish, missing, None, ["touch", str(marker)]),
            capture_output=True, text=True,
        )

        assert result.returncode == 1
        assert result.stderr.endswith(
            f"pwrap: cd to {missing} failed (exit 1), command not run\n"
        )
        assert not marker.exists()


def _make_project_config(tmp_path, monkeypatch, toml_content, project_name="testproj"):
    """Helper to set up a project config dir for prepare_project tests."""
    config_dir = tmp_path / "config"
    project_conf_dir = config_dir / project_name
    project_conf_dir.mkdir(parents=True)
    config_file = project_conf_dir / "project.toml"
    config_file.write_text(toml_content)

    monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)
    monkeypatch.setattr("project_wrap.core.rename_tmux_window", lambda n: None)
    monkeypatch.delenv("TMUX", raising=False)

    return config_dir, project_conf_dir


class TestPrepareProject:
    """Tests for prepare_project."""

    def test_nonsandbox_project(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "work"
        project_dir.mkdir()

        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)

        _make_project_config(tmp_path, monkeypatch, f"""
[project]
name = "My Work"
dir = "{project_dir}"
shell = "{fake_shell}"
""")

        result = prepare_project("testproj")

        assert not result.is_sandboxed
        assert result.display_name == "My Work"
        assert result.program == str(fake_shell)

    def test_sandbox_project(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "work"
        project_dir.mkdir()

        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)
        monkeypatch.setattr("shutil.which", lambda x: "/usr/bin/bwrap")

        _make_project_config(tmp_path, monkeypatch, f"""
[project]
name = "Sandboxed"
dir = "{project_dir}"
shell = "{fake_shell}"

[sandbox]
enabled = true
""")

        result = prepare_project("testproj")

        assert result.is_sandboxed
        assert result.program == "bwrap"
        assert result.display_name == "Sandboxed"

    @pytest.mark.parametrize("sandboxed", [False, True])
    def test_preparation_does_not_rename_tmux(self, tmp_path, monkeypatch, sandboxed):
        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)
        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)
        monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
        _make_project_config(tmp_path, monkeypatch, f"""
[project]
name = "My Work"
dir = "{tmp_path}"
shell = "{fake_shell}"
[sandbox]
enabled = {str(sandboxed).lower()}
""")
        renamed: list[str] = []
        monkeypatch.setattr("project_wrap.core.rename_tmux_window", renamed.append)

        result = prepare_project("testproj")

        assert result.display_name == "My Work"
        assert renamed == []

    @pytest.mark.parametrize("failure", ["dependency", "blacklist"])
    def test_failed_setup_does_not_rename_tmux(self, tmp_path, monkeypatch, failure):
        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)
        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)
        monkeypatch.setattr(
            "shutil.which", lambda name: None if failure == "dependency" else f"/usr/bin/{name}"
        )
        _make_project_config(tmp_path, monkeypatch, f"""
[project]
name = "My Work"
dir = "{tmp_path}"
shell = "{fake_shell}"
[sandbox]
enabled = true
blacklist = ["{tmp_path / 'missing'}"]
""")
        renamed: list[str] = []
        monkeypatch.setattr("project_wrap.core.rename_tmux_window", renamed.append)
        expected_error = MissingDependencyError if failure == "dependency" else SystemExit

        with pytest.raises(expected_error):
            run_project("testproj")

        assert renamed == []

    @pytest.mark.parametrize("in_tmux", [False, True])
    def test_project_env_does_not_override_tmux(self, tmp_path, monkeypatch, in_tmux):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        tmux_log = tmp_path / "tmux.log"
        tmux = bin_dir / "tmux"
        tmux.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" "$TMUX" "$TMUX_PANE" > '
            + shlex.quote(str(tmux_log)) + "\n"
        )
        tmux.chmod(0o755)
        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)
        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)
        _make_project_config(tmp_path, monkeypatch, f"""
[project]
name = "My Work"
dir = "{tmp_path}"
shell = "{fake_shell}"
[env]
PATH = "/project/bin"
TMUX = "project-socket"
TMUX_PANE = "%99"
""")
        # Exercise the real rename helper with an isolated executable, not a host tmux server.
        monkeypatch.setattr("project_wrap.core.rename_tmux_window", rename_tmux_window)
        monkeypatch.setattr(os, "isatty", lambda fd: False)
        monkeypatch.setenv("PATH", str(bin_dir))
        monkeypatch.setenv("TMUX_PANE", "%7")
        if in_tmux:
            monkeypatch.setenv("TMUX", "host-socket")
        else:
            monkeypatch.delenv("TMUX", raising=False)

        def fake_execvp(program, argv):
            assert os.environ["PATH"] == "/project/bin"
            assert os.environ["TMUX"] == "project-socket"
            assert os.environ["TMUX_PANE"] == "%99"
            raise RuntimeError("shell launched")

        monkeypatch.setattr(os, "execvp", fake_execvp)
        with pytest.raises(RuntimeError, match="shell launched"):
            run_project("testproj")

        if in_tmux:
            assert tmux_log.read_text().splitlines() == [
                "rename-window -t %7 My Work", "host-socket", "%7"
            ]
        else:
            assert not tmux_log.exists()

    @pytest.mark.parametrize("pane", [None, ""])
    def test_rename_without_pane_keeps_default_target(self, tmp_path, monkeypatch, pane):
        tmux_log = tmp_path / "tmux.log"
        tmux = tmp_path / "tmux"
        tmux.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$@" > ' + shlex.quote(str(tmux_log)) + "\n"
        )
        tmux.chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path))
        monkeypatch.setenv("TMUX", "host-socket")
        if pane is None:
            monkeypatch.delenv("TMUX_PANE", raising=False)
        else:
            monkeypatch.setenv("TMUX_PANE", pane)

        rename_tmux_window("My Work")

        assert tmux_log.read_text().splitlines() == ["rename-window", "My Work"]

    def test_missing_project_dir_raises(self, tmp_path, monkeypatch):
        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)

        _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{tmp_path / 'nonexistent'}"
shell = "{fake_shell}"
""")

        with pytest.raises(SystemExit, match="Project directory does not exist"):
            prepare_project("testproj")


class TestPrepareProjectCommand:
    """Tests for prepare_project when running a command."""

    @pytest.fixture
    def shells(self, tmp_path, monkeypatch):
        """A fake profile shell (zsh), fish and bash for running commands."""
        fake_shell = tmp_path / "zsh"
        fake_bash = tmp_path / "bash"
        fake_fish = tmp_path / "fish"
        for path in (fake_shell, fake_bash, fake_fish):
            path.write_text("#!/bin/sh")
            path.chmod(0o755)
        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n{fake_bash}\n{fake_fish}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)
        monkeypatch.setattr("project_wrap.core.RUN_SHELL", str(fake_bash))
        monkeypatch.setattr("shutil.which", lambda x: f"/usr/bin/{x}")
        project_dir = tmp_path / "work"
        project_dir.mkdir()
        return fake_shell, fake_bash, project_dir

    def test_sandboxed_command_runs_under_bash_with_new_session(self, tmp_path, monkeypatch,
                                                                 shells):
        fake_shell, fake_bash, project_dir = shells
        _, conf_dir = _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"

[sandbox]
enabled = true
new_session = false
""")
        (conf_dir / "init.sh").write_text("# sh")

        result = prepare_project("testproj", command=["make", "test"])

        assert result.program == "bwrap"
        assert "--new-session" in result.argv
        expected = build_run_argv(
            str(fake_bash), project_dir, conf_dir / "init.sh", ["make", "test"]
        )
        assert expected[0] == str(fake_bash)
        assert result.argv[-len(expected):] == expected

    def test_unsandboxed_command(self, tmp_path, monkeypatch, shells):
        fake_shell, fake_bash, project_dir = shells
        _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"
""")

        result = prepare_project("testproj", command=["true"])

        assert result.program == str(fake_bash)
        assert result.argv == build_run_argv(str(fake_bash), project_dir, None, ["true"])

    def test_does_not_rename_tmux_window(self, tmp_path, monkeypatch, shells):
        fake_shell, _, project_dir = shells
        _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"
""")
        renamed: list[str] = []
        monkeypatch.setattr("project_wrap.core.rename_tmux_window", renamed.append)

        prepare_project("testproj", command=["true"])

        assert renamed == []

    def test_only_profile_shell_init_raises(self, tmp_path, monkeypatch, shells):
        fake_shell, _, project_dir = shells
        _, conf_dir = _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"
""")
        (conf_dir / "init.zsh").write_text("# zsh")

        with pytest.raises(SystemExit, match="only has init.zsh"):
            prepare_project("testproj", command=["true"])

    def test_fish_project_runs_under_fish_with_init_fish(self, tmp_path, monkeypatch, shells):
        _, _, project_dir = shells
        fake_fish = tmp_path / "fish"
        _, conf_dir = _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_fish}"
""")
        (conf_dir / "init.fish").write_text("# fish")

        result = prepare_project("testproj", command=["make"])

        assert result.program == str(fake_fish)
        assert result.argv == build_run_argv(
            str(fake_fish), project_dir, conf_dir / "init.fish", ["make"]
        )

    def test_command_starting_with_dash_raises(self):
        with pytest.raises(SystemExit, match="must not start with '-'"):
            prepare_project("testproj", command=["-c", "env"])

    def test_encrypted_raises(self, tmp_path, monkeypatch, shells):
        fake_shell, _, project_dir = shells
        (tmp_path / "cipherdir").mkdir()
        _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"

[sandbox]
enabled = true

[encrypted]
cipherdir = "{tmp_path / 'cipherdir'}"
mountpoint = "{tmp_path / 'decrypted'}"
""")

        with pytest.raises(SystemExit, match="not supported for \\[encrypted\\]"):
            prepare_project("testproj", command=["true"])

    def test_empty_command_raises(self):
        with pytest.raises(SystemExit, match="No command to run"):
            prepare_project("testproj", command=[])


class TestRunProjectOutput:
    """pwrap's own messages must stay off a command's stdout."""

    @pytest.fixture
    def exec_calls(self, monkeypatch):
        result = ProjectExec(
            display_name="proj", program="bwrap", argv=["bwrap"],
            is_sandboxed=True, verbose_info="bwrap args",
        )
        monkeypatch.setattr("project_wrap.core.prepare_project", lambda *a: result)
        calls: list[tuple[str, list[str]]] = []
        monkeypatch.setattr("os.execvp", lambda prog, argv: calls.append((prog, argv)))
        return calls

    def test_command_messages_go_to_stderr(self, exec_calls, capsys):
        run_project("proj", verbose=True, command=["true"])

        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == "Loading proj (sandboxed)\nbwrap args\n"
        assert exec_calls == [("bwrap", ["bwrap"])]

    def test_shell_messages_go_to_stdout(self, exec_calls, capsys):
        run_project("proj", verbose=True)

        captured = capsys.readouterr()
        assert captured.out == "Loading proj (sandboxed)\nbwrap args\n"
        assert captured.err == ""


class TestBwrapRoBindExtra:
    """Tests for ro_bind_extra parameter in build_bwrap_args."""

    def test_ro_binds_extra_paths(self, tmp_path):
        extra1 = tmp_path / "archive.age"
        extra1.write_text("encrypted")
        extra2 = tmp_path / "key.txt"
        extra2.write_text("identity")

        result = build_bwrap_args({}, tmp_path, ro_bind_extra=[extra1, extra2])

        idx1 = result.index(str(extra1))
        assert result[idx1 - 1] == "--ro-bind"
        assert result[idx1 + 1] == str(extra1)

        idx2 = result.index(str(extra2))
        assert result[idx2 - 1] == "--ro-bind"

    def test_no_extra_paths(self, tmp_path):
        result = build_bwrap_args({}, tmp_path, ro_bind_extra=None)
        ro_bind_count = result.count("--ro-bind")
        assert ro_bind_count == 2  # root + home only


class TestEncrypted:
    """Tests for gocryptfs encrypted volume config."""

    def test_encrypted_without_sandbox_raises(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "work"
        project_dir.mkdir()

        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)

        _, conf_dir = _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"

[encrypted]
cipherdir = "{tmp_path / 'cipherdir'}"
mountpoint = "/tmp/decrypted"
""")
        (tmp_path / "cipherdir").mkdir()

        with pytest.raises(SystemExit, match="requires sandbox to be enabled"):
            prepare_project("testproj")

    def test_encrypted_missing_cipherdir_raises(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "work"
        project_dir.mkdir()

        fake_shell = tmp_path / "shell"
        fake_shell.write_text("#!/bin/sh")
        fake_shell.chmod(0o755)

        fake_etc = tmp_path / "shells"
        fake_etc.write_text(f"{fake_shell}\n")
        monkeypatch.setattr("project_wrap.validate.ETC_SHELLS", fake_etc)
        monkeypatch.setattr("shutil.which", lambda x: f"/usr/bin/{x}")

        _make_project_config(tmp_path, monkeypatch, f"""
[project]
dir = "{project_dir}"
shell = "{fake_shell}"

[sandbox]
enabled = true

[encrypted]
cipherdir = "{tmp_path / 'nonexistent'}"
mountpoint = "/tmp/decrypted"
""")

        with pytest.raises(SystemExit, match="cipherdir does not exist"):
            prepare_project("testproj")

    def test_encrypted_schema_rejects_unknown_key(self):
        with pytest.raises(SystemExit, match="unknown keys"):
            validate_config({"encrypted": {"cipherdir": "x", "bogus": "y"}})

    def test_encrypted_schema_valid(self):
        validate_config({
            "encrypted": {
                "cipherdir": "encrypted",
                "mountpoint": "~/.local/share/myapp",
                "shared": False,
            },
        })

    def test_rw_bind_extra(self, tmp_path):
        extra = tmp_path / "mountpoint"
        extra.mkdir()

        result = build_bwrap_args({}, tmp_path, rw_bind_extra=[extra])

        idx = result.index(str(extra))
        assert result[idx - 1] == "--bind"
        assert result[idx + 1] == str(extra)




class TestConfigDirHidden:
    """The pwrap config dir stays hidden regardless of other binds (#69)."""

    @pytest.fixture
    def cfg(self, tmp_path, monkeypatch):
        config_dir = tmp_path / "home" / ".config" / "pwrap"
        (config_dir / "other").mkdir(parents=True)
        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)
        return config_dir

    @staticmethod
    def _mount_index(args, flag, path):
        for i in range(len(args) - 2):
            if args[i] == flag and args[i + 1] == str(path) and args[i + 2] == str(path):
                return i
        raise AssertionError(f"{flag} {path} not in args")

    @pytest.mark.parametrize("key", ["whitelist", "writable"])
    @pytest.mark.parametrize("rel", ["", "other"])
    def test_rejects_entries_inside_config_dir(self, cfg, tmp_path, key, rel):
        target = cfg / rel if rel else cfg
        sandbox = {key: [str(target)]}
        if key == "whitelist":
            sandbox["blacklist"] = [str(tmp_path / "home")]
        with pytest.raises(SystemExit, match=rf"\[{key}\] .*pwrap"):
            build_bwrap_args(sandbox, tmp_path / "proj")

    def test_rejects_project_dir_inside_config_dir(self, cfg):
        with pytest.raises(SystemExit, match=r"\[dir\]"):
            build_bwrap_args({}, cfg / "other")

    def test_rejects_vault_mountpoint_inside_config_dir(self, cfg, tmp_path):
        with pytest.raises(SystemExit, match=r"\[encrypted mountpoint\]"):
            build_bwrap_args({}, tmp_path, rw_bind_extra=[cfg / "other"])

    def test_rejects_via_symlink(self, cfg, tmp_path):
        link = tmp_path / "sneaky"
        link.symlink_to(cfg)
        with pytest.raises(SystemExit, match=r"\[writable\]"):
            build_bwrap_args({"writable": [str(link)]}, tmp_path / "proj")

    def test_ancestor_writable_does_not_uncover_config_dir(self, cfg, tmp_path):
        ancestor = cfg.parent  # ~/.config
        result = build_bwrap_args({"writable": [str(ancestor)]}, tmp_path / "proj")
        bind = self._mount_index(result, "--bind", ancestor)
        tmpfs = result.index(str(cfg), bind)
        assert result[tmpfs - 1] == "--tmpfs"

    def test_ancestor_project_dir_does_not_uncover_config_dir(self, cfg, tmp_path):
        home = tmp_path / "home"
        result = build_bwrap_args({}, home)
        bind = self._mount_index(result, "--bind", home)
        tmpfs = result.index(str(cfg), bind)
        assert result[tmpfs - 1] == "--tmpfs"

    def test_init_script_bound_after_tmpfs(self, cfg, tmp_path):
        init = cfg / "other" / "init.fish"
        init.write_text("# init")
        result = build_bwrap_args({}, tmp_path / "proj", init_script=init)
        tmpfs = result.index(str(cfg))
        assert result[tmpfs - 1] == "--tmpfs"
        assert self._mount_index(result, "--ro-bind", init) > tmpfs


class TestWslInteropMasked:
    """WSL interop is masked unless wsl_interop = true (#67)."""

    @pytest.fixture
    def wsl(self, tmp_path, monkeypatch):
        interop_dir = tmp_path / "run" / "WSL"
        interop_dir.mkdir(parents=True)
        init = tmp_path / "init"
        init.write_text("")
        monkeypatch.setattr(
            "project_wrap.core.wsl_interop_paths", lambda: [interop_dir, init]
        )
        return interop_dir, init

    def test_masks_interop_on_wsl(self, wsl, tmp_path):
        interop_dir, init = wsl
        args = build_bwrap_args({}, tmp_path / "proj")
        i = args.index(str(interop_dir))
        assert args[i - 1] == "--tmpfs"
        j = args.index(str(init))
        assert args[j - 2 : j] == ["--ro-bind", "/dev/null"]
        k = args.index("--unsetenv")
        assert args[k + 1] == "WSL_INTEROP"

    def test_not_masked_off_wsl(self, tmp_path):
        args = build_bwrap_args({}, tmp_path / "proj")
        assert "--unsetenv" not in args

    def test_wsl_interop_true_disables_masks(self, wsl, tmp_path):
        interop_dir, init = wsl
        args = build_bwrap_args({"wsl_interop": True}, tmp_path / "proj")
        assert str(interop_dir) not in args
        assert str(init) not in args
        assert "--unsetenv" not in args

    def test_masks_after_ancestor_writable(self, wsl, tmp_path):
        interop_dir, _ = wsl
        run = interop_dir.parent
        args = build_bwrap_args({"writable": [str(run)]}, tmp_path / "proj")
        bind = TestConfigDirHidden._mount_index(args, "--bind", run)
        assert args.index(str(interop_dir)) > bind

    @pytest.mark.parametrize("key", ["whitelist", "writable"])
    def test_rejects_binds_of_masked_paths(self, wsl, tmp_path, key):
        interop_dir, _ = wsl
        sandbox = {key: [str(interop_dir)]}
        if key == "whitelist":
            sandbox["blacklist"] = [str(tmp_path / "run")]
        with pytest.raises(SystemExit, match=rf"\[{key}\].*\n.*wsl_interop = true"):
            build_bwrap_args(sandbox, tmp_path / "proj")

    def test_wsl_interop_true_allows_binds(self, wsl, tmp_path):
        interop_dir, _ = wsl
        args = build_bwrap_args(
            {"wsl_interop": True, "writable": [str(interop_dir)]}, tmp_path / "proj"
        )
        assert TestConfigDirHidden._mount_index(args, "--bind", interop_dir) is not None

    def test_validate_rejects_non_bool(self):
        with pytest.raises(SystemExit, match="wsl_interop"):
            validate_config({"sandbox": {"wsl_interop": "yes"}})

    def test_rejects_readonly_of_masked_paths(self, wsl, tmp_path):
        interop_dir, _ = wsl
        sandbox = {"writable": [str(interop_dir.parent)], "readonly": [str(interop_dir)]}
        with pytest.raises(SystemExit, match=r"\[readonly\].*\n.*wsl_interop = true"):
            build_bwrap_args(sandbox, tmp_path / "proj")


class TestReadonly:
    """[sandbox] readonly: read-only binds inside the project dir (#95)."""

    @pytest.fixture
    def proj(self, tmp_path):
        proj = tmp_path / "proj"
        (proj / ".git" / "hooks").mkdir(parents=True)
        (proj / ".git" / "config").write_text("[core]\n")
        return proj

    _idx = staticmethod(TestConfigDirHidden._mount_index)

    def test_ro_bind_after_project_dir(self, proj):
        git = proj / ".git"
        args = build_bwrap_args({"readonly": [str(git)]}, proj)
        assert self._idx(args, "--ro-bind", git) > self._idx(args, "--bind", proj)

    def test_file_entry(self, proj):
        config = proj / ".git" / "config"
        args = build_bwrap_args({"readonly": [str(config)]}, proj)
        assert self._idx(args, "--ro-bind", config) > self._idx(args, "--bind", proj)

    def test_tilde_expanded(self, proj, monkeypatch):
        monkeypatch.setenv("HOME", str(proj.parent))
        args = build_bwrap_args({"readonly": ["~/proj/.git"]}, proj)
        assert self._idx(args, "--ro-bind", proj / ".git") is not None

    def test_after_vault_and_before_config_tmpfs(self, proj, tmp_path, monkeypatch):
        config_dir = tmp_path / "cfg" / "pwrap"
        config_dir.mkdir(parents=True)
        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)
        vault = tmp_path / "vault"
        vault.mkdir()
        git = proj / ".git"

        args = build_bwrap_args({"readonly": [str(git)]}, proj, rw_bind_extra=[vault])

        ro = self._idx(args, "--ro-bind", git)
        assert ro > self._idx(args, "--bind", vault)
        tmpfs = args.index(str(config_dir))
        assert args[tmpfs - 1] == "--tmpfs"
        assert ro < tmpfs

    def test_under_writable_entry(self, proj, tmp_path):
        shared = tmp_path / "shared"
        (shared / "sub").mkdir(parents=True)
        args = build_bwrap_args(
            {"writable": [str(shared)], "readonly": [str(shared / "sub")]}, proj
        )
        assert self._idx(args, "--ro-bind", shared / "sub") > self._idx(args, "--bind", shared)

    def test_under_symlinked_writable_entry_binds_target(self, proj, tmp_path):
        real = tmp_path / "real"
        (real / "sub").mkdir(parents=True)
        link = tmp_path / "link"
        link.symlink_to(real)
        args = build_bwrap_args(
            {"writable": [str(link)], "readonly": [str(link / "sub")]}, proj
        )
        assert self._idx(args, "--ro-bind", real / "sub") > self._idx(args, "--bind", real)

    def test_missing_paths_aggregated(self, proj):
        miss_ro = proj / "nope"
        miss_wr = proj / "nope_wr"
        with pytest.raises(SystemExit) as exc:
            build_bwrap_args({"readonly": [str(miss_ro)], "writable": [str(miss_wr)]}, proj)
        msg = str(exc.value)
        assert f"[readonly] {miss_ro}" in msg
        assert f"[writable] {miss_wr}" in msg

    def test_outside_project_dir_raises(self, proj, tmp_path):
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        with pytest.raises(SystemExit, match=rf"(?s){elsewhere}.*not under the project dir"):
            build_bwrap_args({"readonly": [str(elsewhere)]}, proj)

    def test_equal_to_project_dir_raises(self, proj):
        with pytest.raises(SystemExit, match="not under the project dir"):
            build_bwrap_args({"readonly": [str(proj)]}, proj)

    def test_equal_to_writable_entry_raises(self, proj, tmp_path):
        shared = tmp_path / "shared"
        shared.mkdir()
        with pytest.raises(SystemExit, match="not under the project dir"):
            build_bwrap_args({"writable": [str(shared)], "readonly": [str(shared)]}, proj)

    def test_relative_path_raises(self, proj, monkeypatch):
        monkeypatch.chdir(proj)
        with pytest.raises(SystemExit, match=r"\.git: must be absolute"):
            build_bwrap_args({"readonly": [".git"]}, proj)

    def test_dotdot_raises(self, proj, tmp_path):
        (tmp_path / "elsewhere").mkdir()
        sneaky = proj / ".." / "elsewhere"
        with pytest.raises(SystemExit, match=r"(?s)\.\..*elsewhere"):
            build_bwrap_args({"readonly": [str(sneaky)]}, proj)

    @pytest.mark.parametrize("rel", ["link", "link/hooks"])
    def test_symlink_in_path_raises(self, proj, rel):
        (proj / "link").symlink_to(proj / ".git")
        with pytest.raises(SystemExit, match=r"(?s)symlink.*link"):
            build_bwrap_args({"readonly": [str(proj / rel)]}, proj)

    def test_symlink_out_of_project_raises(self, proj, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        (proj / "out").symlink_to(outside)
        with pytest.raises(SystemExit, match="symlink"):
            build_bwrap_args({"readonly": [str(proj / "out")]}, proj)

    def test_under_vault_mountpoint_raises(self, proj):
        mountpoint = proj / "vault"
        mountpoint.mkdir()
        entry = mountpoint / "not-mounted-yet"
        with pytest.raises(SystemExit, match=r"not-mounted-yet: under the encrypted mountpoint"):
            build_bwrap_args({"readonly": [str(entry)]}, proj, rw_bind_extra=[mountpoint])

    def test_ancestor_of_writable_entry_raises(self, proj):
        cache = proj / "data" / "cache"
        cache.mkdir(parents=True)
        with pytest.raises(SystemExit, match=rf"(?s){proj / 'data'}: contains {cache}"):
            build_bwrap_args(
                {"writable": [str(cache)], "readonly": [str(proj / "data")]}, proj
            )

    def test_ancestor_of_writable_entry_via_symlinked_project_dir(self, proj, tmp_path):
        link = tmp_path / "proj-link"
        link.symlink_to(proj)
        cache = proj / "data" / "cache"
        cache.mkdir(parents=True)
        with pytest.raises(SystemExit, match="which is bound writable"):
            build_bwrap_args(
                {"writable": [str(cache)], "readonly": [str(link / "data")]}, link
            )

    def test_ancestor_of_vault_mountpoint_raises(self, proj):
        mountpoint = proj / "data" / "vault"
        mountpoint.mkdir(parents=True)
        with pytest.raises(SystemExit, match=rf"(?s){proj / 'data'}: contains {mountpoint}"):
            build_bwrap_args(
                {"readonly": [str(proj / "data")]}, proj, rw_bind_extra=[mountpoint]
            )

    def test_problems_aggregated(self, proj, tmp_path):
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (proj / "link").symlink_to(proj / ".git")
        with pytest.raises(SystemExit) as exc:
            build_bwrap_args(
                {"readonly": [str(elsewhere), str(proj / "link")]}, proj
            )
        msg = str(exc.value)
        assert str(elsewhere) in msg
        assert str(proj / "link") in msg

    def test_inside_config_dir_raises(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        config_dir = home / ".config" / "pwrap"
        (config_dir / "other").mkdir(parents=True)
        monkeypatch.setattr("project_wrap.core.get_config_dir", lambda: config_dir)
        with pytest.raises(SystemExit, match=r"\[readonly\] .*pwrap"):
            build_bwrap_args({"readonly": [str(config_dir / "other")]}, home)


@pytest.mark.skipif(not shutil.which("fish"), reason="fish not on PATH")
@pytest.mark.parametrize("mode", ["interactive", "command"])
@pytest.mark.parametrize("location", ["project", "config"])
@pytest.mark.parametrize(
    "name", [
        "normal folder", "trailing\\", "double\\\\slash", "before\\'after",
        "$var (echo nope); line\n",
    ],
)
def test_fish_paths_are_literal(tmp_path, mode, location, name):
    """The real shell must reach the configured directory and source its init."""
    project = tmp_path / (name if location == "project" else "project")
    config = tmp_path / (name if location == "config" else "config")
    project.mkdir()
    config.mkdir()
    init_script = config / "init.fish"
    init_script.write_text("set -gx PWRAP_FISH_INIT loaded\n")
    fish = shutil.which("fish")
    assert fish is not None
    if mode == "interactive":
        argv = build_shell_argv(project, config, fish)
        argv += ["-c", "printf '%s\\0%s\\0' $PWD $PWRAP_FISH_INIT"]
    else:
        argv = build_run_argv(
            fish, project, init_script,
            [sys.executable, "-c", (
                "import os; print(os.getcwd() + chr(0) + "
                "os.environ['PWRAP_FISH_INIT'] + chr(0), end='')"
            )],
        )
    result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{project}\0loaded\0"
    assert result.stderr == ""


@pytest.mark.skipif(not shutil.which("fish"), reason="fish not on PATH")
@pytest.mark.parametrize("name", ["trailing\\", "double\\\\slash", "before\\'after"])
def test_fish_failed_cd_reports_literal_path(tmp_path, name):
    """A failed setup keeps its status and never runs the user's command."""
    fish = shutil.which("fish")
    assert fish is not None
    missing = tmp_path / name
    marker = tmp_path / "ran"
    result = subprocess.run(
        build_run_argv(fish, missing, None, ["touch", str(marker)]),
        capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.endswith(
        f"pwrap: cd to {missing} failed (exit 1), command not run\n"
    )
    assert not marker.exists()
@pytest.mark.parametrize("interactive", [False, True])
def test_command_launch_does_not_rename_tmux(monkeypatch, interactive):
    """Run-command mode keeps its no-rename behavior after preparation moves."""
    monkeypatch.setattr("os.isatty", lambda fd: interactive)
    monkeypatch.setattr(
        "project_wrap.core.prepare_project",
        lambda *args: ProjectExec(
            display_name="Command", program="sh", argv=["sh", "-c", "true"],
            is_sandboxed=False,
        ),
    )
    renamed = []
    monkeypatch.setattr("project_wrap.core.rename_tmux_window", lambda *a, **kw: renamed.append(a))
    executed = []
    monkeypatch.setattr("os.execvp", lambda *args: executed.append(args))
    monkeypatch.setattr("project_wrap.pty_runner.run_on_pty", lambda launch: launch() or 0)
    if interactive:
        with pytest.raises(SystemExit) as exc:
            run_project("proj", command=["true"])
        assert exc.value.code == 0
    else:
        run_project("proj", command=["true"])
    assert renamed == []
    assert executed == [("sh", ["sh", "-c", "true"])]
