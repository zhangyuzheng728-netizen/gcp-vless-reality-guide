"""Tests for scripts/deploy_sui.sh (syntax, dry-run, port avoidance, conflict detection)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_REL = "scripts/deploy_sui.sh"
SCRIPT_ABS = REPO_ROOT / "scripts" / "deploy_sui.sh"


def _find_bash() -> str:
    """Locate a working bash executable across Windows (Git Bash / WSL), Linux, and macOS."""
    if os.name == "nt":
        git_exe = shutil.which("git")
        if git_exe:
            git_root = Path(git_exe).resolve().parent.parent
            for candidate in (
                git_root / "bin" / "bash.exe",
                git_root / "usr" / "bin" / "bash.exe",
            ):
                if candidate.is_file():
                    return str(candidate)
    bash_exe = shutil.which("bash")
    assert bash_exe is not None, "bash executable not found in PATH"
    return bash_exe


BASH_BIN = _find_bash()


def run_deploy(
    *args: str,
    port_check_cmd: str | None = "true",
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if port_check_cmd is not None:
        env["PORT_CHECK_CMD"] = port_check_cmd
        # Ensure WSL bash also receives PORT_CHECK_CMD if WSL bash is used
        wslenv = env.get("WSLENV", "")
        parts = [p for p in wslenv.split(":") if p]
        if not any(p.startswith("PORT_CHECK_CMD") for p in parts):
            parts.append("PORT_CHECK_CMD/u")
            env["WSLENV"] = ":".join(parts)
    else:
        env.pop("PORT_CHECK_CMD", None)

    return subprocess.run(
        [BASH_BIN, SCRIPT_REL, *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def test_bash_syntax_check() -> None:
    result = subprocess.run(
        [BASH_BIN, "-n", SCRIPT_REL],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert result.returncode == 0, f"bash -n failed: {result.stderr}"
    assert SCRIPT_ABS.is_file()


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_flag(flag: str) -> None:
    result = run_deploy(flag)
    assert result.returncode == 0
    assert "--port" in result.stdout
    assert "--panel-port" in result.stdout
    assert "--deploy-dir" in result.stdout
    assert "--dry-run" in result.stdout
    assert "PORT_CHECK_CMD" in result.stdout


def test_dry_run_default_443_mode(tmp_path: Path) -> None:
    non_existent_dir = tmp_path / "sui-dry-run-dir"
    result = run_deploy("--dry-run", "--deploy-dir", non_existent_dir.as_posix())
    assert result.returncode == 0, f"stderr: {result.stderr}"

    out = result.stdout
    # Must contain pinned image, loopback-only panel binding, 443 port, persistence volumes & healthcheck
    assert "image: alireza7/s-ui:1.7.0" in out
    assert '"127.0.0.1:2095:2095"' in out
    assert '"443:443"' in out
    assert '"./db:/app/db"' in out
    assert '"./cert:/app/cert"' in out
    assert "healthcheck:" in out
    assert "nc -z 127.0.0.1 2095" in out
    # Must NOT expose panel on 0.0.0.0
    assert '"0.0.0.0:2095:2095"' not in out
    assert '"2095:2095"' not in out
    # Dry-run must NOT create host directories or files
    assert not non_existent_dir.exists()


def test_dry_run_port_8443_avoidance_mode() -> None:
    result = run_deploy("--dry-run", "--port", "8443")
    assert result.returncode == 0, f"stderr: {result.stderr}"

    out = result.stdout
    assert '"8443:8443"' in out
    assert '"443:443"' not in out
    assert '"127.0.0.1:2095:2095"' in out
    assert '"./db:/app/db"' in out
    assert '"./cert:/app/cert"' in out
    assert "healthcheck:" in out


@pytest.mark.parametrize(
    "bad_args",
    [
        ("--port", "0"),
        ("--port", "65536"),
        ("--port", "abc"),
        ("--port", "-443"),
        ("--panel-port", "0"),
        ("--panel-port", "70000"),
        ("--port", "2095", "--panel-port", "2095"),
        ("--deploy-dir", "/"),
        ("--unknown-flag",),
    ],
    ids=[
        "port-0",
        "port-65536",
        "port-alpha",
        "port-negative",
        "panel-0",
        "panel-70000",
        "ports-equal",
        "deploy-dir-root",
        "unknown-flag",
    ],
)
def test_invalid_arguments_rejected(bad_args: tuple[str, ...]) -> None:
    result = run_deploy("--dry-run", *bad_args)
    assert result.returncode != 0
    assert "[ERROR]" in result.stderr


def test_port_check_cmd_intercepts_443_conflict() -> None:
    fake_ss = 'printf "tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\\"nginx\\",pid=123,fd=6))\\n"'
    result = run_deploy("--dry-run", port_check_cmd=fake_ss)
    assert result.returncode != 0
    assert "443" in result.stderr
    assert "--port 8443" in result.stderr


def test_port_check_cmd_8443_conflict_suggests_different_ports() -> None:
    fake_ss = 'printf "tcp LISTEN 0 128 0.0.0.0:8443 0.0.0.0:*\\n"'
    result = run_deploy("--dry-run", "--port", "8443", port_check_cmd=fake_ss)
    assert result.returncode != 0
    assert "--port 8443" not in result.stderr
    assert "--port 2053" in result.stderr
    assert "--port 2083" in result.stderr


def test_port_check_cmd_allows_8443_when_only_443_occupied() -> None:
    fake_ss = 'printf "tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\\n"'
    result = run_deploy("--dry-run", "--port", "8443", port_check_cmd=fake_ss)
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert '"8443:8443"' in result.stdout


def test_port_check_cmd_intercepts_ipv6_443_conflict() -> None:
    fake_ss = 'printf "tcp LISTEN 0 128 [::]:443 [::]:*\\n"'
    result = run_deploy("--dry-run", port_check_cmd=fake_ss)
    assert result.returncode != 0
    assert "443" in result.stderr


def test_port_check_cmd_intercepts_panel_port_conflict() -> None:
    fake_ss = 'printf "tcp LISTEN 0 128 127.0.0.1:2095 0.0.0.0:*\\n"'
    result = run_deploy("--dry-run", port_check_cmd=fake_ss)
    assert result.returncode != 0
    assert "2095" in result.stderr
    assert "--panel-port 2096" in result.stderr


def test_port_check_cmd_does_not_false_positive_on_port_4430() -> None:
    fake_ss = 'printf "tcp LISTEN 0 128 0.0.0.0:4430 0.0.0.0:*\\n"'
    result = run_deploy("--dry-run", port_check_cmd=fake_ss)
    assert result.returncode == 0, f"stderr: {result.stderr}"


def test_dry_run_custom_image_and_panel_port() -> None:
    result = run_deploy(
        "--dry-run",
        "--port",
        "8443",
        "--panel-port",
        "2096",
        "--image",
        "alireza7/s-ui:1.7.1",
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert "image: alireza7/s-ui:1.7.1" in result.stdout
    assert '"127.0.0.1:2096:2095"' in result.stdout
    assert '"8443:8443"' in result.stdout


@pytest.mark.parametrize(
    "bad_args",
    [
        ("--port",),
        ("--panel-port",),
        ("--deploy-dir",),
        ("--image",),
        ("--image", "alireza7/s-ui:1.7.0 --evil"),
    ],
    ids=[
        "missing-port-val",
        "missing-panel-val",
        "missing-dir-val",
        "missing-image-val",
        "image-with-space",
    ],
)
def test_missing_or_unsafe_option_values_rejected(bad_args: tuple[str, ...]) -> None:
    result = run_deploy("--dry-run", *bad_args)
    assert result.returncode != 0
    assert "[ERROR]" in result.stderr

