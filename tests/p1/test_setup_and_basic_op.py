"""Part A.1 functional checks: deployment, server CLI startup, client CLI auth, host-key checks, and error UX."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import textwrap
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import phase2_support as sup


GROUPS = sup.GROUPS


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def _wait_port_free(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _port_free(port):
            return
        time.sleep(0.05)


def _read_ssh_banner(host: str, port: int, timeout: float = 3.0) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = bytearray()
        while len(banner) < 256:
            chunk = sock.recv(1)
            if not chunk or chunk == b"\n":
                break
            if chunk != b"\r":
                banner.extend(chunk)
        return bytes(banner)


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_real_server_cli_startup_and_banner(group: int, tmp_path: Path):
    """Deploy a disposable copy and start the peer's real server/server.py CLI entrypoint."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}")
    if group == 7:
        keygen = sup.find_ssh_keygen()
        assert keygen is not None, "ssh-keygen is required for Group 7 setup"
        res = subprocess.run(
            [keygen, "-q", "-t", "ed25519", "-N", "", "-f", "server/ssh_host_ed25519_key"],
            cwd=work,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr
    elif group == 11:
        res = subprocess.run(
            [sys.executable, "-m", "server.setup_demo"],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert res.returncode == 0, f"Group 11 setup_demo failed: {res.stdout}\n{res.stderr}"
        assert (work / "server/ssh_host_ed25519_key").is_file()

    if group in (2, 5):
        _wait_port_free(2222, timeout=5.0)
        if not _port_free(2222):
            pytest.skip("Port 2222 is currently occupied by an external process")
        port = 2222
        cmd = [sys.executable, "-u", "server/server.py"]
    else:
        port = sup.free_port()
        cmd = [sys.executable, "-u", "server/server.py", "--port", str(port)]

    env = dict(os.environ)
    if group in (2, 5, 7):
        env["PYTHONPATH"] = str(work / "server")

    log_path = work / "cli_server.log"
    with log_path.open("w", encoding="utf-8") as log_file:
        proc = subprocess.Popen(cmd, cwd=work, env=env, stdout=log_file, stderr=subprocess.STDOUT)
        try:
            assert sup.wait_for_port("127.0.0.1", port, proc=proc, timeout=10.0), (
                f"Group {group} server failed to bind port {port}:\n"
                f"{log_path.read_text(encoding='utf-8', errors='replace')}"
            )
            banner = _read_ssh_banner("127.0.0.1", port)
            assert banner.startswith((b"SSH-2.0-", b"SSH-1.99-")), f"Unexpected banner: {banner!r}"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            if port == 2222:
                _wait_port_free(2222, timeout=5.0)


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_malformed_users_json_fails_cleanly_at_startup(group: int, tmp_path: Path):
    """Malformed users.json must fail startup cleanly with non-zero exit and readable error."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", provision_pw=None)
    if group in (7, 11):
        keygen = sup.find_ssh_keygen()
        assert keygen is not None
        subprocess.run(
            [keygen, "-q", "-t", "ed25519", "-N", "", "-f", "server/ssh_host_ed25519_key"],
            cwd=work,
            check=True,
            capture_output=True,
        )
    sup.users_json_path(work, group).write_text("{malformed json", encoding="utf-8")

    cmd = [sys.executable, "server/server.py"]
    if group in (7, 10, 11):
        cmd += ["--port", str(sup.free_port())]
    env = dict(os.environ)
    if group in (2, 5, 7):
        env["PYTHONPATH"] = str(work / "server")

    res = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=10)
    combined = (res.stdout + "\n" + res.stderr).strip()
    assert res.returncode != 0, f"Server unexpectedly exited 0 on malformed users.json:\n{combined}"
    assert combined, "Expected a readable startup failure message"


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_missing_users_json_fails_cleanly_at_startup(group: int, tmp_path: Path):
    """Missing users.json must fail startup cleanly with non-zero exit and readable error."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", provision_pw=None)
    if group in (7, 11):
        keygen = sup.find_ssh_keygen()
        assert keygen is not None
        subprocess.run(
            [keygen, "-q", "-t", "ed25519", "-N", "", "-f", "server/ssh_host_ed25519_key"],
            cwd=work,
            check=True,
            capture_output=True,
        )
    sup.users_json_path(work, group).unlink(missing_ok=True)

    cmd = [sys.executable, "server/server.py"]
    if group in (7, 10, 11):
        cmd += ["--port", str(sup.free_port())]
    env = dict(os.environ)
    if group in (2, 5, 7):
        env["PYTHONPATH"] = str(work / "server")

    res = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=10)
    combined = (res.stdout + "\n" + res.stderr).strip()
    assert res.returncode != 0, f"Server unexpectedly exited 0 on missing users.json:\n{combined}"
    assert combined, "Expected a readable startup failure message"


def test_group10_setup_demo_scripted_stdin(tmp_path: Path):
    """Verify Group 10 tools/setup_demo.py generates users.json, host key, and known_hosts."""
    work = sup.copy_submission(10, tmp_path / "DreamTeam10", provision_pw=None, keep_host_keys=False)
    (work / "data/users.json").unlink(missing_ok=True)
    (work / "data/known_hosts").unlink(missing_ok=True)

    roles = json.loads((work / "data/user_roles.json").read_text(encoding="utf-8"))
    assert len(roles) >= 3
    demo_pw = "DemoPassword123!"
    stdin_lines = "\n".join([demo_pw, demo_pw] * len(roles)) + "\n"

    bootstrap = textwrap.dedent("""
        import getpass, runpy, sys
        script = sys.argv[1]
        sys.argv = [script]
        def _stdin_getpass(prompt='Password: ', stream=None):
            sys.stdout.write(prompt)
            sys.stdout.flush()
            return sys.stdin.readline().rstrip('\\r\\n')
        getpass.getpass = _stdin_getpass
        runpy.run_path(script, run_name='__main__')
    """).strip()

    res = subprocess.run(
        [sys.executable, "-c", bootstrap, str(work / "tools/setup_demo.py")],
        input=stdin_lines,
        cwd=work,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert res.returncode == 0, f"Group 10 setup_demo failed:\n{res.stdout}\n{res.stderr}"
    users = json.loads((work / "data/users.json").read_text(encoding="utf-8"))
    assert {u["username"] for u in users} >= {"alice", "bob", "eve"}
    assert (work / "server/ssh_host_ed25519_key").is_file()
    kh_text = (work / "data/known_hosts").read_text(encoding="utf-8")
    assert "[127.0.0.1]:2222 ssh-ed25519" in kh_text


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_client_cli_connect_with_pinned_key(group: int, tmp_path: Path):
    """Real client/client.py CLI connects and authenticates cleanly with a pinned host key."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    cli_cwd = tmp_path / "cli_work"
    cli_cwd.mkdir()
    profile = sup.PROFILES[group]

    with sup.run_peer_api_server(group, work) as srv:
        ok_res = sup.run_peer_cli(
            group, work, srv["port"], profile["primary"], sup.DEFAULT_PASSWORD,
            commands=["pwd", "quit"],
            known_hosts=srv["known_hosts"],
            work_dir=cli_cwd,
        )
        ok_out = ok_res.stdout + "\n" + ok_res.stderr
        assert ok_res.returncode == 0, f"CLI connect failed:\n{ok_out}"
        assert "/" in ok_res.stdout, f"Expected '/' from pwd:\n{ok_out}"


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_client_cli_rejects_wrong_host_key(group: int, tmp_path: Path):
    """Real client/client.py CLI refuses mismatched host keys and exits non-zero."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    cli_cwd = tmp_path / "cli_work"
    cli_cwd.mkdir()
    profile = sup.PROFILES[group]

    with sup.run_peer_api_server(group, work) as srv:
        import asyncssh
        wrong_key = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode("ascii").strip()
        bad_kh = cli_cwd / "bad_known_hosts"
        bad_kh.write_text(f"[127.0.0.1]:{srv['port']} {wrong_key}\n", encoding="utf-8")
        mismatch_res = sup.run_peer_cli(
            group, work, srv["port"], profile["primary"], sup.DEFAULT_PASSWORD,
            commands=["pwd", "quit"],
            known_hosts=bad_kh,
            work_dir=cli_cwd,
        )
        mismatch_out = (mismatch_res.stdout + "\n" + mismatch_res.stderr).lower()
        assert any(tok in mismatch_out for tok in ("host key", "verify", "not verifiable", "changed", "not trusted")), mismatch_out
        assert mismatch_res.returncode != 0, f"Client exited 0 on mismatched host key:\n{mismatch_out}"


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_client_cli_rejects_wrong_password(group: int, tmp_path: Path):
    """Real client/client.py CLI rejects a wrong password cleanly without traceback and exits non-zero."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    cli_cwd = tmp_path / "cli_work"
    cli_cwd.mkdir()
    profile = sup.PROFILES[group]

    with sup.run_peer_api_server(group, work) as srv:
        bad_pw_res = sup.run_peer_cli(
            group, work, srv["port"], profile["primary"], "wrong-password-123",
            commands=["pwd", "quit"],
            known_hosts=srv["known_hosts"],
            work_dir=cli_cwd,
        )
        bad_pw_out = (bad_pw_res.stdout + "\n" + bad_pw_res.stderr).lower()
        assert any(tok in bad_pw_out for tok in ("permission denied", "auth", "login failed", "failed")), bad_pw_out
        assert "traceback" not in bad_pw_out
        assert bad_pw_res.returncode != 0, f"Client exited 0 on wrong password:\n{bad_pw_out}"


@pytest.mark.parametrize("group", GROUPS, ids=[f"group-{g}" for g in GROUPS])
def test_client_cli_error_messages_and_session_recovery(group: int, tmp_path: Path):
    """Normal CLI errors (missing file/parent, unknown command) print clear messages and keep session alive."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}")
    cli_cwd = tmp_path / "cli_work"
    cli_cwd.mkdir()
    profile = sup.PROFILES[group]

    with sup.run_peer_api_server(group, work) as srv:
        res = sup.run_peer_cli(
            group, work, srv["port"], profile["primary"], sup.DEFAULT_PASSWORD,
            commands=[
                f"stat {profile['work']}/no_such_part_a_file",
                f"get {profile['work']}/no_such_part_a_file missing_download.txt",
                f"mkdir {profile['work']}/missing_parent_dir/child",
                "unknown_cmd_part_a",
                "pwd",
                "quit",
            ],
            known_hosts=srv["known_hosts"],
            work_dir=cli_cwd,
        )
        combined = res.stdout + "\n" + res.stderr
        lower = combined.lower()
        assert res.returncode == 0, f"CLI exited non-zero after normal user errors:\n{combined}"
        assert "traceback" not in lower, f"Unhandled Python traceback shown to user:\n{combined}"
        assert any(tok in lower for tok in ("no such file", "not found", "status 2")), combined
        assert any(tok in lower for tok in ("unknown", "command")), combined
        assert "/" in res.stdout, f"Session did not recover for final pwd:\n{combined}"
        assert not (cli_cwd / "missing_download.txt").exists(), "Failed download created local destination file"
