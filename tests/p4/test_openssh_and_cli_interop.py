"""Part A.4 functional checks: OpenSSH sftp <-> peer server and peer client CLI <-> standard SFTP server."""

from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import phase2_support as sup


@pytest.mark.parametrize("group", sup.GROUPS, ids=[f"group-{g}" for g in sup.GROUPS])
def test_openssh_sftp_against_peer_server(group: int, tmp_path: Path):
    """Standard OpenSSH sftp client performs pwd/ls/mkdir/put/get/ls-l, rejects denied reads, and exits cleanly."""
    if sup.find_openssh_sftp() is None:
        pytest.skip("OpenSSH sftp client not installed")

    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    profile = sup.PROFILES[group]
    client_dir = tmp_path / "openssh_work"
    client_dir.mkdir()
    payload = os.urandom(65_536)
    (client_dir / "upload.bin").write_bytes(payload)

    remote_dir = f"{profile['work']}/openssh_interop"
    remote_file = f"{remote_dir}/payload.bin"

    with sup.run_peer_api_server(group, work) as srv:
        # 1. Normal workflow as authorized working user.
        res = sup.run_openssh_sftp(
            port=srv["port"],
            username=profile["primary"],
            password=sup.DEFAULT_PASSWORD,
            commands=[
                "pwd",
                f"ls {profile['work']}",
                f"mkdir {remote_dir}",
                f"put upload.bin {remote_file}",
                f"ls -l {remote_dir}",
                f"get {remote_file} download.bin",
                "pwd",
                "quit",
            ],
            workdir=client_dir,
            known_hosts=srv["known_hosts"],
            strict_check="yes",
        )
        assert (client_dir / "download.bin").is_file(), f"OpenSSH get failed:\n{res['output']}"
        assert (client_dir / "download.bin").read_bytes() == payload, "OpenSSH roundtrip bytes mismatch"
        assert not res["timed_out"], (
            f"Group {group} hung OpenSSH sftp on quit/EOF (missing eof_received/channel exit). "
            f"Transfers succeeded={True}; output:\n{res['output']}"
        )
        assert res["returncode"] == 0, f"OpenSSH exited {res['returncode']}:\n{res['output']}"
        assert "Remote working directory: /" in res["output"], res["output"]
        assert "payload.bin" in res["output"], res["output"]

        # 2. Denied read on a fresh session (fresh server/user isolation for Group 11 bob vs alice).
        denied_res = sup.run_openssh_sftp(
            port=srv["port"],
            username=profile["attacker"],
            password=sup.DEFAULT_PASSWORD,
            commands=[
                f"get {profile['denied_file']} denied.bin",
                "pwd",
                "quit",
            ],
            workdir=client_dir,
            known_hosts=srv["known_hosts"],
            strict_check="yes",
        )
        assert not (client_dir / "denied.bin").exists(), f"Unauthorized OpenSSH get downloaded {profile['denied_file']}!"
        assert not denied_res["timed_out"], f"OpenSSH hung on quit:\n{denied_res['output']}"


@pytest.mark.parametrize("group", sup.GROUPS, ids=[f"group-{g}" for g in sup.GROUPS])
def test_peer_client_cli_against_standard_server(group: int, tmp_path: Path):
    """Each peer's real client/client.py CLI completes pwd/mkdir/put/ls/stat/get/quit against standard AsyncSSH SFTPServer."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    std_root = tmp_path / "std_sftp_root"
    cli_dir = tmp_path / "cli_work"
    cli_dir.mkdir()
    payload = os.urandom(70_000)
    (cli_dir / "upload.bin").write_bytes(payload)

    with sup.run_standard_sftp_server(std_root, "alice", sup.DEFAULT_PASSWORD) as srv:
        res = sup.run_peer_cli(
            group=group,
            root=work,
            port=srv["port"],
            username="alice",
            password=sup.DEFAULT_PASSWORD,
            commands=[
                "pwd",
                "mkdir /cli_interop",
                "put upload.bin /cli_interop/payload.bin",
                "ls /cli_interop",
                "stat /cli_interop/payload.bin",
                "get /cli_interop/payload.bin download.bin",
                "quit",
            ],
            known_hosts=srv["known_hosts"],
            work_dir=cli_dir,
        )
        combined = res.stdout + "\n" + res.stderr
        assert res.returncode == 0, f"Group {group} client CLI failed against standard server:\n{combined}"
        assert "/" in res.stdout, f"Missing pwd output:\n{combined}"
        assert "payload.bin" in res.stdout, f"Missing ls entry:\n{combined}"
        assert "70000" in res.stdout, f"Missing expected stat size 70000:\n{combined}"
        assert (std_root / "cli_interop/payload.bin").read_bytes() == payload, "Standard server upload mismatch"
        assert (cli_dir / "download.bin").read_bytes() == payload, "Standard server download mismatch"


@pytest.mark.parametrize("group", [5, 7, 11], ids=["group-5", "group-7", "group-11"])
def test_peer_client_cli_tofu_without_known_hosts(group: int, tmp_path: Path):
    """Clients documenting TOFU support (Groups 5, 7, 11) connect cleanly without --known-hosts."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    std_root = tmp_path / "std_sftp_root"
    cli_dir = tmp_path / "cli_work"
    cli_dir.mkdir()

    pre_stdin = ["yes"] if group in (7, 11) else []
    with sup.run_standard_sftp_server(std_root, "alice", sup.DEFAULT_PASSWORD) as srv:
        res = sup.run_peer_cli(
            group=group,
            root=work,
            port=srv["port"],
            username="alice",
            password=sup.DEFAULT_PASSWORD,
            commands=["pwd", "quit"],
            known_hosts=None,
            work_dir=cli_dir,
            pre_stdin=pre_stdin,
        )
        combined = res.stdout + "\n" + res.stderr
        assert res.returncode == 0, f"Group {group} TOFU connect failed:\n{combined}"
        assert "/" in res.stdout, f"Missing pwd output after TOFU:\n{combined}"
