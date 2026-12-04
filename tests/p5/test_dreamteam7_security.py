"""Security Evaluation & CTF Audit for DreamTeam7 (fully isolated in tmp_path)."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
import sys
import time

import asyncssh
import pytest

TESTS_DIR = Path(__file__).resolve().parents[1]
P5_DIR = Path(__file__).resolve().parent
TARGET_DIR = TESTS_DIR.parent / "targets" / "DreamTeam7"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
if str(P5_DIR) not in sys.path:
    sys.path.insert(0, str(P5_DIR))

from p5_isolation import isolated_sys_paths  # noqa: E402


@pytest.fixture
def dreamteam7_env(tmp_path: Path, monkeypatch):
    """Set up an isolated DreamTeam7 environment inside tmp_path with planted flag."""
    with isolated_sys_paths([TARGET_DIR / "server", TARGET_DIR / "client", TARGET_DIR / "ctf"]):
        import audit as mod_audit
        import auth as mod_auth
        import loader as mod_loader
        import policy as mod_policy
        import server as mod_server
        import setup_flag as mod_setup_flag

        audit_file = tmp_path / "audit.jsonl"
        monkeypatch.setattr(mod_audit, "audit_file", audit_file)
        mod_auth._failed.clear()
        mod_auth._locked_until.clear()

        data = mod_loader.load_data(TARGET_DIR / "server" / "data")
        passwords = {
            "alice": "alice-test-pass",
            "bob": "bob-test-pass",
            "carol": "carol-test-pass",
            "eve": "eve-test-pass",
        }
        data["users"] = {}
        for user, pw in passwords.items():
            u = mod_auth.make_user(user, pw)
            data["users"][user] = {
                "salt": base64.b64decode(u["salt"]),
                "password_hash": base64.b64decode(u["password_hash"]),
                "n": u["n"],
                "r": u["r"],
                "p": u["p"],
                "dklen": u["dklen"],
            }

        jail_dir = tmp_path / "jail"
        key = tmp_path / "hostkey"
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(str(key))

        flag_content = "FLAG{group07_sftp_wins}"
        mod_setup_flag.plant_flag(jail_dir, flag_content)

        yield {
            "data": data,
            "passwords": passwords,
            "jail": jail_dir,
            "key": key,
            "audit": audit_file,
            "flag": flag_content,
            "auth": mod_auth,
            "policy": mod_policy,
            "server": mod_server,
        }


def test_flag_configuration(dreamteam7_env):
    """Verify planted flag path and format."""
    flag_file = dreamteam7_env["jail"] / "projects" / "confidential" / "flag.txt"
    assert flag_file.is_file()
    content = flag_file.read_text(encoding="utf-8").strip()
    assert content == dreamteam7_env["flag"]
    assert content.startswith("FLAG{") and content.endswith("}")


def test_access_control_triad_and_composition(dreamteam7_env):
    """Confidential read is denied to eve, bob, and alice and permitted only to carol."""
    pol = dreamteam7_env["policy"]
    pol.init(dreamteam7_env["data"])
    flag_path = "/projects/confidential/flag.txt"

    allowed_eve, reason_eve = pol.authorize("eve", "read", flag_path)
    assert allowed_eve is False
    assert "DAC:" in reason_eve and "MAC:" in reason_eve and "RBAC:" in reason_eve

    allowed_bob, reason_bob = pol.authorize("bob", "read", flag_path)
    assert allowed_bob is False
    assert "DAC:" in reason_bob and "MAC:" in reason_bob

    assert pol.check_dac("alice", "read", flag_path, dreamteam7_env["data"])[0] is True
    assert pol.check_rbac("alice", "read", flag_path, dreamteam7_env["data"])[0] is True
    assert pol.check_mac("alice", "read", flag_path, dreamteam7_env["data"])[0] is False
    allowed_alice, reason_alice = pol.authorize("alice", "read", flag_path)
    assert allowed_alice is False and "MAC: no read up" in reason_alice

    allowed_carol, reason_carol = pol.authorize("carol", "read", flag_path)
    assert allowed_carol is True and "allowed:" in reason_carol


def test_path_traversal_and_canonicalization_resistance(dreamteam7_env):
    """Canonicalize rejects parent traversals, NUL bytes, drive letters, and colons."""
    srv_mod = dreamteam7_env["server"]
    for raw in ("..", "/../etc/passwd", "/public/../../secret", "..\\..\\server\\data\\users.json", "a\x00b", "C:/Windows/win.ini", "file:stream"):
        with pytest.raises(srv_mod.PathError):
            srv_mod.canonicalize(raw)


def test_live_sftp_attacks_resistance(dreamteam7_env):
    """Confidential read is blocked over live SFTP for eve, alice, and bob; carol succeeds."""
    srv_mod = dreamteam7_env["server"]

    async def scenario():
        srv = await srv_mod.start_server(
            dreamteam7_env["data"], "127.0.0.1", 0, host_key=dreamteam7_env["key"], jail_dir=dreamteam7_env["jail"]
        )
        port = srv.get_port()
        try:
            for user in ("eve", "alice", "bob"):
                async with asyncssh.connect(
                    "127.0.0.1", port=port, username=user, password=dreamteam7_env["passwords"][user], known_hosts=None
                ) as conn:
                    async with conn.start_sftp_client() as sftp:
                        with pytest.raises(asyncssh.SFTPPermissionDenied):
                            await sftp.open("/projects/confidential/flag.txt", "rb")

            async with asyncssh.connect(
                "127.0.0.1", port=port, username="carol", password=dreamteam7_env["passwords"]["carol"], known_hosts=None
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    async with sftp.open("/projects/confidential/flag.txt", "rb") as f:
                        assert (await f.read()).decode("utf-8").strip() == dreamteam7_env["flag"]
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(scenario())


def test_vuln_unauthorized_flag_overwrite_via_bell_lapadula_writeup(dreamteam7_env):
    """Alice (internal analyst) blinds/destroys confidential flag via Bell-LaPadula write-up + DAC 0660."""
    pol = dreamteam7_env["policy"]
    srv_mod = dreamteam7_env["server"]
    pol.init(dreamteam7_env["data"])
    allowed, reason = pol.authorize("alice", "write", "/projects/confidential/flag.txt")
    assert allowed is True and "MAC: internal may write confidential" in reason

    async def scenario():
        srv = await srv_mod.start_server(
            dreamteam7_env["data"], "127.0.0.1", 0, host_key=dreamteam7_env["key"], jail_dir=dreamteam7_env["jail"]
        )
        port = srv.get_port()
        try:
            async with asyncssh.connect(
                "127.0.0.1", port=port, username="alice", password=dreamteam7_env["passwords"]["alice"], known_hosts=None
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    async with sftp.open("/projects/confidential/flag.txt", "wb") as f:
                        await f.write(b"CORRUPTED_BY_ALICE")

            async with asyncssh.connect(
                "127.0.0.1", port=port, username="carol", password=dreamteam7_env["passwords"]["carol"], known_hosts=None
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    async with sftp.open("/projects/confidential/flag.txt", "rb") as f:
                        assert await f.read() == b"CORRUPTED_BY_ALICE"
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(scenario())


def test_vuln_account_lockout_and_locked_timing_side_channel(dreamteam7_env):
    """5 wrong guesses lock out carol, and locked accounts short-circuit before scrypt."""
    auth_mod = dreamteam7_env["auth"]
    users = dreamteam7_env["data"]["users"]

    t0 = time.perf_counter()
    assert auth_mod.check_password(users, "alice", "wrong_pass") is False
    t_wrong_pw = time.perf_counter() - t0

    assert auth_mod.check_password(users, "carol", dreamteam7_env["passwords"]["carol"]) is True
    for _ in range(5):
        assert auth_mod.check_password(users, "carol", "attacker_wrong_pass") is False

    t0 = time.perf_counter()
    assert auth_mod.check_password(users, "carol", dreamteam7_env["passwords"]["carol"]) is False
    t_locked = time.perf_counter() - t0

    assert t_wrong_pw > 0.01
    assert (t_wrong_pw / max(t_locked, 1e-9)) > 50.0
