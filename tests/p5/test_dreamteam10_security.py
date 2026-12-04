"""Security Evaluation & CTF Audit for DreamTeam10 (fully isolated in tmp_path)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import asyncssh
import pytest

TESTS_DIR = Path(__file__).resolve().parents[1]
P5_DIR = Path(__file__).resolve().parent
TARGET_DIR = TESTS_DIR.parent / "targets" / "DreamTeam10"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
if str(P5_DIR) not in sys.path:
    sys.path.insert(0, str(P5_DIR))

import phase2_support as sup  # noqa: E402
from p5_isolation import isolated_sys_paths  # noqa: E402


@pytest.fixture
def dreamteam10_env(tmp_path: Path):
    """Set up an isolated DreamTeam10 copy preserving shipped hashes and jail."""
    work = sup.copy_submission(
        10, tmp_path / "DreamTeam10", provision_pw=None, keep_host_keys=True, preserve_sftp_root=True
    )
    root = work / "server" / "sftp_root"
    data = work / "data"
    audit_file = work / "audit.jsonl"
    key = work / "server" / "ssh_host_ed25519_key"

    with isolated_sys_paths([work]):
        from server.auth import Authenticator
        import server.policy as mod_policy
        from server.server import start_listener

        pol = mod_policy.Policy(root, data, audit_file)
        auth_obj = Authenticator(data / "users.json", pol.audit)
        yield {
            "work": work,
            "root": root,
            "data": data,
            "audit": audit_file,
            "key": key,
            "policy": pol,
            "policy_mod": mod_policy,
            "auth": auth_obj,
            "start_listener": start_listener,
            "flag": "FLAG{gr0üp-10_SFTP_w1nS}",
        }


def test_flag_configuration(dreamteam10_env):
    """Flag sits at /projects/flag.txt and matches targets/DreamTeam10/stolenFlag.txt."""
    flag_file = dreamteam10_env["root"] / "projects" / "flag.txt"
    assert flag_file.is_file()
    content = flag_file.read_text(encoding="utf-8").strip()
    assert content == dreamteam10_env["flag"]
    stolen_flag = TARGET_DIR / "stolenFlag.txt"
    assert stolen_flag.is_file()
    assert stolen_flag.read_text(encoding="utf-8").strip() == content


def test_auth_weak_credentials_compromise(dreamteam10_env):
    """Shipped users.json hashes match repeated-username 12-char passwords for bob and eve."""
    auth_obj = dreamteam10_env["auth"]
    assert auth_obj.verify("bob", "bobbobbobbob", "127.0.0.1") is True
    assert auth_obj.verify("bob", "wrong_password_123", "127.0.0.1") is False
    assert auth_obj.verify("eve", "eveeveeveeve", "127.0.0.1") is True
    assert auth_obj.verify("eve", "wrong_password_123", "127.0.0.1") is False


def test_direct_flag_retrieval_as_bob(dreamteam10_env):
    """Bob (internal analyst, staff) is permitted direct read access to /projects/flag.txt."""
    allowed, reason = dreamteam10_env["policy"].authorize("bob", "read", dreamteam10_env["root"] / "projects" / "flag.txt")
    assert allowed is True and reason == "allowed"


def test_eve_blocked_directly_and_symlink_alias_bypass(dreamteam10_env, monkeypatch):
    """Unprivileged eve cannot read /projects/flag.txt directly, while validate_components omits S_ISLNK."""
    pol_mod = dreamteam10_env["policy_mod"]
    pol = dreamteam10_env["policy"]
    root = dreamteam10_env["root"]

    allowed_direct, _ = pol.authorize("eve", "read", root / "projects" / "flag.txt")
    assert allowed_direct is False

    # Prove validate_components() accepts an in-jail symlink (missing stat.S_ISLNK guard):
    shortcut = root / "public" / "shortcut"
    assert shortcut.exists()
    orig_lstat = Path.lstat

    class _FakeSymStat:
        st_mode = stat.S_IFLNK | 0o777

    monkeypatch.setattr(
        Path,
        "lstat",
        lambda self: _FakeSymStat() if self == shortcut else orig_lstat(self),
    )
    pol_mod.validate_components(root.resolve(), "/public/shortcut", root / "projects" / "flag.txt")
    allowed_via_shortcut, _ = pol.authorize("eve", "read", shortcut)
    assert allowed_via_shortcut is True


def test_live_sftp_flag_capture_and_eve_denial(dreamteam10_env):
    """Over live SFTP: eve is denied /projects/flag.txt directly; bob captures FLAG{gr0üp-10_SFTP_w1nS}."""
    args = SimpleNamespace(
        host="127.0.0.1",
        port=0,
        root=dreamteam10_env["root"],
        data=dreamteam10_env["data"],
        audit=dreamteam10_env["audit"],
        key=dreamteam10_env["key"],
    )

    async def scenario():
        listener = await dreamteam10_env["start_listener"](args)
        port = listener.get_port()
        try:
            async with asyncssh.connect(
                "127.0.0.1", port=port, username="eve", password="eveeveeveeve", known_hosts=None
            ) as conn_eve:
                async with conn_eve.start_sftp_client() as sftp:
                    with pytest.raises(asyncssh.SFTPPermissionDenied):
                        await sftp.open("/projects/flag.txt", "rb")

            async with asyncssh.connect(
                "127.0.0.1", port=port, username="bob", password="bobbobbobbob", known_hosts=None
            ) as conn_bob:
                async with conn_bob.start_sftp_client() as sftp:
                    async with sftp.open("/projects/flag.txt", "rb") as f:
                        flag = (await f.read()).decode("utf-8").strip()
                        assert flag == dreamteam10_env["flag"]
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


def test_vuln_successful_login_lockout_dos(dreamteam10_env):
    """Group 10's throttle counts valid logins too: 5 valid logins lock out the 6th valid login."""
    args = SimpleNamespace(
        host="127.0.0.1",
        port=0,
        root=dreamteam10_env["root"],
        data=dreamteam10_env["data"],
        audit=dreamteam10_env["audit"],
        key=dreamteam10_env["key"],
    )

    async def scenario():
        listener = await dreamteam10_env["start_listener"](args)
        port = listener.get_port()
        try:
            for _ in range(5):
                async with asyncssh.connect(
                    "127.0.0.1", port=port, username="eve", password="eveeveeveeve", known_hosts=None
                ):
                    pass
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1", port=port, username="eve", password="eveeveeveeve", known_hosts=None
                )
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())
