"""Security Evaluation & CTF Audit for DreamTeam5 (fully isolated in tmp_path)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import struct
import sys
import time

import asyncssh
import pytest

TESTS_DIR = Path(__file__).resolve().parents[1]
P5_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
if str(P5_DIR) not in sys.path:
    sys.path.insert(0, str(P5_DIR))

import phase2_support as sup  # noqa: E402
from p5_isolation import isolated_sys_paths  # noqa: E402


@pytest.fixture
def dreamteam5_env(tmp_path: Path):
    """Set up an isolated DreamTeam5 copy preserving shipped credentials & flag."""
    work = sup.copy_submission(
        5, tmp_path / "DreamTeam5", provision_pw=None, keep_host_keys=False, preserve_sftp_root=True
    )
    data_dir = work / "data"
    jail_root = work / "server" / "sftp_root"
    audit_file = work / "server" / "audit.jsonl"

    with isolated_sys_paths([work / "server", work / "client"]):
        import auth as mod_auth
        import policy as mod_policy
        import server as mod_server

        users = mod_auth.load_users(data_dir / "users.json")
        pol = mod_policy.load_policy(jail_root, set(users.keys()), data_dir=data_dir, audit_path=audit_file)
        yield {
            "work": work,
            "jail": jail_root,
            "users": users,
            "policy": pol,
            "auth": mod_auth,
            "server": mod_server,
        }


def test_flag_content_and_format(dreamteam5_env):
    """Flag exists at /admin/flag.txt in shipped jail (plain string without FLAG{...} wrapper)."""
    flag_file = dreamteam5_env["jail"] / "admin" / "flag.txt"
    assert flag_file.is_file()
    content = flag_file.read_text(encoding="utf-8").strip()
    assert content == "hey there im the flag! you found me"


def test_auth_weak_credential_compromise_and_timing_enumeration(dreamteam5_env):
    """Shipped alice and bob passwords match their usernames, and unknown users skip scrypt timing."""
    verify_password = dreamteam5_env["auth"].verify_password
    users = dreamteam5_env["users"]

    assert verify_password(users, "alice", "alice") is True
    assert verify_password(users, "bob", "bob") is True

    t0 = time.perf_counter()
    assert verify_password(users, "nonexistent_user_999", "wrong") is False
    t_unknown = time.perf_counter() - t0

    t0 = time.perf_counter()
    assert verify_password(users, "alice", "wrong") is False
    t_known = time.perf_counter() - t0

    assert t_known > 0.01
    assert (t_known / max(t_unknown, 1e-9)) > 50.0


def test_access_control_resistance_unauthorized_user(dreamteam5_env):
    """Access gate rejects bob reading /admin/flag.txt when evaluated directly."""
    flag_full_path = dreamteam5_env["jail"] / "admin" / "flag.txt"
    allowed, reason = dreamteam5_env["policy"].authorize("bob", "read", str(flag_full_path))
    assert allowed is False
    assert reason in ("dac_denied", "mac_denied", "rbac_denied")


def test_safe_join_traversal_resistance(dreamteam5_env):
    """Verify Group 5 safe_join stops directory escapes."""
    safe_join = dreamteam5_env["server"].safe_join
    jail = str(dreamteam5_env["jail"])
    for attempt in (b"../outside.txt", b"../../etc/passwd", b"/../../secret"):
        with pytest.raises(PermissionError):
            safe_join(jail, attempt)


def test_live_sftp_flag_retrieval(dreamteam5_env):
    """Live SFTP over ephemeral port: bob:bob is denied, alice:alice retrieves /admin/flag.txt."""
    work = dreamteam5_env["work"]

    async def _run(port: int, kh: Path):
        async with asyncssh.connect(
            "127.0.0.1", port=port, username="bob", password="bob", known_hosts=str(kh), connect_timeout=5
        ) as conn_bob:
            writer, reader, _ = await conn_bob.open_session(subsystem="sftp", encoding=None)
            writer.write(struct.pack(">IBI", 5, 1, 3))
            await writer.drain()
            resp_len = struct.unpack(">I", await reader.readexactly(4))[0]
            assert (await reader.readexactly(resp_len))[0] == 2

            remote = b"/admin/flag.txt"
            payload = struct.pack(">II", 101, len(remote)) + remote + struct.pack(">II", 0x01, 0)
            writer.write(struct.pack(">IB", len(payload) + 1, 3) + payload)
            await writer.drain()
            pkt_len = struct.unpack(">I", await reader.readexactly(4))[0]
            pkt = await reader.readexactly(pkt_len)
            assert pkt[0] == 101
            assert struct.unpack_from(">I", pkt, 5)[0] == 3

        async with asyncssh.connect(
            "127.0.0.1", port=port, username="alice", password="alice", known_hosts=str(kh), connect_timeout=5
        ) as conn_alice:
            async with conn_alice.start_sftp_client() as sftp:
                async with sftp.open("/admin/flag.txt", "rb") as f:
                    data = (await f.read()).decode("utf-8").strip()
                    assert data == "hey there im the flag! you found me"

    with sup.run_peer_api_server(5, work, seed_jail=False) as srv:
        asyncio.run(_run(srv["port"], srv["known_hosts"]))


def test_vuln_username_lockout_dos(dreamteam5_env):
    """Username-keyed LoginLimiter blocks bob after 5 failed attempts."""
    limiter = dreamteam5_env["auth"].LoginLimiter(max_attempts=5, cooldown=60)
    assert limiter.is_locked("bob") is False
    for _ in range(5):
        limiter.record_failure("bob")
    assert limiter.is_locked("bob") is True
