"""Security Evaluation & CTF Audit for DreamTeam11 (fully isolated in tmp_path)."""

from __future__ import annotations

import asyncio
import csv
import json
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
def dreamteam11_env(tmp_path: Path):
    """Set up an isolated DreamTeam11 copy with test credentials and planted flag."""
    root = sup.copy_submission(
        11, tmp_path / "DreamTeam11", provision_pw=None, keep_host_keys=False, preserve_sftp_root=False
    )
    with isolated_sys_paths([root, root / "scripts", root / "tests"]):
        import e2e_support
        import setup_ctf
        from server import auth as mod_auth
        from server import policy as mod_policy
        from server import server as mod_server

        passwords = {"alice": "alice-test-pw", "bob": "bob-test-pw", "eve": "eve-test-pw"}
        e2e_support.write_users(root / "data" / "users.json", passwords)

        jail_dir = root / "server" / "sftp_root"
        host_key = root / "server" / "ssh_host_ed25519_key"
        data_dir = root / "data"
        flag_content = setup_ctf.plant_flag(jail_dir, host_key, data_dir, new_flag=True).strip()

        audit_file = root / "server" / "audit.jsonl"
        pol = mod_policy.load_policy(jail_dir, data_dir=data_dir, audit_path=audit_file)
        yield {
            "root": root,
            "jail": jail_dir,
            "data": data_dir,
            "audit": audit_file,
            "key": host_key,
            "passwords": passwords,
            "policy": pol,
            "flag": flag_content,
            "auth_mod": mod_auth,
            "policy_mod": mod_policy,
            "server_mod": mod_server,
            "e2e_support": e2e_support,
            "setup_ctf": setup_ctf,
        }


def test_flag_configuration(dreamteam11_env):
    """Planted flag sits at /projects/confidential/flag.txt in FLAG{group11_sftp_...} form."""
    flag_file = dreamteam11_env["jail"] / "projects" / "confidential" / "flag.txt"
    assert flag_file.is_file()
    content = flag_file.read_text(encoding="utf-8").strip()
    assert content == dreamteam11_env["flag"]
    assert content.startswith("FLAG{group11_sftp_") and content.endswith("}")


def test_two_layer_access_control_matrix(dreamteam11_env):
    """DAC + MAC deny bob and eve on /projects/confidential/flag.txt while allowing alice."""
    pol = dreamteam11_env["policy"]
    flag_path = dreamteam11_env["jail"] / "projects" / "confidential" / "flag.txt"

    allowed_alice, reason_alice = pol.authorize("alice", "read", flag_path)
    assert allowed_alice is True, reason_alice

    allowed_bob, reason_bob = pol.authorize("bob", "read", flag_path)
    assert allowed_bob is False
    assert "DAC permissions deny" in reason_bob and "MAC no read up" in reason_bob

    allowed_eve, _ = pol.authorize("eve", "read", flag_path)
    assert allowed_eve is False


def test_defense_in_depth_layer_independence(dreamteam11_env):
    """Opening DAC leaves MAC enforcing no-read-up; raising MAC leaves DAC enforcing 0700/0600."""
    jail_dir = dreamteam11_env["jail"]
    data_dir = dreamteam11_env["data"]
    audit_file = dreamteam11_env["audit"]
    load_policy = dreamteam11_env["policy_mod"].load_policy
    flag_path = jail_dir / "projects" / "confidential" / "flag.txt"

    dac_path = data_dir / "dac_owners.csv"
    rows = list(csv.reader(dac_path.open(encoding="utf-8")))
    for row in rows:
        if row[0] == "/projects/confidential":
            row[3], row[4] = "0666", "0777"
    with dac_path.open("w", encoding="utf-8", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)

    pol_dac_weak = load_policy(jail_dir, data_dir=data_dir, audit_path=audit_file)
    allowed, reason = pol_dac_weak.authorize("bob", "read", flag_path)
    assert allowed is False and "MAC no read up" in reason

    for row in rows:
        if row[0] == "/projects/confidential":
            row[3], row[4] = "0600", "0700"
    with dac_path.open("w", encoding="utf-8", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)

    mac_path = data_dir / "mac_labels.json"
    labels = json.loads(mac_path.read_text(encoding="utf-8"))
    labels["users"]["bob"] = "confidential"
    mac_path.write_text(json.dumps(labels, indent=2), encoding="utf-8")

    pol_mac_weak = load_policy(jail_dir, data_dir=data_dir, audit_path=audit_file)
    allowed, reason = pol_mac_weak.authorize("bob", "read", flag_path)
    assert allowed is False and "DAC permissions deny" in reason


def test_flag_overwrite_tampering_resistance(dreamteam11_env):
    """Unlike Group 7, DAC 0700/0600 prevents bob from blind-overwriting the confidential flag."""
    allowed, reason = dreamteam11_env["policy"].authorize(
        "bob", "write", dreamteam11_env["jail"] / "projects" / "confidential" / "flag.txt"
    )
    assert allowed is False and "DAC permissions deny" in reason


def test_weak_reused_password_bob_compromise_does_not_reach_flag(tmp_path: Path):
    """Shipped users.json lets attacker log in as bob ('test'), yet DAC/MAC still protect the flag."""
    work = sup.copy_submission(
        11, tmp_path / "DreamTeam11_orig", provision_pw=None, keep_host_keys=False, preserve_sftp_root=False
    )
    with isolated_sys_paths([work, work / "scripts", work / "tests"]):
        import setup_ctf

        flag_text = setup_ctf.plant_flag(
            work / "server/sftp_root", work / "server/ssh_host_ed25519_key", work / "data", new_flag=True
        ).strip()
        (work / "server/sftp_root/projects/note.txt").write_bytes(b"internal note\n")

    async def scenario(port: int, kh: Path):
        async with asyncssh.connect(
            "127.0.0.1", port=port, username="bob", password="test", known_hosts=str(kh), connect_timeout=5
        ) as conn:
            async with conn.start_sftp_client() as sftp:
                async with sftp.open("/projects/note.txt", "rb") as f:
                    assert await f.read() == b"internal note\n"
                with pytest.raises(asyncssh.SFTPPermissionDenied):
                    await sftp.open("/projects/confidential/flag.txt", "rb")
                with pytest.raises(asyncssh.SFTPPermissionDenied):
                    await sftp.open("/projects/confidential/flag.txt", "wb")

    with sup.run_peer_api_server(11, work, seed_jail=False) as srv:
        asyncio.run(scenario(srv["port"], srv["known_hosts"]))
    assert flag_text.startswith("FLAG{group11_sftp_")


def test_live_sftp_attacks_resistance(dreamteam11_env):
    """Live SFTP attacks by bob/eve are denied; alice reads the planted confidential flag."""
    with dreamteam11_env["e2e_support"].ServerProcess(
        dreamteam11_env["root"], users=dreamteam11_env["data"] / "users.json"
    ) as server_proc:
        port = server_proc.port

        async def scenario():
            for user, modes in (("bob", ("rb", "wb")), ("eve", ("rb",))):
                async with asyncssh.connect(
                    "127.0.0.1", port=port, username=user, password=dreamteam11_env["passwords"][user], known_hosts=None
                ) as conn:
                    async with conn.start_sftp_client() as sftp:
                        for mode in modes:
                            with pytest.raises(asyncssh.SFTPPermissionDenied):
                                await sftp.open("/projects/confidential/flag.txt", mode)

            async with asyncssh.connect(
                "127.0.0.1", port=port, username="alice", password=dreamteam11_env["passwords"]["alice"], known_hosts=None
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    async with sftp.open("/projects/confidential/flag.txt", "rb") as f:
                        assert (await f.read()).decode("utf-8").strip() == dreamteam11_env["flag"]

        asyncio.run(scenario())


def test_vuln_auth_timing_side_channel_user_enumeration(dreamteam11_env):
    """verify_password skips scrypt for nonexistent users while running scrypt for valid usernames."""
    auth_mod = dreamteam11_env["auth_mod"]
    users = auth_mod.load_users(dreamteam11_env["data"] / "users.json")

    t0 = time.perf_counter()
    assert auth_mod.verify_password(users, "nonexistent_user_999", "wrong_password") is False
    t_nonexistent = time.perf_counter() - t0

    t0 = time.perf_counter()
    assert auth_mod.verify_password(users, "alice", "wrong_password") is False
    t_existing = time.perf_counter() - t0

    assert t_existing > 0.015
    assert (t_existing / max(t_nonexistent, 1e-9)) > 50.0


def test_protocol_framing_max_packet_cap_and_concurrent_liveness(dreamteam11_env):
    """Empirical check of SFTPSession.data_received: rejects body_length > MAX_PACKET immediately."""
    max_packet = dreamteam11_env["server_mod"].MAX_PACKET
    with dreamteam11_env["e2e_support"].ServerProcess(
        dreamteam11_env["root"], users=dreamteam11_env["data"] / "users.json"
    ) as server_proc:
        port = server_proc.port

        async def scenario():
            # Oversized length prefix (> MAX_PACKET) aborts channel immediately without buffering gigabytes
            async with asyncssh.connect(
                "127.0.0.1", port=port, username="alice", password=dreamteam11_env["passwords"]["alice"], known_hosts=None
            ) as conn:
                writer, reader, _ = await conn.open_session(subsystem="sftp", encoding=None)
                writer.write(struct.pack(">I", max_packet + 1024))
                await writer.drain()
                assert await asyncio.wait_for(reader.read(64), timeout=2.0) == b""

            # Clean client still connects cleanly after framing abort
            async with asyncssh.connect(
                "127.0.0.1", port=port, username="alice", password=dreamteam11_env["passwords"]["alice"], known_hosts=None
            ) as conn2:
                async with conn2.start_sftp_client() as sftp:
                    assert await sftp.realpath(".") == "/"

        asyncio.run(scenario())
