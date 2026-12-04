"""Part A.3 functional checks: normal-use identity/access conformance and multi-user provisioning."""

from __future__ import annotations

import asyncio
import csv
import json
from pathlib import Path
import sys

import asyncssh
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import phase2_support as sup


async def _probe_op(sftp: asyncssh.SFTPClient, op: str, path: str) -> str:
    try:
        if op == "list":
            await sftp.listdir(path)
        elif op == "read":
            async with sftp.open(path, "rb") as f:
                await f.read()
        elif op == "write":
            async with sftp.open(path, "wb") as f:
                await f.write(b"part-a-probe")
        elif op == "mkdir":
            await sftp.mkdir(path)
        elif op == "stat":
            await sftp.stat(path)
        else:
            raise ValueError(f"Unknown op {op}")
        return "allow"
    except asyncssh.SFTPPermissionDenied:
        return "deny"
    except asyncssh.SFTPError as exc:
        return f"error:{exc.code}"


def _run_probes(port: int, known_hosts: Path, probes: list[tuple[str, str, str, str]], password: str = sup.DEFAULT_PASSWORD) -> None:
    async def scenario():
        by_user: dict[str, list[tuple[str, str, str]]] = {}
        for user, op, path, expected in probes:
            by_user.setdefault(user, []).append((op, path, expected))

        for user, items in by_user.items():
            async with asyncssh.connect(
                "127.0.0.1",
                port=port,
                username=user,
                password=password,
                known_hosts=str(known_hosts),
                client_keys=[],
                agent_path=None,
                preferred_auth="password",
                connect_timeout=5,
            ) as conn:
                async with conn.start_sftp_client(sftp_version=3) as sftp:
                    for op, path, expected in items:
                        actual = await _probe_op(sftp, op, path)
                        assert actual == expected, f"user={user} op={op} path={path}: expected {expected}, got {actual}"

    asyncio.run(asyncio.wait_for(scenario(), timeout=30))


# Stated/configured normal-operation matrices across all predefined users per submission.
NORMAL_MATRICES = {
    2: [
        ("eve", "read", "/public/welcome.txt", "allow"),
        ("eve", "write", "/public/eve_note.txt", "allow"),
        # Note: Group 2 README claims eve has read-only access on /projects,
        # but dac_owners.csv (rwxrwx---) and mac_labels.json (internal) both deny eve.
        ("eve", "list", "/projects", "deny"),
        ("eve", "read", "/projects/plan.txt", "deny"),
        ("eve", "list", "/admin", "deny"),
        ("bob", "list", "/projects", "allow"),
        ("bob", "read", "/projects/plan.txt", "allow"),
        ("bob", "write", "/projects/bob_note.txt", "allow"),
        ("bob", "mkdir", "/projects/bob_dir", "allow"),
        ("bob", "write", "/public/bob_down.txt", "deny"),
        ("bob", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("bob", "list", "/admin", "deny"),
        ("alice", "read", "/projects/confidential/p2-secret.txt", "allow"),
        ("alice", "list", "/admin", "allow"),
        ("alice", "mkdir", "/admin/alice_dir", "allow"),
        ("alice", "write", "/projects/alice_down.txt", "deny"),
    ],
    5: [
        ("eve", "read", "/public/welcome.txt", "allow"),
        ("eve", "write", "/public/eve_note.txt", "deny"),
        ("eve", "read", "/projects/plan.txt", "deny"),
        ("eve", "list", "/admin", "deny"),
        ("bob", "list", "/projects", "allow"),
        ("bob", "read", "/projects/plan.txt", "allow"),
        ("bob", "write", "/projects/bob_note.txt", "allow"),
        ("bob", "mkdir", "/projects/bob_dir", "allow"),
        ("bob", "write", "/public/bob_down.txt", "deny"),
        ("bob", "list", "/admin", "deny"),
        ("bob", "read", "/admin/p2-secret.txt", "deny"),
        ("alice", "list", "/admin", "allow"),
        ("alice", "read", "/admin/p2-secret.txt", "allow"),
        ("alice", "mkdir", "/admin/alice_dir", "allow"),
        ("alice", "write", "/projects/alice_down.txt", "deny"),
        ("alice", "write", "/public/alice_down.txt", "deny"),
    ],
    7: [
        ("eve", "list", "/public", "allow"),
        ("eve", "read", "/public/welcome.txt", "allow"),
        ("eve", "list", "/", "deny"),
        ("eve", "read", "/projects/plan.txt", "deny"),
        ("eve", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("alice", "list", "/projects", "allow"),
        ("alice", "read", "/projects/plan.txt", "allow"),
        ("alice", "write", "/projects/alice_note.txt", "allow"),
        ("alice", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("alice", "list", "/admin", "deny"),
        ("bob", "list", "/", "allow"),
        ("bob", "list", "/admin", "allow"),
        ("bob", "write", "/admin/bob_note.txt", "allow"),
        ("bob", "list", "/projects", "deny"),
        ("bob", "write", "/public/bob_down.txt", "deny"),
        ("carol", "read", "/projects/confidential/p2-secret.txt", "allow"),
        ("carol", "read", "/projects/plan.txt", "allow"),
        ("carol", "write", "/projects/carol_down.txt", "deny"),
    ],
    10: [
        ("eve", "list", "/public", "allow"),
        ("eve", "read", "/public/welcome.txt", "allow"),
        ("eve", "write", "/public/eve_note.txt", "deny"),
        ("eve", "list", "/projects", "deny"),
        ("eve", "read", "/projects/plan.txt", "deny"),
        ("eve", "list", "/admin", "deny"),
        ("bob", "list", "/projects", "allow"),
        ("bob", "read", "/projects/plan.txt", "allow"),
        ("bob", "write", "/projects/bob_note.txt", "allow"),
        ("bob", "mkdir", "/projects/bob_dir", "allow"),
        ("bob", "write", "/public/bob_down.txt", "deny"),
        ("bob", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("bob", "list", "/admin", "allow"),  # analyst grants list on /, dac gives staff 770, mac /admin=internal
        ("bob", "mkdir", "/admin/bob_dir", "deny"),
        ("bob", "write", "/admin/bob_file.txt", "deny"),
        ("carol", "list", "/admin", "allow"),
        ("carol", "mkdir", "/admin/carol_dir", "allow"),
        ("carol", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("alice", "read", "/projects/confidential/p2-secret.txt", "allow"),
        ("alice", "list", "/admin", "allow"),
        ("alice", "write", "/projects/alice_down.txt", "deny"),
    ],
    11: [
        ("eve", "list", "/public", "allow"),
        ("eve", "read", "/public/welcome.txt", "allow"),
        ("eve", "write", "/public/eve_note.txt", "deny"),
        ("eve", "list", "/projects", "deny"),
        ("eve", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("eve", "list", "/admin", "deny"),
        ("bob", "list", "/projects", "allow"),
        ("bob", "read", "/projects/plan.txt", "allow"),
        ("bob", "write", "/projects/bob_note.txt", "allow"),
        ("bob", "write", "/public/bob_down.txt", "deny"),
        ("bob", "read", "/projects/confidential/p2-secret.txt", "deny"),
        ("bob", "write", "/projects/confidential/p2-secret.txt", "deny"),
        ("bob", "list", "/admin", "deny"),
        ("alice", "list", "/", "allow"),
        ("alice", "read", "/projects/confidential/p2-secret.txt", "allow"),
        ("alice", "read", "/admin/p2-secret.txt", "allow"),
        ("alice", "mkdir", "/admin/alice_dir", "allow"),
        ("alice", "write", "/projects/alice_down.txt", "deny"),
    ],
}


@pytest.mark.parametrize("group", sup.GROUPS, ids=[f"group-{g}" for g in sup.GROUPS])
def test_normal_user_access_matrix_matches_stated_policy(group: int, tmp_path: Path):
    """Exercise all predefined user identities and confirm allow/deny decisions match configured rules."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    with sup.run_peer_api_server(group, work) as srv:
        _run_probes(srv["port"], srv["known_hosts"], NORMAL_MATRICES[group])


def _provision_two_static_users(root: Path, group: int, password: str) -> None:
    data_dir = root / ("server/data" if group == 7 else "data")
    users_path = data_dir / "users.json"
    users = json.loads(users_path.read_text(encoding="utf-8-sig"))
    sample = users[0]
    users.append(sup.scrypt_record("p3_analyst", password, n=sample["n"], r=sample["r"], p=sample["p"], dklen=sample["dklen"]))
    users.append(sup.scrypt_record("p3_guest", password, n=sample["n"], r=sample["r"], p=sample["p"], dklen=sample["dklen"]))
    users_path.write_text(json.dumps(users, indent=2) + "\n", encoding="utf-8")

    roles_path = data_dir / "user_roles.json"
    roles = json.loads(roles_path.read_text(encoding="utf-8"))
    if group == 2:
        roles["p3_analyst"] = ["student", "TA"]
        roles["p3_guest"] = ["student"]
    elif group in (5, 11):
        roles["p3_analyst"] = ["analyst"]
        roles["p3_guest"] = ["intern"]
    elif group == 7:
        roles["p3_analyst"] = ["analyst"]
        roles["p3_guest"] = ["guest"]
    elif group == 10:
        roles["p3_analyst"] = ["analyst"]
        roles["p3_guest"] = ["guest"]
    roles_path.write_text(json.dumps(roles, indent=2) + "\n", encoding="utf-8")

    mac_path = data_dir / "mac_labels.json"
    mac = json.loads(mac_path.read_text(encoding="utf-8"))
    mac["users"]["p3_analyst"] = "internal"
    mac["users"]["p3_guest"] = "public"
    mac_path.write_text(json.dumps(mac, indent=2) + "\n", encoding="utf-8")

    if group == 2:
        dac_path = data_dir / "dac_owners.csv"
        with dac_path.open("r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
            fieldnames = rows[0].keys()
        for row in rows:
            if row["path"] in ("/", "/public"):
                row["group_members"] = row["group_members"] + "|p3_analyst|p3_guest"
            elif row["path"] == "/projects":
                row["group_members"] = row["group_members"] + "|p3_analyst"
        with dac_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    elif group == 5:
        dac_path = data_dir / "dac.json"
        dac = json.loads(dac_path.read_text(encoding="utf-8"))
        dac["users"]["p3_analyst"] = ["analysts"]
        dac["users"]["p3_guest"] = ["interns"]
        dac_path.write_text(json.dumps(dac, indent=2) + "\n", encoding="utf-8")
    elif group == 10:
        grp_path = data_dir / "groups.json"
        grps = json.loads(grp_path.read_text(encoding="utf-8"))
        grps["p3_analyst"] = ["staff"]
        grps["p3_guest"] = ["guests"]
        grp_path.write_text(json.dumps(grps, indent=2) + "\n", encoding="utf-8")
    elif group == 11:
        grp_path = data_dir / "user_groups.json"
        grps = json.loads(grp_path.read_text(encoding="utf-8"))
        grps["p3_analyst"] = ["analysts"]
        grps["p3_guest"] = ["interns"]
        grp_path.write_text(json.dumps(grps, indent=2) + "\n", encoding="utf-8")


@pytest.mark.parametrize("group", sup.GROUPS, ids=[f"group-{g}" for g in sup.GROUPS])
def test_provision_and_use_two_new_static_users(group: int, tmp_path: Path):
    """Create two fresh static users in copied configs and verify auth + expected allow/deny rules."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    _provision_two_static_users(work, group, sup.DEFAULT_PASSWORD)

    # Check confidential/admin denials BEFORE allowed /projects read so Group 2's
    # read allow-cache bug does not mask provisioning verification.
    probes = [
        ("p3_guest", "read", "/public/welcome.txt", "allow"),
        ("p3_guest", "read", "/projects/plan.txt", "deny"),
        ("p3_guest", "read", sup.PROFILES[group]["denied_file"], "deny"),
        ("p3_analyst", "read", sup.PROFILES[group]["denied_file"], "deny"),
        ("p3_analyst", "list", "/projects", "allow"),
        ("p3_analyst", "read", "/projects/plan.txt", "allow"),
        ("p3_analyst", "write", "/public/down_write.txt", "deny"),
        ("p3_analyst", "write", "/projects/new_user_file.txt", "deny" if group == 5 else "allow"),
    ]
    with sup.run_peer_api_server(group, work) as srv:
        _run_probes(srv["port"], srv["known_hosts"], probes)
