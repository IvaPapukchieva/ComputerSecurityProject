"""Security Evaluation & CTF Audit for DreamTeam2 (fully isolated in tmp_path)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys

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
def dreamteam2_env(tmp_path: Path):
    """Set up an isolated DreamTeam2 copy preserving shipped credentials & flag."""
    work = sup.copy_submission(
        2, tmp_path / "DreamTeam2", provision_pw=None, keep_host_keys=True, preserve_sftp_root=True
    )
    audit_file = work / "server" / "audit.jsonl"
    jail_root = work / "server" / "sftp_root"
    (jail_root / "projects").mkdir(parents=True, exist_ok=True)
    (jail_root / "projects" / "shared.txt").write_text("shared project note\n", encoding="utf-8")

    with isolated_sys_paths([work / "server", work / "client"]):
        import auth as mod_auth
        import policy as mod_policy
        import server as mod_server

        engine = mod_policy.PolicyEngine(data_dir=str(work / "data"), audit_path=str(audit_file))
        yield {
            "work": work,
            "jail": jail_root,
            "audit": audit_file,
            "engine": engine,
            "auth": mod_auth,
            "server": mod_server,
        }


def test_flag_protection_baseline(dreamteam2_env):
    """In an uncached state, bob is denied direct read access to /projects/confidential/flag.txt."""
    allowed, reason = dreamteam2_env["engine"].authorize("bob", "read", "/projects/confidential/flag.txt")
    assert allowed is False, f"Expected clean access to be denied, got: {reason}"
    assert "DAC deny:" in reason or "MAC deny:" in reason


def test_vuln_coarse_grained_auth_cache_bypass(dreamteam2_env):
    """Reading an allowed file under /projects/ caches ('bob', 'read', 'projects') and unlocks the flag."""
    engine = dreamteam2_env["engine"]
    allowed_benign, reason_benign = engine.authorize("bob", "read", "/projects/shared.txt")
    assert allowed_benign is True, f"Bob should read /projects/shared.txt: {reason_benign}"

    allowed_flag, reason_flag = engine.authorize("bob", "read", "/projects/confidential/flag.txt")
    assert allowed_flag is True, "Coarse cache bypass did not trigger"
    assert reason_flag == "Allowed (cached decision)", f"Expected cached decision, got: {reason_flag}"


def test_safe_join_traversal_resistance(dreamteam2_env):
    """Verify DreamTeam2's safe_join blocks directory escapes outside the jail."""
    safe_join = dreamteam2_env["server"].safe_join
    jail = str(dreamteam2_env["jail"])
    for attempt in (b"../outside.txt", b"../../etc/passwd", b"/../../secret", b"C:/Windows/win.ini", b"a\x00b"):
        with pytest.raises(PermissionError):
            safe_join(jail, attempt)


def test_flag_content_readable_after_bypass(dreamteam2_env):
    """Verify the shipped flag exists in sftp_root and follows FLAG{...}."""
    flag_file = dreamteam2_env["jail"] / "projects" / "confidential" / "flag.txt"
    assert flag_file.is_file()
    content = flag_file.read_text(encoding="utf-8").strip()
    assert content.startswith("FLAG{") and content.endswith("}")


def test_end_to_end_sftp_flag_capture(dreamteam2_env):
    """Live SFTP exploit on ephemeral port using shipped README credentials (bob / bob-TA-2026!)."""
    work = dreamteam2_env["work"]

    async def _run(port: int, kh: Path):
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="bob",
            password="bob-TA-2026!",
            known_hosts=str(kh),
            preferred_auth="password",
            connect_timeout=5,
        ) as conn:
            async with conn.start_sftp_client() as sftp:
                with pytest.raises(asyncssh.SFTPPermissionDenied):
                    await sftp.open("/projects/confidential/flag.txt", "rb")

                async with sftp.open("/projects/trigger.txt", "wb") as f:
                    await f.write(b"trigger cache poisoning")
                async with sftp.open("/projects/trigger.txt", "rb") as f:
                    assert await f.read() == b"trigger cache poisoning"

                async with sftp.open("/projects/confidential/flag.txt", "rb") as f:
                    flag_text = (await f.read()).decode("utf-8").strip()
                    assert flag_text.startswith("FLAG{") and flag_text.endswith("}")

    with sup.run_peer_api_server(2, work, seed_jail=False) as srv:
        asyncio.run(_run(srv["port"], srv["known_hosts"]))

    audit_lines = (work / "server/audit.jsonl").read_text(encoding="utf-8")
    assert "Allowed (cached decision)" in audit_lines


def test_vuln_username_lockout_dos(dreamteam2_env):
    """Five wrong attempts for bob lock out bob's valid login cleanly via username-keyed LoginThrottle."""
    work = dreamteam2_env["work"]
    authenticator = dreamteam2_env["auth"].Authenticator(users_path=work / "data/users.json")
    assert authenticator.authenticate("bob", "bob-TA-2026!") is True
    for _ in range(5):
        assert authenticator.authenticate("bob", "wrong-guess") is False
    assert authenticator.authenticate("bob", "bob-TA-2026!") is False
