"""Correctness self-tests (meta-tests) verifying Part A harnesses, configs, and hygiene.

Assumes nothing about test helpers: tests both positive behavior and deliberate
negative controls (bad password, mismatched host key, timeout/process-tree cleanup)
using isolated temporary directories and ephemeral standard servers.
"""

from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess
import sys
import threading

import asyncssh
import pytest

ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import phase2_support as sup  # noqa: E402


def test_p2_collection_preserves_78_cases_per_group():
    """Modular tests/p2/ suite must stay cleanly parameterized at 78 tests x 5 groups = 390."""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "tests/p2"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "390 tests collected" in proc.stdout, proc.stdout
    for marker in ("duplicate-mkdir", "missing-parent", "protected_write"):
        assert marker in (ROOT / "tests/p2/test_client_workflows.py").read_text(encoding="utf-8")


def test_openssh_harness_roundtrip_wrong_pw_and_timeout_cleanup(tmp_path: Path):
    """Verify run_openssh_sftp detects success, auth failure, and timeout without hanging."""
    if sup.find_openssh_sftp() is None:
        pytest.skip("OpenSSH sftp binary not found")

    std_root = tmp_path / "std_root"
    work_dir = tmp_path / "client"
    work_dir.mkdir()
    payload = b"correctness-check-payload-0123456789" * 64
    (work_dir / "in.bin").write_bytes(payload)

    with sup.run_standard_sftp_server(std_root, "alice", sup.DEFAULT_PASSWORD) as srv:
        ok = sup.run_openssh_sftp(
            port=srv["port"],
            username="alice",
            password=sup.DEFAULT_PASSWORD,
            commands=["put in.bin /out.bin", "get /out.bin check.bin", "quit"],
            workdir=work_dir,
            known_hosts=srv["known_hosts"],
            strict_check="yes",
            timeout=10.0,
        )
        assert not ok["timed_out"], ok["output"]
        assert ok["returncode"] == 0, ok["output"]
        assert (work_dir / "check.bin").read_bytes() == payload

        bad_pw = sup.run_openssh_sftp(
            port=srv["port"],
            username="alice",
            password="wrong-password-for-meta-test",
            commands=["pwd", "quit"],
            workdir=work_dir,
            known_hosts=srv["known_hosts"],
            strict_check="yes",
            timeout=10.0,
        )
        assert not bad_pw["timed_out"]
        assert bad_pw["returncode"] != 0

    # Stalled server control: hold socket open after banner so client waits indefinitely -> must time out cleanly.
    stop_evt = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        stall_port = listener.getsockname()[1]

        def _stall() -> None:
            listener.settimeout(0.5)
            while not stop_evt.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    try:
                        conn.sendall(b"SSH-2.0-OpenSSH_9.0\r\n")
                    except OSError:
                        pass
                    stop_evt.wait(4.0)
                    return

        t = threading.Thread(target=_stall, daemon=True)
        t.start()
        try:
            hung = sup.run_openssh_sftp(
                port=stall_port,
                username="alice",
                password=sup.DEFAULT_PASSWORD,
                commands=["pwd", "quit"],
                workdir=work_dir,
                strict_check="no",
                timeout=1.5,
            )
            assert hung["timed_out"] is True
            assert hung["returncode"] is None
        finally:
            stop_evt.set()
            t.join(timeout=2)


def test_peer_cli_harness_rejects_bad_auth_and_mismatched_host_key(tmp_path: Path):
    """Negative control: run_peer_cli must detect both bad password and bad host key against compliant CLI."""
    work = sup.copy_submission(7, tmp_path / "DreamTeam7", keep_host_keys=False)
    std_root = tmp_path / "std_root"
    cli_dir = tmp_path / "cli"
    cli_dir.mkdir()

    rogue_key = asyncssh.generate_private_key("ssh-ed25519")
    rogue_pub = rogue_key.export_public_key("openssh").decode("ascii").strip()

    with sup.run_standard_sftp_server(std_root, "alice", sup.DEFAULT_PASSWORD) as srv:
        bad_pw = sup.run_peer_cli(
            group=7,
            root=work,
            port=srv["port"],
            username="alice",
            password="wrong-password",
            commands=["pwd", "quit"],
            known_hosts=srv["known_hosts"],
            work_dir=cli_dir,
        )
        assert bad_pw.returncode != 0

        wrong_kh = tmp_path / "wrong_known_hosts"
        wrong_kh.write_text(f"[127.0.0.1]:{srv['port']} {rogue_pub}\n", encoding="utf-8")
        bad_kh = sup.run_peer_cli(
            group=7,
            root=work,
            port=srv["port"],
            username="alice",
            password=sup.DEFAULT_PASSWORD,
            commands=["pwd", "quit"],
            known_hosts=wrong_kh,
            work_dir=cli_dir,
        )
        assert bad_kh.returncode != 0


def test_copy_submission_isolates_runtime_state_and_provisions_distinct_salts(tmp_path: Path):
    """copy_submission strips stale runtime dirs and generates fresh scrypt salts without mutating targets/."""
    for group in sup.GROUPS:
        copied = sup.copy_submission(group, tmp_path / f"DreamTeam{group}")
        assert not (copied / "server/sftp_root/public/welcome.txt").exists()
        users = json.loads(sup.users_json_path(copied, group).read_text(encoding="utf-8-sig"))
        salts = [u["salt"] for u in users]
        assert len(salts) == len(set(salts)) >= 3


def test_p3_normal_matrices_cover_all_groups_and_preserve_group10_boundary():
    """NORMAL_MATRICES must test all 5 groups, 3 core users, and Group 10's unique /admin list policy."""
    sys.path.insert(0, str(ROOT / "tests/p3"))
    import test_identity_access_functional as p3m  # noqa: E402

    assert set(p3m.NORMAL_MATRICES) == set(sup.GROUPS)
    for group, checks in p3m.NORMAL_MATRICES.items():
        users = {u for u, _, _, _ in checks}
        assert {"alice", "bob", "eve"} <= users
        non_admin = sup.PROFILES[group]["attacker"]
        non_admin_admin_list = [
            exp for u, op, p, exp in checks if u == non_admin and op == "list" and p == "/admin"
        ]
        assert len(non_admin_admin_list) == 1, f"Group {group} missing ({non_admin}, list, /admin) assertion"
        expected = "allow" if group == 10 else "deny"
        assert non_admin_admin_list[0] == expected


def test_p4_interop_config_and_evidence_never_echo_peer_port():
    """tests/p4/groups.json and evidence/p4_interop.json must reflect real control server & OpenSSH runs."""
    cfg = json.loads((ROOT / "tests/p4/groups.json").read_text(encoding="utf-8"))
    assert set(cfg) == {"g2", "g5", "g7", "g10", "g11"}
    for gkey, entry in cfg.items():
        assert entry.get("self_hosted") is True
        std = entry["standard_test"]
        assert std.get("ephemeral") is True
        assert std["port"] != entry["default_cli_port"], f"{gkey} standard_test still points at peer port!"

    for group in sup.GROUPS:
        ev_path = ROOT / "results" / f"group_{group}" / "evidence" / "p4_interop.json"
        assert ev_path.is_file(), f"Missing {ev_path}"
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        assert ev["group"] == f"g{group}"
        assert "openssh_to_peer_server" in ev
        assert "peer_client_to_standard_server" in ev
        assert ev["peer_client_to_standard_server"]["control_port"] != 2222


def test_stale_artifacts_stay_removed():
    """Verify cleaned stale repo artifacts have not returned."""
    assert not (ROOT / "results/group_4").exists()
    assert not (ROOT / "results/p2-verified-results.xml").exists()
    assert not (ROOT / "targets/DreamTeam2/server/sftp_root/projects/trigger.txt").exists()


def test_part_a_reports_complete_and_consistent():
    """Every team's Part A markdown reports must be populated and free of known contradictions."""
    for group in sup.GROUPS:
        gdir = ROOT / "results" / f"group_{group}"
        ev = json.loads((gdir / "evidence/p4_interop.json").read_text(encoding="utf-8"))
        for fname in ("p1.md", "p2.md", "p3.md", "p4.md"):
            text = (gdir / fname).read_text(encoding="utf-8")
            assert len(text.splitlines()) > 15, f"{gdir / fname} looks unpopulated"

        p4_text = (gdir / "p4.md").read_text(encoding="utf-8")
        assert "Peer `client/client.py` CLI" in p4_text
        if group in (2, 5):
            assert ev["openssh_to_peer_server"]["status"] == "partial_hang_on_eof"
            assert "partial_hang_on_eof" in p4_text and "eof_received" in p4_text
        else:
            assert ev["openssh_to_peer_server"]["status"] == "worked"
            assert "PASS" in p4_text

    g10_p3 = (ROOT / "results/group_10/p3.md").read_text(encoding="utf-8")
    assert "bobbobbobbob" in g10_p3 and "eveeveeveeve" in g10_p3

    p4_results = (ROOT / "tests/p4/P4_RESULTS.md").read_text(encoding="utf-8")
    p4_writeup = (ROOT / "tests/p4/P4_WRITEUP.md").read_text(encoding="utf-8")
    assert "Permission denied for Bob" not in p4_results
    assert "Fail for selected Bob account" not in p4_writeup
    assert "partial_hang_on_eof" in p4_results and "OpenSSH" in p4_writeup
