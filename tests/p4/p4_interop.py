#!/usr/bin/env python3
"""Self-contained Part A.4 interoperability probe for assigned peer SFTP submissions.

Tests three interoperability paths per group inside disposable temp copies:
1. Reference AsyncSSH SFTP client -> peer SFTP server
2. Standard OpenSSH ``sftp`` binary -> peer SFTP server
3. Peer ``client/client.py`` CLI -> ephemeral standard ``asyncssh.SFTPServer``

Usage:
  python tests/p4/p4_interop.py g2
  python tests/p4/p4_interop.py all
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

import asyncssh

ROOT = Path(__file__).resolve().parents[2]
TESTS_DIR = ROOT / "tests"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import phase2_support as sup  # noqa: E402

CONFIG: dict[str, Any] = json.loads((Path(__file__).resolve().parent / "groups.json").read_text(encoding="utf-8"))


async def probe_peer_server_asyncssh(
    host: str,
    port: int,
    username: str,
    password: str,
    known_hosts: Path | None,
) -> dict[str, Any]:
    """Verify basic SFTPv3 operations using a standard AsyncSSH client."""
    result: dict[str, Any] = {"server_with_asyncssh": "unknown", "operations": {}}
    kh_arg: Any = str(known_hosts) if known_hosts is not None else None
    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            password=password,
            known_hosts=kh_arg,
            preferred_auth="password",
        ) as conn:
            async with conn.start_sftp_client() as sftp:
                for name, action in (
                    ("realpath", lambda: sftp.realpath(".")),
                    ("list", lambda: sftp.listdir("/")),
                    ("stat", lambda: sftp.stat("/")),
                ):
                    try:
                        value = await action()
                        result["operations"][name] = {"status": "worked", "result": str(value)[:500]}
                    except Exception as exc:
                        result["operations"][name] = {
                            "status": "failed",
                            "error": f"{type(exc).__name__}: {exc}",
                        }
        result["server_with_asyncssh"] = "worked"
    except Exception as exc:
        result["server_with_asyncssh"] = f"failed: {type(exc).__name__}: {exc}"
    return result


def probe_openssh_to_peer_server(
    group: int,
    port: int,
    known_hosts: Path,
    work_dir: Path,
) -> dict[str, Any]:
    """Run real OpenSSH sftp against a peer server and verify transfers + clean quit/EOF."""
    if sup.find_openssh_sftp() is None:
        return {"status": "skipped", "reason": "OpenSSH sftp binary not found"}

    profile = sup.PROFILES[group]
    client_dir = work_dir / "openssh_client"
    client_dir.mkdir(parents=True, exist_ok=True)
    payload = os.urandom(65_536)
    (client_dir / "upload.bin").write_bytes(payload)

    remote_dir = f"{profile['work']}/p4_openssh_probe"
    remote_file = f"{remote_dir}/payload.bin"
    res = sup.run_openssh_sftp(
        port=port,
        username=profile["primary"],
        password=sup.DEFAULT_PASSWORD,
        commands=[
            "pwd",
            f"ls {profile['work']}",
            f"mkdir {remote_dir}",
            f"put upload.bin {remote_file}",
            f"ls -l {remote_dir}",
            f"get {remote_file} download.bin",
            "quit",
        ],
        workdir=client_dir,
        known_hosts=known_hosts,
        strict_check="yes",
    )
    down_path = client_dir / "download.bin"
    roundtrip_ok = down_path.is_file() and down_path.read_bytes() == payload
    clean_exit = not res["timed_out"] and res["returncode"] == 0
    return {
        "status": "worked" if (roundtrip_ok and clean_exit) else ("partial_hang_on_eof" if roundtrip_ok else "failed"),
        "roundtrip_bytes_ok": roundtrip_ok,
        "clean_exit": clean_exit,
        "timed_out": res["timed_out"],
        "returncode": res["returncode"],
        "output_excerpt": res["output"][:1000],
    }


def probe_peer_cli_to_standard_server(
    group: int,
    sub_root: Path,
    std_cfg: dict[str, Any],
    work_dir: Path,
) -> dict[str, Any]:
    """Run the peer's client/client.py CLI against an ephemeral standard AsyncSSH SFTPServer."""
    std_root = work_dir / "std_sftp_root"
    cli_dir = work_dir / "peer_cli_work"
    cli_dir.mkdir(parents=True, exist_ok=True)
    payload = os.urandom(70_000)
    (cli_dir / "upload.bin").write_bytes(payload)

    username = std_cfg["username"]
    password = std_cfg["password"]
    with sup.run_standard_sftp_server(std_root, username, password) as std:
        res = sup.run_peer_cli(
            group=group,
            root=sub_root,
            port=std["port"],
            username=username,
            password=password,
            commands=[
                "pwd",
                "mkdir /cli_interop",
                "put upload.bin /cli_interop/payload.bin",
                "ls /cli_interop",
                "stat /cli_interop/payload.bin",
                "get /cli_interop/payload.bin download.bin",
                "quit",
            ],
            known_hosts=std["known_hosts"],
            work_dir=cli_dir,
        )
        uploaded_ok = (std_root / "cli_interop/payload.bin").is_file() and (
            std_root / "cli_interop/payload.bin"
        ).read_bytes() == payload
        downloaded_ok = (cli_dir / "download.bin").is_file() and (
            cli_dir / "download.bin"
        ).read_bytes() == payload
        ok = res.returncode == 0 and uploaded_ok and downloaded_ok and "payload.bin" in res.stdout
        return {
            "status": "worked" if ok else "failed",
            "control_port": std["port"],
            "returncode": res.returncode,
            "upload_bytes_ok": uploaded_ok,
            "download_bytes_ok": downloaded_ok,
            "ls_listed": "payload.bin" in res.stdout,
            "stat_size_ok": "70000" in res.stdout,
            "stdout_excerpt": res.stdout[:800],
            "stderr_excerpt": res.stderr[:400],
        }


async def run_group_probe(group_key: str) -> dict[str, Any]:
    group = int(group_key[1:])
    cfg = CONFIG[group_key]
    with tempfile.TemporaryDirectory(prefix=f"p4_interop_{group_key}_") as tmp_str:
        tmp = Path(tmp_str)
        sub_root = sup.copy_submission(group, tmp / f"DreamTeam{group}", keep_host_keys=False)
        with sup.run_peer_api_server(group, sub_root) as srv:
            primary = sup.PROFILES[group]["primary"]
            peer_asyncssh = await probe_peer_server_asyncssh(
                "127.0.0.1",
                srv["port"],
                primary,
                sup.DEFAULT_PASSWORD,
                srv["known_hosts"],
            )
            openssh_probe = probe_openssh_to_peer_server(group, srv["port"], srv["known_hosts"], tmp)
        cli_probe = probe_peer_cli_to_standard_server(group, sub_root, cfg["standard_test"], tmp)

    return {
        "group": group_key,
        "peer_server": peer_asyncssh,
        "openssh_to_peer_server": openssh_probe,
        "peer_client_to_standard_server": cli_probe,
        "standard_server_control": {
            "status": cli_probe["status"],
            "note": "Ephemeral asyncssh.SFTPServer chroot control server (port 0) tested via peer client/client.py CLI",
        },
    }


async def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: python tests/p4/p4_interop.py <g2|g5|g7|g10|g11|all>")
    arg = sys.argv[1]
    targets = list(CONFIG.keys()) if arg == "all" else [arg]
    for group in targets:
        if group not in CONFIG:
            raise SystemExit(f"unknown group {group}; add it to tests/p4/groups.json")

    for group in targets:
        report = await run_group_probe(group)
        evidence = ROOT / "results" / f"group_{group[1:]}" / "evidence"
        evidence.mkdir(parents=True, exist_ok=True)
        out = evidence / "p4_interop.json"
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        print(f"Evidence: {out}")


if __name__ == "__main__":
    asyncio.run(main())
