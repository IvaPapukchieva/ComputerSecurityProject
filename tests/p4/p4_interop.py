#!/usr/bin/env python3
"""Interoperability probe for peer SFTP submissions.

Usage:
  python tests/p4/p4_interop.py g2
"""

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import asyncssh


ROOT = Path(__file__).resolve().parents[2]
CONFIG: dict[str, Any] = json.loads((Path(__file__).resolve().parent / "groups.json").read_text())


async def test_peer_server(cfg: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {"server_with_asyncssh": "unknown", "operations": {}}
    user = next(iter(cfg["creds"]))
    password = cfg["creds"][user]
    try:
        async with asyncssh.connect(
            cfg["host"], port=cfg["port"], username=user, password=password,
            known_hosts=None, preferred_auth="password",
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


async def test_against_standard_server(cfg: dict[str, Any]) -> dict[str, Any]:
    """Use a real standard-compatible asyncssh client as the control server interface."""
    target = cfg["standard_test"]
    try:
        async with asyncssh.connect(
            target["host"], port=target["port"], username=target["username"],
            password=target["password"], known_hosts=None, preferred_auth="password",
        ) as conn:
            async with conn.start_sftp_client() as sftp:
                return {
                    "standard_server_control": "worked",
                    "root": str(await sftp.realpath(".")),
                    "listing": [str(x) for x in await sftp.listdir("/")][:50],
                }
    except Exception as exc:
        return {
            "standard_server_control":
            f"failed: {type(exc).__name__}: {exc}",
        }


async def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: python tests/p4/p4_interop.py <g2|g5|g7|g10|g11>")
    group = sys.argv[1]
    if group not in CONFIG:
        raise SystemExit(f"unknown group {group}; add it to tests/p4/groups.json")

    cfg = CONFIG[group]
    report = {
        "group": group,
        "peer_server": await test_peer_server(cfg),
        "standard_server_control": await test_against_standard_server(cfg),
    }
    evidence = ROOT / "results" / f"group_{group[1:]}" / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    out = evidence / "p4_interop.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Evidence: {out}")


if __name__ == "__main__":
    asyncio.run(main())
