#!/usr/bin/env python3
"""Low-level SFTP malformed-input and handle-abuse probes.

This deliberately does not use asyncssh's high-level SFTP client for the
adversarial packets. Each probe uses a raw SFTP subsystem channel.
"""

import asyncio
import json
import struct
import sys
from pathlib import Path
from typing import Any

import asyncssh


ROOT = Path(__file__).resolve().parents[2]
CONFIG: dict[str, Any] = json.loads((Path(__file__).resolve().parent / "groups.json").read_text())

SSH_FXP_INIT = 1
SSH_FXP_OPEN = 3
SSH_FXP_CLOSE = 4
SSH_FXP_READ = 5
SSH_FXP_WRITE = 6
SSH_FXP_READDIR = 12
SSH_FXP_FSTAT = 8
SSH_FXP_STAT = 17
SSH_FXP_OPENDIR = 11
SSH_FX_OK = 0
SSH_FX_EOF = 1
SSH_FX_BAD_MESSAGE = 5


def u32(value: int) -> bytes:
    return struct.pack(">I", value & 0xffffffff)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value & 0xffffffffffffffff)


def pstr(value: str | bytes) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return u32(len(value)) + value


def packet(ptype: int, payload: bytes = b"") -> bytes:
    body = bytes([ptype]) + payload
    return u32(len(body)) + body


async def recv_packet(reader: Any, timeout: float = 2) -> dict[str, Any]:
    try:
        source = getattr(reader, "_raw_reader", getattr(reader, "_reader", reader))
        length_bytes = await asyncio.wait_for(source.readexactly(4), timeout)
        length = struct.unpack(">I", length_bytes)[0]
        if length == 0 or length > 1024 * 1024:
            return {"length": length, "packet": None, "error": "invalid_or_extreme_length"}
        body = await asyncio.wait_for(source.readexactly(length), timeout)
        return {"length": length, "packet": body, "error": None}
    except Exception as exc:
        return {"length": None, "packet": None, "error": f"{type(exc).__name__}: {exc}"}


async def open_channel(cfg: dict[str, Any]) -> tuple[asyncssh.SSHClientConnection, Any, Any]:
    user = next(iter(cfg["creds"]))
    password = cfg["creds"][user]
    conn = await asyncssh.connect(
        cfg["host"], port=cfg["port"], username=user, password=password,
        known_hosts=None, preferred_auth="password",
    )
    sftp = await conn.start_sftp_client(sftp_version=3)
    handler: Any = sftp._handler
    handler._raw_writer = handler._writer
    handler._raw_reader = handler._reader
    return conn, sftp, handler


async def initialize(proc: Any) -> dict[str, Any]:
    proc._raw_writer.write(packet(SSH_FXP_INIT, u32(3)))
    return await recv_packet(proc)


async def send_request(proc: Any, ptype: int, payload: bytes, request_id: int) -> dict[str, Any]:
    proc._raw_writer.write(packet(ptype, u32(request_id) + payload))
    return await recv_packet(proc)


async def probe_handle_reuse(cfg: dict[str, Any]) -> dict[str, Any]:
    conn: asyncssh.SSHClientConnection | None = None
    proc: Any = None
    try:
        conn, sftp, proc = await open_channel(cfg)

        open_reply = await send_request(proc, SSH_FXP_OPEN, pstr("/") + u32(1) + u32(0), 200)
        handle: bytes | None = None
        if open_reply["packet"] and open_reply["packet"][0] == 102:
            body = open_reply["packet"][1:]
            length = struct.unpack(">I", body[:4])[0]
            handle = body[4:4 + length]

        if handle:
            close_reply = await send_request(proc, SSH_FXP_CLOSE, pstr(handle), 201)
            read_after_close = await send_request(
                proc, SSH_FXP_READ, pstr(handle) + u64(0) + u32(4096), 202
            )
        else:
            close_reply = {"packet": None, "error": "no file handle returned"}
            read_after_close = {"packet": None, "error": "no file handle returned"}

        foreign = await send_request(
            proc, SSH_FXP_READ, pstr(b"\xff\x00foreign") + u64(0) + u32(4096), 203
        )
        return {
            "closed_handle_read": summarize(read_after_close),
            "foreign_handle_read": summarize(foreign),
            "close": summarize(close_reply),
        }
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        if conn:
            conn.close()
            await conn.wait_closed()


async def probe_malformed(cfg: dict[str, Any]) -> dict[str, Any]:
    conn: asyncssh.SSHClientConnection | None = None
    proc: Any = None
    try:
        conn, sftp, proc = await open_channel(cfg)
        tests = {}

        proc._raw_writer.write(u32(0xffffffff))
        tests["declared_extreme_length"] = await recv_packet(proc)

        conn2, sftp2, proc2 = await open_channel(cfg)
        try:
            proc2._raw_writer.write(packet(SSH_FXP_STAT, u32(300) + u32(0xffffffff) + b"short"))
            tests["wrong_string_length"] = await recv_packet(proc2)

            proc2._raw_writer.write(packet(SSH_FXP_READDIR, u32(301) + b""))
            tests["truncated_payload"] = await recv_packet(proc2)

            proc2._raw_writer.write(packet(SSH_FXP_STAT, u32(302) + pstr("A" * 70000)))
            tests["extreme_path_size"] = await recv_packet(proc2)

            proc2._raw_writer.write(packet(SSH_FXP_STAT, u32(303) + pstr("/")))
            first = await recv_packet(proc2)
            proc2._raw_writer.write(packet(SSH_FXP_STAT, u32(303) + pstr("/")))
            duplicate = await recv_packet(proc2)
            tests["duplicated_request_id"] = {"first": summarize(first), "second": summarize(duplicate)}

            proc2._raw_writer.write(packet(99, u32(304)))
            tests["unknown_packet_type"] = await recv_packet(proc2)
        finally:
            conn2.close()
            await conn2.wait_closed()

        return {name: summarize(value) if isinstance(value, dict) else value
                for name, value in tests.items()}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        if conn:
            conn.close()
            await conn.wait_closed()


def summarize(reply: dict[str, Any]) -> dict[str, Any]:
    packet_bytes = reply.get("packet")
    if packet_bytes is None:
        return {
            "length": reply.get("length"),
            "error": reply.get("error"),
        }
    return {
        "length": reply.get("length"),
        "packet_type": packet_bytes[0] if packet_bytes else None,
    }


async def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: python tests/p4/p4_adversarial.py <g2|g5|g7|g10|g11>")
    group = sys.argv[1]
    if group not in CONFIG:
        raise SystemExit(f"unknown group {group}")

    report = {
        "group": group,
        "malformed_inputs": await probe_malformed(CONFIG[group]),
        "handle_abuse": await probe_handle_reuse(CONFIG[group]),
    }
    evidence = ROOT / "results" / f"group_{group[1:]}" / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    out = evidence / "p4_adversarial.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Evidence: {out}")


if __name__ == "__main__":
    asyncio.run(main())
