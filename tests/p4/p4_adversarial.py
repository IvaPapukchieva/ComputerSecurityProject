#!/usr/bin/env python3
"""Self-contained Part B low-level SFTP adversarial protocol & DoS probe suite.

Runs each probe in its own fresh SSH/SFTP channel inside a disposable submission
copy so channel closures after malformed packets never cascade into BrokenPipeError
on subsequent probes. Decodes SFTP wire replies and verifies post-attack server
liveness on every submission.

Usage:
  python tests/p4/p4_adversarial.py g2
  python tests/p4/p4_adversarial.py all
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import struct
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

SSH_FXP_INIT = 1
SSH_FXP_VERSION = 2
SSH_FXP_OPEN = 3
SSH_FXP_CLOSE = 4
SSH_FXP_READ = 5
SSH_FXP_WRITE = 6
SSH_FXP_FSTAT = 8
SSH_FXP_OPENDIR = 11
SSH_FXP_READDIR = 12
SSH_FXP_STAT = 17
SSH_FXP_STATUS = 101
SSH_FXP_HANDLE = 102
SSH_FXP_DATA = 103
SSH_FXP_NAME = 104
SSH_FXP_ATTRS = 105

SSH_FX_OK = 0
SSH_FXF_READ = 0x00000001


def u32(value: int) -> bytes:
    return struct.pack(">I", value & 0xFFFFFFFF)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value & 0xFFFFFFFFFFFFFFFF)


def pstr(value: str | bytes) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return u32(len(value)) + value


def packet(ptype: int, payload: bytes = b"") -> bytes:
    body = bytes([ptype]) + payload
    return u32(len(body)) + body


def parse_sftp_reply(pkt: bytes) -> dict[str, Any]:
    if not pkt:
        return {"packet_type": None, "empty": True}
    ptype = pkt[0]
    info: dict[str, Any] = {"packet_type": ptype}
    if ptype == SSH_FXP_VERSION and len(pkt) >= 5:
        info["version"] = struct.unpack_from(">I", pkt, 1)[0]
    elif ptype == SSH_FXP_STATUS and len(pkt) >= 9:
        req_id, status_code = struct.unpack_from(">II", pkt, 1)
        info["req_id"] = req_id
        info["status_code"] = status_code
        off = 9
        if len(pkt) >= off + 4:
            msg_len = struct.unpack_from(">I", pkt, off)[0]
            off += 4
            info["message"] = pkt[off : off + msg_len].decode("utf-8", errors="replace")[:300]
    elif ptype == SSH_FXP_HANDLE and len(pkt) >= 9:
        req_id, hlen = struct.unpack_from(">II", pkt, 1)
        info["req_id"] = req_id
        info["handle"] = pkt[9 : 9 + hlen]
    elif len(pkt) >= 5:
        info["req_id"] = struct.unpack_from(">I", pkt, 1)[0]
    return info


async def recv_packet(reader: Any, timeout: float = 2.0) -> dict[str, Any]:
    try:
        length_bytes = await asyncio.wait_for(reader.readexactly(4), timeout)
        length = struct.unpack(">I", length_bytes)[0]
        if length == 0 or length > 2 * 1024 * 1024:
            return {"length": length, "packet": None, "error": "invalid_or_extreme_length"}
        body = await asyncio.wait_for(reader.readexactly(length), timeout)
        parsed = parse_sftp_reply(body)
        return {"length": length, "packet": body, "parsed": parsed, "error": None}
    except asyncio.IncompleteReadError:
        return {"length": None, "packet": None, "error": "eof_disconnect"}
    except asyncio.TimeoutError:
        return {"length": None, "packet": None, "error": "timeout"}
    except Exception as exc:
        return {"length": None, "packet": None, "error": f"{type(exc).__name__}: {exc}"}


def summarize_reply(reply: dict[str, Any]) -> dict[str, Any]:
    if reply.get("packet") is None:
        return {"length": reply.get("length"), "error": reply.get("error")}
    parsed = dict(reply["parsed"])
    parsed.pop("handle", None)
    parsed["length"] = reply["length"]
    return parsed


class ChannelManager:
    """Open fresh isolated SFTP subsystem channels while respecting tight auth throttles."""

    def __init__(self, port: int, usernames: list[str], password: str, known_hosts: Path) -> None:
        self.port = port
        self.usernames = list(dict.fromkeys(usernames))
        self._user_idx = 0
        self.password = password
        self.known_hosts = known_hosts
        self._conn: asyncssh.SSHClientConnection | None = None

    async def _ensure_conn(self) -> asyncssh.SSHClientConnection:
        if self._conn is not None:
            is_closed = getattr(self._conn, "is_closed", None)
            if callable(is_closed) and not is_closed():
                return self._conn
            if is_closed is None:
                return self._conn
        last_exc: Exception | None = None
        for offset in range(len(self.usernames)):
            idx = (self._user_idx + offset) % len(self.usernames)
            uname = self.usernames[idx]
            try:
                self._conn = await asyncssh.connect(
                    "127.0.0.1",
                    port=self.port,
                    username=uname,
                    password=self.password,
                    known_hosts=str(self.known_hosts),
                    preferred_auth="password",
                    connect_timeout=5,
                )
                self._user_idx = idx
                return self._conn
            except asyncssh.PermissionDenied as exc:
                last_exc = exc
                continue
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("No usable usernames for ChannelManager")

    def rotate_user(self) -> None:
        self._user_idx = (self._user_idx + 1) % len(self.usernames)

    async def open_channel(self, *, send_init: bool = True) -> tuple[Any, Any, dict[str, Any] | None]:
        for attempt in range(len(self.usernames) + 1):
            conn = await self._ensure_conn()
            try:
                writer, reader, _ = await conn.open_session(subsystem="sftp", encoding=None)
                init_reply = None
                if send_init:
                    writer.write(packet(SSH_FXP_INIT, u32(3)))
                    await writer.drain()
                    init_reply = await recv_packet(reader, timeout=3.0)
                return writer, reader, init_reply
            except Exception:
                await self.close_conn()
                self.rotate_user()
                if attempt == len(self.usernames):
                    raise
        raise RuntimeError("unreachable")

    async def close_channel(self, writer: Any) -> None:
        try:
            writer.close()
        except Exception:
            pass

    async def close_conn(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
                await self._conn.wait_closed()
            except Exception:
                pass
            self._conn = None


async def open_raw_sftp(
    port: int,
    username: str,
    password: str,
    known_hosts: Path,
    *,
    send_init: bool = True,
) -> tuple[asyncssh.SSHClientConnection, Any, Any, dict[str, Any] | None]:
    conn = await asyncssh.connect(
        "127.0.0.1",
        port=port,
        username=username,
        password=password,
        known_hosts=str(known_hosts),
        preferred_auth="password",
        connect_timeout=5,
    )
    writer, reader, _ = await conn.open_session(subsystem="sftp", encoding=None)
    init_reply = None
    if send_init:
        writer.write(packet(SSH_FXP_INIT, u32(3)))
        await writer.drain()
        init_reply = await recv_packet(reader, timeout=3.0)
    return conn, writer, reader, init_reply


async def send_and_recv(
    writer: Any,
    reader: Any,
    raw_bytes: bytes,
    timeout: float = 2.0,
) -> dict[str, Any]:
    try:
        writer.write(raw_bytes)
        await writer.drain()
    except Exception as exc:
        return {"length": None, "packet": None, "error": f"write_failed:{type(exc).__name__}: {exc}"}
    return await recv_packet(reader, timeout=timeout)


async def seed_probe_file(
    port: int,
    username: str,
    password: str,
    known_hosts: Path,
    remote_path: str,
) -> None:
    async with asyncssh.connect(
        "127.0.0.1",
        port=port,
        username=username,
        password=password,
        known_hosts=str(known_hosts),
        preferred_auth="password",
        connect_timeout=5,
    ) as conn:
        async with conn.start_sftp_client() as sftp:
            async with sftp.open(remote_path, "wb") as f:
                await f.write(b"p4-adversarial-seed-bytes-0123456789\n")


async def check_server_alive(
    port: int,
    username: str,
    password: str,
    known_hosts: Path,
) -> bool:
    try:
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username=username,
            password=password,
            known_hosts=str(known_hosts),
            preferred_auth="password",
            connect_timeout=4,
        ) as conn:
            async with conn.start_sftp_client() as sftp:
                rp = await asyncio.wait_for(sftp.realpath("."), timeout=3.0)
                return rp == "/"
    except Exception:
        return False


async def run_isolated_wire_probe(
    mgr: ChannelManager,
    raw_bytes: bytes,
    *,
    send_init: bool = True,
    timeout: float = 2.0,
) -> dict[str, Any]:
    writer = None
    try:
        writer, reader, init_reply = await mgr.open_channel(send_init=send_init)
        if send_init and (init_reply is None or init_reply.get("packet") is None):
            return {"error": f"init_failed:{init_reply}"}
        reply = await send_and_recv(writer, reader, raw_bytes, timeout=timeout)
        return summarize_reply(reply)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        if writer is not None:
            await mgr.close_channel(writer)


async def probe_malformed_isolated(
    primary_mgr: ChannelManager,
    framing_mgr: ChannelManager,
    work_dir_path: str,
) -> dict[str, Any]:
    probe_file = f"{work_dir_path}/p4_adv_probe.txt"
    results: dict[str, Any] = {}

    # Phase A: valid-framing edge probes sharing a single healthy primary channel (reopen only on EOF)
    writer = None
    reader = None
    try:
        async def _ensure_primary_ch() -> tuple[Any, Any]:
            nonlocal writer, reader
            if writer is None or getattr(writer, "is_closing", lambda: False)():
                writer, reader, _ = await primary_mgr.open_channel(send_init=True)
            return writer, reader

        w, r = await _ensure_primary_ch()
        frag_pkt = packet(SSH_FXP_STAT, u32(308) + pstr(work_dir_path))
        w.write(frag_pkt[:2])
        await w.drain()
        await asyncio.sleep(0.02)
        w.write(frag_pkt[2:5])
        await w.drain()
        await asyncio.sleep(0.02)
        w.write(frag_pkt[5:])
        await w.drain()
        frag_r = await recv_packet(r, timeout=2.0)
        results["fragmented_valid_packet"] = summarize_reply(frag_r)
        if frag_r.get("error"):
            await primary_mgr.close_channel(w)
            writer = None

        w, r = await _ensure_primary_ch()
        r1 = await send_and_recv(w, r, packet(SSH_FXP_STAT, u32(305) + pstr(work_dir_path)))
        r2 = await send_and_recv(w, r, packet(SSH_FXP_STAT, u32(305) + pstr(work_dir_path)))
        results["duplicated_request_id"] = {"first": summarize_reply(r1), "second": summarize_reply(r2)}
        if r1.get("error") or r2.get("error"):
            await primary_mgr.close_channel(w)
            writer = None

        w, r = await _ensure_primary_ch()
        open_r = await send_and_recv(
            w, r, packet(SSH_FXP_OPEN, u32(306) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0))
        )
        handle = (open_r.get("parsed") or {}).get("handle")
        if handle:
            bad_read = await send_and_recv(
                w, r, packet(SSH_FXP_READ, u32(307) + pstr(handle) + u64(0xFFFFFFFFFFFFFFFF) + u32(0xFFFFFFFF))
            )
            results["extreme_read_offset_length"] = summarize_reply(bad_read)
        else:
            results["extreme_read_offset_length"] = {"error": f"open_failed:{summarize_reply(open_r)}"}
    finally:
        if writer is not None:
            await primary_mgr.close_channel(writer)

    # Phase B: potentially channel-closing & transport-closing probes using user-rotating manager
    parser_probes: list[tuple[str, bool, bytes]] = [
        ("wrong_string_length", True, packet(SSH_FXP_STAT, u32(300) + u32(0xFFFFFFFF) + b"short")),
        ("truncated_payload", True, packet(SSH_FXP_READDIR, u32(301))),
        ("invalid_utf8_path", True, packet(SSH_FXP_STAT, u32(302) + pstr(work_dir_path.encode() + b"/\xff\xfe\x80"))),
        ("unknown_packet_type", True, packet(99, u32(304) + pstr("/"))),
    ]
    for name, send_init, payload in parser_probes:
        results[name] = await run_isolated_wire_probe(framing_mgr, payload, send_init=send_init)

    conn_probes: list[tuple[str, bool, bytes]] = [
        ("pre_init_stat", False, packet(SSH_FXP_STAT, u32(10) + pstr("/"))),
        ("zero_length_frame", True, u32(0)),
        ("declared_extreme_length", True, u32(0xFFFFFFFF)),
        ("extreme_path_size", True, packet(SSH_FXP_STAT, u32(303) + pstr(b"/" + b"A" * 70_000))),
    ]
    for name, send_init, payload in conn_probes:
        results[name] = await run_isolated_wire_probe(framing_mgr, payload, send_init=send_init)
        await framing_mgr.close_conn()
        framing_mgr.rotate_user()

    # Duplicate SSH_FXP_INIT on a fresh connected initialized session
    writer = None
    try:
        writer, reader, _ = await framing_mgr.open_channel(send_init=True)
        dup_init = await send_and_recv(writer, reader, packet(SSH_FXP_INIT, u32(3)))
        results["duplicate_init"] = summarize_reply(dup_init)
    finally:
        if writer is not None:
            await framing_mgr.close_channel(writer)
        await framing_mgr.close_conn()

    return results


async def probe_handle_abuse_isolated(
    mgr: ChannelManager,
    work_dir_path: str,
    other_mgr: ChannelManager | None = None,
) -> dict[str, Any]:
    probe_file = f"{work_dir_path}/p4_adv_probe.txt"
    out: dict[str, Any] = {}

    # 1–4. Run sequential handle lifecycle, guessed/foreign, cross-type, and RO-write checks on a shared
    # healthy channel (reopening only if a server tears down the channel), conserving session quotas.
    writer = None
    reader = None

    async def _ensure_ch() -> tuple[Any, Any]:
        nonlocal writer, reader
        if writer is None or getattr(writer, "is_closing", lambda: False)():
            writer, reader, _ = await mgr.open_channel(send_init=True)
        return writer, reader

    async def _step(pkt: bytes) -> dict[str, Any]:
        nonlocal writer
        w, r = await _ensure_ch()
        rep = await send_and_recv(w, r, pkt)
        if rep.get("error"):
            await mgr.close_channel(w)
            writer = None
        return rep

    try:
        open_r = await _step(packet(SSH_FXP_OPEN, u32(400) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0)))
        handle = (open_r.get("parsed") or {}).get("handle")
        if handle:
            out["close"] = summarize_reply(await _step(packet(SSH_FXP_CLOSE, u32(401) + pstr(handle))))
            out["closed_handle_read"] = summarize_reply(
                await _step(packet(SSH_FXP_READ, u32(402) + pstr(handle) + u64(0) + u32(64)))
            )
            out["closed_handle_fstat"] = summarize_reply(
                await _step(packet(SSH_FXP_FSTAT, u32(403) + pstr(handle)))
            )
            out["double_close"] = summarize_reply(
                await _step(packet(SSH_FXP_CLOSE, u32(404) + pstr(handle)))
            )
        else:
            out["open_seed_error"] = summarize_reply(open_r)

        for label, guess in (
            ("foreign_handle_read", b"\xff\x00foreign"),
            ("guessed_handle_1_read", b"1"),
            ("guessed_handle_hex1_read", b"\x00\x00\x00\x01"),
        ):
            out[label] = summarize_reply(
                await _step(packet(SSH_FXP_READ, u32(410) + pstr(guess) + u64(0) + u32(64)))
            )

        odir_r = await _step(packet(SSH_FXP_OPENDIR, u32(420) + pstr(work_dir_path)))
        d_handle = (odir_r.get("parsed") or {}).get("handle")
        if d_handle:
            out["dir_handle_read"] = summarize_reply(
                await _step(packet(SSH_FXP_READ, u32(421) + pstr(d_handle) + u64(0) + u32(64)))
            )
            await _step(packet(SSH_FXP_CLOSE, u32(422) + pstr(d_handle)))
        else:
            out["dir_handle_read"] = {"error": f"opendir_failed:{summarize_reply(odir_r)}"}

        open_f = await _step(packet(SSH_FXP_OPEN, u32(430) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0)))
        f_handle = (open_f.get("parsed") or {}).get("handle")
        if f_handle:
            out["file_handle_readdir"] = summarize_reply(
                await _step(packet(SSH_FXP_READDIR, u32(431) + pstr(f_handle)))
            )
            await _step(packet(SSH_FXP_CLOSE, u32(432) + pstr(f_handle)))
        else:
            out["file_handle_readdir"] = {"error": f"open_failed:{summarize_reply(open_f)}"}

        open_ro = await _step(packet(SSH_FXP_OPEN, u32(434) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0)))
        ro_handle = (open_ro.get("parsed") or {}).get("handle")
        if ro_handle:
            write_r = await _step(
                packet(SSH_FXP_WRITE, u32(435) + pstr(ro_handle) + u64(0) + pstr(b"PWNED-WRITE"))
            )
            await _step(packet(SSH_FXP_CLOSE, u32(436) + pstr(ro_handle)))
            verify_open = await _step(packet(SSH_FXP_OPEN, u32(437) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0)))
            vh = (verify_open.get("parsed") or {}).get("handle")
            unchanged = False
            if vh:
                read_r = await _step(packet(SSH_FXP_READ, u32(438) + pstr(vh) + u64(0) + u32(64)))
                raw_pkt = read_r.get("packet") or b""
                unchanged = b"p4-adversarial-seed-bytes" in raw_pkt
                await _step(packet(SSH_FXP_CLOSE, u32(439) + pstr(vh)))
            ro_summary = summarize_reply(write_r)
            ro_summary["file_unchanged"] = unchanged
            out["write_on_readonly_handle"] = ro_summary
        else:
            out["write_on_readonly_handle"] = {"error": f"open_failed:{summarize_reply(open_ro)}"}
    finally:
        if writer is not None:
            await mgr.close_channel(writer)

    # 5. Live cross-session and cross-user foreign handle theft while owner's handle remains open
    owner_writer = None
    sibling_writer = None
    eve_writer = None
    try:
        owner_writer, owner_reader, _ = await mgr.open_channel(send_init=True)
        open_r = await send_and_recv(
            owner_writer,
            owner_reader,
            packet(SSH_FXP_OPEN, u32(440) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0)),
        )
        live_handle = (open_r.get("parsed") or {}).get("handle")
        if live_handle:
            sibling_writer, sibling_reader, _ = await mgr.open_channel(send_init=True)
            sibling_read = await send_and_recv(
                sibling_writer,
                sibling_reader,
                packet(SSH_FXP_READ, u32(441) + pstr(live_handle) + u64(0) + u32(64)),
            )
            out["same_user_other_channel_handle_read"] = summarize_reply(sibling_read)

            if other_mgr is not None:
                eve_writer, eve_reader, _ = await other_mgr.open_channel(send_init=True)
                eve_read = await send_and_recv(
                    eve_writer,
                    eve_reader,
                    packet(SSH_FXP_READ, u32(442) + pstr(live_handle) + u64(0) + u32(64)),
                )
                out["cross_session_foreign_handle_read"] = summarize_reply(eve_read)

            await send_and_recv(owner_writer, owner_reader, packet(SSH_FXP_CLOSE, u32(443) + pstr(live_handle)))
        else:
            out["same_user_other_channel_handle_read"] = {"error": f"open_failed:{summarize_reply(open_r)}"}
            if other_mgr is not None:
                out["cross_session_foreign_handle_read"] = {"error": f"open_failed:{summarize_reply(open_r)}"}
    finally:
        if eve_writer is not None and other_mgr is not None:
            await other_mgr.close_channel(eve_writer)
        if sibling_writer is not None:
            await mgr.close_channel(sibling_writer)
        if owner_writer is not None:
            await mgr.close_channel(owner_writer)

    # 6. Handle exhaustion / leak check (attempt 300 unclosed opens)
    writer = None
    opened_count = 0
    cap_status: dict[str, Any] | None = None
    try:
        writer, reader, _ = await mgr.open_channel(send_init=True)
        for idx in range(300):
            r = await send_and_recv(
                writer,
                reader,
                packet(SSH_FXP_OPEN, u32(1000 + idx) + pstr(probe_file) + u32(SSH_FXF_READ) + u32(0)),
                timeout=2.0,
            )
            parsed = r.get("parsed") or {}
            if parsed.get("packet_type") == SSH_FXP_HANDLE:
                opened_count += 1
            else:
                cap_status = summarize_reply(r)
                break
        out["handle_exhaustion"] = {
            "opened_before_cap": opened_count,
            "capped": opened_count < 300,
            "stop_reply": cap_status,
        }
    finally:
        if writer is not None:
            await mgr.close_channel(writer)

    return out


async def probe_metadata_exposure(
    port: int,
    kh: Path,
    group: int,
    primary_mgr: ChannelManager,
    eve_mgr: ChannelManager | None = None,
) -> dict[str, Any]:
    """Check whether unprivileged directory listings expose restricted path names."""
    profile = sup.PROFILES[group]
    work_dir = profile["work"]
    password = sup.DEFAULT_PASSWORD

    out: dict[str, Any] = {}
    # 1. Check eve's visibility on "/" and work_dir via SFTP high-level listdir (reuse eve_mgr conn if available)
    try:
        if eve_mgr is not None:
            conn = await eve_mgr._ensure_conn()
            async with conn.start_sftp_client() as sftp:
                for label, path in (("eve_list_root", "/"), ("eve_list_work", work_dir)):
                    try:
                        entries = sorted(e for e in await sftp.listdir(path) if e not in (".", ".."))
                        out[label] = {"allowed": True, "entries": entries}
                    except Exception as exc:
                        out[label] = {"allowed": False, "error": f"{type(exc).__name__}: {exc}"}
        else:
            async with asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="eve",
                password=password,
                known_hosts=str(kh),
                preferred_auth="password",
                connect_timeout=5,
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    for label, path in (("eve_list_root", "/"), ("eve_list_work", work_dir)):
                        try:
                            entries = sorted(e for e in await sftp.listdir(path) if e not in (".", ".."))
                            out[label] = {"allowed": True, "entries": entries}
                        except Exception as exc:
                            out[label] = {"allowed": False, "error": f"{type(exc).__name__}: {exc}"}
    except Exception as exc:
        out["eve_connect_error"] = f"{type(exc).__name__}: {exc}"

    # 2. Check primary non-confidential user visibility on /projects (does confidential/ appear?)
    if group != 5:  # Group 5 has no /projects/confidential dir in standard baseline
        writer = None
        try:
            conn = await primary_mgr._ensure_conn()
            async with conn.start_sftp_client() as sftp:
                try:
                    entries = sorted(e for e in await sftp.listdir("/projects") if e not in (".", ".."))
                    out["primary_list_projects"] = {"allowed": True, "entries": entries}
                except Exception as exc:
                    out["primary_list_projects"] = {"allowed": False, "error": f"{type(exc).__name__}: {exc}"}
        except Exception as exc:
            out["primary_list_projects"] = {"allowed": False, "error": f"{type(exc).__name__}: {exc}"}

    return out


async def probe_dos_and_info_leaks(
    port: int,
    username: str,
    password: str,
    known_hosts: Path,
    check_user: str,
    malformed_results: dict[str, Any],
    handle_results: dict[str, Any],
    server_log_path: Path,
    work_root: Path | None = None,
) -> dict[str, Any]:
    # 1. Partial-frame slowloris check: 3 concurrent channels holding partial 240KB packet headers open
    slow_mgr = ChannelManager(port, ["alice", "eve", check_user, username], password, known_hosts)
    stalled: list[tuple[Any, Any]] = []
    partial_rejected = 0
    concurrent_client_ok = False
    try:
        for _ in range(3):
            writer, reader, init_r = await slow_mgr.open_channel(send_init=True)
            if init_r and init_r.get("packet"):
                writer.write(u32(240_000) + bytes([SSH_FXP_STAT]) + u32(999) + pstr(b"A" * 24))
                await writer.drain()
            stalled.append((writer, reader))

        await asyncio.sleep(0.5)
        for _, reader in stalled:
            try:
                peek = await asyncio.wait_for(reader.read(64), timeout=0.15)
                if peek == b"":
                    partial_rejected += 1
            except asyncio.TimeoutError:
                pass
            except Exception:
                partial_rejected += 1

        # Use secondary valid user for concurrent health check to avoid username throttle interference
        concurrent_client_ok = await check_server_alive(port, check_user, password, known_hosts)
    finally:
        for writer, _ in stalled:
            await slow_mgr.close_channel(writer)
        await slow_mgr.close_conn()

    # 2. Wire error message leakage scan
    leak_tokens = ("traceback", "users\\", "appdata", "\\dreamteam", "/dreamteam", password.lower())
    wire_leaks: list[dict[str, Any]] = []
    for section in (malformed_results, handle_results):
        for name, entry in section.items():
            text = json.dumps(entry, default=str).lower()
            hits = [tok for tok in leak_tokens if tok in text]
            if hits:
                wire_leaks.append({"probe": name, "matched_tokens": hits})

    log_text = server_log_path.read_text(encoding="utf-8", errors="replace") if server_log_path.is_file() else ""
    password_in_log = password in log_text
    traceback_in_log = "Traceback (most recent call last):" in log_text

    jsonl_files = sorted(work_root.rglob("*.jsonl")) if work_root is not None else []
    password_in_audit_jsonl = any(
        password in jf.read_text(encoding="utf-8", errors="replace") for jf in jsonl_files
    )

    return {
        "slowloris_partial_frame": {
            "concurrent_client_ok": concurrent_client_ok,
            "stalled_sessions_opened": len(stalled),
            "immediate_rejections": partial_rejected,
        },
        "wire_error_leaks": wire_leaks,
        "password_in_server_log": password_in_log,
        "password_in_audit_jsonl": password_in_audit_jsonl,
        "audit_jsonl_files_scanned": len(jsonl_files),
        "server_traceback_logged": traceback_in_log,
    }


async def run_probes_for_server(
    group: int,
    port: int,
    kh: Path,
    log_path: Path,
    work_root: Path | None = None,
) -> dict[str, Any]:
    profile = sup.PROFILES[group]
    user = profile["primary"]
    second_user = profile["second"]
    password = sup.DEFAULT_PASSWORD

    await seed_probe_file(port, user, password, kh, f"{profile['work']}/p4_adv_probe.txt")
    primary_mgr = ChannelManager(port, [user], password, kh)
    eve_mgr = ChannelManager(port, ["eve"], password, kh)
    framing_mgr = ChannelManager(port, ["alice", second_user, "eve"], password, kh)
    try:
        # Run handle abuse (incl. live cross-session foreign handle theft), parser probes,
        # and metadata visibility reusing primary_mgr / eve_mgr to stay under tight login limits.
        handle_abuse = await probe_handle_abuse_isolated(primary_mgr, profile["work"], other_mgr=eve_mgr)
        malformed = await probe_malformed_isolated(primary_mgr, framing_mgr, profile["work"])
        metadata_exposure = await probe_metadata_exposure(port, kh, group, primary_mgr, eve_mgr=eve_mgr)
    finally:
        await primary_mgr.close_conn()
        await eve_mgr.close_conn()
        await framing_mgr.close_conn()

    dos_info = await probe_dos_and_info_leaks(
        port, user, password, kh, second_user, malformed, handle_abuse, log_path, work_root=work_root
    )
    dos_info["metadata_exposure"] = metadata_exposure
    post_health = await check_server_alive(port, second_user, password, kh)
    return {
        "group": f"g{group}",
        "mode": "isolated_disposable_self_hosted",
        "malformed_inputs": malformed,
        "handle_abuse": handle_abuse,
        "dos_and_info_leaks": dos_info,
        "post_attack_health_ok": post_health,
    }


async def run_group_adversarial(group_key: str) -> dict[str, Any]:
    group = int(group_key[1:])
    with tempfile.TemporaryDirectory(prefix=f"p4_adv_{group_key}_") as tmp_str:
        tmp = Path(tmp_str)
        sub_root = sup.copy_submission(group, tmp / f"DreamTeam{group}", keep_host_keys=False)
        with sup.run_peer_api_server(group, sub_root) as srv:
            return await run_probes_for_server(
                group, srv["port"], srv["known_hosts"], srv["log_path"], work_root=sub_root
            )


async def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: python tests/p4/p4_adversarial.py <g2|g5|g7|g10|g11|all>")
    arg = sys.argv[1]
    targets = list(CONFIG.keys()) if arg == "all" else [arg]
    for group in targets:
        if group not in CONFIG:
            raise SystemExit(f"unknown group {group}")

    for group in targets:
        report = await run_group_adversarial(group)
        evidence = ROOT / "results" / f"group_{group[1:]}" / "evidence"
        evidence.mkdir(parents=True, exist_ok=True)
        out = evidence / "p4_adversarial.json"
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        print(f"Evidence: {out}")


if __name__ == "__main__":
    asyncio.run(main())
