"""Start each peer's real server with its real policy and copied credentials."""

import asyncio
import importlib
import json
import logging
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import asyncssh


def install_race(root, profile):
    """Swap a parent at the final open, preserving dir_fd capability checks.

    Models an attacker with local rename/symlink access, not a remote-only user.
    Descriptor-anchored implementations still open the original directory.
    """
    parent = root / "server/sftp_root" / profile["attack_dir"].lstrip("/") / "race"
    backup = parent.with_name("race-saved")
    outside = root / "outside"
    original_open = os.open
    triggered = False

    def racing_open(path, flags, *args, **kwargs):
        nonlocal triggered
        name = os.fsdecode(path)
        leaf = name == "secret.txt" and "dir_fd" in kwargs
        full = name == str(parent / "secret.txt")
        if triggered or not (leaf or full) or flags & getattr(os, "O_DIRECTORY", 0):
            return original_open(path, flags, *args, **kwargs)
        triggered = True
        parent.rename(backup)
        parent.symlink_to(outside, target_is_directory=True)
        try:
            return original_open(path, flags, *args, **kwargs)
        finally:
            if profile["race"] == "read-restore":
                parent.unlink()
                backup.rename(parent)
            (root / "race-triggered").write_text(profile["race"])

    # Do not accidentally force Group 2 off its secure dir_fd branch.
    if original_open in os.supports_dir_fd:
        os.supports_dir_fd.add(racing_open)
    os.open = racing_open


async def main():
    root, group = Path(sys.argv[1]), int(sys.argv[2])
    sys.path.insert(0, str(root))
    if group != 10:
        sys.path.insert(0, str(root / "server"))
    server = importlib.import_module("server.server" if group == 10 else "server")
    profile = json.loads((root / "p2-profile.json").read_text())
    if profile["race"] != "none":
        install_race(root, profile)
    jail = root / "server/sftp_root"
    key = asyncssh.generate_private_key("ssh-ed25519")
    key_path = root / "server/p2-host-key"
    key.write_private_key(key_path)
    if group == 2:
        authenticator = server.Authenticator(users_path=server.USERS_PATH)
        factory = lambda: server.Server(authenticator)
    elif group == 5:
        users = server.load_users()
        policy = server.load_policy(str(jail), users)
        limiter, lock = server.LoginLimiter(), asyncio.Lock()
        factory = lambda: server.Server(users, limiter, lock, policy)
    elif group == 11:
        users = server.load_users(root / "data/users.json")
        server.initialize_policy(jail, data_dir=root / "data", audit_path=root / "server/audit.jsonl")
        limiter = server.LoginRateLimiter()
        factory = lambda: server.Server(users, jail, limiter)
    if group in {2, 5, 11}:
        listener = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[key], server_factory=factory,
                                         encoding=None if group == 11 else "utf-8")
    elif group == 7:
        listener = await server.start_server(server.loader.load_data(), "127.0.0.1", 0,
                                             host_key=key_path, jail_dir=jail)
    else:
        listener = await server.start_listener(SimpleNamespace(
            host="127.0.0.1", port=0, root=jail, data=root / "data",
            audit=root / "server/audit.jsonl", key=key_path,
        ))
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    ready = {"port": listener.get_port(), "host_key": key.export_public_key().decode().strip()}
    (root / "ready.tmp").write_text(json.dumps(ready))
    (root / "ready.tmp").rename(root / "ready.json")
    await listener.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
