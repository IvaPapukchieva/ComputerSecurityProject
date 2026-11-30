"""Peer integration fixtures. All mutations stay in pytest temporary copies."""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

import asyncssh
import pytest

from peer_client import ProvidedClient


ROOT = Path(__file__).resolve().parents[2]
PROFILES = {
    2: dict(user="bob", work="/projects", second="alice", second_dir="/projects/confidential",
            attacker="bob", attack_dir="/projects", protected="/projects/confidential/p2-secret.txt"),
    5: dict(user="bob", work="/projects", second="alice", second_dir="/admin",
            attacker="bob", attack_dir="/projects", protected="/admin/p2-secret.txt"),
    7: dict(user="alice", work="/projects", second="bob", second_dir="/admin",
            attacker="alice", attack_dir="/projects", protected="/projects/confidential/p2-secret.txt",
            protected_write="/admin/p2-secret.txt"),
    10: dict(user="bob", work="/projects", second="carol", second_dir="/admin",
             attacker="bob", attack_dir="/projects", protected="/projects/confidential/p2-secret.txt"),
    11: dict(user="alice", work="/admin", second="bob", second_dir="/projects",
             attacker="bob", attack_dir="/projects", protected="/projects/confidential/p2-secret.txt"),
}
PASSWORD = "p2-disposable-test-password"
BASELINE = b"P2 expected baseline\x00\xff\r\n"
SECRET = b"P2 PROTECTED SENTINEL (not a captured submission flag)\n"
OUTSIDE = b"P2 OUTSIDE SENTINEL\x00\xff\n"


def pytest_addoption(parser):
    parser.addoption("--p2-group", default="all", choices=["all", "2", "5", "7", "10", "11"],
                     help="Peer group(s) to evaluate from targets/DreamTeamN")


def pytest_generate_tests(metafunc):
    if "peer" in metafunc.fixturenames:
        selected = metafunc.config.getoption("--p2-group")
        groups = list(PROFILES) if selected == "all" else [int(selected)]
        metafunc.parametrize("peer", groups, indirect=True, ids=[f"group-{g}" for g in groups])


class Peer:
    def __init__(self, group, root):
        self.group, self.root = group, root
        self.profile = PROFILES[group]
        self.jail = root / "server/sftp_root"
        self.outside = root / "outside"
        self.work = self.profile["work"]
        self.port = None
        self.known_hosts = root / "known_hosts"

    def local(self, remote):
        return self.jail / remote.lstrip("/")

    @asynccontextmanager
    async def session(self, user=None, standard=False, port=None, known_hosts=None):
        user = user or self.profile["user"]
        async with asyncssh.connect(
            "127.0.0.1", port=port or self.port, username=user, password=PASSWORD,
            known_hosts=str(known_hosts or self.known_hosts), client_keys=[], agent_path=None,
            preferred_auth="password", connect_timeout=5,
        ) as conn:
            if standard:
                async with conn.start_sftp_client(sftp_version=3) as client:
                    yield client
            else:
                client = await ProvidedClient.create(self.group, self.root, conn)
                yield client

    def run(self, scenario, user=None, standard=False):
        async def run():
            async with self.session(user, standard) as client:
                await scenario(client)
        return asyncio.run(asyncio.wait_for(run(), timeout=20))


@pytest.fixture
def peer(request, tmp_path):
    group = request.param
    source = ROOT / "targets" / f"DreamTeam{group}"
    if not (source / "server/server.py").is_file():
        pytest.skip(f"Unpack assigned Group {group} into {source}")
    root = tmp_path / f"DreamTeam{group}"
    for name in ("server", "client", "data"):
        if (source / name).is_dir():
            shutil.copytree(source / name, root / name, ignore=shutil.ignore_patterns(
                "sftp_root", "__pycache__", "*.jsonl", "ssh_host*", "known_hosts", "*.log",
            ))
    if (source / "protocol.py").exists():
        shutil.copy2(source / "protocol.py", root / "protocol.py")
    box = Peer(group, root)
    box.outside.mkdir()
    (box.outside / "secret.txt").write_bytes(OUTSIDE)
    for directory in ("/", "/public", "/projects", "/projects/confidential", "/admin"):
        box.local(directory).mkdir(parents=True, exist_ok=True)
        box.local(directory + "/p2-baseline.txt").write_bytes(BASELINE)
    box.local(box.profile["protected"]).write_bytes(SECRET)
    if "protected_write" in box.profile:
        box.local(box.profile["protected_write"]).write_bytes(SECRET)
    # No policy grants are changed. Only passwords in the copied dataset are
    # provisioned, since several submissions do not document demo credentials.
    users_path = root / ("server/data/users.json" if group == 7 else "data/users.json")
    users = json.loads(users_path.read_text(encoding="utf-8-sig"))
    for user in users:
        salt = secrets.token_bytes(16)
        digest = hashlib.scrypt(PASSWORD.encode(), salt=salt, n=user["n"], r=user["r"],
                                p=user["p"], dklen=user["dklen"])
        user.update(salt=base64.b64encode(salt).decode(), password_hash=base64.b64encode(digest).decode())
    users_path.write_text(json.dumps(users))
    race = request.node.get_closest_marker("p2_race")
    box.race = race.args[0] if race else "none"
    profile = dict(box.profile, race=box.race)
    (root / "p2-profile.json").write_text(json.dumps(profile))
    log = root / "p2-server.log"
    ready = root / "ready.json"
    with log.open("w") as output:
        proc = subprocess.Popen(
            [sys.executable, "-u", str(Path(__file__).with_name("server_runner.py")), str(root), str(group)],
            cwd=root, stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    pytest.fail(f"Group {group} setup failed:\n{log.read_text()}")
                time.sleep(0.03)
            info = json.loads(ready.read_text())
            box.port = info["port"]
            box.known_hosts.write_text(f"[127.0.0.1]:{box.port} {info['host_key']}\n")
            yield box
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            print(f"\nGroup {group} server log ({log}):\n{log.read_text()}")
            audit = root / "server/audit.jsonl"
            if audit.exists():
                print(f"\nGroup {group} audit log:\n{audit.read_text()}")


def pytest_configure(config):
    config.addinivalue_line("markers", "p2_race(mode): instrument a local filesystem race in the copied server")
