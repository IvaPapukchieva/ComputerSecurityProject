"""Shared disposable harness helpers for Phase 2 Part A functional and Part B security testing.

Never modifies target source files under targets/. Every test runs against a
fresh copy in pytest tmp_path with isolated credentials, host keys, and jails.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import time

import asyncssh


ROOT = Path(__file__).resolve().parent.parent
GROUPS = (2, 5, 7, 10, 11)
DEFAULT_PASSWORD = "p2-disposable-test-password"

PROFILES = {
    2: {
        "work": "/projects",
        "primary": "bob",
        "second": "alice",
        "attacker": "bob",
        "denied_dir": "/admin",
        "denied_file": "/projects/confidential/p2-secret.txt",
    },
    5: {
        "work": "/projects",
        "primary": "bob",
        "second": "alice",
        "attacker": "bob",
        "denied_dir": "/admin",
        "denied_file": "/admin/p2-secret.txt",
    },
    7: {
        "work": "/projects",
        "primary": "alice",
        "second": "bob",
        "attacker": "alice",
        "denied_dir": "/admin",
        "denied_file": "/admin/p2-secret.txt",
    },
    10: {
        "work": "/projects",
        "primary": "bob",
        "second": "carol",
        "attacker": "bob",
        "denied_dir": "/admin",
        "denied_file": "/projects/confidential/p2-secret.txt",
    },
    11: {
        "work": "/admin",
        "primary": "alice",
        "second": "bob",
        "attacker": "bob",
        "denied_dir": "/admin",
        "denied_file": "/projects/confidential/p2-secret.txt",
    },
}


def target_source(group: int) -> Path:
    return ROOT / "targets" / f"DreamTeam{group}"


def find_openssh_sftp() -> str | None:
    """Locate OpenSSH sftp binary, preferring Windows built-in OpenSSH."""
    if os.name == "nt":
        win_sftp = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "sftp.exe"
        if win_sftp.is_file():
            return str(win_sftp)
    return shutil.which("sftp")


def find_ssh_keygen() -> str | None:
    if os.name == "nt":
        win_kg = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh-keygen.exe"
        if win_kg.is_file():
            return str(win_kg)
    return shutil.which("ssh-keygen")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(host: str, port: int, proc: subprocess.Popen | None = None, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def users_json_path(root: Path, group: int) -> Path:
    return root / ("server/data/users.json" if group == 7 else "data/users.json")


def scrypt_record(username: str, password: str, n: int = 16384, r: int = 8, p: int = 1, dklen: int = 32) -> dict:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen)
    return {
        "username": username,
        "salt": base64.b64encode(salt).decode("ascii"),
        "password_hash": base64.b64encode(digest).decode("ascii"),
        "n": n,
        "r": r,
        "p": p,
        "dklen": dklen,
    }


def provision_passwords(root: Path, group: int, password: str = DEFAULT_PASSWORD, extra_users: dict[str, str] | None = None) -> None:
    path = users_json_path(root, group)
    users = json.loads(path.read_text(encoding="utf-8-sig"))
    for row in users:
        pw = (extra_users or {}).get(row["username"], password)
        updated = scrypt_record(row["username"], pw, n=row["n"], r=row["r"], p=row["p"], dklen=row["dklen"])
        row.update(updated)
    path.write_text(json.dumps(users, indent=2) + "\n", encoding="utf-8")


def copy_submission(
    group: int,
    dest: Path,
    provision_pw: str | None = DEFAULT_PASSWORD,
    keep_host_keys: bool = True,
    preserve_sftp_root: bool = False,
) -> Path:
    """Copy a peer submission cleanly into dest without runtime state or caches."""
    src = target_source(group)
    ignored = [".git", ".venv", "__pycache__", ".pytest_cache", "*.jsonl", "known_hosts", "*.log", "dac_state.json"]
    if not preserve_sftp_root:
        ignored.append("sftp_root")
    if not keep_host_keys:
        ignored.append("ssh_host*")
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns(*ignored))
    jail = dest / "server/sftp_root"
    if not preserve_sftp_root:
        for folder in ("", "public", "projects", "projects/confidential", "admin"):
            (jail / folder).mkdir(parents=True, exist_ok=True)
    else:
        jail.mkdir(parents=True, exist_ok=True)
    if provision_pw is not None:
        provision_passwords(dest, group, provision_pw)
    return dest


def seed_standard_jail(root: Path) -> None:
    """Seed baseline readable/protected files inside a disposable jail."""
    jail = root / "server/sftp_root"
    for folder in ("public", "projects", "projects/confidential", "admin"):
        (jail / folder).mkdir(parents=True, exist_ok=True)
    (jail / "public/welcome.txt").write_bytes(b"public welcome baseline\n")
    (jail / "projects/plan.txt").write_bytes(b"internal project plan\n")
    (jail / "projects/confidential/p2-secret.txt").write_bytes(b"confidential secret sentinel\n")
    (jail / "admin/p2-secret.txt").write_bytes(b"admin secret sentinel\n")


@contextmanager
def run_peer_api_server(group: int, root: Path, *, seed_jail: bool = True):
    """Start peer server on an ephemeral port using tests/p2/server_runner.py."""
    if seed_jail:
        seed_standard_jail(root)
    profile = {
        "work": PROFILES[group]["work"],
        "attack_dir": PROFILES[group]["work"],
        "race": "none",
    }
    (root / "p2-profile.json").write_text(json.dumps(profile), encoding="utf-8")
    runner = ROOT / "tests/p2/server_runner.py"
    log_path = root / "part_a_server.log"
    ready_path = root / "ready.json"
    with log_path.open("w", encoding="utf-8") as log_file:
        proc = subprocess.Popen(
            [sys.executable, "-u", str(runner), str(root), str(group)],
            cwd=root,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 12.0
            while not ready_path.exists():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"Group {group} server_runner failed:\n{log_path.read_text(encoding='utf-8', errors='replace')}")
                time.sleep(0.03)
            info = json.loads(ready_path.read_text(encoding="utf-8"))
            kh_path = root / "part_a_known_hosts"
            kh_path.write_text(f"[127.0.0.1]:{info['port']} {info['host_key']}\n", encoding="utf-8")
            yield {
                "port": info["port"],
                "host_key": info["host_key"],
                "known_hosts": kh_path,
                "log_path": log_path,
                "proc": proc,
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def make_known_hosts_from_private_key(priv_key_path: Path, host: str, port: int, out_path: Path) -> Path:
    key = asyncssh.read_private_key(str(priv_key_path))
    pub = key.export_public_key("openssh").decode("ascii").strip()
    label = host if port == 22 else f"[{host}]:{port}"
    out_path.write_text(f"{label} {pub}\n", encoding="utf-8")
    return out_path


def run_peer_cli(
    group: int,
    root: Path,
    port: int,
    username: str,
    password: str,
    commands: list[str],
    known_hosts: Path | None,
    work_dir: Path,
    extra_args: list[str] | None = None,
    pre_stdin: list[str] | None = None,
    timeout: float = 25.0,
) -> subprocess.CompletedProcess[str]:
    """Run a peer's real client/client.py CLI script as an isolated subprocess.

    Patches getpass.getpass in the child process only so Windows console-based
    msvcrt.getwch() does not block when stdin is piped, without modifying any
    peer source file.
    """
    client_script = root / "client/client.py"
    argv = [
        str(client_script),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--username", username,
    ]
    if known_hosts is not None:
        argv += ["--known-hosts", str(known_hosts)]
    if extra_args:
        argv += extra_args

    home_dir = work_dir / f"fake_home_{group}_{secrets.token_hex(4)}"
    home_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["P2_CLI_PASSWORD"] = password
    env["PYTHONIOENCODING"] = "utf-8"

    bootstrap = textwrap.dedent("""
        import getpass, os, runpy, sys
        script = sys.argv[1]
        sys.argv = sys.argv[1:]
        def _test_getpass(prompt='Password: ', stream=None):
            sys.stderr.write(prompt)
            sys.stderr.flush()
            return os.environ['P2_CLI_PASSWORD']
        getpass.getpass = _test_getpass
        runpy.run_path(script, run_name='__main__')
    """).strip()

    stdin_lines = list(pre_stdin or []) + list(commands)
    stdin_text = "\n".join(stdin_lines) + "\n"

    return subprocess.run(
        [sys.executable, "-c", bootstrap, *argv],
        input=stdin_text,
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _win_job_assign(pid: int):
    """Attach a Windows process to a kill-on-close Job Object so child trees die cleanly."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None

    class _BASIC(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO(ctypes.Structure):
        _fields_ = [("ReadOperationCount", ctypes.c_uint64), ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64), ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64), ("OtherTransferCount", ctypes.c_uint64)]

    class _EXT(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BASIC),
            ("IoInfo", _IO),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    info = _EXT()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
    proc_h = k32.OpenProcess(0x1F0FFF, False, pid)  # PROCESS_ALL_ACCESS
    if proc_h:
        k32.AssignProcessToJobObject(job, proc_h)
        k32.CloseHandle(proc_h)
    return job


def _win_job_close(job) -> None:
    if job and os.name == "nt":
        import ctypes
        ctypes.WinDLL("kernel32").CloseHandle(job)


def run_openssh_sftp(
    port: int,
    username: str,
    password: str,
    commands: list[str],
    workdir: Path,
    known_hosts: Path | None = None,
    strict_check: str = "accept-new",
    timeout: float = 12.0,
) -> dict:
    """Execute standard OpenSSH sftp via SSH_ASKPASS without leaking child ssh processes."""
    sftp_bin = find_openssh_sftp()
    if sftp_bin is None:
        raise RuntimeError("OpenSSH sftp binary not found")
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    pw_file = workdir / f"askpass_{secrets.token_hex(4)}.txt"
    pw_file.write_text(password, encoding="utf-8")
    if os.name == "nt":
        askpass = workdir / f"askpass_{secrets.token_hex(4)}.cmd"
        askpass.write_text(f'@echo off\r\ntype "{pw_file}"\r\n', encoding="utf-8")
    else:
        askpass = workdir / f"askpass_{secrets.token_hex(4)}.sh"
        askpass.write_text(f'#!/bin/sh\ncat "{pw_file}"\n', encoding="utf-8")
        askpass.chmod(0o700)

    kh_path = known_hosts or (workdir / "openssh_known_hosts")
    out_path = workdir / f"openssh_out_{secrets.token_hex(4)}.log"
    env = dict(
        os.environ,
        SSH_ASKPASS=str(askpass),
        SSH_ASKPASS_REQUIRE="force",
        DISPLAY="none:0",
    )
    cmd = [
        sftp_bin,
        "-P", str(port),
        "-o", f"StrictHostKeyChecking={strict_check}",
        "-o", f"UserKnownHostsFile={kh_path}",
        "-o", "PreferredAuthentications=password",
        "-o", "PubkeyAuthentication=no",
        "-o", "NumberOfPasswordPrompts=1",
        f"{username}@127.0.0.1",
    ]
    job = None
    timed_out = False
    returncode = None
    with out_path.open("w", encoding="utf-8") as log_f:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=workdir,
            env=env,
        )
        job = _win_job_assign(proc.pid)
        try:
            proc.communicate(input="\n".join(commands) + "\n", timeout=timeout)
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        finally:
            _win_job_close(job)
    return {
        "returncode": returncode,
        "timed_out": timed_out,
        "output": out_path.read_text(encoding="utf-8", errors="replace"),
    }


@contextmanager
def run_standard_sftp_server(root: Path, username: str, password: str):
    """Run a standard asyncssh.SFTPServer chroot listener in a subprocess."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    ready_file = root.parent / f"std_ready_{secrets.token_hex(4)}.json"
    key_file = root.parent / f"std_key_{secrets.token_hex(4)}"
    kh_file = root.parent / f"std_known_hosts_{secrets.token_hex(4)}"

    server_code = textwrap.dedent("""
        import asyncio, json, sys
        from pathlib import Path
        import asyncssh

        root_dir, username, password, ready_path, key_path = sys.argv[1:6]

        class StdAuthServer(asyncssh.SSHServer):
            def begin_auth(self, user):
                return True
            def password_auth_supported(self):
                return True
            def validate_password(self, user, pw):
                return user == username and pw == password

        async def main():
            key = asyncssh.generate_private_key('ssh-ed25519')
            key.write_private_key(key_path)
            listener = await asyncssh.listen(
                '127.0.0.1', 0,
                server_factory=StdAuthServer,
                server_host_keys=[key],
                sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=root_dir),
            )
            pub = key.export_public_key('openssh').decode('ascii').strip()
            Path(ready_path).write_text(json.dumps({'port': listener.get_port(), 'pub': pub}), encoding='utf-8')
            await listener.wait_closed()

        asyncio.run(main())
    """).strip()

    proc = subprocess.Popen(
        [sys.executable, "-c", server_code, str(root), username, password, str(ready_file), str(key_file)],
        cwd=root.parent,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        deadline = time.monotonic() + 10.0
        while not ready_file.exists():
            if proc.poll() is not None or time.monotonic() >= deadline:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"Standard SFTP server failed to start:\n{out}")
            time.sleep(0.03)
        info = json.loads(ready_file.read_text(encoding="utf-8"))
        kh_file.write_text(f"[127.0.0.1]:{info['port']} {info['pub']}\n", encoding="utf-8")
        yield {"port": info["port"], "pub": info["pub"], "known_hosts": kh_file}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
