#!/usr/bin/env python3
"""Compile the standalone Phase 2 evaluation report and export PDF.

Produces:
- results/Phase2_Report_Group06.md
- results/Phase2_Report_Group06.pdf (via local Chromium/Edge headless printing)
"""

from __future__ import annotations

import html
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
OUT_MD = ROOT / "Phase2_Report_Group06.md"
OUT_PDF = ROOT / "Phase2_Report_Group06.pdf"

CHROME_CANDIDATES = (
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
)


def _finding(
    num: str,
    title: str,
    severity: str,
    affected: str,
    category: str,
    desc: str,
    steps: list[str],
    exploitability: str,
    impact: str,
    evidence: str,
    fix: str,
) -> str:
    numbered_steps = "\n".join(f"  {i}. {step}" for i, step in enumerate(steps, 1))
    indented_ev = "\n".join(f"  {line}" if line else "" for line in evidence.strip("\n").splitlines())
    return (
        f"#### {num}. {title} [{severity}]\n\n"
        f"- **(1) Affected submission(s):** {affected}\n"
        f"- **(2) Vulnerability description:** *Category: {category}.* {desc}\n"
        f"- **(3) Reproduction steps:**\n{numbered_steps}\n"
        f"- **(4) Exploitability:** {exploitability}\n"
        f"- **(5) Impact / implications:** {impact}\n"
        f"- **(6) Evidence:**\n{indented_ev}\n"
        f"- **(7) Suggested fix (brief):** {fix}\n"
    )


def _func_table(rows: list[tuple[str, str, str, str]]) -> str:
    header = "| ID | Check | Result | Observed Behavior & Notes |\n|---|---|---|---|"
    body = [f"| {tid} | {desc} | {res} | {note} |" for tid, desc, res, note in rows]
    return "\n".join([header, *body])


def build_group_2() -> str:
    ftable = _func_table([
        ("F-A1.1", "Server startup & SSH-2.0 banner", "**PASS**", "Starts on hardcoded `127.0.0.1:2222`; returns valid SSH-2.0 banner."),
        ("F-A1.2", "Malformed `users.json` startup fail", "**FAIL**", "Prints policy load lines with empty stderr and exits `0` instead of failing."),
        ("F-A1.3", "Missing `users.json` startup fail", "**FAIL**", "Prints policy load lines with empty stderr and exits `0`."),
        ("F-A1.4", "Client CLI pinned `--known-hosts`", "**PASS**", "Logs in as `bob`, runs `pwd` (`/`), exits `0` (requires `--known-hosts`; no TOFU)."),
        ("F-A1.5", "Wrong host key refusal", "**PASS**", "Refuses untrusted host key with clear error and exit code `1`."),
        ("F-A1.6", "Wrong password refusal", "**PASS**", "Refuses bad password with clear error, no traceback, and exit code `1`."),
        ("F-A1.7", "Client error UX & recovery", "**PASS**", "Readable errors on missing file/parent/unknown command; `pwd` works afterward."),
        ("F-A1.8", "Malformed SSH banners (3 probes)", "**PASS**", "Closes all 3 invalid banners cleanly; server stays reachable."),
        ("F-A2.1", "Exact-byte put/get (9 sizes)", "**PASS**", "As `bob`: 0 B to 262,145 B roundtrips match byte-for-byte; `pwd` and `stat` ok."),
        ("F-A2.2", "Spaces, Unicode, 255 B names", "**PASS**", "Spaces, `café-文件.txt`, and 255-byte filenames transfer cleanly."),
        ("F-A2.3", "16-level dirs & 135-entry ls", "**PASS**", "16-level nested folders and 135-entry `ls` complete without duplicates."),
        ("F-A2.4", "Overwrite truncate & recovery", "**PASS**", "Shorter overwrite truncates old tail bytes; session recovers after denials."),
        ("F-A3.1", "Multi-user access matrix", "**FAIL**", "After `bob` reads any file in `/projects`, later reads in `/projects/confidential` succeed (Finding 2.1)."),
        ("F-A3.2", "2 new test users (`test_analyst`, `test_guest`)", "**PASS**", "`test_analyst` (`TA`) denied `/projects/confidential` (before `/projects` read) & `/public` write, allowed `/projects`; `test_guest` (`student`) reads `/public`, denied `/projects`."),
        ("F-A4.1", "AsyncSSH client → peer server", "**PASS**", "`realpath('/')`, `listdir('/')`, and `stat('/')` succeed."),
        ("F-A4.2", "OpenSSH `sftp` → peer server", "**FAIL**", "65,536 B `put`/`get` match byte-for-byte, then `sftp` hangs on `quit`."),
        ("F-A4.3", "Peer client → standard SFTP", "**PASS**", "70,000 B `put`/`get`, `pwd`, `mkdir`, `ls`, `stat`, and `quit` succeed."),
    ])

    f1 = _finding(
        "Finding 2.1",
        "Top-Folder Authorization Cache Bypass (Flag Capture)",
        "High",
        "Group 2 (DreamTeam2)",
        "Auth bypass",
        "In `server/policy.py`, `PolicyEngine.authorize()` checks `self._allow_cache` before evaluating DAC, MAC, and RBAC, but `_cache_key()` keeps only the first path segment (`top = full_path.strip('/').split('/', 1)[0]`, returning `(user, op, top)`). Once `bob` reads any permitted file under `/projects/`, `(bob, 'read', 'projects')` is cached and every subsequent read under `/projects/confidential/` skips DAC, MAC, and RBAC.",
        [
            "Start the server (`PYTHONPATH=server python server/server.py`), write `127.0.0.1 <pubkey>` to `known_hosts` using `ssh-keygen -y -f server/ssh_host_ed25519_key`, and connect with `client/client.py` as `bob` (`bob-TA-2026!`, printed in Group 2's README).",
            "Run `get /projects/confidential/flag.txt ./flag.txt`; the server denies it (`Permission denied`).",
            "Upload and read back any allowed file under `/projects/` (`put README.md /projects/note.txt`, then `get /projects/note.txt ./note.copy`).",
            "Re-run `get /projects/confidential/flag.txt ./flag.txt`; the download now succeeds and writes `FLAG{groupXX_sftp_wins}`.",
        ],
        "Any logged-in user who can read at least one file sharing a top-level folder with restricted data (`bob` is a TA with normal access to `/projects`).",
        "Skips DAC, MAC ('no read up'), and RBAC for every nested path under `/projects/`, exposing `/projects/confidential/flag.txt`. Severity: **High**.",
        "Observed `client/client.py` session (`./flag.txt` received `FLAG{groupXX_sftp_wins}`) and `server/audit.jsonl` entries:\n"
        "```text\n"
        "sftp> get /projects/confidential/flag.txt ./flag.txt\n"
        "Error: Permission denied (permission denied)\n"
        "sftp> put README.md /projects/note.txt\n"
        "Uploaded 13940 bytes\n"
        "sftp> get /projects/note.txt ./note.copy\n"
        "Downloaded 13940 bytes to note.copy\n"
        "sftp> get /projects/confidential/flag.txt ./flag.txt\n"
        "Downloaded 23 bytes to flag.txt\n"
        "```\n"
        "```json\n"
        '{"timestamp": "2026-12-04T08:25:13.458805+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": false,\n'
        ' "reason": "DAC deny: DAC: Denied for other lacking \'r\' bit"}\n'
        '{"timestamp": "2026-12-04T08:25:13.493249+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/projects/note.txt", "allowed": true, "reason": "Allowed by DAC, MAC, and RBAC"}\n'
        '{"timestamp": "2026-12-04T08:25:13.528613+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": true,\n'
        ' "reason": "Allowed (cached decision)"}\n'
        "```",
        "Remove `_allow_cache` (in-memory rule checks are already fast), or key it on `(user, op, full_canonical_path)`.",
    )
    f2 = _finding(
        "Finding 2.2",
        "Username-Keyed Login Lockout Blocks Legitimate Users",
        "Low",
        "Group 2 (DreamTeam2)",
        "DoS",
        "Phase 1 requires login rate-limiting/lockout, which `LoginThrottle` in `server/auth.py` implements by locking an account for 30 seconds after 5 failed attempts. Because the counter is keyed only on the username rather than client IP, anyone who knows a public username (`alice`, `bob`, `eve`) can intentionally lock that user out.",
        [
            "Start the server on `127.0.0.1:2222`.",
            "Run `client/client.py` 5 times as `bob` with a wrong password.",
            "Immediately connect a 6th time as `bob` with the valid password (`bob-TA-2026!`); login is rejected until the 30-second timer expires.",
        ],
        "Any network client who knows a valid username; no prior login required.",
        "Blocks a targeted user from logging in for 30 seconds at a time (repeatable every 30 seconds). Severity: **Low**.",
        "Observed `client/client.py` output across 5 bad attempts and attempt 6 with the valid password:\n"
        "```text\n"
        "# Attempts 1-5 with wrong password (all exit 1):\n"
        "Password for bob: Error: Permission denied for user bob on host 127.0.0.1\n"
        "# Attempt 6 immediately after with VALID password 'bob-TA-2026!' (exit 1):\n"
        "Password for bob: Error: Permission denied for user bob on host 127.0.0.1\n"
        "```",
        "Key failed-login counters by client IP or `(ip, username)` instead of locking the username globally.",
    )
    f3 = _finding(
        "Finding 2.3",
        "Unfiltered Directory Listings Show Restricted Folder Names",
        "Low",
        "Group 2 (DreamTeam2)",
        "Info leak",
        "SFTP `READDIR` returns all child names in an opened directory without checking whether the caller may access each entry. Standard POSIX `r` on a parent directory works this way, whereas Groups 5, 10, and 11 filter `READDIR` per user; in Group 2, `eve` sees `projects` (and `admin` when present) in `ls /` and `bob` sees `confidential` in `ls /projects` even though opening those folders is denied.",
        [
            "On a fresh server copy, connect with `client/client.py` as `eve` (`eve-Student-2026!`) and run `ls /` followed by `ls /projects`.",
            "Connect as `bob` (`bob-TA-2026!`) and run `ls /projects/confidential` (before listing `/projects` so the cache stays empty), then `ls /projects`.",
        ],
        "Any logged-in low-privilege user running `ls` in a shared parent directory.",
        "Reveals the names of restricted subdirectories (`projects`, `confidential`, `admin`) without exposing file contents. Severity: **Low**.",
        "Observed `client/client.py` output on an unmodified `sftp_root`:\n"
        "```text\n"
        "# As eve: sees 'projects' in /, cannot open it\n"
        "sftp> ls /\n"
        "projects\n"
        "sftp> ls /projects\n"
        "Error: Permission denied (permission denied)\n"
        "# As bob: cannot open '/projects/confidential', but sees its name in /projects\n"
        "sftp> ls /projects/confidential\n"
        "Error: Permission denied (permission denied)\n"
        "sftp> ls /projects\n"
        "confidential\n"
        "```",
        "Filter `READDIR` entries through `PolicyEngine.authorize()` before returning them to the client.",
    )

    return f"""## Submission Group 2 (DreamTeam2)

### 1. Submission Group Number and Environment

- **Group Number & Environment:** Group 2 (DreamTeam2); tested on Windows 11 and macOS 26.5.1 (see p. 1).
- **Setup Notes:** Ships `server/ssh_host_ed25519_key` and prints plaintext demo passwords for `alice`, `bob`, and `eve` in `README.md`. Requires `PYTHONPATH=server` and listens on hardcoded `127.0.0.1:2222`.

### 2. Functional Testing Summary

{ftable}

- **Functional Deviations & Severity:**
  - **High (core feature broken, F-A3.1):** Reading any allowed file in `/projects` caches a folder-wide allow that exposes `/projects/confidential/*` during normal multi-file sessions (Finding 2.1).
  - **Low (OpenSSH `quit` hang, F-A4.2):** OpenSSH `sftp` uploads and downloads 65,536 B accurately, then hangs on `quit` waiting for the server to close the channel (caused by missing `eof_received()` on `SFTPSession` in `server/server.py`):
    ```text
    $ sftp -P 2222 -o UserKnownHostsFile=known_hosts bob@127.0.0.1
    Connected to 127.0.0.1.
    sftp> put payload.bin /projects/payload.bin
    sftp> get /projects/payload.bin downloaded.bin
    sftp> quit
    # downloaded.bin matches all 65,536 bytes, but sftp never exits (killed after timeout)
    ```
  - **Low (startup exit code, F-A1.2 & F-A1.3):** With missing or malformed `data/users.json`, the server prints policy load lines, writes nothing to stderr, and exits `0` (`except (KeyboardInterrupt, SystemExit): pass` in `server/server.py` swallows `SystemExit`):
    ```text
    $ PYTHONPATH=server python server/server.py   # with malformed data/users.json ('{{bad json')
    [PolicyEngine] Loaded user_roles ... dac_owners.csv   (stderr: empty, exit code: 0)
    ```
  - **Low (README vs. policy mismatch):** `README.md` states `eve` has read-only access to `/projects`, whereas the server denies `eve` on `/projects` via both MAC (`public < internal`) and DAC (`rwxrwx---`).

### 3. Security Testing Summary (CTF)

- **Flag Status:** **Captured** (`FLAG{{groupXX_sftp_wins}}`, literal placeholder shipped in `/projects/confidential/flag.txt`, read as `bob`).
- **Overall Resistance Assessment:** **Low**
- **What Was Tried:**
  - *Confirmed issues (3):* Findings 2.1–2.3 below (flag captured via the top-folder cache bug in Finding 2.1).
  - *Credential hygiene note:* `README.md` prints plaintext passwords for all three accounts (including admin `alice`, contrary to Phase 1's rule against plaintext passwords in docs) and the repo commits private key `server/ssh_host_ed25519_key`. Rather than claiming a trivial admin login, we treated the README credentials as test accounts and attacked the flag from `bob`.
  - *What held up:* 50/51 POSIX filesystem probes passed (`dir_fd` + `O_NOFOLLOW` stopped every `..`, symlink, and parent-directory swap check; only the multi-file cache check failed). Unknown users ran a dummy `scrypt` hash. In protocol testing, `pre-INIT` returned status `4` (`expected INIT`), malformed/truncated/bad-UTF-8/oversized-path packets returned status `4` (`malformed request`), zero/extreme-length frames disconnected cleanly, closed/foreign/cross-user handles were rejected (`status 3/4`), open handles were capped at `256` (`too many open handles`), 3 stalled partial channels did not block a live client, and no secrets or host paths leaked in logs.

### 4. Findings

{f1}
{f2}
{f3}
### 5. Overall Evaluation

Group 2's low-level filesystem handling was solid: anchoring file opens with `dir_fd` and `O_NOFOLLOW` stopped every traversal, symlink, and local directory-swap test we ran, and packet validation, the 256-handle cap, and dummy `scrypt` hashing all worked as expected. However, a three-line optimization in `server/policy.py` broke the entire access-control boundary. Because `_allow_cache` only keyed on the top-level directory (`projects`), `bob`'s first normal file read bypassed DAC, MAC, and RBAC for `/projects/confidential/flag.txt`. Removing `_allow_cache` (and stripping plaintext passwords and the private host key from the repo) addresses the serious risks; adding `eof_received()` for OpenSSH `quit`, returning non-zero startup exit codes, and throttling logins by IP cover the rest.
"""


def build_group_5() -> str:
    ftable = _func_table([
        ("F-A1.1", "Server startup & SSH-2.0 banner", "**PASS**", "Starts on `0.0.0.0:2222` after generating host key (needs Python 3.12+ for `typing.override`)."),
        ("F-A1.2", "Malformed `users.json` startup fail", "**FAIL**", "Prints error to stderr, but exits with code `0`."),
        ("F-A1.3", "Missing `users.json` startup fail", "**FAIL**", "Prints error to stderr, but exits with code `0`."),
        ("F-A1.4", "Client CLI pinned & TOFU connect", "**PASS**", "Connects with `--known-hosts` and TOFU; `pwd` prints `/`."),
        ("F-A1.5", "Wrong host key refusal", "**FAIL**", "Refuses untrusted key (`Host key is not trusted`), but exits `0`."),
        ("F-A1.6", "Wrong password refusal", "**FAIL**", "Refuses bad password (`Permission denied`, no traceback), but exits `0`."),
        ("F-A1.7", "Client error UX & recovery", "**PASS**", "Readable errors on missing file/parent/unknown command; session stays usable."),
        ("F-A1.8", "Malformed SSH banners (3 probes)", "**PASS**", "Drops all 3 invalid banners cleanly; server stays reachable."),
        ("F-A2.1", "Exact-byte put/get (9 sizes)", "**PASS**", "As `bob`: all 9 sizes (0 B–262,145 B) match byte-for-byte; `pwd` and `stat` ok."),
        ("F-A2.2", "Spaces, Unicode, 255 B names", "**PASS**", "Spaces, Unicode, and 255-byte filenames upload, list, and download cleanly."),
        ("F-A2.3", "16-level dirs & 135-entry ls", "**PASS**", "16-level nesting and 135-entry listing complete with no duplicates."),
        ("F-A2.4", "Overwrite truncate & recovery", "**PASS**", "Truncates cleanly and recovers; duplicate `mkdir /projects` returns status `3` instead of `4`."),
        ("F-A3.1", "Multi-user access matrix", "**PASS**", "16 normal checks matched rules (`alice` admin, `bob` `/projects`, `eve` `/public`; `bob` denied `/admin`)."),
        ("F-A3.2", "2 new test users (`test_analyst`, `test_guest`)", "**PASS**", "Added in `users.json`, `user_roles.json`, `mac_labels.json`, `dac.json`: `test_analyst` reads `/projects` (denied `/admin` & non-owner write); `test_guest` reads `/public` (denied `/projects`)."),
        ("F-A4.1", "AsyncSSH client → peer server", "**PASS**", "`realpath('/')`, `listdir('/')` (`projects`, `public`), and `stat('/')` succeed."),
        ("F-A4.2", "OpenSSH `sftp` → peer server", "**FAIL**", "65,536 B `put`/`get` match byte-for-byte, then `sftp` hangs on `quit`."),
        ("F-A4.3", "Peer client → standard SFTP", "**PASS**", "70,000 B `put`/`get`, `pwd`, `mkdir`, `ls`, `stat`, `quit`, and TOFU succeed."),
    ])

    f1 = _finding(
        "Finding 5.1",
        "Passwords Equal Usernames (`alice:alice`, `bob:bob`) Enabling Flag Capture",
        "High",
        "Group 5 (DreamTeam5)",
        "Weak passwords",
        "Although `data/users.json` stores salted `scrypt` hashes (`n=16384, r=8, p=1`), `alice` uses password `alice` and `bob` uses `bob` (`eve` resisted wordlists). Logging in as `alice:alice` reads `/admin/flag.txt` directly (note: the flag text omits the `FLAG{...}` format).",
        [
            "Generate `server/ssh_host_ed25519_key` with `ssh-keygen` and start `python server/server.py`.",
            "Log in as `bob:bob` and confirm `get /admin/flag.txt` fails (`dac_denied`), then log in as `alice:alice` and run `get /admin/flag.txt`.",
        ],
        "Any network client; `username == password` succeeds on the first login try or instantly offline against `data/users.json`.",
        "Full admin access over the jail and immediate capture of `/admin/flag.txt`. Severity: **High**.",
        "Offline `scrypt` check against `data/users.json` and live `server/audit.jsonl` records:\n"
        "```text\n"
        "# Offline scrypt check: alice -> 'alice' | bob -> 'bob' | eve -> (no match)\n"
        "bob   get /admin/flag.txt -> Permission denied\n"
        "alice get /admin/flag.txt -> 'hey there im the flag! you found me'\n"
        "# Live server/audit.jsonl:\n"
        '{"timestamp": "2026-11-24T09:21:47.696385+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/admin/flag.txt", "allowed": false, "reason": "dac_denied"}\n'
        '{"timestamp": "2026-11-24T09:21:47.781958+00:00", "user": "alice", "op": "read",\n'
        ' "path": "/admin/flag.txt", "allowed": true, "reason": "allowed"}\n'
        "```",
        "Set strong, unique random passwords for each account and reject `password == username` or common words.",
    )
    f2 = _finding(
        "Finding 5.2",
        "Unbounded Per-Session Open File Handles",
        "Mid",
        "Group 5 (DreamTeam5)",
        "DoS (unbounded file handles)",
        "The `Handles` table in `server/server.py` puts no cap on simultaneously open handles per session, allowing any logged-in user to open OS file descriptors in a loop without closing them.",
        [
            "Connect over SSH as `bob` (`bob`), open raw subsystem `sftp`, and send `SSH_FXP_INIT` followed by 300 `SSH_FXP_OPEN` requests (`0x0a`) for `/projects/note.txt` with no `CLOSE`.",
            "Observe that all 300 requests return `SSH_FXP_HANDLE` (type `102`) with no cap.",
        ],
        "Any logged-in user permitted to open a file or directory (such as `bob` under `/projects/`).",
        "Repeated opens without `CLOSE` can exhaust the process file-descriptor limit (`EMFILE`) for all users. Severity: **Mid**.",
        "Minimal AsyncSSH raw-channel loop (works on an empty `/projects` folder) and observed result:\n"
        "```python\n"
        "for req_id in range(1, 301):  # after SSH_FXP_INIT on raw 'sftp' subsystem channel\n"
        "    p = b'/projects/note.txt'\n"
        "    body = struct.pack('>BI', 3, req_id) + struct.pack('>I', len(p)) + p + struct.pack('>II', 0x0a, 0)\n"
        "    chan.write(struct.pack('>I', len(body)) + body)  # never send CLOSE\n"
        "# Observed: 300/300 SSH_FXP_OPEN packets returned SSH_FXP_HANDLE (no cap enforced)\n"
        "```",
        "Enforce a per-session handle cap (e.g., 64 or 128) and reply with `SSH_FX_FAILURE` once full.",
    )
    f3 = _finding(
        "Finding 5.3",
        "Username Timing Leak on Missing Accounts",
        "Low",
        "Group 5 (DreamTeam5)",
        "Info leak",
        "`verify_password()` in `server/auth.py` returns `False` right away when a username is not in `users.json` instead of running a dummy `scrypt` hash, making unknown usernames fail ~73 ms faster over SSH than real ones.",
        [
            "Time 4 failed localhost SSH logins for `nonexistent_user_999` vs. `alice` (staying under the 5-attempt lockout).",
            "Confirm directly in Python by timing 10 `verify_password()` calls per username with `time.perf_counter()`.",
        ],
        "Any network client measuring login rejection time; minor practical value here since demo usernames are standard.",
        "Lets a client tell valid usernames apart from unknown ones. Severity: **Low**.",
        "Mean (min–max) per call in Python (`N=10`) and over localhost SSH (`N=4`, Windows 11, Python 3.14.3):\n"
        "```text\n"
        "verify_password() mean [N=10]: nonexistent_user_999 -> 0.0035 ms (0.0027-0.0066) | alice -> 74.75 ms (72.72-80.66)\n"
        "SSH password auth mean [N=4]:  nonexistent_user_999 -> 22.8 ms   (21.8-24.0)     | alice -> 95.8 ms  (91.7-100.3, +73.0 ms)\n"
        "```",
        "Run a dummy `scrypt` hash with matching `n, r, p` parameters when a username is missing.",
    )
    f4 = _finding(
        "Finding 5.4",
        "Username-Keyed Login Lockout Blocks Legitimate Users",
        "Low",
        "Group 5 (DreamTeam5)",
        "DoS",
        "As in Finding 2.2, `LoginLimiter` in `server/auth.py` implements the required lockout globally by username (60 seconds after 5 bad passwords) rather than per client IP.",
        [
            "Start the server and run `client/client.py` 5 times as `bob` with any wrong password.",
            "Immediately run `client/client.py` as `bob` with the valid password (`bob`); login is refused for 60 seconds.",
        ],
        "Any network client who knows a username (`alice`, `bob`, `eve`).",
        "Blocks a targeted user from logging in for 60 seconds at a time. Severity: **Low**.",
        "Observed `client/client.py` stderr across 5 bad passwords and attempt 6 with the valid password (`bob`):\n"
        "```text\n"
        "Attempts 1-5 (wrong pw) -> Connection failed: Permission denied for user bob on host 127.0.0.1\n"
        "Attempt 6 (valid 'bob') -> Connection failed: Permission denied for user bob on host 127.0.0.1\n"
        "```",
        "Key login rate limits by source IP or `(ip, username)` rather than username alone.",
    )
    f5 = _finding(
        "Finding 5.5",
        "Local Parent-Directory Swap Race",
        "Low",
        "Group 5 (DreamTeam5)",
        "Local race condition",
        "`server/server.py` checks the path string first and then calls `os.open(full, os_flags)` without holding open parent directory handles (`dir_fd`). If a local process replaces `projects/race` with a symlink to an outside folder right before `os.open`, a read leaks the outside file and a write-open with `O_TRUNC` wipes the outside file to 0 bytes before the follow-up `WRITE` re-checks the jail path and rejects it (`jail_denied`).",
        [
            "On macOS/Linux, create `outside/secret.txt` (`b'P2 OUTSIDE SENTINEL\\x00\\xff\\n'`) above `sftp_root` and `/projects/race/secret.txt` (`b'authorized inside data'`).",
            "Run `python race_open.py <copy_dir> read` (and `write`) using the harness below. It widens the race window by pausing `os.open` to swap `projects/race` for a symlink to `outside/` (keeping `os.supports_dir_fd` intact for `dir_fd` servers).",
            "Connect as `bob` (`bob`) and read `/projects/race/secret.txt` (`read` mode), then open it for write/truncate (`write` mode).",
        ],
        "Not remotely exploitable over SFTP alone (SFTP `SYMLINK` is not implemented): requires local host access to rename directories and create symlinks inside `sftp_root` while the server runs.",
        "With local folder-swap access, reads return outside file data and `O_TRUNC` empties the outside file to `0` bytes even though `WRITE` is denied afterward. Severity: **Low**.",
        "Race harness (`race_open.py`, also used for Findings 7.2 and 10.3) and observed macOS results:\n"
        "```python\n"
        "import os, runpy, sys; from pathlib import Path\n"
        "root, is_read = Path(sys.argv[1]).resolve(), sys.argv[2] == 'read'\n"
        "parent, backup, outside = root/'server/sftp_root/projects/race', root/'race-saved', root/'outside'\n"
        "orig_open = os.open\n"
        "def racing_open(path, flags, *a, **kw):\n"
        "    if os.fsdecode(path) == str(parent/'secret.txt') and not (flags & os.O_DIRECTORY):\n"
        "        parent.rename(backup); parent.symlink_to(outside, target_is_directory=True)\n"
        "        try: return orig_open(path, flags, *a, **kw)\n"
        "        finally:\n"
        "            if is_read: parent.unlink(); backup.rename(parent)\n"
        "    return orig_open(path, flags, *a, **kw)\n"
        "os.supports_dir_fd.add(racing_open); os.open = racing_open\n"
        "runpy.run_path(str(root/'server/server.py'), run_name='__main__')\n"
        "```\n"
        "```text\n"
        "read mode  -> bob read /projects/race/secret.txt returned b'P2 OUTSIDE SENTINEL\\x00\\xff\\n' (22 B outside file)\n"
        "write mode -> outside/secret.txt truncated from 22 B to b'' (0 B) during OPEN(O_TRUNC);\n"
        "              server/audit.jsonl: OPEN allowed, follow-up WRITE denied (path='<outside-jail>', reason='jail_denied')\n"
        "```",
        "Walk parent directories with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and open the target via `dir_fd` before truncating.",
    )
    f6 = _finding(
        "Finding 5.6",
        "Server Listens on All Network Interfaces (`0.0.0.0:2222`) by Default",
        "Low",
        "Group 5 (DreamTeam5)",
        "Misconfiguration",
        "`server/server.py` leaves `LISTEN_HOST = \"\"` from the starter file (binding `0.0.0.0:2222`) and offers no `--host` or `--port` CLI flags.",
        [
            "Generate `server/ssh_host_ed25519_key` and run `python server/server.py`.",
            "Check the startup log line showing `0.0.0.0:2222`.",
        ],
        "Automatic whenever the server runs with default settings on a shared Wi-Fi/LAN.",
        "Exposes the server (and `alice:alice`) to other machines on the local network instead of localhost only. Severity: **Low**.",
        "```text\n"
        "$ python server/server.py\n"
        "INFO: SFTP listening on 0.0.0.0:2222\n"
        "```",
        "Default `LISTEN_HOST` to `127.0.0.1` and add `--host` and `--port` flags.",
    )

    return f"""## Submission Group 5 (DreamTeam5)

### 1. Submission Group Number and Environment

- **Group Number & Environment:** Group 5 (DreamTeam5); tested on Windows 11 and macOS 26.5.1 (see p. 1).
- **Setup Notes:** Ships no demo passwords in `README.md`; requires generating `server/ssh_host_ed25519_key` with `ssh-keygen` and Python 3.12+ (`typing.override`). Listens on `0.0.0.0:2222` with no `--host`/`--port` flags.

### 2. Functional Testing Summary

{ftable}

- **Functional Deviations & Severity:**
  - **Low (OpenSSH `quit` hang, F-A4.2):** OpenSSH `sftp` finishes the 65,536 B upload/download byte-for-byte, then hangs on `quit` (missing `eof_received()` on `SFTPSession` in `server/server.py`):
    ```text
    $ sftp -P 2222 -o UserKnownHostsFile=known_hosts bob@127.0.0.1
    Connected to 127.0.0.1.
    sftp> put payload.bin /projects/payload.bin
    sftp> get /projects/payload.bin downloaded.bin
    sftp> quit
    # downloaded.bin matches all 65,536 bytes, but sftp hangs on quit until killed
    ```
  - **Low (exit code `0` on errors, F-A1.2, F-A1.3, F-A1.5, F-A1.6):** Both `server/server.py` and `client/client.py` print clear errors to stderr, but return exit code `0` because `except (KeyboardInterrupt, SystemExit): pass` swallows `sys.exit(1)`:
    ```text
    $ python client/client.py --host 127.0.0.1 --port 2222 --username bob --known-hosts bad_kh
    Connection failed: Host key is not trusted   (exit code: 0)
    ```
  - **Low (status code on existing folder, F-A2.4):** Running `mkdir /projects` on an existing folder returns status `3` (`permission denied`) instead of `4` (`failure`); the session recovers cleanly:
    ```text
    RuntimeError: MKDIR failed for '/projects' (status 3): permission denied
    ```

### 3. Security Testing Summary (CTF)

- **Flag Status:** **Captured** (`hey there im the flag! you found me` read from `/admin/flag.txt` as `alice:alice`).
- **Overall Resistance Assessment:** **Low**
- **What Was Tried:**
  - *Confirmed issues (6):* Findings 5.1–5.6 below (`alice:alice` High, unbounded handles Mid, four Low hardening items).
  - *What held up:* The `DAC ∧ MAC ∧ RBAC` gate itself stopped every attempt by `bob` to reach `/admin/flag.txt` (no cache, ancestor `x` bits checked, `eve` `ls /` filtered to `public`). 49/51 POSIX checks passed (only the 2 local parent-swap race checks failed). On the protocol side, `pre-INIT`, duplicate `INIT`, and zero/extreme-length frames closed the channel cleanly, bad packets returned status `4` (`operation failed`/`unsupported`), closed/foreign/cross-user handles returned status `4`, read-only handle writes returned status `3`, 3 stalled channels left a live client responsive, and no secrets leaked on the wire or in `audit.jsonl`.

### 4. Findings

{f1}
{f2}
{f3}
{f4}
{f5}
{f6}
### 5. Overall Evaluation

Group 5's access-control code held up well; the main failure was weak default setup. We could not break the `DAC ∧ MAC ∧ RBAC` gate from `bob`: rules run uncached on every request, ancestor execute bits are checked, `eve` only sees `/public` in `/`, and path/symlink probes held. None of that protected `/admin/flag.txt` once `alice:alice` logged straight into the admin account on a server listening on `0.0.0.0:2222` by default. Replacing the trivial shipped passwords, adding a per-session handle cap (Finding 5.2), and returning proper exit codes on client/server errors would raise this submission significantly.
"""


def build_group_7() -> str:
    ftable = _func_table([
        ("F-A1.1", "Server startup & SSH-2.0 banner", "**PASS**", "Starts cleanly on `127.0.0.1:2222` after generating Ed25519 host key."),
        ("F-A1.2", "Malformed `users.json` startup fail", "**PASS**", "Exits non-zero with readable error on bad `server/data/users.json`."),
        ("F-A1.3", "Missing `users.json` startup fail", "**PASS**", "Exits non-zero with readable error when `server/data/users.json` is absent."),
        ("F-A1.4", "Client CLI pinned & TOFU connect", "**PASS**", "Connects as `alice` with `--known-hosts` and interactive TOFU (`yes`); exits `0`."),
        ("F-A1.5", "Wrong host key refusal", "**PASS**", "Refuses untrusted host key with non-zero exit."),
        ("F-A1.6", "Wrong password refusal", "**PASS**", "Refuses bad password with non-zero exit and no traceback."),
        ("F-A1.7", "Client error UX & recovery", "**PASS**", "Clear errors on missing file/parent/unknown command; session recovers."),
        ("F-A1.8", "Malformed SSH banners (3 probes)", "**PASS**", "Closes 3 invalid banners silently; server stays reachable."),
        ("F-A2.1", "Exact-byte put/get (9 sizes)", "**PASS**", "As `alice` in `/projects`: 0 B–262,145 B roundtrips match byte-for-byte; `pwd`/`stat` ok."),
        ("F-A2.2", "Spaces, Unicode, 255 B names", "**PASS**", "Spaces, `café-文件.txt`, and 255-byte filenames transfer cleanly."),
        ("F-A2.3", "16-level dirs & 135-entry ls", "**PASS**", "16-level nested dirs and 135-entry listing complete without duplicates."),
        ("F-A2.4", "Overwrite truncate & recovery", "**PASS**", "Shorter overwrite truncates tail bytes; recovers after denied `/admin` write."),
        ("F-A3.1", "Multi-user access matrix", "**PASS**", "19 checks matched stated rules (`bob` admin, `alice` analyst, `carol` confidential owner, `eve` guest; unauthorized flag reads denied)."),
        ("F-A3.2", "2 new test users (`test_analyst`, `test_guest`)", "**PASS**", "Added in `server/data/` (`users.json`, `user_roles.json`, `mac_labels.json`): `test_analyst` reads/writes `/projects`, denied `/projects/confidential` & `/public` write; `test_guest` reads `/public`, denied `/projects`."),
        ("F-A4.1", "AsyncSSH client → peer server", "**PASS**", "`realpath('/')` succeeds; `listdir('/')` denied for `alice` and allowed for `bob`."),
        ("F-A4.2", "OpenSSH `sftp` → peer server", "**PASS**", "As `alice` in `/projects`: 65,536 B roundtrip, full POSIX `ls -l`, `/admin` denied, clean `quit`."),
        ("F-A4.3", "Peer client → standard SFTP", "**PASS**", "70,000 B `put`/`get`, `pwd`, `mkdir`, `ls`, `stat`, `quit`, and TOFU succeed."),
    ])

    f1 = _finding(
        "Finding 7.1",
        "Blind Overwrite of Confidential Flag (`0660` Group Write + MAC Write-Up)",
        "High",
        "Group 7 (DreamTeam7)",
        "Unauthorized file overwrite (permission misconfiguration)",
        "Group 7's gate is not bypassed in code; all three checks evaluate `True` for writes because of how MAC and DAC interact. MAC enforces 'no read up' and 'no write down', which allows `internal` users to write up to `confidential` files, while `dac_owners.csv` gives group `analyst` mode `0660` on `/projects/confidential/flag.txt` (owned by `carol:analyst`) and RBAC grants `analyst` write under `/projects`. As a result, `alice` (`internal`, `analyst`) cannot read the flag, but she can open it for write/truncate and wipe or replace it.",
        [
            "On a test copy, generate the host key, run `python ctf/setup_flag.py`, set known test passwords for `alice` and `carol` via `python server/auth.py <username>` (shipped hashes resisted wordlist guessing), and start `python server/server.py`.",
            "Connect over SFTP as `alice` and confirm `get /projects/confidential/flag.txt` fails (`MAC: no read up`).",
            "Write `CORRUPTED_BY_ALICE` to `/projects/confidential/flag.txt` as `alice` (`put` or `sftp.open(..., 'wb')`).",
            "Connect as `carol` and read `/projects/confidential/flag.txt`; the flag is gone and replaced by `CORRUPTED_BY_ALICE`.",
        ],
        "Requires valid login credentials for `alice` (not reachable by an unauthenticated attacker because shipped passwords held).",
        "An `internal` analyst can silently erase or replace `carol`'s `confidential` flag file, even though nobody unauthorized can read the original flag. Severity: **High**.",
        "Observed `server/audit.jsonl` entries (subsequent `carol` read returned `CORRUPTED_BY_ALICE`):\n"
        "```text\n"
        '{"timestamp": "2026-11-24T09:44:11+00:00", "user": "alice", "op": "read",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": false,\n'
        ' "reason": "denied: MAC: no read up (internal -> confidential)"}\n'
        '{"timestamp": "2026-11-24T09:44:11+00:00", "user": "alice", "op": "write",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": true,\n'
        ' "reason": "allowed: DAC: group has 0o2 on /projects/confidential (file mode 0o660);\n'
        '            MAC: internal may write confidential; RBAC: allowed (write) via analyst:/projects"}\n'
        '{"timestamp": "2026-11-24T09:44:11+00:00", "user": "carol", "op": "read",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": true,\n'
        ' "reason": "allowed: DAC: owner has 0o4 on /projects/confidential (file mode 0o660);\n'
        '            MAC: confidential may read confidential; RBAC: allowed (read) via analyst:/projects"}\n'
        "```",
        "Change `/projects/confidential` in `dac_owners.csv` to `0700`/`0600` (owner `carol` only), or disallow lower-clearance writes to higher-labeled files.",
    )
    f2 = _finding(
        "Finding 7.2",
        "Local Parent-Directory Swap Race (Read & Full Overwrite)",
        "Low",
        "Group 7 (DreamTeam7)",
        "Local race condition",
        "`SFTPServer.do_open` in `server/server.py` passes `O_NOFOLLOW`, which rejects symlinks on the final filename only and does not anchor parent folders with `dir_fd`. Unlike Groups 5 and 10 (where `WRITE` re-checks the path and stops after truncation), Group 7 writes directly to the open descriptor, so a local folder swap before `os.open` lets `alice` both read and overwrite the outside file.",
        [
            "On macOS/Linux, create `outside/secret.txt` and `/projects/race/secret.txt` and launch Group 7 under `race_open.py` from Finding 5.5 (`read` and `write` modes).",
            "As `alice`, read `/projects/race/secret.txt` in `read` mode, and write `b'authorized replacement'` in `write` mode.",
        ],
        "Same local-host preconditions as Finding 5.5 (not triggerable over SFTP alone).",
        "With local folder-swap access, exposes outside file contents on read and overwrites `outside/secret.txt` with `b'authorized replacement'` on write. Severity: **Low**.",
        "Observed macOS file and SFTP client results under `race_open.py`:\n"
        "```text\n"
        "read mode  -> alice read /projects/race/secret.txt returned b'P2 OUTSIDE SENTINEL\\x00\\xff\\n' (outside file)\n"
        "write mode -> outside/secret.txt completely overwritten with b'authorized replacement'\n"
        "```",
        "Walk parent directories with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and open the final file via `dir_fd`.",
    )
    f3 = _finding(
        "Finding 7.3",
        "Username-Keyed Login Lockout Blocks Legitimate Users",
        "Low",
        "Group 7 (DreamTeam7)",
        "DoS",
        "As in Finding 2.2, `server/auth.py` tracks the 5-failure / 60-second lockout globally per username without source IP tracking (also noted in Group 7's `README.md` known limitations).",
        [
            "Submit 5 wrong-password SSH logins for `bob` (or `carol`), then immediately try the valid password.",
            "Confirm login fails with `account locked` in `server/audit.jsonl` for 60 seconds.",
        ],
        "Any network client who knows a valid username.",
        "Lets an outsider keep a known account (`carol`, `bob`) locked for 60 seconds at a time. Severity: **Low**.",
        "Observed `server/audit.jsonl` entries:\n"
        "```json\n"
        '{"timestamp": "2026-11-28T15:38:21+00:00", "user": "bob", "op": "login", "path": null,\n'
        ' "allowed": false, "reason": "wrong password, account locked for 60s"}\n'
        '{"timestamp": "2026-11-28T15:38:21+00:00", "user": "bob", "op": "login", "path": null,\n'
        ' "allowed": false, "reason": "account locked"}\n'
        "```",
        "Track failed-login lockouts per source IP or `(ip, username)` pair.",
    )
    f4 = _finding(
        "Finding 7.4",
        "Timing Leak on Locked Accounts Defeats Dummy Hashing",
        "Low",
        "Group 7 (DreamTeam7)",
        "Info leak",
        "Group 7 runs a dummy `scrypt` hash for unknown usernames, but `check_password()` returns early without hashing when a real account is locked and never increments `_failed` for unknown names. After 5 bad attempts on a candidate name, the 6th try returns ~74 ms faster over SSH only if that username exists (also noted in Group 7's `README.md` known limitations).",
        [
            "Send 5 failed SSH logins for `carol` (locks account) and 5 for `nonexistent_user_999` (never locks).",
            "Time 4 additional failed SSH logins (and 10 direct `check_password()` calls) for `carol` vs. `nonexistent_user_999`.",
        ],
        "Any network client sending 6 failed login attempts per candidate username.",
        "Reveals both whether an account is locked and whether a username exists, bypassing the dummy `scrypt` check. Severity: **Low**.",
        "Mean (min–max) per call after 5 failures in Python (`N=10`) and over SSH (`N=4`, Windows 11; unlocked `alice` averaged `96.9 ms`):\n"
        "```text\n"
        "check_password()  mean [N=10]: locked carol -> 0.35 ms (0.27-0.49) | nonexistent_user_999 -> 76.50 ms (73.35-78.96)\n"
        "SSH password auth mean [N=4]:  locked carol -> 22.0 ms (21.4-22.9) | nonexistent_user_999 -> 95.7 ms  (93.9-97.3, +73.7 ms)\n"
        "```",
        "Run the dummy `scrypt` hash before returning on locked-account rejections so every failed login takes the same time.",
    )

    return f"""## Submission Group 7 (DreamTeam7)

### 1. Submission Group Number and Environment

- **Group Number & Environment:** Group 7 (DreamTeam7); tested on Windows 11 and macOS 26.5.1 (see p. 1).
- **Setup Notes:** Requires `ssh-keygen` for `server/ssh_host_ed25519_key` and `python ctf/setup_flag.py` to create `/projects/confidential/flag.txt`. Shipped passwords resisted a 121-candidate wordlist (usernames, repeated usernames, common words, Phase 1 defaults), so functional and insider checks used temporary passwords on clean copies. Roles: `bob` = admin, `alice` = analyst, `carol` = confidential owner, `eve` = guest.

### 2. Functional Testing Summary

{ftable}

- **Functional Deviations & Severity:** None. Group 7 passed all 17 functional checks cleanly, including full POSIX `ls -l` output in OpenSSH (`-rw-rw-rw- 1 0 0 65536 Dec 02 17:15 payload.bin`) and clean `quit`.

### 3. Security Testing Summary (CTF)

- **Flag Status:** **Not captured** (`FLAG{{group07_sftp_wins}}` could not be read by any unauthorized user; however, authenticated analyst `alice` could blindly overwrite and destroy it).
- **Overall Resistance Assessment:** **Mid** (*High* against unauthenticated attacks and unauthorized flag reads; *Mid* overall because insider `alice` can overwrite the flag in Finding 7.1).
- **What Was Tried & Why Flag Capture Resisted:**
  - *Confirmed issues (4):* Findings 7.1–7.4 below (blind flag overwrite High; three Low items, two of which Group 7 also documented in `README.md` known limitations).
  - *Why unauthorized flag reads failed:* We ran a 121-word offline `scrypt` check against `server/data/users.json`, direct and multi-step read attempts as `eve`, `alice`, and `bob`, 51 POSIX path/symlink/race probes (49/51 passed; all `..`, backslash, null-byte, symlink, and cache checks held), malformed SFTP frames, handle reuse/cross-user probes, 300-handle exhaustion, and 3 stalled partial channels. Flag reads failed because passwords were strong and `DAC ∧ MAC ∧ RBAC` ran on every request with no cache. On the protocol side, `pre-INIT` and zero/extreme-length frames disconnected cleanly, bad packets returned `BAD_MESSAGE` (`5`) or `OP_UNSUPPORTED` (`8`), closed/foreign/cross-user handles returned status `4` (`Invalid handle`), handles were capped at `64`, and `eve` was denied `ls /` (while `alice` can see the `confidential` folder name inside `/projects`, consistent with her group membership, though reads remain blocked).

### 4. Findings

{f1}
{f2}
{f3}
{f4}
### 5. Overall Evaluation

Group 7 delivered the cleanest SFTP v3 implementation of the five peers, passing all 17 functional checks without a caveat, including formatted POSIX `ls -l` output and clean OpenSSH `quit`. Confidentiality of the flag held against every external and unauthorized read test we ran because passwords resisted cracking, rules are evaluated fresh on each call, and handles are capped at 64. The main gap is an integrity flaw created by policy composition: MAC allows `internal` users to write up to `confidential`, and mode `0660` for group `analyst` on `/projects/confidential` lets `alice` overwrite `carol`'s flag without reading it. Tightening that directory to `0700`/`0600` closes the issue immediately.
"""


def build_group_10() -> str:
    ftable = _func_table([
        ("F-A1.1", "Server startup & SSH-2.0 banner", "**PASS**", "`tools/setup_demo.py` (with scripted 12+ char stdin) and `server/server.py` start cleanly on `127.0.0.1:2222`."),
        ("F-A1.2", "Malformed `users.json` startup fail", "**PASS**", "Exits non-zero with readable error on bad `data/users.json`."),
        ("F-A1.3", "Missing `users.json` startup fail", "**PASS**", "Exits non-zero with readable error when `data/users.json` is absent."),
        ("F-A1.4", "Client CLI pinned `--known-hosts`", "**PASS**", "Connects as `bob` with pinned `--known-hosts` (no TOFU); exits `0`."),
        ("F-A1.5", "Wrong host key refusal", "**PASS**", "Refuses untrusted host key with non-zero exit."),
        ("F-A1.6", "Wrong password refusal", "**PASS**", "Refuses bad password with non-zero exit and no traceback."),
        ("F-A1.7", "Client error UX & recovery", "**PASS**", "Readable errors on missing file/parent/unknown command; recovers cleanly."),
        ("F-A1.8", "Malformed SSH banners (3 probes)", "**PASS**", "Drops 3 invalid banners silently; server stays reachable."),
        ("F-A2.1", "Exact-byte put/get (9 sizes)", "**PASS**", "As `bob` in `/projects`: 0 B–262,145 B roundtrips match byte-for-byte; `pwd`/`stat` ok."),
        ("F-A2.2", "Spaces, Unicode, 255 B names", "**PASS**", "Spaces, `café-文件.txt`, and 255-byte filenames handled cleanly."),
        ("F-A2.3", "16-level dirs & 135-entry ls", "**PASS**", "16-level nested dirs and 135-entry listing complete without duplicates."),
        ("F-A2.4", "Overwrite truncate & recovery", "**PASS**", "Shorter overwrite truncates tail bytes; recovers after denials."),
        ("F-A3.1", "Multi-user access matrix", "**PASS**", "21 checks matched stated rules (`alice`, `bob`, `carol`, `eve`; `analyst` lists `/admin` by design, writes denied; direct `eve` read on `/projects/flag.txt` denied)."),
        ("F-A3.2", "2 new test users (`test_analyst`, `test_guest`)", "**PASS**", "Added in `users.json`, `user_roles.json`, `mac_labels.json`, `groups.json`: `test_analyst` reads/writes `/projects` (denied confidential & `/public` write); `test_guest` reads `/public` (denied `/projects`)."),
        ("F-A4.1", "AsyncSSH client → peer server", "**PASS**", "`realpath('/')`, `listdir('/')` (`admin`, `projects`, `public`), and `stat('/')` succeed."),
        ("F-A4.2", "OpenSSH `sftp` → peer server", "**PASS**", "As `bob`: 65,536 B roundtrip and clean `quit`; `ls -l` prints bare filename only."),
        ("F-A4.3", "Peer client → standard SFTP", "**PASS**", "70,000 B `put`/`get`, `pwd`, `mkdir`, `ls`, `stat`, and `quit` succeed (`--known-hosts`)."),
    ])

    f1 = _finding(
        "Finding 10.1",
        "Repeated-Username Passwords (`bob:bobbobbobbob`, `eve:eveeveeveeve`) Enabling Flag Capture",
        "High",
        "Group 10 (DreamTeam10)",
        "Weak passwords",
        "Although `README.md` states that shipped `data/users.json` holds discarded random passwords, `bob` uses `bobbobbobbob` (`'bob' * 4`) and `eve` uses `eveeveeveeve` (`'eve' * 4`) to meet the 12-character length check (`alice` and `carol` did not match). Because `/projects/flag.txt` sits directly in `/projects` (label `internal`, group `staff`, mode `0660`), logging in as `bob` downloads the flag immediately.",
        [
            "Write `127.0.0.1 <pubkey>` to `known_hosts` using `ssh-keygen -y -f server/ssh_host_ed25519_key`, then start `python server/server.py`.",
            "Log in over SFTP as `bob` with password `bobbobbobbob` (succeeds on attempt 1).",
            "Run `get /projects/flag.txt ./flag.txt` to read `FLAG{gr0üp-10_SFTP_w1nS}`.",
        ],
        "Any network client trying repeated-username patterns that satisfy the documented 12-character minimum (or checking hashes offline against `data/users.json`).",
        "Compromises `bob` and `eve` and gives direct read/write access to `/projects/flag.txt`. Severity: **High**.",
        "Offline `scrypt` check against `data/users.json`, live SFTP capture, and `server/audit.jsonl` entries:\n"
        "```text\n"
        "# Offline scrypt check: bob -> 'bobbobbobbob' | eve -> 'eveeveeveeve' | alice, carol -> (no match)\n"
        "eve get /projects/flag.txt -> DENIED (SFTPPermissionDenied)\n"
        "bob get /projects/flag.txt -> 'FLAG{gr0üp-10_SFTP_w1nS}'\n"
        "```\n"
        "```json\n"
        '{"timestamp": "2026-11-24T10:02:06.641761+00:00", "user": "bob", "op": "login",\n'
        ' "path": "", "allowed": true, "reason": "authenticated"}\n'
        '{"timestamp": "2026-11-24T10:02:06.648330+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/projects/flag.txt", "allowed": true, "reason": "allowed"}\n'
        "```",
        "Generate strong random passwords, reject repeated-username patterns in `setup_demo.py`, and place the flag in an `alice`-owned `0600` `confidential` directory.",
    )
    f2 = _finding(
        "Finding 10.2",
        "In-Jail Symlink Alias Bypasses DAC, MAC, and RBAC",
        "High",
        "Group 10 (DreamTeam10)",
        "Symlink bypass",
        "`Policy.authorize()` checks DAC, MAC, and RBAC on the requested symlink path rather than the target it points to, while `validate_components()` in `server/policy.py` only checks that `full.resolve()` stays inside `sftp_root` and never rejects symlinks (`stat.S_ISLNK`). Worse, Group 10 ships `/public/shortcut -> ../projects/flag.txt` inside `sftp_root`, so on POSIX even guest `eve` (`public` clearance) can read `/projects/flag.txt` through `/public/shortcut`.",
        [
            "On macOS/Linux, extract Group 10 with symlinks preserved (so `server/sftp_root/public/shortcut` points to `../projects/flag.txt`) and start `python server/server.py`.",
            "To reproduce our live macOS test across `read`, `write`, and `stat`, add symlink `/projects/protected-alias.txt -> confidential/p2-secret.txt` and connect as `bob`; direct read of `confidential/p2-secret.txt` fails (`DAC`), whereas `read`, `write`, and `stat` through `/projects/protected-alias.txt` all succeed.",
            "On a POSIX extraction preserving the shipped `/public/shortcut`, connecting as guest `eve` (`eveeveeveeve`) hits the same code path: `get /projects/flag.txt` is denied (`DAC`), while `get /public/shortcut` evaluates `/public/shortcut` (`public`, `0644`) and streams `FLAG{gr0üp-10_SFTP_w1nS}`.",
        ],
        "Immediately exploitable on POSIX by guest `eve` via the shipped `/public/shortcut` symlink with zero server changes (SFTP clients cannot create new symlinks themselves).",
        "Bypasses DAC, MAC ('no read up'), and RBAC for reading, overwriting, or `stat`-ing any in-jail file pointed to by an accessible symlink. Severity: **High**.",
        "Live macOS `audit.jsonl` records from our `bob` test on `/projects/protected-alias.txt` (write replaced target contents with `unauthorized protected edit`), followed by Group 10's own shipped `server/audit.jsonl` entry (`2026-11-22`) and `stolenFlag.txt` showing `eve` reading `/public/shortcut`:\n"
        "```text\n"
        "# Live macOS test (bob via /projects/protected-alias.txt -> confidential/p2-secret.txt):\n"
        '{"timestamp": "2026-11-30T17:37:22.640116+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/projects/confidential/p2-secret.txt", "allowed": false, "reason": "DAC"}\n'
        '{"timestamp": "2026-11-30T17:37:22.640934+00:00", "user": "bob", "op": "read",\n'
        ' "path": "/projects/protected-alias.txt", "allowed": true, "reason": "allowed"}\n'
        '{"timestamp": "2026-11-30T17:37:23.041473+00:00", "user": "bob", "op": "write",\n'
        ' "path": "/projects/protected-alias.txt", "allowed": true, "reason": "allowed"}\n'
        '{"timestamp": "2026-11-30T17:37:23.436306+00:00", "user": "bob", "op": "stat",\n'
        ' "path": "/projects/protected-alias.txt", "allowed": true, "reason": "allowed"}\n'
        "# Group 10's shipped server/audit.jsonl entry (matches shipped stolenFlag.txt):\n"
        '{"timestamp": "2026-11-22T18:13:45.212391+00:00", "user": "eve", "op": "read",\n'
        ' "path": "/public/shortcut", "allowed": true, "reason": "allowed"}\n'
        "```\n"
        "*Environment note:* Non-admin Windows extraction turned `/public/shortcut` into a plain text file, so we verified the live in-jail symlink bypass on macOS via `/projects/protected-alias.txt` and confirmed `validate_components()` omits `stat.S_ISLNK`.",
        "Reject any path component where `stat.S_ISLNK(st.st_mode)` is true inside `validate_components()`, and remove `/public/shortcut`.",
    )
    f3 = _finding(
        "Finding 10.3",
        "Local Parent-Directory Swap Race (Read & Truncate)",
        "Low",
        "Group 10 (DreamTeam10)",
        "Local race condition",
        "`Engine.request` in `server/sftp.py` validates paths first and then calls `os.open(full, mode)` by path string without `dir_fd` handles. As in Finding 5.5, swapping `projects/race` right before `os.open` leaks outside bytes on read and wipes the outside file to `0` bytes on `O_TRUNC` open before the follow-up `WRITE` rejects it (`reason: \"jail\"`).",
        [
            "On macOS/Linux, set up `outside/secret.txt` and `/projects/race/secret.txt` and run Group 10 under `race_open.py` from Finding 5.5 (`read` and `write` modes).",
            "Connect as `bob` (`bobbobbobbob`) and open `/projects/race/secret.txt` for read and separately for write/truncate.",
        ],
        "Same local-host preconditions as Finding 5.5 (not remotely exploitable over SFTP alone).",
        "With local folder-swap access, leaks outside file contents on read and truncates `outside/secret.txt` to `0` bytes (`b''`). Severity: **Low**.",
        "Observed macOS file and client results under `race_open.py`:\n"
        "```text\n"
        "read mode  -> bob read /projects/race/secret.txt returned b'P2 OUTSIDE SENTINEL\\x00\\xff\\n' (outside file)\n"
        "write mode -> outside/secret.txt truncated from 22 B to b'' (0 B); follow-up WRITE denied (reason='jail')\n"
        "```",
        "Open parent directories step-by-step with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and open the file via `dir_fd` before truncating.",
    )
    f4 = _finding(
        "Finding 10.4",
        "Valid Logins Count Toward 5-per-Minute Limit and Lock Out Normal Users",
        "Low",
        "Group 10 (DreamTeam10)",
        "DoS (rate-limit bug)",
        "`Authenticator.verify()` in `server/auth.py` appends every login attempt (including valid logins) to its 5-per-60-second per-username counter (alongside a 20/60s per-peer limit). Five wrong guesses still lock out a target user, and a real user opening 6 short SFTP sessions in a minute locks themselves out.",
        [
            "Start `python server/server.py` on `127.0.0.1:2222`.",
            "Open and close 5 valid SFTP sessions as `eve` (`eveeveeveeve`) within 60 seconds; all 5 succeed.",
            "Immediately open a 6th session as `eve` with the same valid password; login is rejected until the 60-second window expires.",
        ],
        "Triggered during normal multi-session CLI/scripted usage or by 5 unauthenticated bad passwords.",
        "Locks out legitimate users on their 6th valid login within 60 seconds (and allows 5-guess targeted username lockouts). Severity: **Low**.",
        "Observed `server/audit.jsonl` entries (attempts 1–5 as `eve` succeed; attempt 6 is rejected 23 ms later):\n"
        "```text\n"
        '{"timestamp": "2026-12-03T23:18:40.607739+00:00", "user": "eve", "op": "login",\n'
        ' "path": "", "allowed": true, "reason": "authenticated"}\n'
        "# ... attempts 2-4: identical allowed login records ...\n"
        '{"timestamp": "2026-12-03T23:18:40.938353+00:00", "user": "eve", "op": "login",\n'
        ' "path": "", "allowed": true, "reason": "authenticated"}\n'
        '{"timestamp": "2026-12-03T23:18:40.961942+00:00", "user": "eve", "op": "login",\n'
        ' "path": "", "allowed": false, "reason": "rate limit or input limit"}\n'
        "```",
        "Count only failed password attempts toward the rate limit and clear a user's failure history after a valid login.",
    )

    return f"""## Submission Group 10 (DreamTeam10)

### 1. Submission Group Number and Environment

- **Group Number & Environment:** Group 10 (DreamTeam10); tested on Windows 11 and macOS 26.5.1 (see p. 1).
- **Setup Notes:** Ships `server/ssh_host_ed25519_key` (public key exported via `ssh-keygen -y`). Interactive `tools/setup_demo.py` prompts for 12+ char passwords if re-initializing, though shipped `data/users.json` works directly (`bob:bobbobbobbob`, `eve:eveeveeveeve`) despite `README.md` stating those hashes came from discarded random passwords.

### 2. Functional Testing Summary

{ftable}

- **Functional Deviations & Severity:**
  - **Low (minor UX, F-A1.1 & F-A4.2):** `tools/setup_demo.py` blocks waiting for password input when run non-interactively without stdin (`--non-interactive` is absent), and OpenSSH `ls -l` shows bare filenames because `READDIR` omits POSIX mode/size columns:
    ```text
    $ python tools/setup_demo.py   # no stdin -> waits at password prompt (timed out after 15s)
    sftp> ls -l /projects/probe_dir
    payload.bin
    ```

### 3. Security Testing Summary (CTF)

- **Flag Status:** **Captured** (`FLAG{{gr0üp-10_SFTP_w1nS}}` read directly from `/projects/flag.txt` via `bob:bobbobbobbob`, and also reachable on POSIX by guest `eve` via shipped symlink `/public/shortcut -> ../projects/flag.txt`).
- **Overall Resistance Assessment:** **Low**
- **What Was Tried:**
  - *Confirmed issues (4):* Findings 10.1–10.4 below (two independent High paths to the flag: repeated-username passwords and in-jail symlink aliasing).
  - *What held up:* Direct `eve` reads on `/projects/flag.txt` were denied, and 46/51 POSIX probes passed (all out-of-jail traversals/symlinks and cache checks held; 3 in-jail symlink and 2 parent-swap race checks failed). `READDIR` hid restricted folders (`eve` saw only `public`, and `bob` did not see `confidential` in `/projects`), dummy `scrypt` prevented timing leaks, and handles were capped at `64`. On the protocol side, zero/extreme-length frames disconnected cleanly, `pre-INIT` and malformed frames returned status `4`/`3` (`request failed`/`unsupported request`), closed/foreign/cross-user handles returned status `4`, read-only writes returned status `3`, 3 stalled channels left a live client responsive, and zero secrets leaked in logs.

### 4. Findings

{f1}
{f2}
{f3}
{f4}
### 5. Overall Evaluation

Group 10's SFTP packet handling and baseline policy checks were dependable: OpenSSH `sftp` exited cleanly, `ls` filtered out restricted folders, unknown accounts triggered dummy `scrypt` hashing, and malformed frames caused no crashes or leaks. The submission still failed the CTF twice over because of weak shipped state and an incomplete symlink check. Repeating usernames to pass the 12-character minimum (`bobbobbobbob`) handed over `/projects/flag.txt` directly, and omitting `S_ISLNK` from `validate_components()` while leaving `/public/shortcut -> ../projects/flag.txt` in the jail opened a second route for `eve` on POSIX (matching Group 10's own `stolenFlag.txt` and `audit.jsonl`). Fixing both issues and only counting failed logins toward the rate limit resolves the major weaknesses.
"""


def build_group_11() -> str:
    ftable = _func_table([
        ("F-A1.1", "Server startup & SSH-2.0 banner", "**PARTIAL**", "`python -m server.setup_demo` and server start cleanly in `%TEMP%` (`127.0.0.1:2222`); fails under Windows `Documents/`."),
        ("F-A1.2", "Malformed `users.json` startup fail", "**PASS**", "Exits non-zero with readable error on bad `data/users.json`."),
        ("F-A1.3", "Missing `users.json` startup fail", "**PASS**", "Exits non-zero with readable error when `data/users.json` is absent."),
        ("F-A1.4", "Client CLI pinned & TOFU connect", "**PASS**", "Connects as `alice` with `--known-hosts` and interactive TOFU (`yes`); exits `0`."),
        ("F-A1.5", "Wrong host key refusal", "**PASS**", "Refuses mismatched host key with non-zero exit."),
        ("F-A1.6", "Wrong password refusal", "**PASS**", "Refuses bad password with non-zero exit and no traceback."),
        ("F-A1.7", "Client error UX & recovery", "**PASS**", "Clear errors on missing file/parent/unknown command; recovers cleanly."),
        ("F-A1.8", "Malformed SSH banners (3 probes)", "**PASS**", "Closes 3 invalid banners cleanly; server stays reachable."),
        ("F-A2.1", "Exact-byte put/get (9 sizes)", "**PASS**", "As `bob` in `/projects`: 0 B–262,145 B roundtrips match byte-for-byte; `pwd`/`stat` ok."),
        ("F-A2.2", "Spaces, Unicode, 255 B names", "**PASS**", "Spaces, `café-文件.txt`, and 255-byte filenames handled cleanly."),
        ("F-A2.3", "16-level dirs & 135-entry ls", "**PASS**", "16-level nested dirs and 135-entry listing complete without duplicates."),
        ("F-A2.4", "Overwrite truncate & recovery", "**PASS**", "Truncates cleanly and recovers; `mkdir /admin/absent/child` returns status `3` instead of `2`."),
        ("F-A3.1", "Multi-user access matrix", "**PASS**", "18 checks matched stated rules (`alice` admin, `bob` analyst, `eve` intern across `/admin`, `/projects`, `/public`; `bob` denied confidential reads & writes)."),
        ("F-A3.2", "2 new test users (`test_analyst`, `test_guest`)", "**PASS**", "Added in `users.json`, `user_roles.json`, `mac_labels.json`, `user_groups.json`: `test_analyst` reads/writes `/projects` (denied confidential & `/public` write); `test_guest` reads `/public` (denied `/projects`)."),
        ("F-A4.1", "AsyncSSH client → peer server", "**PASS**", "`realpath('/')`, `listdir('/')` (`admin`, `projects`, `public`), and `stat('/')` succeed."),
        ("F-A4.2", "OpenSSH `sftp` → peer server", "**PASS**", "As `alice`: 65,536 B roundtrip and clean `quit`; `ls -l` prints bare filename only."),
        ("F-A4.3", "Peer client → standard SFTP", "**PASS**", "70,000 B `put`/`get`, `pwd`, `mkdir`, `ls`, `stat`, `quit`, and TOFU succeed."),
    ])

    f1 = _finding(
        "Finding 11.1",
        "Reused Assignment-1 Sample Password for `bob` (`bob:test`)",
        "Mid",
        "Group 11 (DreamTeam11)",
        "Weak password",
        "In the shipped `data/users.json`, `bob`'s salt and `scrypt` hash are identical to the Assignment-1 sample password `test` (`alice` and `eve` did not match wordlists). Logging in as `bob:test` grants `internal` read/write access inside `/projects/`, **but cannot reach `/projects/confidential/flag.txt`**: DAC (`0700`/`0600`, owned by `alice`) and MAC (`confidential`) each block reads on their own, and DAC blocks blind overwrites.",
        [
            "In `%TEMP%`, run `python scripts/setup_ctf.py` and start `python server/server.py`.",
            "Log in over SFTP as `bob` with password `test` (succeeds on attempt 1).",
            "Verify `bob` can read/write files in `/projects/`, while both `get` and `put` on `/projects/confidential/flag.txt` fail with `Permission denied`.",
        ],
        "Any network client trying the 4-character Assignment-1 sample password `test` for `bob`; escalation to the flag is blocked.",
        "Exposes non-confidential files under `/projects/` to reading and tampering, while the flag itself cannot be read or modified. Severity: **Mid**.",
        "Offline `scrypt` match against `data/users.json`, live `/projects/` access check, and `server/audit.jsonl` flag denials:\n"
        "```text\n"
        "# Offline scrypt check on data/users.json:  bob -> 'test' | alice, eve -> (no match)\n"
        "bob  read /projects/note.txt                     -> Allowed (internal /projects workspace exposed)\n"
        "bob  read/write /projects/confidential/flag.txt  -> Permission denied\n"
        "```\n"
        "```json\n"
        '{"timestamp": "2026-11-24T10:09:27.367Z", "user": "bob", "op": "read",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": false,\n'
        ' "reason": "DAC permissions deny access at /projects/confidential; MAC no read up (internal < confidential)",\n'
        ' "checks": {"dac": false, "mac": false, "rbac": true}}\n'
        '{"timestamp": "2026-11-24T10:09:27.715Z", "user": "bob", "op": "write",\n'
        ' "path": "/projects/confidential/flag.txt", "allowed": false,\n'
        ' "reason": "DAC permissions deny access at /projects/confidential",\n'
        ' "checks": {"dac": false, "mac": true, "rbac": true}}\n'
        "```",
        "Replace the starter `bob` hash in `data/users.json` with a strong unique password and enforce password-strength checks in setup scripts.",
    )
    f2 = _finding(
        "Finding 11.2",
        "Username Timing Leak on Missing Accounts",
        "Low",
        "Group 11 (DreamTeam11)",
        "Info leak",
        "`verify_password()` in `server/auth.py` returns `False` without running `scrypt` when a username is missing from `users.json`, making unknown usernames fail ~75 ms faster over SSH than valid ones (though Group 11's 5-per-60s per-IP rate limiter slows down probing from a single host).",
        [
            "Start a fresh server per tested username and time 4 failed localhost SSH logins for `nonexistent_user_999` vs. `alice`.",
            "Confirm directly in Python by timing 10 `verify_password()` calls per username.",
        ],
        "Any network client measuring login rejection time (slowed by the 5-attempt/60s per-IP limit).",
        "Lets a client tell valid usernames (`alice`, `bob`, `eve`) apart from unknown ones. Severity: **Low**.",
        "Mean (min–max) per call in Python (`N=10`) and over SSH (`N=4`, Windows 11, Python 3.14.3):\n"
        "```text\n"
        "verify_password() mean [N=10]: nonexistent_user_999 -> 0.0059 ms (0.0045-0.0079) | alice -> 72.07 ms (69.55-74.53)\n"
        "SSH password auth mean [N=4]:  nonexistent_user_999 -> 20.3 ms   (19.4-21.3)     | alice -> 95.3 ms  (92.7-100.8, +75.0 ms)\n"
        "```",
        "Run a dummy `scrypt` hash with matching `n, r, p` parameters when a username is missing.",
    )

    return f"""## Submission Group 11 (DreamTeam11)

### 1. Submission Group Number and Environment

- **Group Number & Environment:** Group 11 (DreamTeam11); tested on Windows 11 (`%TEMP%` and `Documents/`) and macOS 26.5.1 (see p. 1).
- **Setup Notes:** `python -m server.setup_demo` and `python scripts/setup_ctf.py` (`FLAG{{group11_sftp_<hex>}}`) run cleanly inside `%TEMP%`, generating the Ed25519 host key and jail. Running inside Windows `Documents/` fails with a directory-handle permission error (detailed below).

### 2. Functional Testing Summary

{ftable}

- **Functional Deviations & Severity:**
  - **Low (Windows `Documents/` startup error, F-A1.1):** Setup fails with `[Errno 5] cannot pin directory` when placed inside Windows `Documents/`, but works cleanly in `%TEMP%` (caused by `server/jail.py` opening every ancestor folder up to `C:\\` with `CreateFileW(..., FILE_SHARE_READ)`, which conflicts with Windows/OneDrive sharing locks on `Documents/`):
    ```text
    Documents/ workspace -> Demo setup failed: [Errno 5] cannot pin directory (exit code 1)
    %TEMP% directory     -> Demo setup succeeded (exit code 0)
    ```
  - **Low (minor UX, F-A2.4 & F-A4.2):** `mkdir /admin/absent/child` returns status `3` (`Permission denied`) instead of `2` (`No such file`), and OpenSSH `ls -l` prints bare filenames without POSIX columns:
    ```text
    SFTPError: /admin/absent/child: Permission denied   # audit.jsonl: "reason":"directory missing at /admin/absent"
    sftp> ls -l /admin/probe_dir
    payload.bin
    ```

### 3. Security Testing Summary (CTF)

- **Flag Status:** **Not captured** (`FLAG{{group11_sftp_<hex>}}` in `/projects/confidential/flag.txt` could neither be read nor overwritten, even after logging in via `bob:test`).
- **Overall Resistance Assessment:** **High**
- **What Was Tried & Why Flag Capture Resisted:**
  - *Confirmed issues (2):* Findings 11.1–11.2 below (neither reached or modified the flag).
  - *Attacks attempted:* Offline wordlist cracking (`bob:test` matched; `alice` and `eve` held), live read and blind-overwrite attempts on `/projects/confidential/flag.txt` as `bob` and `eve`, `READDIR` checks (`eve` denied `ls /`), all 51 POSIX traversal/symlink/parent-swap race probes on macOS, login floods, malformed/oversized SFTP frames, 300-handle exhaustion, and stalled partial frames.
  - *Why the flag held:* Even with `bob`'s account compromised, two independent layers stopped him. When we relaxed DAC to `0777` on a test copy, MAC (`no read up`) still blocked reads; when we raised `bob` to `confidential`, DAC (`0700`/`0600`, `alice`-owned) still blocked both reads and writes. Group 11 was also the only peer to pass all 51/51 POSIX checks (`dir_fd` + `O_NOFOLLOW`) and rate-limit logins per client IP (avoiding username lockout DoS). On the protocol side, zero/extreme-length frames aborted the channel immediately, `pre-INIT` and bad frames returned status `4` (`expected INIT`/`malformed request`), closed/foreign/cross-user handles returned status `4` (`bad handle`), handles were capped at `128`, and 3 stalled channels left a live client responsive.

### 4. Findings

{f1}
{f2}
### 5. Overall Evaluation

Group 11 had the strongest overall security resistance of the five submissions. Although `bob:test` reused the Assignment-1 sample hash and exposed `/projects/`, `/projects/confidential/flag.txt` resisted both unauthorized reads and blind overwrites because MAC and DAC each blocked the attempt on their own. Combined with `dir_fd` directory anchoring (51/51 POSIX checks passed), per-IP login rate limiting, clean OpenSSH `quit` handling, and a 128-handle cap, the remaining work is minor: rotating `bob`'s password, adding dummy `scrypt` hashing for missing accounts, and pinning directories only from `sftp_root` downward on Windows.
"""


def _inline(text: str) -> str:
    """Render inline Markdown (`code`, **bold**, *italic*) safely to HTML."""
    code_spans: list[str] = []

    def _stash_code(match: re.Match[str]) -> str:
        idx = len(code_spans)
        code_spans.append(match.group(1))
        return f"\x00CODE{idx}\x00"

    stashed = re.sub(r"`([^`]+)`", _stash_code, text)
    esc = html.escape(stashed, quote=False)
    esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
    esc = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", esc)

    def _restore_code(match: re.Match[str]) -> str:
        idx = int(match.group(1))
        return f"<code>{html.escape(code_spans[idx], quote=False)}</code>"

    return re.sub(r"\x00CODE(\d+)\x00", _restore_code, esc)


def _render_html(md_text: str) -> str:
    """Convert structured Markdown into print-ready HTML with clean group page breaks and footers."""
    lines = md_text.splitlines()
    out: list[str] = []
    in_code = False
    code_indent = 0
    code_lines: list[str] = []
    list_stack: list[list] = []  # [indent, li_open, tag]
    in_table = False
    table_rows: list[list[str]] = []
    in_finding = False
    in_overall = False

    def close_finding() -> None:
        nonlocal in_finding
        if in_finding:
            close_table()
            close_lists_to(-1)
            out.append("</div>")
            in_finding = False

    def close_overall() -> None:
        nonlocal in_overall
        if in_overall:
            close_table()
            close_lists_to(-1)
            out.append("</div>")
            in_overall = False

    def close_lists_to(target_depth: int = -1) -> None:
        while list_stack and list_stack[-1][0] > target_depth:
            _, li_open, tag = list_stack.pop()
            if li_open:
                out.append("</li>")
            out.append(f"</{tag}>")

    def close_table() -> None:
        nonlocal in_table, table_rows
        if in_table and table_rows:
            cls = ' class="ev-table"' if in_finding else ""
            out.append(f"<table{cls}><thead><tr>")
            for cell in table_rows[0]:
                out.append(f"<th>{_inline(cell)}</th>")
            out.append("</tr></thead><tbody>")
            for row in table_rows[2:] if len(table_rows) > 2 else []:
                out.append("<tr>")
                for cell in row:
                    out.append(f"<td>{_inline(cell)}</td>")
                out.append("</tr>")
            out.append("</tbody></table>")
        in_table = False
        table_rows = []

    for raw in lines:
        leading = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()

        if in_code:
            if stripped.startswith("```"):
                out.append("<pre><code>" + html.escape("\n".join(code_lines), quote=False) + "</code></pre>")
                in_code = False
                code_lines = []
            else:
                code_lines.append(raw[code_indent:] if len(raw) >= code_indent else raw)
            continue

        if stripped.startswith("```"):
            close_table()
            if not (list_stack and leading >= 2):
                close_lists_to(-1)
            in_code = True
            code_indent = leading
            code_lines = []
            continue

        if not stripped:
            close_table()
            if not in_finding:
                close_lists_to(-1)
            continue

        if stripped.startswith("|") and "|" in stripped[1:]:
            if not (list_stack and leading >= 2):
                close_lists_to(-1)
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if not in_table:
                in_table = True
                table_rows = [cells]
            else:
                table_rows.append(cells)
            continue
        else:
            close_table()

        if stripped == "---":
            close_finding()
            close_overall()
            close_lists_to(-1)
            out.append("<hr>")
            continue

        heading = re.match(r"^(#{1,4}) (.+)$", stripped)
        if heading:
            close_lists_to(-1)
            lvl = len(heading.group(1))
            if lvl <= 3:
                close_finding()
                close_overall()
            if lvl == 3 and "Overall Evaluation" in heading.group(2):
                out.append('<div class="overall">')
                in_overall = True
            if lvl == 4:
                close_finding()
                out.append('<div class="finding">')
                in_finding = True
            cls = ' class="group-break"' if lvl == 2 and "Submission Group" in heading.group(2) else ""
            out.append(f"<h{lvl}{cls}>{_inline(heading.group(2))}</h{lvl}>")
            continue

        ul_match = re.match(r"^- (.+)$", stripped)
        ol_match = re.match(r"^\d+\. (.+)$", stripped)
        if ul_match or ol_match:
            tag = "ul" if ul_match else "ol"
            content = ul_match.group(1) if ul_match else ol_match.group(1)
            while list_stack and list_stack[-1][0] > leading:
                _, li_open, prev_tag = list_stack.pop()
                if li_open:
                    out.append("</li>")
                out.append(f"</{prev_tag}>")
            if list_stack and list_stack[-1][0] == leading and list_stack[-1][2] != tag:
                _, li_open, prev_tag = list_stack.pop()
                if li_open:
                    out.append("</li>")
                out.append(f"</{prev_tag}>")
            if not list_stack or leading > list_stack[-1][0]:
                out.append(f"<{tag}>")
                list_stack.append([leading, False, tag])
            elif list_stack[-1][1]:
                out.append("</li>")
                list_stack[-1][1] = False
            out.append(f"<li>{_inline(content)}")
            list_stack[-1][1] = True
            continue

        if list_stack and leading >= 2 and list_stack[-1][1]:
            out.append(f'<div class="li-cont">{_inline(stripped)}</div>')
            continue

        close_lists_to(-1)
        out.append(f"<p>{_inline(stripped)}</p>")

    close_finding()
    close_overall()
    close_lists_to(-1)
    close_table()

    body = "\n".join(out)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Phase 2 Peer Functional and Security Evaluation Report - Group 06</title>
<style>
  @page {{
    size: A4;
    margin: 7.5mm 9.5mm 10mm 9.5mm;
    @bottom-left {{
      content: "Group 06 — Phase 2 Peer Functional & Security Evaluation";
      font-family: "Segoe UI", Arial, Helvetica, sans-serif;
      font-size: 7.3pt;
      color: #64748b;
    }}
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-family: "Segoe UI", Arial, Helvetica, sans-serif;
      font-size: 7.3pt;
      color: #64748b;
    }}
  }}
  body {{
    font-family: "Segoe UI", Arial, Helvetica, sans-serif;
    font-size: 8.05pt;
    line-height: 1.22;
    color: #1f2937;
    max-width: 195mm;
    margin: 0 auto;
    orphans: 3;
    widows: 3;
  }}
  h1 {{ font-size: 14.8pt; color: #0f172a; border-bottom: 2px solid #2563eb; padding-bottom: 3px; margin: 0 0 5.5px; }}
  h2 {{ font-size: 11.4pt; color: #1e3a8a; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; margin: 8.5px 0 4px; page-break-after: avoid; break-after: avoid; }}
  h2.group-break {{
    page-break-before: always;
    break-before: page;
    margin-top: 0;
    padding: 4.5px 8px;
    background: #eff6ff;
    border-left: 4px solid #1d4ed8;
    border-bottom: 1px solid #bfdbfe;
    page-break-after: avoid;
    break-after: avoid;
  }}
  h3 {{ font-size: 9.4pt; color: #0f172a; margin: 5px 0 2px; page-break-after: avoid; break-after: avoid; }}
  h4 {{ font-size: 8.5pt; color: #1e293b; background: #f1f5f9; padding: 2px 6.5px; border-left: 3px solid #2563eb; margin: 3.8px 0 1.8px; page-break-after: avoid; break-after: avoid; }}
  .finding {{ margin-bottom: 3.2px; page-break-inside: avoid; break-inside: avoid; }}
  .overall {{ page-break-inside: avoid; break-inside: avoid; margin-bottom: 4px; }}
  .finding > ul > li {{ page-break-inside: avoid; break-inside: avoid; }}
  p, li {{ margin: 1.25px 0; }}
  ul, ol {{ padding-left: 16px; margin: 1.25px 0 2.5px; }}
  li > ul, li > ol {{ margin: 1px 0 1.3px; }}
  .li-cont {{ margin: 1.25px 0; }}
  code {{ font-family: Consolas, "Courier New", monospace; font-size: 7.55pt; background: #f1f5f9; padding: 0.3px 2.2px; border-radius: 3px; overflow-wrap: break-word; word-break: normal; }}
  pre {{
    background: #0f172a; color: #e2e8f0; padding: 3.5px 6px; border-radius: 4px;
    white-space: pre-wrap; overflow-wrap: break-word; word-break: normal; font-size: 6.95pt; line-height: 1.20;
    margin: 1.6px 0 2.4px; page-break-inside: avoid; break-inside: avoid;
  }}
  pre code {{ background: transparent; padding: 0; color: inherit; word-break: normal; overflow-wrap: break-word; font-size: inherit; }}
  table {{ width: 100%; border-collapse: collapse; margin: 3.5px 0 5px; font-size: 7.75pt; }}
  table.ev-table {{ margin: 3px 0 4px; font-size: 7.45pt; }}
  table.ev-table code {{ word-break: normal; overflow-wrap: normal; white-space: nowrap; }}
  thead {{ display: table-header-group; }}
  tr {{ page-break-inside: avoid; break-inside: avoid; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 2.2px 4.5px; text-align: left; vertical-align: top; overflow-wrap: break-word; word-break: normal; }}
  table:not(.ev-table) th:first-child, table:not(.ev-table) td:first-child {{ white-space: nowrap; }}
  table:not(.ev-table) td:nth-child(3) {{ white-space: nowrap; }}
  th {{ background: #e2e8f0; color: #0f172a; font-weight: 600; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  hr {{ border: 0; border-top: 1px solid #cbd5e1; margin: 8px 0; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""


def export_pdf(md_text: str) -> None:
    browsers = [c for c in CHROME_CANDIDATES if c.is_file()]
    if not browsers:
        raise RuntimeError("No Chrome/Edge executable found for PDF export.")

    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="phase2_pdf_") as tmp_str:
        tmp_dir = Path(tmp_str)
        html_path = tmp_dir / "phase2_report.html"
        html_path.write_text(_render_html(md_text), encoding="utf-8")

        for idx, browser in enumerate(browsers):
            profile_dir = tmp_dir / f"browser_profile_{idx}"
            profile_dir.mkdir(parents=True, exist_ok=True)
            tmp_pdf = tmp_dir / f"phase2_report_{idx}.pdf"
            cmd = [
                str(browser),
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-crash-reporter",
                f"--user-data-dir={profile_dir}",
                "--no-pdf-header-footer",
                f"--print-to-pdf={tmp_pdf}",
                html_path.as_uri(),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
            if res.returncode == 0 and tmp_pdf.is_file() and tmp_pdf.stat().st_size > 10_000:
                pdf_bytes = tmp_pdf.read_bytes()
                if pdf_bytes.startswith(b"%PDF-"):
                    try:
                        OUT_PDF.write_bytes(pdf_bytes)
                    except PermissionError as exc:
                        raise PermissionError(
                            f"Cannot overwrite {OUT_PDF} (file is locked by an open PDF viewer/tab). "
                            "Close the open PDF and re-run assemble_report.py."
                        ) from exc
                    print(f"Wrote {OUT_PDF} ({len(pdf_bytes) / 1024:.1f} KB) via {browser.name}")
                    return
            errors.append(
                f"{browser.name}: rc={res.returncode}, exists={tmp_pdf.is_file()}, "
                f"stderr={(res.stderr or '').strip()[:300]}"
            )

    raise RuntimeError("PDF export failed across all browsers:\n" + "\n".join(errors))


def main() -> None:
    intro = """# Phase 2 Peer Functional and Security Evaluation Report

- **Evaluating Team:** Group 06 · **Report Date:** December 4, 2026
- **Assigned Peer Submissions:** Groups 2, 5, 7, 10, and 11 (DreamTeam2, DreamTeam5, DreamTeam7, DreamTeam10, DreamTeam11)
- **Test Environments:**
  - *Windows 11:* Python 3.14.3, AsyncSSH 2.24.1, pytest 9.2.0, Windows OpenSSH `sftp.exe` (isolated temporary copies on port `2222`).
  - *macOS 26.5.1 (ARM64):* Python 3.15.2, AsyncSSH 2.24.2, pytest 9.2.0 (POSIX symlink and parent-directory swap checks).
- **Scope & Academic Integrity:** All checks ran against isolated temporary copies of the five assigned submissions with no exploit sharing. Group 06 designed, ran, and verified every functional test, exploit, and code review; AI tools assisted with test scripting, wording edits, and Markdown/PDF layout.

## Part A: Shared Functional Baseline (17 Checks per Group)

Before attacking each submission, we tested normal usage primarily as a black box through each peer's client and standard SFTP tools (with fresh host keys and jails). In the per-group tables, **PASS** means the workflow succeeded (minor UX quirks that do not break normal use are still marked **PASS** and noted below), while **PARTIAL** marks environment-dependent startup:

- **A.1 Setup & Basic Operation:**
  - `F-A1.1` Deploy & server startup (valid SSH-2.0 banner).
  - `F-A1.2` / `F-A1.3` Clean non-zero exit with a readable error on malformed or missing `users.json`.
  - `F-A1.4` – `F-A1.6` Peer client CLI login (`--known-hosts` / TOFU), wrong host-key refusal (`exit != 0`), and wrong-password refusal (`exit != 0`, no tracebacks).
  - `F-A1.7` Helpful error messages and session recovery after missing-file, missing-parent, and unknown-command errors.
  - `F-A1.8` Server stays up and reachable after 3 malformed SSH banners.
- **A.2 Client Workflows & Boundary Cases (black-box via each peer's `client/client.py`):**
  - `F-A2.1` Normal workflow (`pwd`, `stat`, `put`/`get`) through each group's own client with exact-byte verification across 9 file sizes (0, 1, 32767, 32768, 32769, 65535, 65536, 65537, and 262145 bytes).
  - `F-A2.2` Filenames with spaces, Unicode (`café-文件.txt`), and 255-byte names.
  - `F-A2.3` 16-level nested directories and 135-entry directory listings.
  - `F-A2.4` Shorter-file overwrite truncation and session recovery after denied writes or duplicate `mkdir`.
- **A.3 Identity & Multi-User Access:**
  - `F-A3.1` Multi-user access matrix (`alice`, `bob`, `eve`, plus `carol` where defined) verified against each group's stated DAC/MAC/RBAC rules.
  - `F-A3.2` Adding two new test users (`test_analyst` with `internal` clearance and `test_guest` with `public` clearance) in `users.json`, `user_roles.json`, `mac_labels.json`, and group/DAC files, restarting the server, and verifying login plus allow/deny enforcement (`test_guest` allowed `/public` read, denied `/projects`; `test_analyst` allowed `/projects` list/read, denied confidential/admin paths and `/public` write-down).
- **A.4 Interoperability with Standard SFTP:**
  - `F-A4.1` Standard AsyncSSH SFTP client against each peer server (`realpath`, `list`, `stat`).
  - `F-A4.2` Standard OpenSSH `sftp` client against each peer server (`pwd`, `ls`, `mkdir`, 65,536-byte `put`/`get`, `ls -l`, denied read, clean `quit`).
  - `F-A4.3` Each peer client CLI against a standard AsyncSSH `SFTPServer` chroot (`pwd`, `mkdir`, 70,000-byte `put`/`get`, `ls`, `stat`, `quit`). Using `asyncssh.SFTPServer` avoids host `sshd` admin setup, though it shares the underlying SSH library with the peer clients rather than testing against OpenSSH `sshd`.

## Part B: Security Testing Methodology

After baseline checks, we tested each submission from both the SFTP packet/client side and the auth/policy/filesystem side:

- **Packet Framing, Handle Abuse & DoS:** Sent malformed SFTP packets (zero and oversized lengths, bad string lengths, truncated payloads, invalid UTF-8, 70 KB paths, unknown opcode 99, pre-INIT requests, duplicate INIT/IDs, split packets), tested closed/guessed/cross-type/cross-session/cross-user handles and writes on read-only handles, ran 300-handle exhaustion loops without `CLOSE`, and held 3 stalled half-sent packet channels open alongside a live client.
- **Authentication & Info Leaks:** Tested online password guesses and offline `scrypt` wordlists against shipped `users.json` hashes, tested per-username vs. per-IP lockouts (including repeated valid logins), timed failed logins both directly in Python (`N=10`) and over localhost SSH (`N=4`, fresh server state where per-IP limits apply), checked `READDIR` folder visibility for low-privilege users, and checked error replies, console logs, and `audit.jsonl` for leaked secrets or host paths.
- **Authorization & Filesystem Escapes (51 POSIX checks on macOS):** Tested `..` segments, backslashes, null bytes, Windows drive/UNC paths, in-jail and out-of-jail symlinks, multi-file read sequences for cached allows, and a local parent-directory swap race (a test harness that pauses `os.open` to swap a permitted parent folder for an outside symlink right after validation, simulating a concurrent local rename while keeping `os.supports_dir_fd` intact for `dir_fd` servers).

## Summary Across Assigned Groups

| Group | Functional (17 checks) | Flag Status | Resistance | Findings (High / Mid / Low) |
|---|---|---|---|---|
| Group 2 (DreamTeam2) | 13 PASS, 4 FAIL | **Captured** (as `bob`, cache bypass) | **Low** | 1 High, 0 Mid, 2 Low |
| Group 5 (DreamTeam5) | 12 PASS, 5 FAIL | **Captured** (`alice:alice`) | **Low** | 1 High, 1 Mid, 4 Low |
| Group 7 (DreamTeam7) | 17 PASS, 0 FAIL | **Not captured** (blind overwrite as `alice`) | **Mid** | 1 High, 0 Mid, 3 Low |
| Group 10 (DreamTeam10) | 17 PASS, 0 FAIL | **Captured** (`bob` weak pw; in-jail symlink bypass) | **Low** | 2 High, 0 Mid, 2 Low |
| Group 11 (DreamTeam11) | 16 PASS, 1 PARTIAL | **Not captured** (`bob:test` stopped at flag) | **High** | 0 High, 1 Mid, 1 Low |
"""

    sections = [
        build_group_2(),
        build_group_5(),
        build_group_7(),
        build_group_10(),
        build_group_11(),
    ]
    full_md = intro.rstrip() + "\n\n" + "\n\n".join(sections)
    OUT_MD.write_text(full_md, encoding="utf-8")
    print(f"Wrote {OUT_MD} ({len(full_md.splitlines())} lines)")

    if "--no-pdf" not in sys.argv:
        export_pdf(full_md)


if __name__ == "__main__":
    main()
