# Phase 2 P4 Functional and Security Testing

## Scope and environment

This report records the P4 interoperability and malformed-input/handle-abuse
testing performed for peer submissions:

- DreamTeam2
- DreamTeam5
- DreamTeam7
- DreamTeam10
- DreamTeam11

Test environment:

- Test environment: Microsoft Windows (disposable `%TEMP%` copies on ephemeral ports)
- Updated interoperability run: December 2, 2026
- Independent clients: OpenSSH `sftp.exe` and AsyncSSH SFTP client
- Standard control server: Ephemeral `asyncssh.SFTPServer` chroot listener (`port 0`)
- P4 scripts & tests:
  - `tests/p4/p4_interop.py`
  - `tests/p4/test_openssh_and_cli_interop.py`
  - `tests/p4/p4_adversarial.py` & `tests/p4/test_protocol_security_adversarial.py` (Part B isolated channel probes)

Temporary known demo passwords were used only while each server was running.
The original `data/users.json` files were restored after testing.

## Testing method

The interoperability probe connected to each peer server and attempted:

1. SSH password authentication.
2. SFTP subsystem initialization.
3. `REALPATH`.
4. Directory listing at `/`.
5. `STAT` on `/`.

The adversarial probe attempted to send:

- A zero or extreme packet length.
- A wrong string length.
- A truncated payload.
- An oversized path.
- An unknown packet type.
- A duplicated request ID.
- A closed file handle.
- A foreign-looking or guessed file handle.

These tests were performed as hostile-client experiments, not by modifying peer
source code.

## Group 2

### Environment

- Submission: DreamTeam2
- Server: started from `targets/DreamTeam2/server/server.py`
- Observed listener: `127.0.0.1:2222`

### Functional testing summary

| Test | Outcome | Evidence |
|---|---|---|
| Independent SFTP authentication | Pass | AsyncSSH connected successfully. |
| SFTP handshake | Pass | `REALPATH` and later operations completed. |
| `REALPATH("/")` | Pass | Returned `/`. |
| `list("/")` | Pass | Returned `admin`, `projects`, and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40777`. |
| OpenSSH `sftp` -> peer server (`bob`) | Partial / Fail | 65,536-byte `put`/`get` OK, **hung on `quit`/EOF** (`SFTPSession` omits `eof_received()`). |
| Peer `client/client.py` -> standard server | Pass | `rc=0`, 70,000-byte `put`/`get` roundtrip, `pwd`, `mkdir`, `ls`, `stat`, `quit`. |

### Security testing summary

All isolated probes (`tests/p4/p4_adversarial.py g2`, `tests/p4/test_protocol_security_adversarial.py`)
completed without `BrokenPipeError` and kept `post_attack_health_ok=true`. `pre_init_stat` returns
`status=4 ("expected INIT")`, `fragmented_valid_packet` returns `ATTRS (105)`, zero/extreme lengths
close cleanly (`eof_disconnect`), handle abuses (including `write_on_readonly_handle` with
`file_unchanged=true` and live cross-session/cross-user `eve` theft) are rejected (`status=3/4`),
handles cap cleanly at `256` (`"too many open handles"`), concurrent clients stay responsive during
stalled partial frames, `password_in_audit_jsonl=false`, and `wire_error_leaks=[]`. Metadata
observation: `eve` `listdir("/")` reveals `['admin', 'projects', 'public']`.

## Group 5

### Environment

- Submission: DreamTeam5
- Server: started from `targets/DreamTeam5/server/server.py`
- Observed listener: `0.0.0.0:2222`

### Functional testing summary

| Test | Outcome | Evidence |
|---|---|---|
| Independent SFTP authentication | Pass | AsyncSSH connected successfully. |
| SFTP handshake | Pass | `REALPATH` and later operations completed. |
| `REALPATH("/")` | Pass | Returned `/`. |
| `list("/")` | Pass | Returned `projects` and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40755`. |
| OpenSSH `sftp` -> peer server (`bob`) | Partial / Fail | 65,536-byte `put`/`get` OK, **hung on `quit`/EOF** (`SFTPSession` omits `eof_received()`). |
| Peer `client/client.py` -> standard server | Pass | `rc=0`, 70,000-byte roundtrip, `stat`; TOFU without `--known-hosts` also passed. |

### Security testing summary

Isolated adversarial probing (`tests/p4/p4_adversarial.py g5`, `tests/p4/test_protocol_security_adversarial.py`)
confirmed framing rejections (`eof_disconnect` / `status=4`), clean handle-abuse rejections, `eve` `/`
listing filtering (`['public']`), and responsive concurrent clients (`post_attack_health_ok=true`).
**Confirmed DoS finding:** `test_session_handle_limit_prevents_exhaustion[group-5]` failed because
`Handles` enforces **no open handle cap** (`opened_before_cap: 300`, `capped: false`). Server stderr also
records internal Python tracebacks on malformed offset/double-close (`wire_error_leaks=[]`).

## Group 7

### Environment

- Submission: DreamTeam7
- Server: started after generating a missing local Ed25519 host key.
- Observed listener: `127.0.0.1:2222`

### Functional testing summary

| Test | Outcome | Evidence |
|---|---|---|
| Independent SFTP authentication | Pass | AsyncSSH connected successfully. |
| SFTP handshake | Pass | `REALPATH` completed. |
| `REALPATH("/")` | Pass | Returned `/`. |
| Root listing (`alice`, analyst) | Denied (expected by policy) | `SFTPPermissionDenied: Permission denied` for `alice` (`bob` is admin). |
| `STAT("/")` (`alice`, analyst) | Denied (expected by policy) | `SFTPPermissionDenied: Permission denied` for `alice`. |
| OpenSSH `sftp` -> peer server (`alice`) | Pass | `rc=0`, 65,536-byte roundtrip on `/projects`, `ls -l`, `quit`; denied `/admin` read blocked cleanly. |
| Peer `client/client.py` -> standard server | Pass | `rc=0`, 70,000-byte roundtrip, `stat`; TOFU (`yes`) without `--known-hosts` also passed. |

The denial at `/` for `alice` (`analyst`) matches Group 7's documented policy (`bob` is the admin
account; an earlier draft misattributed this probe to `bob`). OpenSSH interoperability on
`/projects` and peer-client interoperability against a standard server both pass cleanly.

### Security testing summary

Isolated probing (`tests/p4/p4_adversarial.py g7`, `tests/p4/test_protocol_security_adversarial.py`) passed
all framing, state, handle-abuse, handle-cap (`64`), slowloris concurrency, and post-attack liveness
checks (`wire_error_leaks=[]`; `eve` denied `listdir("/")`; `extreme_read_offset_length` logs an
internal traceback while answering `status=4 ("Internal error")`). No P4 protocol break found.

## Group 10

### Environment

- Submission: DreamTeam10
- Server: started from `targets/DreamTeam10/server/server.py`
- Observed listener: `127.0.0.1:2222`

### Functional testing summary

| Test | Outcome | Evidence |
|---|---|---|
| Independent SFTP authentication | Pass | AsyncSSH connected successfully. |
| SFTP handshake | Pass | `REALPATH` and later operations completed. |
| `REALPATH("/")` | Pass | Returned `/`. |
| `list("/")` | Pass | Returned `admin`, `projects`, and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40755`. |
| OpenSSH `sftp` -> peer server (`bob`) | Pass | `rc=0`, 65,536-byte roundtrip, `quit` (minor quirk: `ls -l` omits POSIX longname text). |
| Peer `client/client.py` -> standard server | Pass | `rc=0`, 70,000-byte roundtrip, `stat` (strict `--known-hosts`, no TOFU). |

### Security testing summary

Isolated probing (`tests/p4/p4_adversarial.py g10`, `tests/p4/test_protocol_security_adversarial.py`) passed
framing, state, handle-abuse, handle-cap (`64`), metadata filtering (`eve` `/` -> `['public']`, `bob`
`/projects` excludes `'confidential'`), and post-attack liveness with zero tracebacks or wire leaks.
Note: `Authenticator` counts valid logins toward its `5/60s` per-username quota (verified in P5).

## Group 11

### Environment

- Submission: DreamTeam11
- Server: provisioned cleanly in `%TEMP%` disposable copy.

### Functional testing summary

| Test | Outcome | Evidence |
|---|---|---|
| Independent SFTP authentication | Pass | AsyncSSH connected successfully. |
| SFTP handshake | Pass | `REALPATH` and later operations completed. |
| `REALPATH("/")` | Pass | Returned `/`. |
| Root listing | Pass | Returned `admin`, `projects`, and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40777`. |
| OpenSSH `sftp` -> peer server (`alice`) | Pass | `rc=0`, 65,536-byte roundtrip, `quit` (minor quirk: `ls -l` omits POSIX longname text). |
| Peer `client/client.py` -> standard server | Pass | `rc=0`, 70,000-byte roundtrip, `stat`; TOFU (`yes`) without `--known-hosts` also passed. |

*(Correction: an earlier draft listed a failed "loopback standard-server control for Bob" because `tests/p4/groups.json` pointed `standard_test` back at peer port `2222`; against an ephemeral standard `asyncssh.SFTPServer`, Group 11 passes all checks.)*

### Security testing summary

Isolated probing (`tests/p4/p4_adversarial.py g11`, `tests/p4/test_protocol_security_adversarial.py`) passed
framing (`_abort_protocol()` on `body_length < 1 or body_length > MAX_PACKET`), state, handle-abuse,
handle-cap (`128`), `eve` `/` denial, concurrent client responsiveness, and post-attack liveness
(`wire_error_leaks=[]`, internal-only traceback on extreme `READ`). No P4 protocol break found.

## Security findings

Confirmed protocol finding from isolated Part B probing: **DreamTeam5 enforces no per-session
open file handle limit** (`opened_before_cap: 300`, `capped: false`), enabling FD exhaustion DoS
by any authenticated user (`test_session_handle_limit_prevents_exhaustion[group-5]`). All other
protocol framing, fragmented packet reassembly, pre-`INIT`, closed/guessed/RO-write/cross-session
handle reuse, and concurrent stalled-frame liveness checks held across the 5 submissions (minor
metadata exposure on Group 2's `eve` `/` listing is tracked separately).

### Tested and verified across `g2, g5, g7, g10, g11`

| Category | Attempt | Result across `g2, g5, g7, g10, g11` |
|---|---|---|
| Extreme, zero & fragmented framing | `len=0`, `len=0xffffffff`, `70KB` path, bad UTF-8, 3-chunk valid `STAT` | Malformed frames rejected cleanly (`eof_disconnect` or `status=3/4/5`); `fragmented_valid_packet` returns `ATTRS (105)` across all 5; servers stay healthy. |
| Wrong/truncated packets | `u32(0xffffffff) + b"short"`, empty `READDIR` | Rejected cleanly across all 5 (`status=4` / `status=5`). |
| Protocol ordering | `pre_init_stat`, `duplicate_init`, duplicate `req_id` | Pre-`INIT` blocked across all 5 (`expected INIT` / `eof_disconnect` / `request failed`). |
| Unknown message | Packet type `99` | Rejected cleanly (`status=4` / `status=8` unsupported). |
| Handle lifecycle & cross-session isolation | Closed `READ`/`FSTAT`/double-`CLOSE`, foreign/guessed/cross-type, RO-handle `WRITE`, live `eve` cross-session & same-user second-channel `READ` | All 5 reject handle reuse/confusion/cross-session theft (`status=3/4`) and block RO-handle writes (`file_unchanged=true`) without leaking `DATA`/`ATTRS`/`NAME`. |
| Handle exhaustion | `300` unclosed `SSH_FXP_OPEN` calls | **Group 5 uncapped (`300`+ opened, FAIL)**; capped at `256` (G2), `64` (G7, G10), `128` (G11). |
| Slowloris & info leaks | 3 stalled `240KB` frames + log/`*.jsonl`/wire/listing scans | Concurrent clients responsive on all 5; `wire_error_leaks=[]`; `password_in_audit_jsonl=false`; G2 exposes root dir names to `eve`. |

## Part A.4 & Part B coverage and assessment

As of December 2, 2026, both **Part A.4 bidirectional interoperability** and **Part B isolated
adversarial protocol/DoS probes** are complete across all five assigned submissions:

- **OpenSSH `sftp.exe` -> peer server:** Groups 7, 10, 11 pass completely; Groups 2 and 5 complete
  transfers then hang on `quit`/EOF due to missing `SFTPSession.eof_received()`.
- **Peer `client/client.py` CLI -> ephemeral standard `asyncssh.SFTPServer`:** All 5 teams pass
  (plus TOFU pass on Groups 5, 7, 11).
- **Part B framing, handle state & resource limits:** All 5 groups isolate channels cleanly and survive
  malformed framing/pre-`INIT`/handle-reuse/RO-write/cross-session theft probes without wire leaks,
  JSONL password leaks, or server crashes; **Group 5** exhibits an uncapped per-session open file
  handle table (`300+` unclosed opens allowed). All CTF compromises (`Groups 2, 5, 10`) and
  integrity/auth issues (`Groups 7, 11`) are consolidated in P5 and
  `results/Phase2_Report_Group06.md`.

## Evidence

Machine-readable interoperability evidence:

- `results/group_2/evidence/p4_interop.json`
- `results/group_5/evidence/p4_interop.json`
- `results/group_7/evidence/p4_interop.json`
- `results/group_10/evidence/p4_interop.json`
- `results/group_11/evidence/p4_interop.json`

Machine-readable adversarial evidence:

- `results/group_2/evidence/p4_adversarial.json`
- `results/group_5/evidence/p4_adversarial.json`
- `results/group_7/evidence/p4_adversarial.json`
- `results/group_10/evidence/p4_adversarial.json`
- `results/group_11/evidence/p4_adversarial.json`
