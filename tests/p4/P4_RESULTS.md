# P4 Interoperability and Adversarial Results

Updated 2026-12-02 inside isolated disposable `%TEMP%` copies (`tests/p4/p4_interop.py`,
`tests/p4/test_openssh_and_cli_interop.py`, `tests/p4/p4_adversarial.py`, and
`tests/p4/test_protocol_security_adversarial.py`).

## Part A.4 Interoperability matrix

| Submission | AsyncSSH -> peer server (`realpath` / `list /` / `stat /`) | OpenSSH `sftp` -> peer server | Peer `client/client.py` CLI -> standard SFTPServer | Notes |
|---|---|---|---|---|
| DreamTeam2 (`bob`) | Worked (`/`, `['admin', 'projects', 'public']`, `40777`) | **Partial / Fail (`partial_hang_on_eof`)**: 65,536-byte roundtrip OK, **hangs on `quit`/EOF** | **Worked** (`rc=0`, 70,000-byte roundtrip, `ls`, `stat`) | `SFTPSession` omits `eof_received()`. |
| DreamTeam5 (`bob`) | Worked (`/`, `['projects', 'public']`, `40755`) | **Partial / Fail (`partial_hang_on_eof`)**: 65,536-byte roundtrip OK, **hangs on `quit`/EOF** | **Worked** + TOFU (`rc=0`, 70,000-byte roundtrip) | `SFTPSession` omits `eof_received()`. |
| DreamTeam7 (`alice`) | Worked (`/`; `list /` & `stat /` denied per `alice` policy) | **Worked** (`rc=0`, 65,536-byte roundtrip, `ls -l`, `quit`) | **Worked** + TOFU `yes` (`rc=0`, 70,000-byte roundtrip) | Earlier draft mislabeled `alice` as `bob` (`bob` is admin in Group 7). |
| DreamTeam10 (`bob`) | Worked (`/`, `['admin', 'projects', 'public']`, `40755`) | **Worked** (`rc=0`, 65,536-byte roundtrip, `quit`) | **Worked** (`rc=0`, 70,000-byte roundtrip, strict `--known-hosts`) | `ls -l` omits POSIX longname columns (`payload.bin` only). |
| DreamTeam11 (`alice`) | Worked (`/`, `['admin', 'projects', 'public']`, `40777`) | **Worked** (`rc=0`, 65,536-byte roundtrip, `quit`) | **Worked** + TOFU `yes` (`rc=0`, 70,000-byte roundtrip) | Runs cleanly under `%TEMP%`. |

## Part B Isolated Adversarial Protocol & Resource Limits Matrix

Every malformed-packet, pre-`INIT`, handle-abuse, handle-exhaustion, metadata-exposure, and slowloris probe ran on isolated channels inside fresh server instances with `0` `BrokenPipeError` cascades and `post_attack_health_ok=true` across all 5 submissions:

| Submission | Pre-`INIT` / Framing (`0`, `0xffffffff`, fragmented, truncated, UTF-8, `70KB`) | Closed / Guessed / RO-Write / Live Cross-Session Handle Abuse | Open Handle Cap | Slowloris Concurrent Client & Wire/Log/JSONL Leaks | Root/Project Listing Visibility (`eve` / `primary`) |
|---|---|---|---|---|---|
| DreamTeam2 | Rejected (`status=4` / `eof_disconnect`); `fragmented_valid_packet` -> `ATTRS` | Rejected (`status=3/4`); RO-write blocked (`file_unchanged=true`) | **Capped (`256`)** | Responsive (`concurrent_client_ok=true`), 0 wire/log/audit-JSONL leaks | `eve` `/` -> `['admin','projects','public']`; `bob` `/projects` -> includes `'confidential'` |
| DreamTeam5 | Rejected (`eof_disconnect` / `status=4`); `fragmented_valid_packet` -> `ATTRS` | Rejected (`status=3/4`); RO-write blocked (`file_unchanged=true`) | **UNBOUNDED (`300`+ opened, `capped=false`)** | Responsive, 0 wire/audit-JSONL leaks (logs traceback internally on bad handle/read) | `eve` `/` filtered -> `['public']` |
| DreamTeam7 | Rejected (`eof_disconnect` / `status=5/8`); `fragmented_valid_packet` -> `ATTRS` | Rejected (`status=3/4`); RO-write blocked (`file_unchanged=true`) | **Capped (`64`)** | Responsive, 0 wire/audit-JSONL leaks (`extreme_read_offset` logs traceback internally) | `eve` `/` denied; `alice` `/projects` includes `'confidential'` |
| DreamTeam10 | Rejected (`eof_disconnect` / `status=4/3`); `fragmented_valid_packet` -> `ATTRS` | Rejected (`status=3/4`); RO-write blocked (`file_unchanged=true`) | **Capped (`64`)** | Responsive, 0 wire/log/audit-JSONL leaks (`5` sequential logins lock valid user out!) | `eve` `/` filtered -> `['public']`; `bob` `/projects` filters `'confidential'` |
| DreamTeam11 | Rejected (`status=4` / `_abort_protocol`); `fragmented_valid_packet` -> `ATTRS` | Rejected (`status=3/4`); RO-write blocked (`file_unchanged=true`) | **Capped (`128`)** | Responsive, 0 wire/audit-JSONL leaks (logs traceback internally on extreme `READ`) | `eve` `/` denied; `alice` (confidential) sees `confidential` |

## Evidence & Reports

- Automated pytest checks: `tests/p4/test_openssh_and_cli_interop.py`, `tests/p4/test_protocol_security_adversarial.py`
- Probe runners: `tests/p4/p4_interop.py`, `tests/p4/p4_adversarial.py`
- Machine-readable JSON artifacts: `results/group_{2,5,7,10,11}/evidence/p4_interop.json` and `results/group_{2,5,7,10,11}/evidence/p4_adversarial.json`
- Group P4 reports: `results/group_{2,5,7,10,11}/p4.md`
- Detailed write-up: `tests/p4/P4_WRITEUP.md`
