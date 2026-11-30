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

- Host OS: Microsoft Windows
- Server address: `127.0.0.1`
- Server port: `2222`
- Independent client: AsyncSSH SFTP client
- Test date: November 29, 2026
- P4 scripts:
  - `tests/p4/p4_interop.py`
  - `tests/p4/p4_adversarial.py`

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
| Root listing | Pass | Returned `projects`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40777`. |

### Security testing summary

The adversarial script was unable to continue the complete packet sequence
because the channel became unavailable for sending and raised
`BrokenPipeError: Channel not open for sending`.

No confirmed vulnerability is reported. The observation warrants a fresh
single-probe reproduction, since the exact malformed packet or handle operation
that triggered channel closure could not be isolated from the combined script.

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
| Root listing | Pass | Returned `admin` and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40755`. |

### Security testing summary

The combined adversarial sequence ended with
`BrokenPipeError: Channel not open for sending`. This shows that a test request
eventually left the channel unable to continue, but it is not sufficient by
itself to identify a specific vulnerability or exploit impact.

No confirmed vulnerability is reported.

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
| Root listing | Fail for selected Bob account | `SFTPPermissionDenied: Permission denied`. |
| `STAT("/")` | Fail for selected Bob account | `SFTPPermissionDenied: Permission denied`. |

The denial may be consistent with the submission's access-control policy rather
than a protocol defect. It should be compared with that submission's documented
Bob permissions before assigning a functional bug severity.

### Security testing summary

The adversarial sequence ended with
`BrokenPipeError: Channel not open for sending`. No confidentiality, integrity,
availability, or code-execution impact was confirmed.

No confirmed vulnerability is reported.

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
| Root listing | Pass | Returned `projects` and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40755`. |

### Security testing summary

The adversarial sequence ended with
`BrokenPipeError: Channel not open for sending`. No confirmed vulnerability,
unauthorized data access, or crash was demonstrated.

No confirmed vulnerability is reported.

## Group 11

### Environment

- Submission: DreamTeam11
- Server: provisioned with `python -m server.setup_demo`, then started.
- Observed listener: `127.0.0.1:2222`

### Functional testing summary

| Test | Outcome | Evidence |
|---|---|---|
| Independent SFTP authentication | Pass | AsyncSSH connected successfully. |
| SFTP handshake | Pass | `REALPATH` and later operations completed. |
| `REALPATH("/")` | Pass | Returned `/`. |
| Root listing | Pass | Returned `admin`, `projects`, and `public`. |
| `STAT("/")` | Pass | Returned directory attributes, including mode `40777`. |
| Loopback standard-server control | Fail for selected Bob account | `SFTPPermissionDenied: permission denied`. |

The root-list control failure is a policy decision for the selected account,
not an authentication failure.

### Security testing summary

The adversarial sequence ended with
`BrokenPipeError: Channel not open for sending`. No confirmed bypass or
unauthorized handle access was demonstrated.

No confirmed vulnerability is reported.

## Security findings

No vulnerability is reported as confirmed because the available adversarial
run did not produce a stable packet transcript, server audit entry, or
reproducible unauthorized operation. The channel-closing observations should
not be overstated as a denial-of-service vulnerability.

### Tested but not confirmed

| Category | Attempt | Result |
|---|---|---|
| Extreme framing | Extreme and invalid lengths | Channel became unavailable; exact trigger not isolated. |
| Wrong lengths | Wrong SSH string length | No stable vulnerability evidence. |
| Truncated payload | Truncated SFTP payload | No stable vulnerability evidence. |
| Ordering / IDs | Duplicate request ID | No stable vulnerability evidence. |
| Oversized input | Oversized path | No stable vulnerability evidence. |
| Unknown message | Unknown packet type | No stable vulnerability evidence. |
| Handle lifecycle | Closed-handle reuse | No unauthorized access confirmed. |
| Foreign handle | Foreign-looking handle | No unauthorized access confirmed. |
| Guessed handle | Small or guessed handle values | No unauthorized access confirmed. |

## Interoperability coverage and limitations

The P4 probes establish that four of five peer servers allowed independent
AsyncSSH SFTP access and completed basic realpath/list/stat operations. Group 7
denied root metadata to its selected account, and that denial must be interpreted
against the stated policy rather than automatically classified as a protocol bug.

The following task items remain to be completed more strictly:

- Testing each peer server with OpenSSH `sftp`, not only a non-OpenSSH
  independent AsyncSSH client.
- Testing every provided peer client against a standard SSH/SFTP server.
- Performing normal workflows for download, upload, directory creation,
  empty files, long names, and deep paths.
- Testing two distinct users per submission.
- Isolating each malformed packet in a separate fresh connection.
- Capturing packet bytes and server audit logs for any confirmed finding.
- Attempting and documenting flag capture for each submission.

## Overall assessment

The independent SFTP interoperability baseline was successful for all five
servers in the sense that they accepted an independent SFTP client and replied
to basic protocol operations. Group 7's selected account was denied at `/`;
Group 11's loopback control path was denied for its selected account. Those
results are policy-sensitive and are not enough to prove interoperability or
authorization defects.

Security resistance is **not yet fully assessed**. The adversarial run requires
individual, isolated reproductions before any DoS or state-handling conclusion
can be made.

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
