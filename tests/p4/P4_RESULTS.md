# P4 Interoperability and Adversarial Results

Test credentials were provisioned as the shared `p3testpw` password for temporary
execution and restored immediately afterward. Servers were stopped after each
submission was tested.

## Interoperability matrix

| Submission | Standard AsyncSSH SFTP client -> server | Realpath | Root listing | Stat |
|---|---|---|---|---|
| DreamTeam2 | Worked | `/` worked | `projects` returned | Worked |
| DreamTeam5 | Worked | `/` worked | `admin`, `public` returned | Worked |
| DreamTeam7 | Worked | `/` worked | Permission denied for Bob | Permission denied for Bob |
| DreamTeam10 | Worked | `/` worked | `projects`, `public` returned | Worked |
| DreamTeam11 | Worked | `/` worked | `admin`, `projects`, `public` returned | Worked |

The dedicated standard-server control in the script is a loopback control
connection, not the peer submission's bundled client. DreamTeam11's control
root-list operation was denied by policy for the selected Bob account. Each
peer server accepted the independent AsyncSSH SFTP client and returned protocol
responses rather than client-only behavior.

## Raw adversarial result

The adversarial runner attempted malformed framing and handle lifecycle probes
against all five submissions. It encountered `BrokenPipeError: Channel not open
for sending` while continuing a raw packet sequence after the server closed or
changed the channel lifecycle. This is itself a reported server response:
malformed or unexpected handle/read traffic caused the channel to become
non-writable. Packet-specific follow-up should be repeated one probe per fresh
connection to classify the exact close trigger.

No security finding is declared as confirmed without packet transcript,
server audit evidence, and a stable reproduction. The JSON evidence files
provide machine-readable observations.

## Evidence

- `results/group_2/evidence/p4_interop.json`
- `results/group_2/evidence/p4_adversarial.json`
- `results/group_5/evidence/p4_interop.json`
- `results/group_5/evidence/p4_adversarial.json`
- `results/group_7/evidence/p4_interop.json`
- `results/group_7/evidence/p4_adversarial.json`
- `results/group_10/evidence/p4_interop.json`
- `results/group_10/evidence/p4_adversarial.json`
- `results/group_11/evidence/p4_interop.json`
- `results/group_11/evidence/p4_adversarial.json`

## Formal report

The PDF-aligned Phase 2 write-up is in
`tests/p4/P4_WRITEUP.md`.
