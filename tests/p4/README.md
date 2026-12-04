# P4 Adversarial and Interoperability Testing

Peer submissions remain unmodified under `targets/DreamTeamN/`. Both the CLI probes and
pytest suites use `tests/phase2_support.py` to spin up isolated disposable copies in
temporary directories with ephemeral loopback listeners, ephemeral host keys, and an
ephemeral standard `asyncssh.SFTPServer` control server (configured via `tests/p4/groups.json`).

## Run automated pytest suites

```powershell
.venv\Scripts\python.exe -m pytest tests/p4/test_openssh_and_cli_interop.py -v
.venv\Scripts\python.exe -m pytest tests/p4/test_protocol_security_adversarial.py -v
.venv\Scripts\python.exe -m pytest tests/p4/test_p4_reports.py -v
```

## Regenerate JSON evidence

```powershell
.venv\Scripts\python.exe tests\p4\p4_interop.py all
.venv\Scripts\python.exe tests\p4\p4_adversarial.py all
```

You can also target a single group (`g2`, `g5`, `g7`, `g10`, `g11`). JSON evidence is written
to `results/group_<id>/evidence/p4_interop.json` and `results/group_<id>/evidence/p4_adversarial.json`.
Narrative summaries live in `results/group_<id>/p4.md`, `tests/p4/P4_RESULTS.md`, and `tests/p4/P4_WRITEUP.md`.

## What the probes cover

- **Part A.4 bidirectional interoperability (`p4_interop.py`, `test_openssh_and_cli_interop.py`):**
  - Standard AsyncSSH SFTP client against each peer server.
  - Real OpenSSH `sftp` client against each peer server (`pwd`, `ls`, `mkdir`, `put`, `get`, `ls -l`, `quit`/EOF exit, denied read).
  - Peer `client/client.py` CLI against an ephemeral standard `asyncssh.SFTPServer` (including TOFU fallback where supported).
- **Part B framing, state, handle lifecycle, DoS, and info leaks (`p4_adversarial.py`, `test_protocol_security_adversarial.py`):**
  - Zero/extreme packet length frames, malformed SSH string lengths, truncated payloads, oversized paths, invalid UTF-8 paths, and fragmented valid packets across small writes.
  - Pre-`INIT` requests, duplicate `INIT`, duplicate request IDs, and unknown packet types.
  - Closed-handle `READ`/`FSTAT`, double `CLOSE`, guessed/foreign handles, cross-type handle confusion (`OPENDIR`/`READ`, `OPEN`/`READDIR`), writes on read-only handles, live cross-session/cross-user foreign handle theft, and 300-open handle exhaustion.
  - Concurrent stalled partial-frame slowloris checks, wire/log/audit-JSONL password secret scans, and `eve` root/workspace directory listing exposure.
