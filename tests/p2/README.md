# Person 2: client workflows and filesystem escapes

This suite evaluates the five submissions already assigned in this repository:
`targets/DreamTeam2`, `DreamTeam5`, `DreamTeam7`, `DreamTeam10`, and `DreamTeam11`.
Each must contain `server/server.py`, the supplied client, and its policy datasets.
The Canvas assignment list was not supplied for independent verification.

## Run and retain evidence

Use Python **3.12 or newer** (Group 5 imports `typing.override`) and install:

```sh
python -m pip install 'asyncssh>=2.24.1' 'cryptography>=42' 'pytest>=8'
python -m pytest tests/p2 -q --tb=short --junitxml=results/p2-results.xml \
  -o junit_logging=all -o junit_log_passing_tests=true
python tests/p2/export_results.py
```

Use the **same Python environment** for pytest and the exporter so the recorded
dependency versions describe the tested environment. Local TCP listening must
be permitted. There are 390 cases: 78 per peer. Failures in the security tests
mean the expected defense did not hold; do not mark them `xfail` or change the
assertion simply to obtain a green suite. A pytest exit code of 1 is expected for
the documented vulnerable submissions. Setup errors or skips are not findings.
The exporter refuses partial runs, skips, and setup errors.

Focused examples:

```sh
python -m pytest tests/p2 --p2-group=2 -k allowed_read -v
python -m pytest tests/p2 --p2-group=10 -k in_jail_symlink -v
python -m pytest tests/p2 --p2-group=5 -k parent_swap -v
```

## What each file does

| File | Purpose |
|---|---|
| `conftest.py` | Copies each submission into a new temporary directory for every case; provisions disposable passwords and known files; starts and stops the server. |
| `server_runner.py` | Calls the peer's server APIs on a loopback ephemeral port, generates a fresh host key, and optionally schedules a deterministic filesystem race. |
| `peer_client.py` | Adapts the provided client APIs without replacing their transfer or packet parsing implementations. |
| `test_client_workflows.py` | Runs 27 functional cases per peer through the provided client or the two interoperability combinations. |
| `test_filesystem_escapes.py` | Runs 51 security/canonicalization cases per peer using a standard AsyncSSH SFTP client. |
| `export_results.py` | Produces per-peer JUnit XML, readable captured output/audit logs, and source/environment manifests. |

## Interpretation and limits

- All files modified by attack probes are disposable sentinels. Target source and
  policy grants are unchanged. Password hashes in the **copies** are replaced
  using each user's existing scrypt parameters. This tests authenticated workflows,
  not original password strength or the original installation procedure.
- The supplied clients' operations and SFTP framing run unchanged, but the harness
  creates the SSH connection. Interactive prompts, command parsing, TOFU dialogs,
  and the full CLI startup path are outside this suite's coverage.
- Two existing identities are provisioned and exercised for every submission;
  this is not a test of an account-creation UI.
- Both interoperability directions use AsyncSSH's standard SFTP implementation,
  version 3. These results are not OpenSSH-specific compatibility claims.
- Static symlinks are created by the fixture, not through a remotely available
  `SYMLINK` command. Exploiting one requires an existing link or another means
  of creating it in the jail.
- Race cases interpose on `os.open` in the copied server process. Immediately
  before the target open they rename an allowed parent and substitute a symlink
  to an outside sentinel. The read case restores the parent after `open`; the
  write case keeps it swapped. The hook preserves `os.supports_dir_fd` membership
  so descriptor-based defenses still run. This models **local filesystem mutation
  access**, proves a particular interleaving, and does not measure its likelihood
  or demonstrate a remote-only race exploit.
- Group 7's configured MAC policy allows write-up, and its DAC/RBAC grants permit
  analyst writes under `/projects/confidential`. Read protection does not imply
  write protection. The denied-write workflow uses `/admin` instead. Broad grants
  on confidential files remain an integrity policy concern, discussed in Person
  5's existing report, rather than evidence that the policy engine ignored a deny.
- Permission-denied is an acceptable rejection for missing-parent and duplicate
  directory creation when policy is checked before filesystem existence. The
  tests still require error text and a usable session afterward.
- Passing these probes is evidence about the exercised cases on the recorded
  platform, not proof that the entire server is secure or that Windows race
  defenses behave identically.

## Reports

See `results/group_N/p2.md` for the per-group Part A.2/P2 reports and
`results/group_N/evidence/p2_*` (plus `results/p2-results.xml`) for raw evidence.
`results/assemble_report.py` compiles all five peer sections (Part A + Part B) into
the unified deliverable `results/Phase2_Report_Group06.md` and `results/Phase2_Report_Group06.pdf`.
