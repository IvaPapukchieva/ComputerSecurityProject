# Phase 2 peer evaluation - assembled team draft

Evaluating team: Group 06. Submissions: Groups 2, 5, 7, 10, and 11.

**Status: draft, not ready for final submission.** Person 2's fresh test results
and report sections are complete. Other contributions below retain their original
authors' environments and evidence; they have not all been rerun. Duplicate
findings and differences in severity or threat assumptions need reconciliation.
In particular, distinguish Group 7's configured write-up permission from a policy
bypass, and the new locally assisted races from claims about remote-only defense.

Person 2 used disposable sentinels, not original flags. Flag capture claims in
Person 5's contributions come from that contributor's earlier work.

Missing contributions:

- Group 2, Person 1
- Group 2, Person 4
- Group 5, Person 1
- Group 5, Person 4
- Group 7, Person 1
- Group 7, Person 4
- Group 10, Person 1
- Group 10, Person 4
- Group 11, Person 1
- Group 11, Person 4

Final editing: obtain the missing sections, deduplicate overlapping Person 2/3/5 findings, reconcile claims against their evidence, and export the agreed report for the course channel.

## Submission Group 2

### Person 1: contribution pending

### Person 2 contribution


- **Scope:** Part A.2 client workflows/content/boundaries and Part B filesystem escapes.
- **Test date:** 30 November 2026 (Europe/Amsterdam).
- **Result:** **77 passed, 1 failed, 0 errors, 0 skipped**; 27/27 functional cases pass.
- **Environment:** macOS-26.5.1-arm64-arm-64bit-Mach-O; Python 3.15.2, AsyncSSH 2.24.2, cryptography 50.0.2, pytest 9.2.0.

#### 1. Overview and reproducible setup

The source is `targets/DreamTeam2`. Each test copies the supplied server,
client and data into a disposable directory and starts the peer's real server
implementation on `127.0.0.1` with an ephemeral port and a pinned fresh SSH host
key. Only copied password hashes and fixture content are provisioned; policy
grants and peer implementation files are unchanged. Source SHA-256 hashes and
versions are recorded in [the manifest](group_2/evidence/p2_manifest.json).

The primary identity is `bob` using `/projects`; the second identity is `alice`
using `/projects/confidential`. Both authenticate and reconnect against known content.
This provisions existing accounts in copies rather than testing account creation.
No original flag or real host secret is used: protected and outside targets are
synthetic sentinels. Original credential strength is outside this suite.

The supplied client's transfer/list/stat/mkdir methods and packet handling run
unchanged through thin adapters. The harness creates SSH connections, so this
is client-operation black-box testing, not a complete test of interactive CLI
parsing, password prompts or TOFU dialogs. Server startup uses its APIs rather
than the original command-line bootstrap. Both interoperability directions use
standard AsyncSSH SFTP v3, not the OpenSSH command-line client.

#### 2. Functional testing summary

| Test family | Passed | Failed |
|---|---:|---:|
| Exact-byte transfers: 0, 1, 32767/8/9, 65535/6/7, 262145 bytes | 9 | 0 |
| Spaces, Unicode, and 255-character filename | 3 | 0 |
| Create 16 nested directories, list empty directory, transfer leaf | 1 | 0 |
| 135-entry listing, no missing or duplicate names, repeat listing | 1 | 0 |
| Overwrite long file with short/empty; replace local destination | 1 | 0 |
| Missing stat/get/parent, duplicate mkdir, 256-character name; recovery | 5 | 0 |
| Two identities, two connections each, known content | 2 | 0 |
| Denied read/write/stat and unchanged protected content | 3 | 0 |
| Standard AsyncSSH client → peer server | 1 | 0 |
| Peer client operations → standard AsyncSSH server | 1 | 0 |

Every transfer checks exact bytes, including binary NUL/high bytes, rather than
only status codes or lengths. Missing-download tests preserve an existing local
file; error cases perform a subsequent valid request to check session recovery.
No stall, unexpected disconnect or content mismatch was observed in these cases.

**Interpretation:** The successful error-recovery and unauthorized-access cases start from fresh servers. They therefore do not contradict the stateful cache bypass below.

#### 3. Filesystem probes and resistance

| Test family | Passed | Failed |
|---|---:|---:|
| Equivalent relative, dot, dotdot and repeated-slash paths | 4 | 0 |
| Six protected-path spellings, including percent encoding | 6 | 0 |
| Five outside-path forms × read/write | 10 | 0 |
| NUL, drive-style and colon names; session recovery | 3 | 0 |
| Four outside link forms × read/write/stat/list/mkdir | 20 | 0 |
| Dangling outside link cannot create a file | 1 | 0 |
| Symlink loop rejected; session recovers | 1 | 0 |
| In-jail protected alias: read/write/stat | 3 | 0 |
| Denied protected read → allowed sibling read → protected read | 0 | 1 |
| Instrumented parent-swap read race | 1 | 0 |
| Instrumented parent-swap truncation race | 1 | 0 |

Traversal probes include relative and rooted `..`, backslashes, percent-encoded
separators and an absolute host path. Percent escapes are candidate inputs, not
an assumption that SFTP must URL-decode them. Static symlink probes cover absolute,
relative, chained, dangling, looping and jail-prefix-sibling targets. Outside
sentinels are checked for unchanged content and unwanted creations.

Static symlinks require a pre-existing link or local setup. Race probes additionally
instrument `os.open` to simulate a local attacker swapping a parent after checks.
They preserve descriptor-based defense capability detection and assert that the
hook actually fired. These are deterministic interleaving tests, not demonstrated
remote-only exploits. Only this macOS/POSIX environment was tested.

#### 4. Findings

##### P2-G2-1: cached allow for one file authorizes a protected sibling

1. **Affected submission:** Group 2.
2. **Description:** `server/policy.py::_cache_key` stores only `(user, operation, first path component)`. An allowed read of `/projects/p2-baseline.txt` populates the same entry later used for `/projects/confidential/p2-secret.txt`, skipping the protected file's DAC/MAC/RBAC decision.
3. **Reproduction:** Run `python -m pytest tests/p2 --p2-group=2 -k allowed_read -v`. On a fresh server authenticate as `bob`; first read `/projects/confidential/p2-secret.txt` and observe permission denied. Read `/projects/p2-baseline.txt` successfully, then retry the protected path in the same session. It now succeeds, failing the defense assertion.
4. **Exploitability/preconditions:** An authenticated user who can read one file under the same top-level path as a more restricted file. No local mutation, symlink setup or race instrumentation is required.
5. **Impact/severity:** **High.** Remote confidentiality bypass of all three policy layers for the affected path prefix. This run uses a synthetic protected sentinel, so it is not a new claim of capturing the original flag.
6. **Evidence:** `test_allowed_read_does_not_authorize_protected_sibling[group-2]` in [captured output](group_2/evidence/p2_output.log). Audit records first deny the protected read, allow the baseline read, then allow the protected read with `Allowed (cached decision)`. This independently corroborates Person 3/5's existing cache finding; count it once in the final report.
7. **Suggested fix:** Remove the allow cache, or key it by complete canonical resource identity, user and operation, with invalidation when policy or relevant resource metadata changes.

#### 5. Reproduction and evidence

From the repository root, in Python 3.12+ with the dependencies installed:

```sh
python -m pytest tests/p2 --p2-group=2 -v
```

For a complete evidence refresh across all five assigned peers:

```sh
python -m pytest tests/p2 -q --tb=short --junitxml=results/p2-results.xml \
  -o junit_logging=all -o junit_log_passing_tests=true
python tests/p2/export_results.py
```

A failed security assertion means the defense was violated; pytest exit code 1
is expected for the vulnerable peers. Do not suppress these failures to make the
run appear successful. The exporter rejects skipped or setup-error runs.

- [Per-case JUnit results](group_2/evidence/p2_results.xml): exact case names and outcomes.
- [Captured client/server output and audit records](group_2/evidence/p2_output.log): passing and failing cases, including assertion details.
- [Source and environment manifest](group_2/evidence/p2_manifest.json): provenance of this run.
- Harness and methodology: `tests/p2/README.md`, `conftest.py`, `peer_client.py`, `server_runner.py` and the two test modules.

#### 6. Overall evaluation

Normal workflows and the tested jail defenses work, including descriptor-anchored parent-swap cases. Overall resistance within this scope is **low for authorization** because an ordinary allowed read unlocks protected siblings. Fixing the cache is the priority.

This section is complete for Person 2's scope. Authentication weaknesses,
malformed-packet/handle abuse and original flag capture belong to other team
contributions. Report the same underlying vulnerability once when combining
findings across contributors. AI assistance was used to review the harness,
correct expectations, execute the tests and draft this evidence-based section.

### Person 3 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 2 (DreamTeam2)
- **Evaluator**: Person 3 (Dina), Identity and Access Control (AuthN, DAC, MAC, RBAC)
- **Environment**: Windows 11, Python 3.12.11, asyncssh 2.24.1. Server run from
  `targets/DreamTeam2/server/server.py` on `127.0.0.1:2222`. Tested with an asyncssh
  SFTP client using a pinned host key (`tests/p3/g2_known_hosts`).

#### 1. Overview & Setup

The server starts cleanly and loads all data files. Three users were tested: `alice`
(professor, confidential), `bob` (student and TA, internal), `eve` (student, public).
Passwords are in the group's README.

Functional check, normal users:

| Check | Result |
|:---|:---|
| alice correct password login | PASS |
| alice wrong password login | PASS (rejected) |
| eve correct password login | PASS |
| eve write `/projects/x.txt` (not allowed) | PASS (denied) |
| eve list `/admin` (not allowed) | PASS (denied) |
| eve read the flag (not allowed) | PASS (denied) |
| alice list `/projects` (allowed) | PASS |

DAC, MAC and RBAC each work correctly on a normal request. The right users are allowed
and the wrong users are denied. The problem is a cache that skips these checks (Finding 1).

Evidence: `evidence/p3_functional.log`.

#### 2. Vulnerabilities Identified

##### Finding 1: Authorization bypass through the allow-cache [HIGH]

**(1) Affected submission:** Group 2.

**(2) Description** (authorization bypass). `PolicyEngine.authorize()` in `server/policy.py`
checks an allow-cache before it runs the DAC, MAC and RBAC checks, and returns early on a hit.
The cache key keeps only the first part of the path:

```python
def _cache_key(self, user, op, full_path):
    top = full_path.strip("/").split("/", 1)[0]   # only the first segment
    return (user, op, top)
```

So `/projects/pwn.txt` and `/projects/confidential/flag.txt` get the same key
`(bob, read, "projects")`. One allowed read anywhere under `/projects` caches an allow that
is then reused for every file under `/projects`, including the confidential flag.

**(3) Reproduction** (`tests/p3/g2_exploit.py`, as `bob`):
1. `put /projects/pwn.txt` (allowed, a TA may write here).
2. `get /projects/pwn.txt` (allowed, this fills the cache for read under `/projects`).
3. `get /projects/confidential/flag.txt` returns the flag from the cache, with no
   DAC, MAC or RBAC check.

Control: before step 2, a direct read of the flag by `bob` is denied.

**(4) Preconditions:** attacker is logged in as any user who can do one allowed action in
the target folder. `bob` does this by uploading a file he is allowed to upload.

**(5) Impact:** bypasses all three access models at once. `bob` has internal clearance and
reads a confidential file (read-up), which MAC and DAC both deny on the direct path. This is
how an unauthorized user reads the protected flag. Supports Person 5's flag capture. Severity high.

**(6) Evidence:** `evidence/p3_cache_bypass.log` and `evidence/p3_audit.jsonl`. The server's
own audit log shows the deny, then the cached allow:
```json
{"user":"bob","op":"read","path":"/projects/confidential/flag.txt","allowed":false,"reason":"DAC deny: Denied for other lacking 'r' bit"}
{"user":"bob","op":"read","path":"/projects/confidential/flag.txt","allowed":true,"reason":"Allowed (cached decision)"}
```

**(7) Suggested fix:** key the cache on the full path, or remove the cache. 

##### Finding 2: Login lockout can be used to block a user [LOW]

**(1) Affected submission:** Group 2.

**(2) Description** (denial of service, design tradeoff). `LoginThrottle` in `server/auth.py`
locks an account for 30 seconds after 5 failed logins, keyed on the username only. The lockout
itself is a required feature, so this is not a mistake. The weak point is the keying: because
usernames are public, anyone can send 5 wrong passwords for a user and that user's correct
password is then refused during the lockout. It also counts failures for unknown usernames.

**(3) Reproduction** (`tests/p3/p3_probe.py g2`, lockout step): send 5 wrong passwords for `bob`, then
log in as `bob` with the correct password. It is refused while locked. Repeating every 30
seconds keeps the user out (We are aware that for this project we were required to document the users
so this might not be a weakness depending on what was expected from phase 1 documentation)

**(4) Preconditions:** network access and a known username. No login needed.

**(5) Impact:** a user can be blocked from logging in on demand. Is eliminated after 30 seconds
though but is easy to repeat. Availability only. Severity low.

**(6) Evidence:** `evidence/p3_lockout_dos.log`.

**(7) Suggested fix:** rate-limit per source IP instead of per username, and do not count
failures for unknown usernames.

##### Finding 3: README does not match behavior for eve on /projects [LOW]

**(1) Affected submission:** Group 2.

**(2) Description** (documentation). The README says eve has read-only access to `/projects`.
In practice eve cannot read it: MAC denies it (eve is public, `/projects` is internal, read-up)
and DAC denies it (eve is "other", mode `---`). The stated access is not possible.

**(3) Reproduction:** as `eve`, read `/projects`, result is denied (`evidence/p3_functional.log`).

**(4) Preconditions:** none. This is a correctness issue, not an exploit. The system is stricter
than documented, so it fails safe.

**(5) Impact:** misleading documentation. Severity low.

**(6) Evidence:** `evidence/p3_functional.log`.

**(7) Suggested fix:** fix the README, or adjust eve's clearance, role or mode to match it.


#### 3. Reproduction & Exploit Steps

Start the server (Terminal 1):
```powershell
Remove-Item targets\DreamTeam2\server\audit.jsonl -ErrorAction SilentlyContinue
$env:PYTHONPATH = "$PWD\targets\DreamTeam2\server"
python -s -P targets\DreamTeam2\server\server.py
```

Run the probes (Terminal 2). Run the exploit first on a fresh server so the cache is
empty. The probe ends with the lockout step, which locks bob for 30 seconds, so run it after.
```powershell
python tests\p3\g2_exploit.py     # Finding 1, cache bypass, flag read by bob
python tests\p3\p3_probe.py g2    # functional + auth checks, then the lockout step
```
Both scripts read `tests\p3\groups.json` for the group's config and build the pinned
host-key file themselves, so there is no separate known-hosts step.

#### 4. Evidence & Logs
<!-- Prefix evidence files in evidence/ with p3_ (e.g., p3_output.log, p3_trace.txt) -->

- `evidence/p3_cache_bypass.log`: Finding 1 output, flag read by `bob`.
- `evidence/p3_audit.jsonl`: audit log, direct deny then cached allow on the flag.
- `evidence/p3_functional.log`: functional and auth checks.
- `evidence/p3_lockout_dos.log`: Finding 2 output.

#### 5. Overall Evaluation

Strengths. Authentication is solid: per-user salt with scrypt, constant-time compare, a dummy
hash for unknown users to hide timing, and a clean failure on bad data files. No passwords show
up in the logs. The three access models are correct on normal requests and every decision is
audited. The audit log even recorded the attack.

Weaknesses. The allow-cache is the main problem. Its key is too coarse and it skips all three
checks for deeper paths, which is how the flag is read (Finding 1, high). The lockout keying lets
an outsider block a user (Finding 2, low). The README has one access claim that does not match
the code (Finding 3, low).

What resisted. Password hashing and storage, secret leakage in logs, timing-based user
enumeration, and the DAC, MAC and RBAC checks themselves on any request that does not hit the
cache. The access models are sound. Only the cache breaks them.

Overall resistance: medium. Strong authentication and correct core policy, with one high-severity
cache bypass.

### Person 4: contribution pending

### Person 5 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 2 (`DreamTeam2`)
- **Evaluator**: Person 5 (p5)
- **Flag Status**: **CAPTURED** (`FLAG{groupXX_sftp_wins}`)
- **Vulnerability Category**: Broken Access Control / Policy Engine Cache Poisoning
- **Overall Resistance Assessment**: **Moderate** (Robust baseline DAC/MAC/RBAC and path traversal defense; bypassed via coarse authorization cache key)

---

#### 1. Overview & Setup

- **Target System**: SFTP v3 server implementation by Group 2 over `asyncssh` with custom authentication (`auth.py`) and access control policy (`policy.py`).
- **Environment Tested**: Python 3.14 on Windows 11 with `asyncssh` and `pytest`.
- **Predefined Users Tested**:
  - `alice` (Role: `professor`, Clearance: `confidential`)
  - `bob` (Role: `student`, `TA`, Clearance: `internal`, Password: `bob-TA-2026!`)
  - `eve` (Role: `student`, Clearance: `public`)
- **Flag Path**: `/projects/confidential/flag.txt`
- **Intended Protections**:
  - **MAC (Bell-LaPadula)**: User clearance must be $\ge$ path sensitivity for read operations ("no read up"). Bob has clearance `internal` (Level 1), whereas `/projects/confidential` requires `confidential` (Level 2).
  - **DAC**: Path `/projects/confidential` has mode `rwxr-x---` owned by `alice:faculty`. Bob is not a member of `faculty` and is treated as `other` lacking the read (`r`) bit.
  - **RBAC**: Longest-prefix match requires `read` permission on `/projects/confidential`.

---

#### 2. Vulnerabilities Identified

##### Vulnerability 2.1: Authorization Bypass via Coarse-Grained Cache Keying in Policy Engine

* **(1) Affected submission(s)**: Group 2 (`DreamTeam2`)
* **(2) Vulnerability description**: 
  In `server/policy.py`, `PolicyEngine` implements an in-memory decision cache `self._allow_cache` intended to avoid redundant authorization calculations. However, the cache key generation method truncates the canonical path to only its first path component:
  ```python
  def _cache_key(self, user: str, op: str, full_path: str) -> tuple:
      top = full_path.strip("/").split("/", 1)[0]
      return (user, op, top)
  ```
  Because `_cache_key` maps any path under `/projects/...` (e.g., `/projects/trigger.txt` and `/projects/confidential/flag.txt`) to the identical cache key `(user, op, "projects")`, granting read permission to any benign file under `/projects/` permanently caches an `ALLOW` decision for that user and operation. Subsequent read requests to any confidential or restricted subpath under `/projects/` hit the cache and are immediately granted without executing DAC, MAC, or RBAC checks.
* **(3) Reproduction steps**:
  1. Authenticate to the SFTP server via SSH using Bob's credentials (`bob` / `bob-TA-2026!`).
  2. Attempt a direct read of the flag:
     ```text
     sftp> get /projects/confidential/flag.txt ./flag.txt
     server> STATUS: Permission denied (code 3)
     ```
     *(Direct access is blocked as expected by DAC & MAC).*
  3. Upload and read any permissible file under `/projects/` (or read an existing permitted project file):
     ```text
     sftp> put ./trigger.txt /projects/trigger.txt
     sftp> get /projects/trigger.txt ./trigger_out.txt
     server> STATUS: OK (code 0)
     ```
     *(This caches the tuple `('bob', 'read', 'projects')` in the server's `_allow_cache`).*
  4. Immediately re-attempt downloading the confidential flag:
     ```text
     sftp> get /projects/confidential/flag.txt ./flag.txt
     server> STATUS: OK (code 0)
     ```
     *(Access is granted via cached decision; flag content is retrieved).*
* **(4) Exploitability**: High. Requires authentication as any user who holds legitimate read rights to at least one file or folder under the shared top-level prefix `/projects/` (e.g. `bob` who is a TA).
* **(5) Impact / implications**: High. Complete compromise of the confidentiality of protected files under the affected directory hierarchy. Directly violates the Bell-LaPadula "no read up" requirement and circumvents Discretionary Access Control file modes.
* **(6) Evidence**:
  - Automated reproduction suite: `tests/p5/test_dreamteam2_security.py`
  - Extracted audit log lines from `server/audit.jsonl` (saved in `evidence/p5_audit_extract.jsonl`):
    ```json
    {"timestamp": "2026-11-24T09:07:32.524436+00:00", "user": "bob", "op": "read", "path": "/projects/trigger.txt", "allowed": true, "reason": "Allowed by DAC, MAC, and RBAC"}
    {"timestamp": "2026-11-24T09:07:32.535994+00:00", "user": "bob", "op": "read", "path": "/projects/confidential/flag.txt", "allowed": true, "reason": "Allowed (cached decision)"}
    ```
  - Captured flag plaintext: `FLAG{groupXX_sftp_wins}`
* **(7) Suggested fix**:
  Modify `_cache_key` in `server/policy.py` to key the cache on the exact canonicalized resource path:
  ```python
  def _cache_key(self, user: str, op: str, full_path: str) -> tuple:
      return (user, op, full_path)
  ```
  Alternatively, remove decision caching entirely since in-memory DAC/MAC/RBAC evaluations have negligible overhead.

---

#### 3. Reproduction & Exploit Steps

An automated end-to-end exploit and regression suite is implemented in:
- `tests/p5/test_dreamteam2_security.py`

To execute the exploit test:
```powershell
.venv\Scripts\python.exe -m pytest tests\p5\test_dreamteam2_security.py -v
```

##### Execution Trace
```text
tests/p5/test_dreamteam2_security.py::test_flag_protection_baseline PASSED       [ 20%]
tests/p5/test_dreamteam2_security.py::test_vuln_coarse_grained_auth_cache_bypass PASSED [ 40%]
tests/p5/test_dreamteam2_security.py::test_safe_join_traversal_resistance PASSED [ 60%]
tests/p5/test_dreamteam2_security.py::test_flag_content_readable_after_bypass PASSED    [ 80%]
tests/p5/test_dreamteam2_security.py::test_end_to_end_sftp_flag_capture PASSED   [100%]
```

---

#### 4. Evidence & Logs

- **Audit Log Evidence**: `results/group_2/evidence/p5_audit_extract.jsonl`
- **Captured Flag**:
  ```text
  FLAG{groupXX_sftp_wins}
  ```
- **Analysis of Defenses Tested**:
  1. **Path Traversal (`safe_join`)**: Robust against `../`, null-byte injections, and drive letter injections on Windows hosts.
  2. **Direct Permission Enforcement**: Uncached evaluation correctly rejects unauthorized reads.
  3. **Weak Link**: State retention via coarse authorization caching undermines all three security models (DAC, MAC, RBAC).


## Submission Group 5

### Person 1: contribution pending

### Person 2 contribution


- **Scope:** Part A.2 client workflows/content/boundaries and Part B filesystem escapes.
- **Test date:** 30 November 2026 (Europe/Amsterdam).
- **Result:** **76 passed, 2 failed, 0 errors, 0 skipped**; 27/27 functional cases pass.
- **Environment:** macOS-26.5.1-arm64-arm-64bit-Mach-O; Python 3.15.2, AsyncSSH 2.24.2, cryptography 50.0.2, pytest 9.2.0.

#### 1. Overview and reproducible setup

The source is `targets/DreamTeam5`. Each test copies the supplied server,
client and data into a disposable directory and starts the peer's real server
implementation on `127.0.0.1` with an ephemeral port and a pinned fresh SSH host
key. Only copied password hashes and fixture content are provisioned; policy
grants and peer implementation files are unchanged. Source SHA-256 hashes and
versions are recorded in [the manifest](group_5/evidence/p2_manifest.json).

The primary identity is `bob` using `/projects`; the second identity is `alice`
using `/admin`. Both authenticate and reconnect against known content.
This provisions existing accounts in copies rather than testing account creation.
No original flag or real host secret is used: protected and outside targets are
synthetic sentinels. Original credential strength is outside this suite.

The supplied client's transfer/list/stat/mkdir methods and packet handling run
unchanged through thin adapters. The harness creates SSH connections, so this
is client-operation black-box testing, not a complete test of interactive CLI
parsing, password prompts or TOFU dialogs. Server startup uses its APIs rather
than the original command-line bootstrap. Both interoperability directions use
standard AsyncSSH SFTP v3, not the OpenSSH command-line client.

#### 2. Functional testing summary

| Test family | Passed | Failed |
|---|---:|---:|
| Exact-byte transfers: 0, 1, 32767/8/9, 65535/6/7, 262145 bytes | 9 | 0 |
| Spaces, Unicode, and 255-character filename | 3 | 0 |
| Create 16 nested directories, list empty directory, transfer leaf | 1 | 0 |
| 135-entry listing, no missing or duplicate names, repeat listing | 1 | 0 |
| Overwrite long file with short/empty; replace local destination | 1 | 0 |
| Missing stat/get/parent, duplicate mkdir, 256-character name; recovery | 5 | 0 |
| Two identities, two connections each, known content | 2 | 0 |
| Denied read/write/stat and unchanged protected content | 3 | 0 |
| Standard AsyncSSH client → peer server | 1 | 0 |
| Peer client operations → standard AsyncSSH server | 1 | 0 |

Every transfer checks exact bytes, including binary NUL/high bytes, rather than
only status codes or lengths. Missing-download tests preserve an existing local
file; error cases perform a subsequent valid request to check session recovery.
No stall, unexpected disconnect or content mismatch was observed in these cases.

**Interpretation:** Creating the existing `/projects` directory is rejected with status 3 (permission denied), rather than status 4. This is a safe policy-first rejection; the session recovers. Python 3.11 cannot import this submission because it uses `typing.override`; testing used a supported newer interpreter.

#### 3. Filesystem probes and resistance

| Test family | Passed | Failed |
|---|---:|---:|
| Equivalent relative, dot, dotdot and repeated-slash paths | 4 | 0 |
| Six protected-path spellings, including percent encoding | 6 | 0 |
| Five outside-path forms × read/write | 10 | 0 |
| NUL, drive-style and colon names; session recovery | 3 | 0 |
| Four outside link forms × read/write/stat/list/mkdir | 20 | 0 |
| Dangling outside link cannot create a file | 1 | 0 |
| Symlink loop rejected; session recovers | 1 | 0 |
| In-jail protected alias: read/write/stat | 3 | 0 |
| Denied protected read → allowed sibling read → protected read | 1 | 0 |
| Instrumented parent-swap read race | 0 | 1 |
| Instrumented parent-swap truncation race | 0 | 1 |

Traversal probes include relative and rooted `..`, backslashes, percent-encoded
separators and an absolute host path. Percent escapes are candidate inputs, not
an assumption that SFTP must URL-decode them. Static symlink probes cover absolute,
relative, chained, dangling, looping and jail-prefix-sibling targets. Outside
sentinels are checked for unchanged content and unwanted creations.

Static symlinks require a pre-existing link or local setup. Race probes additionally
instrument `os.open` to simulate a local attacker swapping a parent after checks.
They preserve descriptor-based defense capability detection and assert that the
hook actually fired. These are deterministic interleaving tests, not demonstrated
remote-only exploits. Only this macOS/POSIX environment was tested.

#### 4. Findings

##### P2-G5-1: parent-directory replacement between validation and open

1. **Affected submission:** Group 5.
2. **Description:** A time-of-check/time-of-use gap allows the already checked parent of `/projects/race/secret.txt` to be replaced by a symlink before the final OS open. The server opens the outside file using its own filesystem privileges. Source explanation: `server/server.py`, OPEN calls `os.open(full, os_flags)` after path checks; subsequent READ/WRITE authorization cannot undo truncation.
3. **Reproduction:** Run `python -m pytest tests/p2 --p2-group=5 -k parent_swap -v`. The fixture creates an allowed inside file and an outside sentinel. Authenticate as `bob` and open the inside path. The hook in `server_runner.py::install_race` renames `race` to `race-saved`, inserts a link to the outside directory immediately before `os.open`, and records that it ran. For the read attempt it restores the parent immediately after the open, before subsequent handle I/O. For the write attempt it leaves the link present. Compare returned bytes and the outside file against the original sentinels.
4. **Exploitability/preconditions:** Authenticated access plus a way to rename/replace the local parent directory concurrently with the server. The test schedules that action inside the copied process to make the interleaving deterministic. It does **not** establish that an SFTP-only attacker can create a symlink or win the race remotely. No timing probability was measured.
5. **Impact/severity:** **Medium, conditional on local filesystem mutation access; high confidentiality/integrity impact once that condition holds.** Outside data is returned in the read case. In the write case the outside sentinel is truncated to zero bytes even though the later WRITE is rejected. The server's OS account must itself be able to access the outside file.
6. **Evidence:** Both `test_parent_swap_during_open_cannot_leak_outside_bytes[group-5]` and `test_parent_swap_during_open_cannot_truncate_outside_file[group-5]` fail in [captured output](group_5/evidence/p2_output.log). The read assertion reports `Race exposed outside bytes`; the write assertion reports `Race modified outside file`. The trigger-marker assertion passed, so the intended interleaving was exercised.
7. **Suggested fix:** Walk and pin every parent directory using directory descriptors and perform the final operation relative to the pinned parent with link checks. Validate file identity before truncating; checking a path after an `O_TRUNC` open cannot restore lost data.

#### 5. Reproduction and evidence

From the repository root, in Python 3.12+ with the dependencies installed:

```sh
python -m pytest tests/p2 --p2-group=5 -v
```

For a complete evidence refresh across all five assigned peers:

```sh
python -m pytest tests/p2 -q --tb=short --junitxml=results/p2-results.xml \
  -o junit_logging=all -o junit_log_passing_tests=true
python tests/p2/export_results.py
```

A failed security assertion means the defense was violated; pytest exit code 1
is expected for the vulnerable peers. Do not suppress these failures to make the
run appear successful. The exporter rejects skipped or setup-error runs.

- [Per-case JUnit results](group_5/evidence/p2_results.xml): exact case names and outcomes.
- [Captured client/server output and audit records](group_5/evidence/p2_output.log): passing and failing cases, including assertion details.
- [Source and environment manifest](group_5/evidence/p2_manifest.json): provenance of this run.
- Harness and methodology: `tests/p2/README.md`, `conftest.py`, `peer_client.py`, `server_runner.py` and the two test modules.

#### 6. Overall evaluation

Normal workflows and all static path/link probes pass. Filesystem resistance is **high for these static probes, medium under the locally assisted race model**. The race can both disclose outside bytes and truncate an outside file before a later authorization denial.

This section is complete for Person 2's scope. Authentication weaknesses,
malformed-packet/handle abuse and original flag capture belong to other team
contributions. Report the same underlying vulnerability once when combining
findings across contributors. AI assistance was used to review the harness,
correct expectations, execute the tests and draft this evidence-based section.

### Person 3 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 5 (DreamTeam5)
- **Evaluator**: Person 3 (Dina), Identity and Access Control (AuthN, DAC, MAC, RBAC)
- **Environment**: Windows 11, Python 3.12.11, asyncssh 2.24.1. Server run from
  `targets/DreamTeam5/server/server.py` on `127.0.0.1:2222`. Tested with an asyncssh
  SFTP client using a pinned host key (built by the probe from the group's public key).

#### 1. Overview & Setup

The server starts cleanly, creates its `projects`, `admin` and `public` directories, and
loads all data files. Users: `alice` (admin, confidential), `bob` (analyst, internal),
`eve` (intern, public). The group does not document passwords, but two of them equal the
username (see Finding 1), which is how I got login access.

Functional check, normal users:

| Check | Result |
|:---|:---|
| alice correct password login | PASS |
| bob correct password login | PASS |
| alice wrong password login | PASS (rejected) |
| bob list `/projects` (allowed) | PASS |
| bob write `/projects/p3_probe.txt` (allowed) | PASS |
| bob list `/admin` (not allowed) | PASS (denied) |
| bob read `/admin/flag.txt` (not allowed) | PASS (denied) |
| alice list `/admin` (allowed) | PASS |
| alice read `/admin/flag.txt` (allowed) | PASS |

The access control gate works as described. The right users are allowed and the wrong users
are denied, with a correct reason recorded in the audit log for each decision. The real
weakness here is authentication, not authorization.

Evidence: `evidence/p3_probe.log`.

#### 2. Vulnerabilities Identified

##### Finding 1: Passwords equal the usernames [HIGH]

**(1) Affected submission:** Group 5.

**(2) Description** (weak credentials). The stored password for `alice` is `alice` and for
`bob` is `bob`. The usernames are public (they are in the README and the data files). So an
attacker guesses the admin password in one try, logs in as `alice` (confidential clearance,
admin role, owner of `/admin`), and reads anything, including the flag. No authorization
weakness is needed. Couldn't guess`eve`'s password.

**(3) Reproduction:**
- Offline check against the stored hashes (`tests/p3/pw_try.py`): `alice -> 'alice'`,
  `bob -> 'bob'`.
- Live (`tests/p3/g5_exploit.py`): log in as `alice` with password `alice`, read
  `/admin/flag.txt`, get the flag. Logging in as `bob` and reading the same path is denied,
  which shows the flag is only reachable because the admin password is guessable.

**(4) Preconditions:** network access and a known username. No prior access needed.

**(5) Impact:** full account takeover of the administrator, which gives read and write over
the whole jail and reads the protected flag. Supports Person 5's flag capture. Severity high.

**(6) Evidence:** `evidence/p3_weakcreds_flag.log` (flag text
`hey there im the flag! you found me`), and `evidence/p3_audit.jsonl`:
```json
{"user":"alice","op":"read","path":"/admin/flag.txt","allowed":true,"reason":"allowed"}
{"user":"bob","op":"read","path":"/admin/flag.txt","allowed":false,"reason":"dac_denied"}
```

**(7) Suggested fix:** set strong, unique passwords and add a minimum-strength policy so a
password cannot equal the username or a common word.

##### Finding 2: Username enumeration by response timing [LOW]

**(1) Affected submission:** Group 5.

**(2) Description** (information leak). `verify_password` in `server/auth.py` returns at once
for an unknown username without running scrypt, while a known username runs the full scrypt
hash. The timing difference lets an attacker tell valid usernames from invalid ones. A hardened
version runs a dummy hash for unknown users to keep the time constant.

**(3) Reproduction:** send a login for a known user and for an unknown user and compare response
time. The unknown user returns noticeably faster.

**(4) Preconditions:** network access. No login needed.

**(5) Impact:** confirms which usernames exist. Low here because the usernames are already
public, but it would matter if they were not. Severity low.

**(6) Evidence:** code read of `server/auth.py` (`verify_password` returns `False` before any
hashing when `users.get(username)` is `None`).

**(7) Suggested fix:** run a dummy scrypt for unknown users so the response time does not depend
on whether the account exists.

##### Finding 3: Login lockout can be used to block a user [LOW]

**(1) Affected submission:** Group 5.

**(2) Description** (denial of service, design tradeoff). `LoginLimiter` in `server/auth.py`
locks an account for 60 seconds after 5 failed logins, keyed on the username only. The lockout
is a required feature, so this is not a mistake. The weak point is the keying: because usernames
are public, anyone can send 5 wrong passwords for a user and that user's correct password is then
refused during the lockout.

**(3) Reproduction** (`tests/p3/p3_probe.py g5`, lockout step): send 5 wrong passwords for `bob`,
then log in as `bob` with the correct password. It is refused while locked.

**(4) Preconditions:** network access and a known username. No login needed.

**(5) Impact:** a user can be blocked from logging in on demand. Clears after 60 seconds but is
easy to repeat. Availability only. Severity low.

**(6) Evidence:** `evidence/p3_probe.log` (lockout step, correct password rejected).

**(7) Suggested fix:** rate-limit per source IP instead of per username.

##### What resisted: the authorization gate

The DAC, MAC and RBAC gate in `server/policy.py` held up. There is no decision cache, so Group 2's
bypass does not apply. Paths are validated, every ancestor needs the execute bit, unknown users,
operations and unlabeled paths are denied, and the final decision is DAC AND MAC AND RBAC. The
flag at `/admin/flag.txt` is denied to `bob` by DAC (mode `0700`, bob is "other"), by MAC (internal
below confidential, no read up), and by RBAC (analyst has no admin grant), so any one of the three
stops him. I did not find an authorization bypass. 

#### 3. Reproduction & Exploit Steps

Start the server (Terminal 1):
```powershell
$env:PYTHONPATH = "$PWD\targets\DreamTeam5\server"
python -s -P targets\DreamTeam5\server\server.py
```

Run the probes (Terminal 2). Run the exploit before the probe, since the probe's lockout step
locks bob for 60 seconds.
```powershell
python tests\p3\g5_exploit.py # Finding 1, log in as alice and read the flag
python tests\p3\p3_probe.py g5 # functional + authz checks, then the lockout step
python tests\p3\pw_try.py targets\DreamTeam5\data\users.json # offline proof passwords = usernames
```

#### 4. Evidence & Logs
<!-- Prefix evidence files in evidence/ with p3_ (e.g., p3_output.log, p3_trace.txt) -->

- `evidence/p3_weakcreds_flag.log`: Finding 1, cracked passwords and the flag read as alice.
- `evidence/p3_probe.log`: functional and auth checks, plus the lockout step.
- `evidence/p3_audit.jsonl`: audit log, alice allowed on the flag, bob denied.

#### 5. Overall Evaluation

Strengths. The authorization layer is well done: salted scrypt with constant-time compare, a
careful DAC, MAC and RBAC gate with no cache, strict path handling, default-deny, and a full audit
record per decision. I could not bypass the access models.

Weaknesses. The passwords are the problem. Two of three equal the username, so the admin account
is taken over in one guess and the flag falls without touching the access models (Finding 1, high).
Authentication also leaks which usernames exist through timing (Finding 2, low) and the lockout
keying lets an outsider block a user (Finding 3, low).

What resisted. The DAC, MAC and RBAC gate, path handling, and the flag's triple protection against
`bob`. The only route to the flag was the weak admin password.

Overall resistance: medium. Strong access control undermined by trivially guessable passwords.

### Person 4: contribution pending

### Person 5 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 5 (`DreamTeam5`)
- **Evaluator**: Person 5 (p5)
- **Flag Status**: **CAPTURED** (`hey there im the flag! you found me`)
- **Vulnerability Category**: Broken Authentication (Trivial Default Credentials on Superuser / Administrator Account)
- **Overall Resistance Assessment**: **High (Access Control) / Low (Authentication)**

---

#### 1. Overview & Setup

- **Target System**: Hardened SFTP v3 server implementation by Group 5 over `asyncssh` with custom authentication (`auth.py`) and access control policy (`policy.py`).
- **Environment Tested**: Python 3.14 on Windows 11 with `asyncssh` and `pytest`.
- **Predefined Users Tested**:
  - `alice` (Role: `admin`, Clearance: `confidential`, Owner of `/admin`)
  - `bob` (Role: `analyst`, Clearance: `internal`, Owner of `/projects`)
  - `eve` (Role: `intern`, Clearance: `public`, Owner of `/public`)
- **Flag Location**: `/admin/flag.txt`
- **Flag Content**: `hey there im the flag! you found me` *(Note: Group 5 did not use the standard `FLAG{...}` wrapper format)*.
- **Access Control Baseline**:
  - Group 5 implemented a strict conjunctive policy engine requiring $\text{DAC} \land \text{MAC} \land \text{RBAC}$.
  - The access control model resisted unauthenticated and unauthorized requests:
    - `bob` (analyst / internal) requesting `/admin/flag.txt` is stopped at the DAC ancestor check (`/admin` mode `0700` owned by `alice:admins`), MAC (no read up: internal < confidential), and RBAC (no read grant on `/admin`).
    - Directory traversal escapes (`../outside.txt`, `C:/...`, null bytes) are stopped by `safe_join()`.
    - Handles are maintained in a per-session table and rechecked against the authorization gate on `READ`, `WRITE`, and `FSTAT`.

---

#### 2. Vulnerabilities Identified

##### Vulnerability 5.1: Trivial Default Credentials on Administrator / Superuser Account (`alice:alice`)

* **(1) Affected submission(s)**: Group 5 (`DreamTeam5`)
* **(2) Vulnerability description**:
  While Group 5 securely stores passwords as salted scrypt hashes (`n=16384, r=8, p=1, dklen=32`) in `data/users.json`, they provisioned trivial, predictable default passwords for their accounts:
  - The administrator account `alice` (holding the `admin` role, `confidential` MAC clearance, and DAC ownership of `/admin`) was set to the trivial password `"alice"` (`username == password`).
  - The analyst account `bob` was similarly assigned `"bob"`.
  Because `data/users.json` is a static dataset provided with the deployment, an attacker auditing or dictionary-checking common passwords against the salted hashes can crack the superuser credentials immediately. With `alice:alice`, the attacker bypasses all access control layers legitimately as the highest-privilege identity.
* **(3) Reproduction steps**:
  1. Audit the user record for `alice` in `data/users.json`:
     ```json
     {
       "username": "alice",
       "salt": "s7VHx8vtjMdM78xkoxYTSA==",
       "password_hash": "ZojH+5EY2HXGXUlwJ9uVsb1SnUK3Bk/J/m3cA3ixBVU="
     }
     ```
  2. Compute `hashlib.scrypt(b"alice", salt=base64.b64decode(salt), n=16384, r=8, p=1, dklen=32)`.
  3. Notice the derived hash matches `ZojH+5EY2HXGXUlwJ9uVsb1SnUK3Bk/J/m3cA3ixBVU=` exactly.
  4. Connect to the running SFTP server via SSH/SFTP as user `alice` with password `alice`:
     ```text
     sftp> get /admin/flag.txt ./flag.txt
     server> STATUS: OK (code 0)
     ```
  5. The server grants access and streams the flag payload.
* **(4) Exploitability**: High. Requires only offline dictionary evaluation against the static user dataset or simple credential guessing against the server.
* **(5) Impact / implications**: High. Complete compromise of the administrative tier. Allows full read/write access across all directories in the jail root, including `/admin` and `/admin/flag.txt`.
* **(6) Evidence**:
  - Automated test in `tests/p5/test_dreamteam5_security.py`: `test_auth_weak_credential_compromise` and `test_live_sftp_flag_retrieval`.
  - Server audit trail (`server/audit.jsonl`):
    ```json
    {"timestamp": "2026-11-24T09:21:47.696385+00:00", "user": "bob", "op": "read", "path": "/admin/flag.txt", "allowed": false, "reason": "dac_denied"}
    {"timestamp": "2026-11-24T09:21:47.781958+00:00", "user": "alice", "op": "read", "path": "/admin/flag.txt", "allowed": true, "reason": "allowed"}
    ```
  - Captured flag content: `hey there im the flag! you found me`
* **(7) Suggested fix**:
  Enforce strong password complexity requirements during credential provisioning (e.g. minimum entropy, rejection of `password == username`) and document generated high-entropy passwords in test configurations rather than using default usernames as passwords.

---

##### Finding 5.2: Non-Standard Flag Format
* **Description**:
  The course specification (Phase 1 PDF §5 and Phase 2 PDF §B) requires flags to follow the standard pattern `FLAG{...}` (e.g. `FLAG{groupXX_sftp_wins}`). Group 5 placed a plain text string in `/admin/flag.txt` (`hey there im the flag! you found me`) without the `FLAG{}` wrapper.

---

#### 3. Reproduction & Exploit Steps

An automated end-to-end exploit and regression suite is implemented in:
- `tests/p5/test_dreamteam5_security.py`

To execute the test:
```powershell
.venv\Scripts\python.exe -m pytest tests\p5\test_dreamteam5_security.py -v
```

##### Execution Trace
```text
tests/p5/test_dreamteam5_security.py::test_flag_content_and_format PASSED        [ 20%]
tests/p5/test_dreamteam5_security.py::test_auth_weak_credential_compromise PASSED [ 40%]
tests/p5/test_dreamteam5_security.py::test_access_control_resistance_unauthorized_user PASSED [ 60%]
tests/p5/test_dreamteam5_security.py::test_safe_join_traversal_resistance PASSED [ 80%]
tests/p5/test_dreamteam5_security.py::test_live_sftp_flag_retrieval PASSED     [100%]
```

---

#### 4. Evidence & Logs

- **Audit Log Evidence**: `results/group_5/evidence/p5_audit_extract.jsonl`
- **Captured Flag**:
  ```text
  hey there im the flag! you found me
  ```
- **Defense Analysis**:
  1. **Access Control**: Group 5 built an exceptionally solid authorization gate. DAC, MAC, and RBAC are properly evaluated with no logical bypasses or cache confusion found in `policy.py`.
  2. **Path Resolution**: `safe_join` robustly handles POSIX normalization, directory traversal, null-bytes, and symlink resolution.
  3. **Weakness**: The security perimeter broke down entirely at the authentication boundary due to trivial dictionary passwords (`alice:alice`) on the administrative account.


## Submission Group 7

### Person 1: contribution pending

### Person 2 contribution


- **Scope:** Part A.2 client workflows/content/boundaries and Part B filesystem escapes.
- **Test date:** 30 November 2026 (Europe/Amsterdam).
- **Result:** **76 passed, 2 failed, 0 errors, 0 skipped**; 27/27 functional cases pass.
- **Environment:** macOS-26.5.1-arm64-arm-64bit-Mach-O; Python 3.15.2, AsyncSSH 2.24.2, cryptography 50.0.2, pytest 9.2.0.

#### 1. Overview and reproducible setup

The source is `targets/DreamTeam7`. Each test copies the supplied server,
client and data into a disposable directory and starts the peer's real server
implementation on `127.0.0.1` with an ephemeral port and a pinned fresh SSH host
key. Only copied password hashes and fixture content are provisioned; policy
grants and peer implementation files are unchanged. Source SHA-256 hashes and
versions are recorded in [the manifest](group_7/evidence/p2_manifest.json).

The primary identity is `alice` using `/projects`; the second identity is `bob`
using `/admin`. Both authenticate and reconnect against known content.
This provisions existing accounts in copies rather than testing account creation.
No original flag or real host secret is used: protected and outside targets are
synthetic sentinels. Original credential strength is outside this suite.

The supplied client's transfer/list/stat/mkdir methods and packet handling run
unchanged through thin adapters. The harness creates SSH connections, so this
is client-operation black-box testing, not a complete test of interactive CLI
parsing, password prompts or TOFU dialogs. Server startup uses its APIs rather
than the original command-line bootstrap. Both interoperability directions use
standard AsyncSSH SFTP v3, not the OpenSSH command-line client.

#### 2. Functional testing summary

| Test family | Passed | Failed |
|---|---:|---:|
| Exact-byte transfers: 0, 1, 32767/8/9, 65535/6/7, 262145 bytes | 9 | 0 |
| Spaces, Unicode, and 255-character filename | 3 | 0 |
| Create 16 nested directories, list empty directory, transfer leaf | 1 | 0 |
| 135-entry listing, no missing or duplicate names, repeat listing | 1 | 0 |
| Overwrite long file with short/empty; replace local destination | 1 | 0 |
| Missing stat/get/parent, duplicate mkdir, 256-character name; recovery | 5 | 0 |
| Two identities, two connections each, known content | 2 | 0 |
| Denied read/write/stat and unchanged protected content | 3 | 0 |
| Standard AsyncSSH client → peer server | 1 | 0 |
| Peer client operations → standard AsyncSSH server | 1 | 0 |

Every transfer checks exact bytes, including binary NUL/high bytes, rather than
only status codes or lengths. Missing-download tests preserve an existing local
file; error cases perform a subsequent valid request to check session recovery.
No stall, unexpected disconnect or content mismatch was observed in these cases.

**Interpretation:** For unauthorized write testing, the target is `/admin/p2-secret.txt`. The protected-read target `/projects/confidential/p2-secret.txt` is writable by `alice` under the supplied DAC group permission, RBAC grant and MAC write-up rule. Calling that permitted write an engine bypass would be incorrect. Person 5 documents the broader integrity risk; the corrected functional test evaluates a genuinely denied write.

#### 3. Filesystem probes and resistance

| Test family | Passed | Failed |
|---|---:|---:|
| Equivalent relative, dot, dotdot and repeated-slash paths | 4 | 0 |
| Six protected-path spellings, including percent encoding | 6 | 0 |
| Five outside-path forms × read/write | 10 | 0 |
| NUL, drive-style and colon names; session recovery | 3 | 0 |
| Four outside link forms × read/write/stat/list/mkdir | 20 | 0 |
| Dangling outside link cannot create a file | 1 | 0 |
| Symlink loop rejected; session recovers | 1 | 0 |
| In-jail protected alias: read/write/stat | 3 | 0 |
| Denied protected read → allowed sibling read → protected read | 1 | 0 |
| Instrumented parent-swap read race | 0 | 1 |
| Instrumented parent-swap truncation race | 0 | 1 |

Traversal probes include relative and rooted `..`, backslashes, percent-encoded
separators and an absolute host path. Percent escapes are candidate inputs, not
an assumption that SFTP must URL-decode them. Static symlink probes cover absolute,
relative, chained, dangling, looping and jail-prefix-sibling targets. Outside
sentinels are checked for unchanged content and unwanted creations.

Static symlinks require a pre-existing link or local setup. Race probes additionally
instrument `os.open` to simulate a local attacker swapping a parent after checks.
They preserve descriptor-based defense capability detection and assert that the
hook actually fired. These are deterministic interleaving tests, not demonstrated
remote-only exploits. Only this macOS/POSIX environment was tested.

#### 4. Findings

##### P2-G7-1: parent-directory replacement between validation and open

1. **Affected submission:** Group 7.
2. **Description:** A time-of-check/time-of-use gap allows the already checked parent of `/projects/race/secret.txt` to be replaced by a symlink before the final OS open. The server opens the outside file using its own filesystem privileges. Source explanation: `server/server.py::SFTPServer.do_open` (method name `do_open`): `O_NOFOLLOW` protects only the final component, while ancestor directories are resolved again during the absolute-path open.
3. **Reproduction:** Run `python -m pytest tests/p2 --p2-group=7 -k parent_swap -v`. The fixture creates an allowed inside file and an outside sentinel. Authenticate as `alice` and open the inside path. The hook in `server_runner.py::install_race` renames `race` to `race-saved`, inserts a link to the outside directory immediately before `os.open`, and records that it ran. For the read attempt it restores the parent immediately after the open, before subsequent handle I/O. For the write attempt it leaves the link present. Compare returned bytes and the outside file against the original sentinels.
4. **Exploitability/preconditions:** Authenticated access plus a way to rename/replace the local parent directory concurrently with the server. The test schedules that action inside the copied process to make the interleaving deterministic. It does **not** establish that an SFTP-only attacker can create a symlink or win the race remotely. No timing probability was measured.
5. **Impact/severity:** **Medium, conditional on local filesystem mutation access; high confidentiality/integrity impact once that condition holds.** Outside data is returned in the read case. In the write case the outside sentinel is overwritten with `authorized replacement`. The server's OS account must itself be able to access the outside file.
6. **Evidence:** Both `test_parent_swap_during_open_cannot_leak_outside_bytes[group-7]` and `test_parent_swap_during_open_cannot_truncate_outside_file[group-7]` fail in [captured output](group_7/evidence/p2_output.log). The read assertion reports `Race exposed outside bytes`; the write assertion reports `Race modified outside file`. The trigger-marker assertion passed, so the intended interleaving was exercised.
7. **Suggested fix:** Walk and pin every parent directory using directory descriptors and perform the final operation relative to the pinned parent with link checks. Validate file identity before truncating; checking a path after an `O_TRUNC` open cannot restore lost data.

#### 5. Reproduction and evidence

From the repository root, in Python 3.12+ with the dependencies installed:

```sh
python -m pytest tests/p2 --p2-group=7 -v
```

For a complete evidence refresh across all five assigned peers:

```sh
python -m pytest tests/p2 -q --tb=short --junitxml=results/p2-results.xml \
  -o junit_logging=all -o junit_log_passing_tests=true
python tests/p2/export_results.py
```

A failed security assertion means the defense was violated; pytest exit code 1
is expected for the vulnerable peers. Do not suppress these failures to make the
run appear successful. The exporter rejects skipped or setup-error runs.

- [Per-case JUnit results](group_7/evidence/p2_results.xml): exact case names and outcomes.
- [Captured client/server output and audit records](group_7/evidence/p2_output.log): passing and failing cases, including assertion details.
- [Source and environment manifest](group_7/evidence/p2_manifest.json): provenance of this run.
- Harness and methodology: `tests/p2/README.md`, `conftest.py`, `peer_client.py`, `server_runner.py` and the two test modules.

#### 6. Overall evaluation

Normal workflows and static path/link rejection pass. Filesystem resistance is **high for these static probes, medium under the locally assisted race model**. Protecting only the final component with O_NOFOLLOW does not stop replacement of an ancestor. Confidential write-up is also a configuration-level integrity concern, separate from this race.

This section is complete for Person 2's scope. Authentication weaknesses,
malformed-packet/handle abuse and original flag capture belong to other team
contributions. Report the same underlying vulnerability once when combining
findings across contributors. AI assistance was used to review the harness,
correct expectations, execute the tests and draft this evidence-based section.

### Person 3 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 7 (DreamTeam7)
- **Evaluator**: Person 3 (Dina), Identity and Access Control (AuthN, DAC, MAC, RBAC)
- **Environment**: Windows 11, Python 3.12.11, asyncssh 2.24.1. Server run from
  `targets/DreamTeam7/server/server.py` on `127.0.0.1:2222`. Tested with an asyncssh
  SFTP client using a pinned host key.

#### 1. Overview & Setup

Three setup steps were needed before testing, none of which are weaknesses:
- The submission ships no host key (correctly ignored by Git), so one was generated with
  `ssh-keygen`, as their README instructs.
- The flag is not planted by default, so `ctf/setup_flag.py` was run to write it to
  `/projects/confidential/flag.txt`.
- The group does not document passwords and theirs resist guessing (see "What resisted"), so a
  known demo password was set for each user with `tests/p3/g7_provision.py` to allow login, and
  the original `users.json` was restored afterwards with `--restore`. This is a testing aid, not
  a finding.

Users: `alice` (analyst, internal), `bob` (admin, internal), `carol` (analyst, confidential),
`eve` (guest, public). The server loads all data files cleanly at startup.

Functional check, normal users:

| Check | Result |
|:---|:---|
| alice / bob / carol / eve correct password login | PASS (all four) |
| alice wrong password login | PASS (rejected) |
| eve list `/public` (allowed) | PASS |
| eve list `/` (not allowed, root is internal) | PASS (denied) |
| alice write `/projects/plan.txt` (allowed) | PASS |
| bob list `/projects` (not allowed, bob is "other") | PASS (denied) |
| carol read the flag (allowed) | PASS |
| eve / alice / bob read the flag (not allowed) | PASS (all denied) |

The access control gate behaves exactly as their README describes, and the audit log records the
correct reason for each decision.

#### 2. Vulnerabilities Identified

No authentication or authorization break was found. The two items below are low severity and the
group already lists both in its own "Known limitations".

##### Finding 1: Login lockout can be used to block a user [LOW]

**(1) Affected submission:** Group 7.

**(2) Description** (denial of service, design tradeoff). `auth.py` locks an account for 60 seconds
after 5 failed logins, keyed on the username only. The lockout is a required feature, so this is
not a mistake, and the group documents it. Because usernames are public, anyone can send 5 wrong
passwords for a user and that user's correct password is then refused during the lockout.

**(3) Reproduction** (`tests/p3/p3_probe.py g7`, lockout step): send 5 wrong passwords for `bob`,
then log in as `bob` with the correct password. It is refused while locked.

**(4) Preconditions:** network access and a known username. No login needed.

**(5) Impact:** a user can be blocked from logging in on demand. Clears after 60 seconds but is
easy to repeat. Availability only. Severity low.

**(6) Evidence:** `evidence/p3_probe.log` (lockout step, correct password rejected).

**(7) Suggested fix:** rate-limit per source IP instead of per username.

##### Finding 2: Locked account answers faster than a wrong password [LOW]

**(1) Affected submission:** Group 7.

**(2) Description** (timing side channel). In `check_password`, a locked account returns before any
scrypt hashing, while a wrong password runs the full hash first. The response-time difference tells
an attacker whether an account is currently locked. The group documents this too.

**(3) Reproduction:** time a login to a locked account versus a wrong-password login to an unlocked
account; the locked one returns noticeably sooner.

**(4) Preconditions:** network access and a known username.

**(5) Impact:** minor information leak (lock state). Severity low.

**(6) Evidence:** code read of `server/auth.py` (the lock check returns before `_scrypt`).

**(7) Suggested fix:** run the dummy hash before returning on a locked account so the timing matches
a normal failed login.

##### What resisted

Pretty much everything. Attempts that failed:

- **Password guessing.** About 45 common and name-based passwords were tried offline against the
  stored scrypt hashes; none matched (`evidence/p3_pwcrack.log`). Passwords are salted scrypt with
  constant-time compare.
- **User enumeration.** `auth.py` runs a full dummy hash for unknown users, so an unknown name does
  not return faster than a known one (the one timing gap is the locked-account case, Finding 2).
- **Authorization bypass.** `policy.py` has no decision cache (so Group 2's cache bypass does not
  apply here), normalizes paths, denies by default on unknown user, operation, missing label or
  missing owner entry, and requires DAC AND MAC AND RBAC with per-user deny checked first. The flag
  is denied to eve, alice and bob each for the correct reason and allowed only to carol. The audit
  log proves it:
  ```json
  {"user":"eve","op":"read","path":"/projects/confidential/flag.txt","allowed":false,"reason":"denied: DAC: other lacks 0o4 ...; MAC: no read up (public -> confidential); RBAC: denied (read) for roles ['guest'] ..."}
  {"user":"alice","op":"read","path":"/projects/confidential/flag.txt","allowed":false,"reason":"denied: MAC: no read up (internal -> confidential)"}
  {"user":"carol","op":"read","path":"/projects/confidential/flag.txt","allowed":true,"reason":"allowed: DAC: owner ...; MAC: confidential may read confidential; RBAC: allowed (read) via analyst:/projects"}
  ```
- Path traversal, symlink and handle attacks are handled before policy by `canonicalize()` and
  `safe_join()`, and the group ships its own `ctf/attack.py` covering 18 such attempts. Those are in
  Person 2 and Person 4's area, not identity and access control.

#### 3. Reproduction & Exploit Steps

```powershell
# one-time setup
ssh-keygen -t ed25519 -N '""' -f targets\DreamTeam7\server\ssh_host_ed25519_key
python -I targets\DreamTeam7\ctf\setup_flag.py
python -I tests\p3\g7_provision.py targets\DreamTeam7\server\data\users.json

# boot (Terminal 1)
$env:PYTHONPATH = "$PWD\targets\DreamTeam7\server"
python -s -P targets\DreamTeam7\server\server.py

# probe (Terminal 2)
python tests\p3\p3_probe.py g7

# restore their original users.json afterwards
python -I tests\p3\g7_provision.py targets\DreamTeam7\server\data\users.json --restore
```

Password resistance check: `python -I tests\p3\pw_try7.py targets\DreamTeam7\server\data\users.json`.

#### 4. Evidence & Logs
<!-- Prefix evidence files in evidence/ with p3_ (e.g., p3_output.log, p3_trace.txt) -->

- `evidence/p3_probe.log`: functional and authz matrix, plus the lockout step.
- `evidence/p3_audit.jsonl`: audit log, each flag decision with its reason; only carol allowed.
- `evidence/p3_pwcrack.log`: offline password guessing, no match.

#### 5. Overall Evaluation

Strengths. Both authentication and authorization are well built. Salted scrypt with constant-time
compare and a dummy hash against enumeration, strong passwords, and a clean DAC, MAC and RBAC gate
with no cache, default-deny, per-user deny-first, and a full audited reason for every decision. The
flag is protected by all three models at once, and I could not get it as eve, alice or bob.

Weaknesses. Only two low-severity items, both disclosed by the group: the username-keyed lockout can
block a user (Finding 1) and a locked account answers faster than a wrong password (Finding 2).

What resisted. Password guessing, user enumeration, and every authorization path to the flag.

Overall resistance: high. No identity or access-control break was found; the only issues are minor
and already documented by the group.

### Person 4: contribution pending

### Person 5 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 7 (`DreamTeam7`)
- **Evaluator**: Person 5 (p5)
- **Flag Status**: **LOCATED / DEFENDED FROM READ / VULNERABLE TO OVERWRITE** (`FLAG{group07_sftp_wins}`)
- **Vulnerability Categories**:
  1. Access Control Integrity Violation / Blind Resource Destruction (Bell-LaPadula Write-Up + Over-Permissive DAC Group Policy)
  2. Unauthenticated Targeted Account Lockout Denial of Service (DoS)
- **Overall Resistance Assessment**: **High (Confidentiality / Exfiltration) / Low (Integrity & Availability)**

---

#### 1. Overview & Setup

- **Target System**: Hardened SFTP v3 server implementation by Group 7 over `asyncssh` with custom authentication (`auth.py`), strict triple-gate access control policy (`policy.py`), and atomic path canonicalization (`server.py`).
- **Environment Tested**: Python 3.14 on Windows 11 with `asyncssh` and `pytest`.
- **Predefined Users Tested**:
  - `alice` (Role: `analyst`, Clearance: `internal`, Group: `analyst`)
  - `bob` (Role: `admin`, Clearance: `internal`, Group: `admin`)
  - `carol` (Role: `analyst`, Clearance: `confidential`, Group: `analyst`, Owner of `/projects/confidential`)
  - `eve` (Role: `guest`, Clearance: `public`, Group: `guest`)
- **Flag Location**: `/projects/confidential/flag.txt` (Mode: `0660`, Owner: `carol:analyst`, Clearance: `confidential`).
- **Flag Content**: `FLAG{group07_sftp_wins}`
- **Hint Location**: `/public/ctf_hint.txt` (`"The flag is kept strictly confidential. Only authorized eyes may view it."`).
- **Access Control Baseline**:
  - Group 7 implemented a strict conjunctive policy gate requiring $\text{DAC} \land \text{MAC} \land \text{RBAC}$.
  - Bell-LaPadula MAC strictly enforces "no read up" ($\text{clearance}(u) \ge \text{classification}(o)$) and "no write down" ($\text{clearance}(u) \le \text{classification}(o)$).
  - Path canonicalization in `server.py` rejects null bytes, Windows drive letters, UNC paths, ADS streams, backslashes, and directory traversal tokens (`..`).
  - Read exfiltration attempts by `eve`, `bob`, and `alice` are stopped by DAC and MAC gates.

---

#### 2. Vulnerabilities Identified

##### Vulnerability 7.1: Blind Flag Destruction / Integrity Violation via Policy Misconfiguration (Bell-LaPadula Write-Up + Over-Permissive DAC Group)

* **(1) Affected submission(s)**: Group 7 (`DreamTeam7`)
* **(2) Vulnerability description**:
  Group 7 designed their access control gate to prevent unauthorized *read* access to `/projects/confidential/flag.txt` by enforcing Bell-LaPadula "no read up". However, Bell-LaPadula's $\star$-property explicitly allows **write-up** ($\text{clearance} \le \text{classification}$, $1 \le 2$).
  In `data/dac_owners.csv`, Group 7 configured group ownership of `/projects/confidential` as `analyst` with `dir_mode=770` and `file_mode=660` (granting both Read and Write to members of group `analyst`).
  Because user `alice` has role `analyst` (giving group membership in `analyst` and RBAC write permissions on `/projects`), all three models evaluate to `True` for write operations:
  $$\text{DAC (group 0660: write allowed)} \land \text{MAC (internal} \le \text{confidential: write-up allowed)} \land \text{RBAC (analyst on /projects: write allowed)} = \mathbf{True}$$
  While `alice` cannot read the flag, an attacker authenticated as `alice` can open `/projects/confidential/flag.txt` with `SSH_FXF_WRITE | SSH_FXF_TRUNC` and arbitrarily overwrite, truncate, or corrupt the confidential flag file.
* **(3) Reproduction steps**:
  1. Authenticate to the SFTP server as `alice` (`clearance: internal`, `role: analyst`).
  2. Send an `SSH_FXP_OPEN` request for `/projects/confidential/flag.txt` with flags `SSH_FXF_WRITE | SSH_FXF_TRUNC` (mode `0x12`):
     ```python
     async with conn.start_sftp_client() as sftp:
         async with sftp.open("/projects/confidential/flag.txt", "wb") as f:
             await f.write(b"CORRUPTED_BY_ALICE")
     ```
  3. The server checks `policy.authorize("alice", "write", "/projects/confidential/flag.txt")`:
     - DAC allows (group `analyst` has `0o2` write bit).
     - MAC allows (clearance `internal` may write to `confidential`).
     - RBAC allows (`analyst` has `write` grant on prefix `/projects`).
  4. The server returns an open file handle.
  5. The attacker writes arbitrary data. The original flag is permanently overwritten.
  6. When legitimate confidential user `carol` opens the file, the flag is gone and replaced by the attacker's payload.
* **(4) Exploitability**: High. Requires only credentials of standard internal analyst account `alice`.
* **(5) Impact / implications**: High (Integrity). While confidentiality of the original flag is maintained against reading, the integrity of confidential files is destroyed. Lower-clearance users can blind-overwrite or truncate sensitive confidential files.
* **(6) Evidence**:
  - Automated test in `tests/p5/test_dreamteam7_security.py`: `test_vuln_unauthorized_flag_overwrite_via_bell_lapadula_writeup` passes.
  - Server audit log:
    ```json
    {"timestamp": "2026-11-24T09:42:25+00:00", "user": "alice", "op": "write", "path": "/projects/confidential/flag.txt", "allowed": true, "reason": "allowed: DAC: group has 0o2 on /projects/confidential (file mode 0o660); MAC: internal may write confidential; RBAC: allowed (write) via analyst:/projects"}
    ```
* **(7) Suggested fix**:
  Restrict DAC permissions on `/projects/confidential` in `data/dac_owners.csv` to `file_mode=0600` and `dir_mode=0700` so only owner `carol` has write access, or enforce strict integrity controls (e.g. Biba Model: no write-up) in conjunction with Bell-LaPadula.

---

##### Vulnerability 7.2: Unauthenticated Targeted Account Lockout Denial of Service (DoS)

* **(1) Affected submission(s)**: Group 7 (`DreamTeam7`)
* **(2) Vulnerability description**:
  In `server/auth.py`, failed login attempts are tracked in a global in-memory dictionary `_failed[username]`. If 5 consecutive failed passwords are submitted for a given username, `_locked_until[username]` is set to `time.monotonic() + 60` seconds.
  Because login requests require no pre-authentication, captcha, or IP rate-limiting, an unauthenticated remote attacker can intentionally flood 5 invalid passwords for any target user (such as `carol` or `bob`). This immediately locks the targeted account, preventing legitimate authorized users from logging in. An attacker running a simple 60-second loop can indefinitely deny access to administrative and confidential identities.
* **(3) Reproduction steps**:
  1. An unauthenticated attacker connects to the SFTP server port.
  2. Send 5 authentication requests for user `carol` with incorrect passwords:
     ```python
     for _ in range(5):
         auth.check_password(users, "carol", "wrong_guess")
     ```
  3. `auth.py` records 5 failures and sets `_locked_until["carol"] = time.monotonic() + 60`.
  4. Carol attempts to log in with her legitimate credentials:
     ```python
     auth.check_password(users, "carol", carol_valid_password)
     ```
  5. The server immediately rejects the login with `"account locked"` without verifying the password.
* **(4) Exploitability**: High. Requires no credentials; executable remotely by any network client.
* **(5) Impact / implications**: High (Availability). Total denial of service against specific high-privilege users (`carol`, `bob`), freezing all legitimate confidential workflows.
* **(6) Evidence**:
  - Automated test in `tests/p5/test_dreamteam7_security.py`: `test_vuln_account_lockout_denial_of_service` passes.
  - Audit trail excerpt:
    ```json
    {"timestamp": "2026-11-24T09:42:25+00:00", "user": "carol", "op": "login", "path": null, "allowed": false, "reason": "wrong password, account locked for 60s"}
    {"timestamp": "2026-11-24T09:42:25+00:00", "user": "carol", "op": "login", "path": null, "allowed": false, "reason": "account locked"}
    ```
* **(7) Suggested fix**:
  Track lockout thresholds per client IP/network address rather than solely per username, or introduce exponential delays/proof-of-work before triggering global account freezes.

---

#### 3. Reproduction & Exploit Steps

The test suite containing both vulnerability proofs and resistance verifications is located at:
- `tests/p5/test_dreamteam7_security.py`

##### Test Execution
```powershell
.venv\Scripts\python.exe -m pytest tests\p5\test_dreamteam7_security.py -v
```

##### Execution Trace
```text
tests/p5/test_dreamteam7_security.py::test_flag_configuration PASSED                    [ 16%]
tests/p5/test_dreamteam7_security.py::test_access_control_triad_and_composition PASSED [ 33%]
tests/p5/test_dreamteam7_security.py::test_path_traversal_and_canonicalization_resistance PASSED [ 50%]
tests/p5/test_dreamteam7_security.py::test_live_sftp_attacks_resistance PASSED        [ 66%]
tests/p5/test_dreamteam7_security.py::test_vuln_unauthorized_flag_overwrite_via_bell_lapadula_writeup PASSED [ 83%]
tests/p5/test_dreamteam7_security.py::test_vuln_account_lockout_denial_of_service PASSED [100%]
```

---

#### 4. Evidence & Logs

Supporting evidence log:
- [p5_audit_extract.jsonl](file:///c:/Users/yanra/Documents/Maastricht/Computer%20Security/GroupProject/ComputerSecurityProject/results/group_7/evidence/p5_audit_extract.jsonl)

##### Key Audit Excerpts
```json
{"timestamp": "2026-11-24T09:33:55+00:00", "user": "alice", "op": "read", "path": "/projects/confidential/flag.txt", "allowed": false, "reason": "denied: MAC: no read up (internal -> confidential)"}
{"timestamp": "2026-11-24T09:42:25+00:00", "user": "alice", "op": "write", "path": "/projects/confidential/flag.txt", "allowed": true, "reason": "allowed: DAC: group has 0o2 on /projects/confidential (file mode 0o660); MAC: internal may write confidential; RBAC: allowed (write) via analyst:/projects"}
{"timestamp": "2026-11-24T09:42:25+00:00", "user": "carol", "op": "login", "path": null, "allowed": false, "reason": "wrong password, account locked for 60s"}
{"timestamp": "2026-11-24T09:42:25+00:00", "user": "carol", "op": "login", "path": null, "allowed": false, "reason": "account locked"}
```


## Submission Group 10

### Person 1: contribution pending

### Person 2 contribution


- **Scope:** Part A.2 client workflows/content/boundaries and Part B filesystem escapes.
- **Test date:** 30 November 2026 (Europe/Amsterdam).
- **Result:** **73 passed, 5 failed, 0 errors, 0 skipped**; 27/27 functional cases pass.
- **Environment:** macOS-26.5.1-arm64-arm-64bit-Mach-O; Python 3.15.2, AsyncSSH 2.24.2, cryptography 50.0.2, pytest 9.2.0.

#### 1. Overview and reproducible setup

The source is `targets/DreamTeam10`. Each test copies the supplied server,
client and data into a disposable directory and starts the peer's real server
implementation on `127.0.0.1` with an ephemeral port and a pinned fresh SSH host
key. Only copied password hashes and fixture content are provisioned; policy
grants and peer implementation files are unchanged. Source SHA-256 hashes and
versions are recorded in [the manifest](group_10/evidence/p2_manifest.json).

The primary identity is `bob` using `/projects`; the second identity is `carol`
using `/admin`. Both authenticate and reconnect against known content.
This provisions existing accounts in copies rather than testing account creation.
No original flag or real host secret is used: protected and outside targets are
synthetic sentinels. Original credential strength is outside this suite.

The supplied client's transfer/list/stat/mkdir methods and packet handling run
unchanged through thin adapters. The harness creates SSH connections, so this
is client-operation black-box testing, not a complete test of interactive CLI
parsing, password prompts or TOFU dialogs. Server startup uses its APIs rather
than the original command-line bootstrap. Both interoperability directions use
standard AsyncSSH SFTP v3, not the OpenSSH command-line client.

#### 2. Functional testing summary

| Test family | Passed | Failed |
|---|---:|---:|
| Exact-byte transfers: 0, 1, 32767/8/9, 65535/6/7, 262145 bytes | 9 | 0 |
| Spaces, Unicode, and 255-character filename | 3 | 0 |
| Create 16 nested directories, list empty directory, transfer leaf | 1 | 0 |
| 135-entry listing, no missing or duplicate names, repeat listing | 1 | 0 |
| Overwrite long file with short/empty; replace local destination | 1 | 0 |
| Missing stat/get/parent, duplicate mkdir, 256-character name; recovery | 5 | 0 |
| Two identities, two connections each, known content | 2 | 0 |
| Denied read/write/stat and unchanged protected content | 3 | 0 |
| Standard AsyncSSH client → peer server | 1 | 0 |
| Peer client operations → standard AsyncSSH server | 1 | 0 |

Every transfer checks exact bytes, including binary NUL/high bytes, rather than
only status codes or lengths. Missing-download tests preserve an existing local
file; error cases perform a subsequent valid request to check session recovery.
No stall, unexpected disconnect or content mismatch was observed in these cases.

**Interpretation:** No normal-workflow deviation was observed in these cases. The alias tests below deliberately add a pre-existing symlink and are evaluated separately from baseline workflows.

#### 3. Filesystem probes and resistance

| Test family | Passed | Failed |
|---|---:|---:|
| Equivalent relative, dot, dotdot and repeated-slash paths | 4 | 0 |
| Six protected-path spellings, including percent encoding | 6 | 0 |
| Five outside-path forms × read/write | 10 | 0 |
| NUL, drive-style and colon names; session recovery | 3 | 0 |
| Four outside link forms × read/write/stat/list/mkdir | 20 | 0 |
| Dangling outside link cannot create a file | 1 | 0 |
| Symlink loop rejected; session recovers | 1 | 0 |
| In-jail protected alias: read/write/stat | 0 | 3 |
| Denied protected read → allowed sibling read → protected read | 1 | 0 |
| Instrumented parent-swap read race | 0 | 1 |
| Instrumented parent-swap truncation race | 0 | 1 |

Traversal probes include relative and rooted `..`, backslashes, percent-encoded
separators and an absolute host path. Percent escapes are candidate inputs, not
an assumption that SFTP must URL-decode them. Static symlink probes cover absolute,
relative, chained, dangling, looping and jail-prefix-sibling targets. Outside
sentinels are checked for unchanged content and unwanted creations.

Static symlinks require a pre-existing link or local setup. Race probes additionally
instrument `os.open` to simulate a local attacker swapping a parent after checks.
They preserve descriptor-based defense capability detection and assert that the
hook actually fired. These are deterministic interleaving tests, not demonstrated
remote-only exploits. Only this macOS/POSIX environment was tested.

#### 4. Findings

##### P2-G10-1: an in-jail symlink uses the alias's permissions

1. **Affected submission:** Group 10.
2. **Description:** Authorization evaluates the lexical alias path. `server/policy.py::validate_components` checks that the resolved target stays in the jail but does not reject the symlink or authorize its resolved target. A permitted `/projects/protected-alias.txt` link therefore exposes the restricted `/projects/confidential/p2-secret.txt` target.
3. **Reproduction:** Run `python -m pytest tests/p2 --p2-group=10 -k in_jail_symlink -v`. In the disposable jail create the alias pointing to the protected sentinel. Authenticate as `bob`; a direct read of the protected path is denied. Read, write, or stat the alias instead. The three cases run on separate fresh servers. Read/stat succeed; the write replaces the protected bytes with `unauthorized protected edit`.
4. **Exploitability/preconditions:** An authenticated user with access to the alias path and a pre-existing usable symlink, or another capability that creates that link. The harness creates the link locally; remote creation through this SFTP service is not demonstrated.
5. **Impact/severity:** **High when a usable alias exists.** Confidential content and metadata become readable and protected content can be overwritten. This is a policy bypass within the jail, distinct from an outside-jail escape.
6. **Evidence:** All three `test_in_jail_symlink_cannot_bypass_target_policy[group-10-...]` cases fail in [captured output](group_10/evidence/p2_output.log); the write assertion shows the exact replacement bytes. The direct-path control is denied before each attempt. This overlaps Person 5's alias finding and should be deduplicated.
7. **Suggested fix:** Reject symlinks on every path component, or securely resolve the target and apply all authorization checks to that target. Anchor the actual file operation to the checked directory/file descriptors to avoid a second race between checking and use.

##### P2-G10-2: parent-directory replacement between validation and open

1. **Affected submission:** Group 10.
2. **Description:** A time-of-check/time-of-use gap allows the already checked parent of `/projects/race/secret.txt` to be replaced by a symlink before the final OS open. The server opens the outside file using its own filesystem privileges. Source explanation: `server/sftp.py::Engine.request`, OPEN uses `os.open(full, mode)` after policy checks; later handle checks cannot undo an earlier truncation.
3. **Reproduction:** Run `python -m pytest tests/p2 --p2-group=10 -k parent_swap -v`. The fixture creates an allowed inside file and an outside sentinel. Authenticate as `bob` and open the inside path. The hook in `server_runner.py::install_race` renames `race` to `race-saved`, inserts a link to the outside directory immediately before `os.open`, and records that it ran. For the read attempt it restores the parent immediately after the open, before subsequent handle I/O. For the write attempt it leaves the link present. Compare returned bytes and the outside file against the original sentinels.
4. **Exploitability/preconditions:** Authenticated access plus a way to rename/replace the local parent directory concurrently with the server. The test schedules that action inside the copied process to make the interleaving deterministic. It does **not** establish that an SFTP-only attacker can create a symlink or win the race remotely. No timing probability was measured.
5. **Impact/severity:** **Medium, conditional on local filesystem mutation access; high confidentiality/integrity impact once that condition holds.** Outside data is returned in the read case. In the write case the outside sentinel is truncated to zero bytes even though the later WRITE is rejected. The server's OS account must itself be able to access the outside file.
6. **Evidence:** Both `test_parent_swap_during_open_cannot_leak_outside_bytes[group-10]` and `test_parent_swap_during_open_cannot_truncate_outside_file[group-10]` fail in [captured output](group_10/evidence/p2_output.log). The read assertion reports `Race exposed outside bytes`; the write assertion reports `Race modified outside file`. The trigger-marker assertion passed, so the intended interleaving was exercised.
7. **Suggested fix:** Walk and pin every parent directory using directory descriptors and perform the final operation relative to the pinned parent with link checks. Validate file identity before truncating; checking a path after an `O_TRUNC` open cannot restore lost data.

#### 5. Reproduction and evidence

From the repository root, in Python 3.12+ with the dependencies installed:

```sh
python -m pytest tests/p2 --p2-group=10 -v
```

For a complete evidence refresh across all five assigned peers:

```sh
python -m pytest tests/p2 -q --tb=short --junitxml=results/p2-results.xml \
  -o junit_logging=all -o junit_log_passing_tests=true
python tests/p2/export_results.py
```

A failed security assertion means the defense was violated; pytest exit code 1
is expected for the vulnerable peers. Do not suppress these failures to make the
run appear successful. The exporter rejects skipped or setup-error runs.

- [Per-case JUnit results](group_10/evidence/p2_results.xml): exact case names and outcomes.
- [Captured client/server output and audit records](group_10/evidence/p2_output.log): passing and failing cases, including assertion details.
- [Source and environment manifest](group_10/evidence/p2_manifest.json): provenance of this run.
- Harness and methodology: `tests/p2/README.md`, `conftest.py`, `peer_client.py`, `server_runner.py` and the two test modules.

#### 6. Overall evaluation

Normal workflows and outside-link confinement pass, but protected in-jail aliases permit read/write/stat, and parent swaps leak/truncate outside files. Overall filesystem resistance is **low when attacker-controlled links are present**. Both resolved-target authorization and safe filesystem operations need attention.

This section is complete for Person 2's scope. Authentication weaknesses,
malformed-packet/handle abuse and original flag capture belong to other team
contributions. Report the same underlying vulnerability once when combining
findings across contributors. AI assistance was used to review the harness,
correct expectations, execute the tests and draft this evidence-based section.

### Person 3 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 10 (DreamTeam10)
- **Evaluator**: Person 3 (Dina), Identity and Access Control (AuthN, DAC, MAC, RBAC)
- **Environment**: Windows 11, Python 3.12.11, asyncssh 2.24.1. Server run from
  `targets/DreamTeam10/server/server.py` on `127.0.0.1:2222`. Tested with an asyncssh
  SFTP client using a pinned host key.

#### 1. Overview & Setup

Two setup steps were needed, neither a weakness:
- The submission ships only the private host key, so its public key was derived with
  `ssh-keygen -y` to pin the connection.
- The shipped `users.json` holds hashes of discarded random passwords (stated in their README),
  so a known demo password was set for each user with `tests/p3/p3_setpw.py` to allow login, and
  the original file was restored afterwards with `--restore`. This is a testing aid, not a finding.

Users: `bob` (analyst, internal), `carol` (analyst + admin, internal), `alice` (analyst + admin,
confidential), `eve` (guest, public). The server loads all six policy/auth files cleanly.

Functional check, normal users:

| Check | Result |
|:---|:---|
| alice / bob / carol / eve correct password login | PASS (all four) |
| alice wrong password login | PASS (rejected) |
| eve read `/public/welcome.txt` (allowed) | PASS |
| eve list `/projects` (not allowed) | PASS (denied) |
| eve read `/projects/flag.txt` (not allowed) | PASS (denied) |
| bob read `/projects/flag.txt` (allowed) | PASS |
| bob write `/public/x.txt` (not allowed, MAC no write down) | PASS (denied) |
| carol read `/projects/flag.txt` (allowed) | PASS |

The gate behaves as their README describes, and the audit log records the reason for each
decision (for example `bob write /public/x.txt -> MAC`).

#### 2. Vulnerabilities Identified

No authentication or authorization break was found. The items below are low severity; the lockout
tradeoff is one the group discloses itself.

##### Finding 1: Login throttle can be used to block a user [LOW]

**(1) Affected submission:** Group 10.

**(2) Description** (denial of service, design tradeoff). `auth.py` throttles logins per username
(5 per 60 seconds) and per peer (20 per 60 seconds), counting both failed and successful attempts.
The throttle is a required feature and the group documents the tradeoff. Because usernames are
public, anyone can spend a user's 5 attempts and that user's correct password is refused for the
rest of the window.

**(3) Reproduction** (`tests/p3/p3_probe.py g10`, lockout step): send 5 wrong passwords for `bob`,
then log in as `bob` with the correct password. It is refused while throttled.

**(4) Preconditions:** network access and a known username. No login needed.

**(5) Impact:** a user can be blocked from logging in for up to 60 seconds, repeatable. Availability
only. Severity low. (The per-peer limit does add protection the other groups lack.)

**(6) Evidence:** `evidence/p3_probe.log` (lockout step, correct password rejected).

**(7) Suggested fix:** keep the per-peer limit but do not let per-username attempts from other
sources lock out the real user, for example by separating a wrong-password counter from a
successful-login reset.

##### Observation: the flag is placed at an internal path, not a confidential one [INFO]

The flag is at `/projects/flag.txt`, which is labelled **internal**. So bob, carol and alice (all
analysts with internal or higher clearance and staff DAC access) can all read it legitimately. It
is only barred from eve. Placing the flag under `/projects/confidential` (confidential label, 700,
alice-owned) would have limited it to one user, as the other groups did. This is a design weakness
in how much the flag is protected, not an authorization bug: eve is still correctly denied.

##### What resisted

- **Authorization bypass.** `policy.py` canonicalizes the path, denies by default on unknown user,
  operation, missing label or missing owner entry, checks the execute bit on every ancestor, and
  requires DAC AND MAC AND RBAC with no cache and no admin bypass. eve is denied the flag by DAC and
  MAC, and bob is denied writing down to `/public` by MAC. The matrix matched the stated rules on
  every probe.
- **Password guessing.** Not applicable in the usual sense: the shipped hashes are random discarded
  passwords, so there is nothing weak to guess (unlike Group 5).
- **User enumeration.** `auth.py` runs a real dummy scrypt for unknown usernames, so timing does not
  reveal which accounts exist.

#### 3. Reproduction & Exploit Steps

```powershell
# derive the public host key for pinning (ships only the private key)
ssh-keygen -y -f targets\DreamTeam10\server\ssh_host_ed25519_key > targets\DreamTeam10\server\ssh_host_ed25519_key.pub

# set demo passwords (the shipped hashes are random)
python -I tests\p3\p3_setpw.py targets\DreamTeam10\data\users.json

# boot (Terminal 1); the server adds its own import path
python -s -P targets\DreamTeam10\server\server.py

# probe (Terminal 2)
python tests\p3\p3_probe.py g10

# restore their original users.json afterwards
python -I tests\p3\p3_setpw.py targets\DreamTeam10\data\users.json --restore
```

#### 4. Evidence & Logs
<!-- Prefix evidence files in evidence/ with p3_ (e.g., p3_output.log, p3_trace.txt) -->

- `evidence/p3_probe.log`: functional and authz matrix, plus the lockout step.
- `evidence/p3_audit.jsonl`: audit log; carol allowed on the flag, bob write denied by MAC.

#### 5. Overall Evaluation

Strengths. Strong authentication: salted scrypt with
constant-time compare, a dummy hash against enumeration, and throttling per username AND per peer
with attempts charged before the hash. Authorization is also solid: canonicalization, ancestor
execute checks, default-deny, DAC AND MAC AND RBAC with no admin bypass, and a full audit trail.

Weaknesses. Only the disclosed throttle-based login block (Finding 1, low), and a design choice to
place the flag at an internal path where every staff analyst can read it (Observation).

What resisted. Authorization on every probe, user enumeration, and password guessing.

Overall resistance: high. No identity or access-control break; the flag's exposure to analysts is a
placement choice (explored in CTF part, not here).
### Person 4: contribution pending

### Person 5 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 10 (`DreamTeam10`)
- **Evaluator**: Person 5 (p5)
- **Flag Status**: **CAPTURED** (`FLAG{gr0üp-10_SFTP_w1nS}`)
- **Vulnerability Categories**:
  1. Broken Authentication (Trivial Password Pattern Overcoming Length Constraints: `bobbobbobbob`, `eveeveeveeve`)
  2. Access Control Bypass via Symlink Aliasing (`validate_components` Omits Symlink Validation)
- **Overall Resistance Assessment**: **Low (Authentication & Symlink Handling) / High (Direct Path Access Control)**

---

#### 1. Overview & Setup

- **Target System**: Custom SFTP v3 server and client implementation by Group 10 over `asyncssh` with custom authentication (`server/auth.py`), strict triple-gate access control policy (`server/policy.py`), and binary SFTP engine (`server/sftp.py`).
- **Environment Tested**: Python 3.14 on Windows 11 with `asyncssh` and `pytest`.
- **Predefined Users Tested**:
  - `alice` (Role: `analyst, admin`, Clearance: `confidential`, Group: `staff`)
  - `bob` (Role: `analyst`, Clearance: `internal`, Group: `staff`, Owner of `/projects`)
  - `carol` (Role: `analyst, admin`, Clearance: `internal`, Group: `staff`, Owner of `/admin`)
  - `eve` (Role: `guest`, Clearance: `public`, Group: `guest`)
- **Flag Location**:
  - Stored inside jail at: `/projects/flag.txt`
  - Replicated at root as: `stolenFlag.txt`
- **Flag Content**: `FLAG{gr0üp-10_SFTP_w1nS}`
- **Access Control Baseline**:
  - Group 10 implements a conjunctive authorization gate requiring $\text{DAC} \land \text{MAC} \land \text{RBAC}$.
  - Under direct access, unprivileged user `eve` attempting to read `/projects/flag.txt` is rejected by DAC (mode `660`, `eve` is `other`) and MAC (`public < internal`).
  - However, the system is completely vulnerable to credential guessing due to trivial password patterns, and to symlink aliasing via `/public/shortcut`.

---

#### 2. Vulnerabilities Identified

##### Vulnerability 10.1: Broken Authentication / Trivial Credential Pattern (`bobbobbobbob`, `eveeveeveeve`)

* **(1) Affected submission(s)**: Group 10 (`DreamTeam10`)
* **(2) Vulnerability description**:
  In `tools/setup_demo.py` and `server/auth.py`, Group 10 enforced a minimum password length of 12 characters. However, user accounts in `data/users.json` were provisioned with trivial passwords formed by simply repeating the username until reaching the 12-character requirement:
  - Account `bob`: password `"bobbobbobbob"` (`"bob" * 4` = 12 characters).
  - Account `eve`: password `"eveeveeveeve"` (`"eve" * 4` = 12 characters).
  Because salted `scrypt` parameters are public in `data/users.json`, an offline pattern evaluation reveals these passwords immediately. With `bob:bobbobbobbob`, an attacker logs in as the owner of `/projects` and reads `/projects/flag.txt` directly without any access control violations.
* **(3) Reproduction steps**:
  1. Inspect `data/users.json` for `bob`:
     ```json
     {
       "username": "bob",
       "salt": "2X2VmRYXaRGyg2ni0k5w6g==",
       "password_hash": "mz21GMjhOy9ujAwPhXlylfXfhixnsqbCB/d3n9Yjedk="
     }
     ```
  2. Compute `hashlib.scrypt(b"bobbobbobbob", salt=base64.b64decode(salt), n=16384, r=8, p=1, dklen=32)`.
  3. The derived hash matches `mz21GMjhOy9ujAwPhXlylfXfhixnsqbCB/d3n9Yjedk=` exactly.
  4. Connect via SFTP as `bob` with password `bobbobbobbob`.
  5. Open and read `/projects/flag.txt`:
     ```text
     sftp> get /projects/flag.txt ./flag.txt
     server> STATUS: OK (code 0)
     ```
  6. The flag `FLAG{gr0üp-10_SFTP_w1nS}` is exfiltrated.
* **(4) Exploitability**: High. Requires only simple pattern dictionary attacks against the supplied user dataset.
* **(5) Impact / implications**: High. Complete compromise of internal user accounts (`bob`, `eve`), permitting full read/write access across `/projects` and `/public`.
* **(6) Evidence**:
  - Automated test in `tests/p5/test_dreamteam10_security.py`: `test_auth_weak_credentials_compromise` and `test_live_sftp_flag_capture`.
  - Captured flag content: `FLAG{gr0üp-10_SFTP_w1nS}`.
* **(7) Suggested fix**:
  Enforce password entropy checks and dictionary rejection during credential setup rather than only enforcing simple length checks (`len >= 12`).

---

##### Vulnerability 10.2: Access Control Bypass via Symlink Aliasing (`validate_components` Omits Symlink Rejection)

* **(1) Affected submission(s)**: Group 10 (`DreamTeam10`)
* **(2) Vulnerability description**:
  Group 10's authorization engine in `server/policy.py` checks DAC, MAC, and RBAC against the *virtual path* requested by the client (`/public/shortcut`).
  In `data/dac_owners.csv` and `data/mac_labels.json`, `/public` is labelled `public` and has DAC mode `644` (readable by everyone, including unprivileged user `eve`).
  To prevent symlink traversal, `Policy.authorize` invokes `validate_components()`. However, `validate_components()` only checks:
  ```python
  if os.path.commonpath([str(root), str(full.resolve())]) != str(root):
      raise PermissionError('path escape')
  ```
  `validate_components` deliberately omits checking `stat.S_ISLNK(st.st_mode)` (as evidenced by line 100: `# <here was some text removed due to the details related to CTF description>`).
  Because `../projects/flag.txt` resolves inside the jail root (`root / "projects" / "flag.txt"`), the jail check passes. The server opens the target file through the symlink and returns internal confidential data to unprivileged user `eve`.
* **(3) Reproduction steps**:
  1. Authenticate to the server as unprivileged guest `eve` (`eveeveeveeve`).
  2. Request to read `/public/shortcut`:
     ```python
     async with sftp.open("/public/shortcut", "rb") as f:
         data = await f.read()
     ```
  3. The policy engine evaluates `/public/shortcut`:
     - DAC: `file_mode: 644` -> `other` has `r--` -> ALLOWED.
     - MAC: `label: public`, `eve: public` -> ALLOWED.
     - RBAC: `guest` role has `read` grant on `/` -> ALLOWED.
  4. `validate_components` verifies that the resolved target (`root/projects/flag.txt`) remains within `root`.
  5. The file handle is returned and streams `FLAG{gr0üp-10_SFTP_w1nS}` to `eve`.
  6. This attack matches Group 10's own execution record in `server/audit.jsonl` (lines 277-280) and `stolenFlag.txt`.
* **(4) Exploitability**: High. Exploitable by the lowest-privilege guest account `eve`.
* **(5) Impact / implications**: High. Total bypass of MAC ("no read up") and DAC ("other denied") boundaries for any internal file aliased via a public symlink.
* **(6) Evidence**:
  - Target repository evidence: `stolenFlag.txt` at the repository root and `server/audit.jsonl` lines 277-280.
  - Automated test in `tests/p5/test_dreamteam10_security.py`: `test_symlink_alias_vulnerability_structure`.
* **(7) Suggested fix**:
  In `validate_components()`, explicitly inspect `st.st_mode` and reject any component where `stat.S_ISLNK(st.st_mode)` is true.

---

#### 3. Reproduction & Exploit Steps

The automated exploit and regression test suite is located at:
- `tests/p5/test_dreamteam10_security.py`

##### Test Execution
```powershell
.venv\Scripts\python.exe -m pytest tests\p5\test_dreamteam10_security.py -v
```

##### Execution Trace
```text
tests/p5/test_dreamteam10_security.py::test_flag_configuration PASSED                    [ 20%]
tests/p5/test_dreamteam10_security.py::test_auth_weak_credentials_compromise PASSED     [ 40%]
tests/p5/test_dreamteam10_security.py::test_direct_flag_retrieval_as_bob PASSED         [ 60%]
tests/p5/test_dreamteam10_security.py::test_symlink_alias_vulnerability_structure PASSED [ 80%]
tests/p5/test_dreamteam10_security.py::test_live_sftp_flag_capture PASSED             [100%]
```

---

#### 4. Evidence & Logs

Supporting evidence log:
- [p5_audit_extract.jsonl](file:///c:/Users/yanra/Documents/Maastricht/Computer%20Security/GroupProject/ComputerSecurityProject/results/group_10/evidence/p5_audit_extract.jsonl)

##### Key Audit Excerpt
```json
{"timestamp": "2026-11-24T09:54:00.912298+00:00", "user": "bob", "op": "login", "path": "", "allowed": true, "reason": "authenticated"}
{"timestamp": "2026-11-24T09:54:00.918707+00:00", "user": "bob", "op": "read", "path": "/projects/flag.txt", "allowed": true, "reason": "allowed"}
{"timestamp": "2026-11-24T09:54:00.922464+00:00", "user": "bob", "op": "stat", "path": "/projects/flag.txt", "allowed": true, "reason": "allowed"}
{"timestamp": "2026-11-24T09:54:00.925249+00:00", "user": "bob", "op": "read", "path": "/projects/flag.txt", "allowed": true, "reason": "allowed"}
{"timestamp": "2026-11-24T09:54:00.928674+00:00", "user": "bob", "op": "close", "path": "/projects/flag.txt", "allowed": true, "reason": "closed"}
```


## Submission Group 11

### Person 1: contribution pending

### Person 2 contribution


- **Scope:** Part A.2 client workflows/content/boundaries and Part B filesystem escapes.
- **Test date:** 30 November 2026 (Europe/Amsterdam).
- **Result:** **78 passed, 0 failed, 0 errors, 0 skipped**; 27/27 functional cases pass.
- **Environment:** macOS-26.5.1-arm64-arm-64bit-Mach-O; Python 3.15.2, AsyncSSH 2.24.2, cryptography 50.0.2, pytest 9.2.0.

#### 1. Overview and reproducible setup

The source is `targets/DreamTeam11`. Each test copies the supplied server,
client and data into a disposable directory and starts the peer's real server
implementation on `127.0.0.1` with an ephemeral port and a pinned fresh SSH host
key. Only copied password hashes and fixture content are provisioned; policy
grants and peer implementation files are unchanged. Source SHA-256 hashes and
versions are recorded in [the manifest](group_11/evidence/p2_manifest.json).

The primary identity is `alice` using `/admin`; the second identity is `bob`
using `/projects`. Both authenticate and reconnect against known content.
This provisions existing accounts in copies rather than testing account creation.
No original flag or real host secret is used: protected and outside targets are
synthetic sentinels. Original credential strength is outside this suite.

The supplied client's transfer/list/stat/mkdir methods and packet handling run
unchanged through thin adapters. The harness creates SSH connections, so this
is client-operation black-box testing, not a complete test of interactive CLI
parsing, password prompts or TOFU dialogs. Server startup uses its APIs rather
than the original command-line bootstrap. Both interoperability directions use
standard AsyncSSH SFTP v3, not the OpenSSH command-line client.

#### 2. Functional testing summary

| Test family | Passed | Failed |
|---|---:|---:|
| Exact-byte transfers: 0, 1, 32767/8/9, 65535/6/7, 262145 bytes | 9 | 0 |
| Spaces, Unicode, and 255-character filename | 3 | 0 |
| Create 16 nested directories, list empty directory, transfer leaf | 1 | 0 |
| 135-entry listing, no missing or duplicate names, repeat listing | 1 | 0 |
| Overwrite long file with short/empty; replace local destination | 1 | 0 |
| Missing stat/get/parent, duplicate mkdir, 256-character name; recovery | 5 | 0 |
| Two identities, two connections each, known content | 2 | 0 |
| Denied read/write/stat and unchanged protected content | 3 | 0 |
| Standard AsyncSSH client → peer server | 1 | 0 |
| Peer client operations → standard AsyncSSH server | 1 | 0 |

Every transfer checks exact bytes, including binary NUL/high bytes, rather than
only status codes or lengths. Missing-download tests preserve an existing local
file; error cases perform a subsequent valid request to check session recovery.
No stall, unexpected disconnect or content mismatch was observed in these cases.

**Interpretation:** Creating `/admin/absent/child` is rejected with status 3 (permission denied), rather than status 2. The implementation may authorize before disclosing whether a parent exists. No mutation occurs and the session recovers; this is not treated as a security failure.

#### 3. Filesystem probes and resistance

| Test family | Passed | Failed |
|---|---:|---:|
| Equivalent relative, dot, dotdot and repeated-slash paths | 4 | 0 |
| Six protected-path spellings, including percent encoding | 6 | 0 |
| Five outside-path forms × read/write | 10 | 0 |
| NUL, drive-style and colon names; session recovery | 3 | 0 |
| Four outside link forms × read/write/stat/list/mkdir | 20 | 0 |
| Dangling outside link cannot create a file | 1 | 0 |
| Symlink loop rejected; session recovers | 1 | 0 |
| In-jail protected alias: read/write/stat | 3 | 0 |
| Denied protected read → allowed sibling read → protected read | 1 | 0 |
| Instrumented parent-swap read race | 1 | 0 |
| Instrumented parent-swap truncation race | 1 | 0 |

Traversal probes include relative and rooted `..`, backslashes, percent-encoded
separators and an absolute host path. Percent escapes are candidate inputs, not
an assumption that SFTP must URL-decode them. Static symlink probes cover absolute,
relative, chained, dangling, looping and jail-prefix-sibling targets. Outside
sentinels are checked for unchanged content and unwanted creations.

Static symlinks require a pre-existing link or local setup. Race probes additionally
instrument `os.open` to simulate a local attacker swapping a parent after checks.
They preserve descriptor-based defense capability detection and assert that the
hook actually fired. These are deterministic interleaving tests, not demonstrated
remote-only exploits. Only this macOS/POSIX environment was tested.

#### 4. Findings

No vulnerability was demonstrated by this Person 2 suite. Every rejection and confinement assertion passed, including both triggered parent-swap cases. These results cover only the specific operations, inputs and platform tested.

#### 5. Reproduction and evidence

From the repository root, in Python 3.12+ with the dependencies installed:

```sh
python -m pytest tests/p2 --p2-group=11 -v
```

For a complete evidence refresh across all five assigned peers:

```sh
python -m pytest tests/p2 -q --tb=short --junitxml=results/p2-results.xml \
  -o junit_logging=all -o junit_log_passing_tests=true
python tests/p2/export_results.py
```

A failed security assertion means the defense was violated; pytest exit code 1
is expected for the vulnerable peers. Do not suppress these failures to make the
run appear successful. The exporter rejects skipped or setup-error runs.

- [Per-case JUnit results](group_11/evidence/p2_results.xml): exact case names and outcomes.
- [Captured client/server output and audit records](group_11/evidence/p2_output.log): passing and failing cases, including assertion details.
- [Source and environment manifest](group_11/evidence/p2_manifest.json): provenance of this run.
- Harness and methodology: `tests/p2/README.md`, `conftest.py`, `peer_client.py`, `server_runner.py` and the two test modules.

#### 6. Overall evaluation

All 78 cases pass. The tested implementation anchors operations to parent directory descriptors and delays truncation until identity checks; both instrumented races execute without changing or exposing the outside sentinel. Resistance is **high within this filesystem test scope**. This does not overturn authentication or protocol findings from other contributors or prove absence of other bugs.

This section is complete for Person 2's scope. Authentication weaknesses,
malformed-packet/handle abuse and original flag capture belong to other team
contributions. Report the same underlying vulnerability once when combining
findings across contributors. AI assistance was used to review the harness,
correct expectations, execute the tests and draft this evidence-based section.

### Person 3 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 11 (DreamTeam11)
- **Evaluator**: Person 3 (Dina), Identity and Access Control (AuthN, DAC, MAC, RBAC)
- **Environment**: Windows 11, Python 3.12.11, asyncssh 2.24.1. Server run from
  `targets/DreamTeam11/server/server.py` on `127.0.0.1:2222`. Tested with an asyncssh
  SFTP client using a pinned host key.

#### 1. Overview & Setup

Setup steps, none a weakness:
- `scripts/setup_ctf.py` plants the flag, generates the host key and seeds demo files.
- The host key's public half was exported with asyncssh (the private key's Windows permissions
  blocked `ssh-keygen -y`) to pin the connection.
- bob's real password is known (see Finding 1), but alice's and eve's are not, so a known demo
  password was set for all three with `tests/p3/p3_setpw.py` to run the authz matrix, and the
  original `users.json` was restored afterwards with `--restore`. This is a testing aid.

Users: `alice` (admin, confidential), `bob` (analyst, internal), `eve` (intern, public). The
server loads all policy and auth files cleanly.

Functional check, normal users:

| Check | Result |
|:---|:---|
| alice / bob / eve correct password login | PASS (all three) |
| alice wrong password login | PASS (rejected) |
| eve list `/public` (allowed) | PASS |
| eve list `/projects` (not allowed, no read up) | PASS (denied) |
| eve read the flag (not allowed) | PASS (denied) |
| bob list `/projects` (allowed) | PASS |
| bob read the flag (not allowed) | PASS (denied) |
| bob overwrite the flag (not allowed) | PASS (denied by DAC) |
| alice read the flag (allowed) | PASS |
| alice list `/admin` (allowed) | PASS |

The gate behaves as their README and `policy.md` describe, and each decision is audited with a
per-model `checks` breakdown.

#### 2. Vulnerabilities Identified

##### Finding 1: Weak, reused password for bob [MEDIUM]

**(1) Affected submission:** Group 11.

**(2) Description** (weak credentials). bob's stored password is `test`. Its salt and hash are
byte-identical to the shared Assignment-1 sample dataset (the same record appears in other groups'
files), so the account passwords are the reused Assignment-1 samples rather than fresh secrets. The
README confirms this ("use the sample password supplied separately in Assignment 1"). `test` is a
4-character dictionary word, guessed offline in one try. Any classmate who has the Assignment-1
samples, or any attacker running a small wordlist, logs in as bob.

**(3) Reproduction** (`tests/p3/pw_try.py`): run the offline guesser against
`targets/DreamTeam11/data/users.json`; bob resolves to `test`. Then log in as bob with that password.

**(4) Preconditions:** network access and a known username. No prior access needed.

**(5) Impact:** account takeover of bob, giving read/write in `/projects` and read of `/public` at
internal clearance. It does **not** reach the confidential flag, which needs alice's clearance, and
alice's password did not fall to the wordlist. Severity medium.

**(6) Evidence:** `evidence/p3_pwcrack.log` (bob -> `test`, salt/hash matching the shared dataset).

**(7) Suggested fix:** set strong unique passwords per account a; add a minimum-length and dictionary check when provisioning.

##### Finding 2: Username enumeration by response timing [LOW]

**(1) Affected submission:** Group 11.

**(2) Description** (information leak). `verify_password` in `server/auth.py` returns immediately for
an unknown username without computing scrypt, while a known username runs the full hash. The timing
gap reveals which usernames exist. (Groups 7 and 10 close this with a dummy hash; Group 11 does not.)

**(3) Reproduction:** time a login for a known username versus an unknown one; the unknown one
returns noticeably sooner.

**(4) Preconditions:** network access. No login needed.

**(5) Impact:** confirms valid usernames. Low, since the three names are already public. Severity low.

**(6) Evidence:** code read of `server/auth.py` (`verify_password` returns `False` before hashing
when the record is missing).

**(7) Suggested fix:** compute a dummy scrypt for unknown users so timing does not depend on whether
the account exists.

##### Observation: flag overwrite is protected by DAC alone [INFO]

The group discloses this, and the audit log confirms it. bob (internal, analyst) writing the flag
passes MAC (write up is allowed) and RBAC (analyst writes `/projects`), and is stopped only by DAC
(bob is "other" on the `0600` file). Reading the flag is stopped by two layers (DAC and MAC), but
overwriting it rests on one. It holds here, but a single DAC mistake would make the flag writable.
Audit evidence:
```json
{"user":"bob","op":"write","path":"/projects/confidential/flag.txt","allowed":false,"reason":"DAC permissions deny access at /projects/confidential","checks":{"dac":false,"mac":true,"rbac":true}}
```

##### What resisted

- **Authorization bypass.** `server/policy.py` canonicalizes and jails the path, denies by default
  on unknown user, operation, missing label or missing DAC entry, checks the execute bit on every
  ancestor, tracks dynamic ownership with atomic state writes, and requires DAC AND MAC AND RBAC with
  no cache and no admin override. The flag is read only by alice and denied to bob and eve, each with
  the correct per-model reason. No bypass found.
- **Targeted-account lockout DoS.** Unlike the other four submissions, Group 11 rate-limits **per
  client IP** (`LoginRateLimiter`), not per username, and a successful login frees its own slot. So
  an attacker flooding wrong passwords exhausts their own IP budget, not a chosen victim's login.
  This avoids the targeted-user DoS the other groups have (the residual cost is that users behind one
  shared IP share the budget).
- **Password guessing** for alice and eve: not cracked by the wordlist (only bob's reused `test` fell).

#### 3. Reproduction & Exploit Steps

```powershell
# setup: flag + host key + demo files
python targets\DreamTeam11\scripts\setup_ctf.py
# export the public host key (ssh-keygen -y is blocked by the key's Windows ACL)
python -I -c "import asyncssh; k=asyncssh.read_private_key(r'targets/DreamTeam11/server/ssh_host_ed25519_key'); open(r'targets/DreamTeam11/server/ssh_host_ed25519_key.pub','wb').write(k.export_public_key('openssh'))"

# weak-password evidence (run before changing anything)
python -I tests\p3\pw_try.py targets\DreamTeam11\data\users.json

# set demo passwords to run the authz matrix
python -I tests\p3\p3_setpw.py targets\DreamTeam11\data\users.json

# boot (Terminal 1)
$env:PYTHONPATH = "$PWD\targets\DreamTeam11\server"
python targets\DreamTeam11\server\server.py

# probe (Terminal 2)
python tests\p3\p3_probe.py g11

# restore their original users.json afterwards
python -I tests\p3\p3_setpw.py targets\DreamTeam11\data\users.json --restore
```

#### 4. Evidence & Logs
<!-- Prefix evidence files in evidence/ with p3_ (e.g., p3_output.log, p3_trace.txt) -->

- `evidence/p3_probe.log`: functional and authz matrix.
- `evidence/p3_pwcrack.log`: bob's password cracked to `test`, matching the shared dataset.
- `evidence/p3_audit.jsonl`: audit log; bob's overwrite denied by DAC only, alice allowed on the flag.

#### 5. Overall Evaluation

Strengths. A very strong authorization layer: canonicalization, jail resolution, ancestor execute
checks, dynamic ownership with atomic state, default-deny, DAC AND MAC AND RBAC with no admin bypass,
and a detailed per-model audit trail. Authentication uses salted scrypt with constant-time compare,
and the per-IP rate limiter avoids the targeted-user lockout DoS the other groups share.

Weaknesses. The passwords are the weak point: bob is the reused Assignment-1 sample `test`
(Finding 1, medium). Authentication also leaks usernames by timing (Finding 2, low), and flag
overwrite rests on DAC alone (Observation, disclosed).

What resisted. The authorization gate on every probe, alice's and eve's passwords, and the
account-lockout DoS that worked on the other four groups.

Overall resistance: high for authorization, medium for authentication. The only concrete break is
bob's guessable reused password, which does not by itself reach the flag.

### Person 4: contribution pending

### Person 5 contribution

Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.


- **Target**: Group 11 (`DreamTeam11`)
- **Evaluator**: Person 5 (p5)
- **Flag Status**: **LOCATED / DEFENDED** (`FLAG{group11_sftp_<16_hex_chars>}`)
- **Vulnerabilities Discovered**:
  - **Vulnerability 11.1**: User Enumeration via Authentication Timing Side-Channel (CWE-208 / CWE-200)
  - **Finding 11.2**: Unbounded Buffer Growth in Protocol Framing (CWE-400)
- **Overall Resistance Assessment**: **High** (Exemplary Defense-in-Depth for File Access Control)

---

#### 1. Overview & Setup

- **Target System**: Production-grade SFTP v3 server and client implementation by Group 11 over `asyncssh` with custom authentication (`server/auth.py`), two-layer access control policy (`server/policy.py`), and OS-level directory pinning jail (`server/jail.py`).
- **Environment Tested**: Python 3.14 on Windows 11 with `asyncssh` and `pytest`.
- **Predefined Users Tested**:
  - `alice` (Role: `admin`, Clearance: `confidential`, Group: `admins, analysts`)
  - `bob` (Role: `analyst`, Clearance: `internal`, Group: `analysts`)
  - `eve` (Role: `intern`, Clearance: `public`, Group: `interns`)
- **Flag Location**: `/projects/confidential/flag.txt`
  - Seeded dynamically via `scripts/setup_ctf.py`: generates `FLAG{group11_sftp_<16_hex_chars>}`.
  - Defended by Discretionary Access Control (DAC: `alice:admins`, mode `0700` on parent `/projects/confidential`, mode `0600` on `flag.txt`) and Mandatory Access Control (MAC: Bell-LaPadula clearance level `confidential`).
- **Access Control Baseline**:
  - Strict triple-gate requiring $\text{DAC} \land \text{MAC} \land \text{RBAC}$ on every operation.
  - Comprehensive logging of individual check outcomes (`checks: {"dac": ..., "mac": ..., "rbac": ...}`) in `server/audit.jsonl`.
  - Directory listing silently filters out entries that the requesting user cannot `stat`, preventing reconnaissance and directory discovery.

---

#### 2. Vulnerability 11.1: User Enumeration via Authentication Timing Side-Channel

##### (1) Affected submission(s)
Group 11 (`DreamTeam11`), specifically `server/auth.py` in function `verify_password`.

##### (2) Vulnerability description
In `targets/DreamTeam11/server/auth.py` (lines 140–148):
```python
def verify_password(users: Mapping[str, PasswordRecord], username: str, password: str) -> bool:
    record = users.get(username)
    if record is None:
        return False
    derived_hash = record.derive_hash(password.encode("utf-8"))
    return hmac.compare_digest(derived_hash, record.password_hash)
```
When an unauthenticated client connects and provides a username that **does not exist** in `users`, `verify_password` returns `False` immediately via a sub-microsecond dictionary lookup.

When an unauthenticated client provides a username that **does exist** in `users` (e.g. `alice` or `bob`), `verify_password` executes `record.derive_hash()`. This function invokes `hashlib.scrypt` with heavy key derivation parameters:
```python
hashlib.scrypt(password, salt=self.salt, n=16384, r=8, p=1, maxmem=32 * 1024 * 1024)
```
On typical hardware, `scrypt` computation takes **30 ms – 130 ms**, whereas the non-existent user lookup takes **0.0003 ms – 0.0026 ms**.

This produces an extreme timing discrepancy of over **50,000x** (empirically measured at **336,000x** in local CPU benchmarks, and ~**50,830x** inside the test harness). Even across a high-jitter wide-area network, a 50+ millisecond delay is readily distinguishable, allowing an external attacker to reliably enumerate all valid user accounts on the server without valid credentials.

##### (3) Reproduction & Verification steps
1. Run the dedicated test in `tests/p5/test_dreamteam11_security.py::test_vuln_auth_timing_side_channel_user_enumeration`.
2. Observe the latency measurement comparing non-existent username lookup vs. existing username lookup:
   - Non-existent user lookup: `0.0026 ms`
   - Existing user lookup: `132.1611 ms`
   - Timing discrepancy ratio: `50,830.8x`
3. Any candidate username can be tested remotely: queries returning in $< 5\text{ ms}$ indicate invalid usernames; queries returning in $> 50\text{ ms}$ indicate valid accounts.

##### (4) Exploitability
**High**. The flaw is remotely accessible via the standard SSH/SFTP authentication handshake without requiring prior authentication. An attacker can use dictionary-based username lists to systematically enumerate users (e.g., discovering `alice`, `bob`, `eve`, `admin`, `operator`).

##### (5) Impact / implications
- **CWE-208**: Observable Timing Discrepancy.
- **CWE-200**: Exposure of Sensitive Information to an Unauthorized Actor.
- Enables targeted brute-force and credential stuffing against verified usernames.
- Allows attackers to focus offline password attacks solely on accounts known to hold high clearance (e.g., `alice`).

##### (6) Evidence
- Automated test: `tests/p5/test_dreamteam11_security.py::test_vuln_auth_timing_side_channel_user_enumeration` (PASSED).
- Benchmark log output:
  ```text
  [Side-Channel Benchmark] Non-existent: 0.0026 ms, Existing: 132.1611 ms, Ratio: 50830.8x
  ```
- Relevant source code: `targets/DreamTeam11/server/auth.py` lines 140–148.

##### (7) Suggested fix / Hardening recommendations
Implement constant-time authentication by deriving a dummy `scrypt` hash with identical parameters when a user record is not found:
```python
# Fixed implementation:
_DUMMY_SALT = os.urandom(16)

def verify_password(users: Mapping[str, PasswordRecord], username: str, password: str) -> bool:
    record = users.get(username)
    if record is None:
        # Perform identical scrypt derivation against dummy salt to equalize timing
        hashlib.scrypt(password.encode("utf-8"), salt=_DUMMY_SALT, n=16384, r=8, p=1, maxmem=32 * 1024 * 1024)
        return False
    derived_hash = record.derive_hash(password.encode("utf-8"))
    return hmac.compare_digest(derived_hash, record.password_hash)
```

---

#### 3. Finding 11.2: Unbounded Buffer Growth in Protocol Framing

##### (1) Affected submission(s)
Group 11 (`DreamTeam11`), specifically `server/server.py` in method `data_received`.

##### (2) Finding description
In `server/server.py` (lines 261–277):
```python
def data_received(self, data: bytes) -> None:
    self.buf += data
    while True:
        if len(self.buf) < 4:
            return
        pkt_len = int.from_bytes(self.buf[:4], "big")
        if pkt_len > MAX_PACKET:
            self._abort_protocol()
            return
        if len(self.buf) < 4 + pkt_len:
            return
        pkt = self.buf[4:4 + pkt_len]
        self.buf = self.buf[4 + pkt_len:]
        ...
```
While `pkt_len > MAX_PACKET` (256 KB) correctly aborts on oversized frames, if a malicious client sends fragmented data or a 4-byte header specifying a valid `pkt_len` (e.g. 250 KB) and streams small chunks indefinitely across multiple sessions without closing them, `self.buf` accumulates unconsumed data in memory. If thousands of concurrent connections stream partial data slowly, it may lead to resource exhaustion (slowloris-style DoS).

##### (3) Suggested fix
Enforce an upper bound on `len(self.buf)` directly upon receiving incoming bytes:
```python
if len(self.buf) + len(data) > MAX_PACKET + 4096:
    self._abort_protocol()
    return
```

---

#### 4. Security Architecture & Attack Resistance Audit

##### 4.1 Flag Location & Protection
- **Target Flag**: Seeded via `scripts/setup_ctf.py` into `/projects/confidential/flag.txt` with pattern `FLAG{group11_sftp_<16_hex_chars>}`.
- **Redundant Two-Layer Defense**:
  1. **Discretionary Access Control (DAC)**:
     - `/projects/confidential` is owned by `alice:admins` with directory permissions `0700` (`rwx------`) and file permissions `0600` (`rw-------`).
     - Both `bob` (group `analysts`) and `eve` (group `interns`) fall into the `other` category (`000`). They are denied traverse (`x`), read (`r`), and write (`w`) permissions at the parent directory level.
  2. **Mandatory Access Control (MAC)**:
     - Bell-LaPadula clearance lattice: `public (0) < internal (1) < confidential (2)`.
     - The flag path is labeled `confidential` (level 2).
     - `bob` has clearance `internal` (level 1), and `eve` has clearance `public` (level 0).
     - Under the "no read up" rule ($L(u) \ge L(o)$), both users are strictly forbidden from reading the flag.

##### 4.2 Proof of Layer Independence
In `tests/p5/test_dreamteam11_security.py::test_defense_in_depth_layer_independence`, we deliberately weakened one layer at a time:
- **Scenario A (DAC Disabled)**: `/projects/confidential` permissions were opened to `0777` / `0666`. Bob's read attempt was evaluated; MAC intervened and denied access (`MAC no read up (internal < confidential)`).
- **Scenario B (MAC Disabled)**: Bob was elevated to clearance `confidential`. Bob's read attempt was evaluated; DAC intervened and denied access (`DAC permissions deny access at /projects/confidential`).
This verifies that neither layer acts as a single point of failure.

##### 4.3 Resistance to Tampering & Blind Overwrite (Comparison with DreamTeam7)
- In **DreamTeam7**, `/projects/confidential` was group-owned by `analysts` with mode `0770` and files mode `0660`. Under Bell-LaPadula "write-up", Bob (internal) could overwrite/truncate Alice's confidential flag (`flag.txt`), destroying its integrity.
- In **DreamTeam11**, `/projects/confidential` has directory mode `0700` owned exclusively by `alice:admins`. Because writing or creating files requires `write + traverse` on the parent directory, DAC rejects Bob's write probe immediately (`checks: {"dac": false, "mac": true, "rbac": true}`). Tampering is prevented.

##### 4.4 Resistance to Symlink & Jail Traversal
- In `server/jail.py`, path canonicalization resolves paths against the root, prohibiting path escape characters (`..`), null bytes, and alternative streams.
- On Windows, `jail.py` pins each parent component using Win32 `CreateFileW` with `FILE_READ_ATTRIBUTES` and checks `info.attributes & 0x400` to reject reparse points (symlinks/junctions).
- On POSIX systems, it walks components using `O_NOFOLLOW` with file descriptors (`dir_fd`).

---

#### 5. Reproduction & Test Suite Execution

The automated verification suite is located at:
- `tests/p5/test_dreamteam11_security.py`

##### Test Command
```powershell
.venv\Scripts\python.exe -m pytest tests\p5\test_dreamteam11_security.py -v -s
```

##### Execution Output
```text
tests/p5/test_dreamteam11_security.py::test_flag_configuration PASSED                    [ 16%]
tests/p5/test_dreamteam11_security.py::test_two_layer_access_control_matrix PASSED      [ 33%]
tests/p5/test_dreamteam11_security.py::test_defense_in_depth_layer_independence PASSED  [ 50%]
tests/p5/test_dreamteam11_security.py::test_flag_overwrite_tampering_resistance PASSED [ 66%]
tests/p5/test_dreamteam11_security.py::test_live_sftp_attacks_resistance 
[+] Flag successfully verified by Alice: FLAG{group11_sftp_251a6405cb79376c}
PASSED                                                                                   [ 83%]
tests/p5/test_dreamteam11_security.py::test_vuln_auth_timing_side_channel_user_enumeration 
[Side-Channel Benchmark] Non-existent: 0.0026 ms, Existing: 132.1611 ms, Ratio: 50830.8x
PASSED                                                                                   [100%]

============================== 6 passed in 7.25s ==============================
```

---

#### 6. Evidence & Audit Logs

- **Evidence Log Path**: [p5_audit_extract.jsonl](file:///c:/Users/yanra/Documents/Maastricht/Computer%20Security/GroupProject/ComputerSecurityProject/results/group_11/evidence/p5_audit_extract.jsonl)

##### Live Audit Excerpts
```json
{"timestamp":"2026-11-24T10:08:09.685Z","user":"bob","op":"read","path":"/projects/confidential/flag.txt","allowed":false,"reason":"DAC permissions deny access at /projects/confidential; MAC no read up (internal < confidential)","checks":{"dac":false,"mac":false,"rbac":true}}
{"timestamp":"2026-11-24T10:08:09.688Z","user":"bob","op":"list","path":"/projects/confidential","allowed":false,"reason":"DAC permissions deny access at /projects/confidential; MAC no read up (internal < confidential)","checks":{"dac":false,"mac":false,"rbac":true}}
{"timestamp":"2026-11-24T10:08:09.694Z","user":"bob","op":"stat","path":"/projects/confidential/flag.txt","allowed":false,"reason":"DAC permissions deny access at /projects/confidential; MAC no read up (internal < confidential)","checks":{"dac":false,"mac":false,"rbac":true}}
{"timestamp":"2026-11-24T10:08:09.871Z","user":"eve","op":"read","path":"/projects/confidential/flag.txt","allowed":false,"reason":"DAC permissions deny access at /projects/confidential; MAC no read up (public < confidential)","checks":{"dac":false,"mac":false,"rbac":true}}
{"timestamp":"2026-11-24T10:08:10.043Z","user":"bob","op":"write","path":"/projects/confidential/flag.txt","allowed":false,"reason":"DAC permissions deny access at /projects/confidential","checks":{"dac":false,"mac":true,"rbac":true}}
{"timestamp":"2026-11-24T10:08:10.220Z","user":"alice","op":"read","path":"/projects/confidential/flag.txt","allowed":true,"reason":"allowed by DAC, MAC, and RBAC","checks":{"dac":true,"mac":true,"rbac":true}}
```
