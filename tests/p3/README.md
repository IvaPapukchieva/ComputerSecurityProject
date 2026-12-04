# P3 Identity, Access Control, and Auth Testing

## Automated Part A.3 functional suite

```powershell
.venv\Scripts\python.exe -m pytest tests/p3/test_identity_access_functional.py -v
```

`test_identity_access_functional.py` uses `tests/phase2_support.py` to launch each peer
submission in an isolated disposable temporary directory and verifies:

- Normal-use multi-user access matrices across `alice`, `bob`, `eve` (preserving peer policy variations such as Group 10 allowing `bob` to list `/admin`).
- Provisioning two newly added static identities (`p3_analyst`, `p3_guest`) and verifying expected allow/deny enforcement across roles/levels.

## Historical manual probe & exploit scripts

- `p3_probe.py`, `p3_lib.py`, `p3_setpw.py`, `pw_try.py`, `pw_try7.py`, `g2_exploit.py`, `g5_exploit.py`, `g7_provision.py`, `groups.json`: earlier standalone P3 helper and manual PoC scripts preserved for reference. Automated, reproducible security regression checks covering those findings live in `tests/p5/test_dreamteam*_security.py`.
