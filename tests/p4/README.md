# P4 Adversarial and Interoperability Testing

Keep peer submissions unpacked under `targets/DreamTeamN/`. The scripts read
the endpoint and credentials in `tests/p4/groups.json`.

## Run one submission

```powershell
python tests/p4/p4_interop.py g10
python tests/p4/p4_adversarial.py g10
```

Run for all five assigned groups by changing `g10` to each configured group ID.
JSON evidence is written to `results/group_<id>/evidence/p4_*.json` (for example,
`results/group_10/evidence/p4_interop.json`).

The formal Phase 2-aligned report is in `P4_WRITEUP.md`.

## What the probes cover

- Standard-library SFTP interoperability against the peer server.
- Realpath, root listing, and stat operations.
- Extreme and zero packet lengths.
- Wrong SSH string lengths and truncated payloads.
- Unknown packet types.
- Reused, closed, and foreign handle values.
- Duplicated request IDs and oversized paths.
