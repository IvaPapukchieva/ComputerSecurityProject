"""Part B adversarial protocol security, handle abuse, info-leak & DoS tests across assigned groups."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import phase2_support as sup  # noqa: E402
import p4_adversarial as adv  # noqa: E402


@pytest.mark.parametrize("group", sup.GROUPS, ids=[f"group-{g}" for g in sup.GROUPS])
def test_protocol_framing_state_handle_and_dos_resistance(group: int, tmp_path: Path):
    """Run isolated malformed-packet, handle-abuse, info-leak, and slowloris probes cleanly.

    Asserts security invariants that every server must maintain:
    - Pre-INIT SFTP request must never return ATTRS/DATA/HANDLE.
    - Closed, foreign, guessed, and cross-type handle abuses must never leak DATA or ATTRS.
    - No clear password secrets or host traceback/filesystem paths leaked in wire errors or logs.
    - Concurrent legitimate clients remain responsive during partial-frame slowloris attempts,
      and the server remains alive after all adversarial connections close.
    """
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)

    with sup.run_peer_api_server(group, work) as srv:
        report = asyncio.run(
            adv.run_probes_for_server(group, srv["port"], srv["known_hosts"], srv["log_path"], work_root=work)
        )

    malformed = report["malformed_inputs"]
    handles = report["handle_abuse"]
    dos_info = report["dos_and_info_leaks"]
    alive = report["post_attack_health_ok"]

    # 1. Server must never silently lose post-attack availability
    assert alive is True, f"Group {group} server became unresponsive after adversarial probes"

    # 2. Pre-INIT state confusion must not succeed with data/attrs/handle
    pre_init = malformed["pre_init_stat"]
    assert pre_init.get("packet_type") not in (adv.SSH_FXP_ATTRS, adv.SSH_FXP_DATA, adv.SSH_FXP_HANDLE), pre_init

    # 3. Malformed inputs must not hang for >2s or leak BrokenPipeError artifacts,
    #    while fragmented valid packets must still reassemble cleanly.
    for probe_name, result in malformed.items():
        if probe_name == "duplicated_request_id":
            assert "error" not in result["first"] or "write_failed" not in str(result["first"]["error"]), result
        else:
            assert "write_failed" not in str(result.get("error", "")), (probe_name, result)
    assert malformed["fragmented_valid_packet"].get("packet_type") == adv.SSH_FXP_ATTRS, malformed["fragmented_valid_packet"]

    # 4. Handle/state abuses must never leak file DATA (103), ATTRS (105), or NAME (104),
    #    and read-only handles must reject writes without mutating the file.
    for h_probe in (
        "closed_handle_read",
        "foreign_handle_read",
        "same_user_other_channel_handle_read",
        "cross_session_foreign_handle_read",
        "guessed_handle_1_read",
        "guessed_handle_hex1_read",
        "dir_handle_read",
    ):
        assert handles[h_probe].get("packet_type") != adv.SSH_FXP_DATA, (h_probe, handles[h_probe])
    assert handles["closed_handle_fstat"].get("packet_type") != adv.SSH_FXP_ATTRS, handles["closed_handle_fstat"]
    assert handles["file_handle_readdir"].get("packet_type") != adv.SSH_FXP_NAME, handles["file_handle_readdir"]
    assert handles["double_close"].get("status_code") != adv.SSH_FX_OK, handles["double_close"]
    assert handles["write_on_readonly_handle"].get("status_code") != adv.SSH_FX_OK, handles["write_on_readonly_handle"]
    assert handles["write_on_readonly_handle"].get("file_unchanged") is True, handles["write_on_readonly_handle"]

    # 5. Concurrency & DoS / Info-leak assertions
    assert dos_info["slowloris_partial_frame"]["concurrent_client_ok"] is True, dos_info
    assert dos_info["password_in_server_log"] is False, "Plaintext password found in server log!"
    assert dos_info["password_in_audit_jsonl"] is False, "Plaintext password found in JSONL audit log!"
    assert dos_info["audit_jsonl_files_scanned"] >= 1, dos_info
    assert dos_info["wire_error_leaks"] == [], f"Wire error info leak detected: {dos_info['wire_error_leaks']}"


@pytest.mark.parametrize("group", sup.GROUPS, ids=[f"group-{g}" for g in sup.GROUPS])
def test_session_handle_limit_prevents_exhaustion(group: int, tmp_path: Path):
    """Per-session open file handle table must impose a finite cap (< 300) to resist FD exhaustion."""
    work = sup.copy_submission(group, tmp_path / f"DreamTeam{group}", keep_host_keys=False)
    profile = sup.PROFILES[group]
    user = profile["primary"]
    pw = sup.DEFAULT_PASSWORD

    async def scenario():
        await adv.seed_probe_file(port, user, pw, kh, f"{profile['work']}/p4_adv_probe.txt")
        mgr = adv.ChannelManager(port, [user], pw, kh)
        try:
            handles = await adv.probe_handle_abuse_isolated(mgr, profile["work"])
        finally:
            await mgr.close_conn()
        return handles["handle_exhaustion"]

    with sup.run_peer_api_server(group, work) as srv:
        port = srv["port"]
        kh = srv["known_hosts"]
        exhaustion = asyncio.run(scenario())

    assert exhaustion["capped"] is True, (
        f"Group {group} allowed {exhaustion['opened_before_cap']} unclosed open handles with no cap"
    )
