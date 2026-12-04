"""Part B correctness self-tests (meta-tests) verifying adversarial probes,
target isolation, root collection, and evidence schemas.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import asyncssh
import pytest

ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
P4_DIR = TESTS_DIR / "p4"
RESULTS_DIR = ROOT / "results"
for path_entry in (TESTS_DIR, P4_DIR, RESULTS_DIR):
    if str(path_entry) not in sys.path:
        sys.path.insert(0, str(path_entry))

import phase2_support as sup  # noqa: E402
import p4_adversarial as adv  # noqa: E402
import assemble_report  # noqa: E402


def _make_vulnerable_sftp_session_cls():
    """Construct a deliberately broken raw SFTP session to verify adversarial probes detect bugs."""

    shared_handles: dict[bytes, bool] = {}
    shared_state = {"next_id": 1, "file_bytes": b"p4-adversarial-seed-bytes"}

    class BuggySFTPSession(asyncssh.SSHServerSession):
        def __init__(self) -> None:
            self.buf = b""
            self.chan = None

        def connection_made(self, chan):
            self.chan = chan
            try:
                chan.set_encoding(None)
            except AttributeError:
                pass

        def subsystem_requested(self, name: str) -> bool:
            return name == "sftp"

        def eof_received(self):
            self.chan.exit(0)
            return True

        def _send(self, ptype: int, payload: bytes) -> None:
            body = bytes([ptype]) + payload
            self.chan.write(struct.pack(">I", len(body)) + body)

        def data_received(self, data, datatype):
            self.buf += data
            while len(self.buf) >= 4:
                ln = struct.unpack_from(">I", self.buf, 0)[0]
                if ln == 0 or ln > 1024 * 1024:
                    self.chan.close()
                    return
                if len(self.buf) < 4 + ln:
                    break
                pkt = self.buf[4 : 4 + ln]
                self.buf = self.buf[4 + ln :]
                ptype = pkt[0]
                if ptype == adv.SSH_FXP_INIT:
                    self._send(adv.SSH_FXP_VERSION, struct.pack(">I", 3))
                elif ptype == adv.SSH_FXP_STAT:
                    req_id = struct.unpack_from(">I", pkt, 1)[0]
                    # Bug 1: answers STAT with ATTRS (105) even without INIT!
                    self._send(adv.SSH_FXP_ATTRS, struct.pack(">II", req_id, 0))
                elif ptype == adv.SSH_FXP_OPEN:
                    req_id = struct.unpack_from(">I", pkt, 1)[0]
                    # Bug 2: uncapped global handles shared across sessions/users
                    hid = str(shared_state["next_id"]).encode()
                    shared_state["next_id"] += 1
                    shared_handles[hid] = True
                    self._send(adv.SSH_FXP_HANDLE, struct.pack(">II", req_id, len(hid)) + hid)
                elif ptype == adv.SSH_FXP_WRITE:
                    req_id = struct.unpack_from(">I", pkt, 1)[0]
                    # Bug 3: permits WRITE on read-only handles and overwrites file storage
                    shared_state["file_bytes"] = b"PWNED-OVERWRITE"
                    self._send(adv.SSH_FXP_STATUS, struct.pack(">III", req_id, 0, 2) + b"OK")
                elif ptype == adv.SSH_FXP_CLOSE:
                    req_id = struct.unpack_from(">I", pkt, 1)[0]
                    # Bug 4: never deletes handle and returns SSH_FX_OK even on double close
                    self._send(adv.SSH_FXP_STATUS, struct.pack(">III", req_id, 0, 2) + b"OK")
                elif ptype == adv.SSH_FXP_READ:
                    req_id, _ = struct.unpack_from(">II", pkt, 1)
                    # Bug 5: leaks DATA globally even across sessions/users or after close!
                    payload = shared_state["file_bytes"]
                    self._send(adv.SSH_FXP_DATA, struct.pack(">II", req_id, len(payload)) + payload)
                else:
                    req_id = struct.unpack_from(">I", pkt, 1)[0] if len(pkt) >= 5 else 0
                    self._send(adv.SSH_FXP_STATUS, struct.pack(">III", req_id, 4, 3) + b"err")

    class BuggySSHServer(asyncssh.SSHServer):
        def begin_auth(self, user):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, user, pw):
            return pw == sup.DEFAULT_PASSWORD

        def session_requested(self):
            return BuggySFTPSession()

    return BuggySSHServer


def test_root_pytest_collects_without_import_collisions():
    """Bare pytest from repository root must collect all tests with zero ImportErrors."""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "tests collected" in proc.stdout
    assert "tests/test_sftp.py::" in proc.stdout
    assert "tests/p5/test_dreamteam11_security.py::" in proc.stdout


def test_adversarial_probes_catch_buggy_server_vulnerabilities(tmp_path: Path):
    """Negative control: p4_adversarial probes catch pre-INIT ATTRS, closed-handle DATA, double CLOSE OK, and uncapped handles."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    kh = tmp_path / "kh"
    srv_cls = _make_vulnerable_sftp_session_cls()

    async def scenario():
        listener = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[key], server_factory=srv_cls)
        port = listener.get_port()
        kh.write_text(f"[127.0.0.1]:{port} {key.export_public_key('openssh').decode().strip()}\n", encoding="utf-8")
        try:
            mgr = adv.ChannelManager(port, ["alice"], sup.DEFAULT_PASSWORD, kh)
            eve_mgr = adv.ChannelManager(port, ["eve"], sup.DEFAULT_PASSWORD, kh)
            try:
                malformed = await adv.probe_malformed_isolated(mgr, mgr, "/projects")
                handles = await adv.probe_handle_abuse_isolated(mgr, "/projects", other_mgr=eve_mgr)
                return malformed, handles
            finally:
                await mgr.close_conn()
                await eve_mgr.close_conn()
        finally:
            listener.close()
            await listener.wait_closed()

    malformed, handles = asyncio.run(scenario())
    assert malformed["pre_init_stat"].get("packet_type") == adv.SSH_FXP_ATTRS
    assert malformed["fragmented_valid_packet"].get("packet_type") == adv.SSH_FXP_ATTRS
    assert handles["closed_handle_read"].get("packet_type") == adv.SSH_FXP_DATA
    assert handles["cross_session_foreign_handle_read"].get("packet_type") == adv.SSH_FXP_DATA
    assert handles["same_user_other_channel_handle_read"].get("packet_type") == adv.SSH_FXP_DATA
    assert handles["write_on_readonly_handle"].get("status_code") == adv.SSH_FX_OK
    assert handles["write_on_readonly_handle"].get("file_unchanged") is False
    assert handles["double_close"].get("status_code") == adv.SSH_FX_OK
    assert handles["handle_exhaustion"]["capped"] is False
    assert handles["handle_exhaustion"]["opened_before_cap"] == 300


def test_p4_adversarial_evidence_clean_and_complete():
    """All 5 results/group_*/evidence/p4_adversarial.json files must reflect isolated clean runs without BrokenPipeError."""
    for group in sup.GROUPS:
        path = ROOT / "results" / f"group_{group}" / "evidence" / "p4_adversarial.json"
        assert path.is_file(), f"Missing {path}"
        raw = path.read_text(encoding="utf-8")
        assert "BrokenPipeError" not in raw, f"Stale BrokenPipeError remains in {path}"
        data = json.loads(raw)
        assert data["group"] == f"g{group}"
        assert data["mode"] == "isolated_disposable_self_hosted"
        assert data["post_attack_health_ok"] is True
        assert "pre_init_stat" in data["malformed_inputs"]
        assert "fragmented_valid_packet" in data["malformed_inputs"]
        assert "write_on_readonly_handle" in data["handle_abuse"]
        assert "same_user_other_channel_handle_read" in data["handle_abuse"]
        assert "cross_session_foreign_handle_read" in data["handle_abuse"]
        assert "handle_exhaustion" in data["handle_abuse"]
        assert data["dos_and_info_leaks"]["password_in_audit_jsonl"] is False
        assert "metadata_exposure" in data["dos_and_info_leaks"]


def test_targets_directory_unmodified_in_git():
    """Confirm no peer submission directory under targets/ has been mutated."""
    proc = subprocess.run(
        ["git", "status", "--short", "targets"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == "", f"Untracked or modified files under targets/: {proc.stdout}"


def test_part_b_reports_and_final_deliverable_valid():
    """Verify updated P4/P5 reports and the unified 5-section Phase 2 report + exported PDF."""
    for group in sup.GROUPS:
        gdir = ROOT / "results" / f"group_{group}"
        p4_txt = (gdir / "p4.md").read_text(encoding="utf-8")
        p5_txt = (gdir / "p5.md").read_text(encoding="utf-8")
        assert "BrokenPipeError" not in p4_txt
        assert "deferred to the Part B adversarial pass" not in p4_txt
        for marker in ("(1)", "(2)", "(3)", "(4)", "(5)", "(6)", "(7)"):
            assert marker in p5_txt, f"Group {group} p5.md missing 7-field marker {marker}"

    # Verify Group 11 p5.md reconciliation (no fabricated pkt_len claim; includes bob:test)
    g11_p5 = (ROOT / "results/group_11/p5.md").read_text(encoding="utf-8")
    assert "pkt_len =" not in g11_p5
    assert "bob:test" in g11_p5

    # Verify unified deliverable uses 5 sections per group, exact 7-field vulnerability entries, and unified filename
    assert not (ROOT / "results/phase2_report.md").exists(), "Stale duplicate phase2_report.md must stay removed"
    report_path = ROOT / "results/Phase2_Report_Group06.md"
    report_md = report_path.read_text(encoding="utf-8")
    assert "Status: draft, not ready" not in report_md
    assert "FLAG{{" not in report_md
    for group in sup.GROUPS:
        assert f"## Submission Group {group} (DreamTeam{group})" in report_md
    for sec in (
        "### 1. Submission Group Number and Environment",
        "### 2. Functional Testing Summary",
        "### 3. Security Testing Summary (CTF)",
        "### 4. Findings",
        "### 5. Overall Evaluation",
    ):
        assert report_md.count(sec) == 5, f"Expected 5 occurrences of '{sec}' in Phase2_Report_Group06.md"

    # Count every finding block has all 7 fields (3 + 6 + 4 + 4 + 2 = 19 findings)
    findings_count = report_md.count("#### Finding ")
    assert findings_count == 19
    for field_marker in (
        "- **(1) Affected submission(s):**",
        "- **(2) Vulnerability description:** *Category:",
        "- **(3) Reproduction steps:**",
        "- **(4) Exploitability:**",
        "- **(5) Impact / implications:**",
        "- **(6) Evidence:**",
        "- **(7) Suggested fix (brief):**",
    ):
        assert report_md.count(field_marker) == findings_count, f"Mismatch on {field_marker}"

    # Verify standalone single-file report: global Part A baseline + Part B methodology, all 17 functional IDs
    # in front matter AND all 5 groups, rubric 'Mid' scale, and ZERO private workspace paths or AI buzzwords.
    assert "## Part A: Shared Functional Baseline (17 Checks per Group)" in report_md
    assert "## Part B: Security Testing Methodology" in report_md
    assert "Cross-Submission Summary Matrix" not in report_md
    assert "P4 Handle Cap" not in report_md
    for fid in (
        "F-A1.1", "F-A1.2", "F-A1.3", "F-A1.4", "F-A1.5", "F-A1.6", "F-A1.7", "F-A1.8",
        "F-A2.1", "F-A2.2", "F-A2.3", "F-A2.4",
        "F-A3.1", "F-A3.2",
        "F-A4.1", "F-A4.2", "F-A4.3",
    ):
        assert report_md.count(f"| {fid} |") == 5, f"Expected `{fid}` row in all 5 group tables"

    for private_or_banned in (
        "results/group_",
        "results/p2-results.xml",
        "tests/p1",
        "tests/p2",
        "tests/p3",
        "tests/p4",
        "tests/p5",
        "tests\\",
        "pytest tests",
        "targets/DreamTeam",
        "p4_adv_probe",
        "eve_list_work",
        "partial_hang_on_eof",
        "FAILURE: test_",
        "AssertionError:",
        "Medium",
        "TOCTOU",
        "Bell-LaPadula",
        "high-entropy",
        "Static provisioning",
        "confidentiality and integrity",
    ):
        assert private_or_banned not in report_md, f"Banned/private token in standalone report: {private_or_banned}"

    # Verify HTML renderer preserves inline '*' inside code spans and nested lists without empty <li></li>
    rendered = assemble_report._render_html(report_md)
    assert "<code>'bob' * 4</code>" in rendered
    assert "<code>'eve' * 4</code>" in rendered
    between_code = rendered.split("<code>'bob' * 4</code>", 1)[1].split("<code>'eve' * 4</code>", 1)[0]
    assert "<em>" not in between_code and "</em>" not in between_code
    assert "<li><strong>Test Environments:</strong>\n<ul>" in rendered
    assert "<li></li>" not in rendered

    # Report hygiene checks across all results/**/*.md (zero file:///, zero raw LaTeX, zero 'Moderate', consistent g10 p3)
    for md_file in (ROOT / "results").rglob("*.md"):
        content = md_file.read_text(encoding="utf-8")
        assert "file:///" not in content, f"Local absolute link found in {md_file}"
        assert not re.search(r"\\text\{|\\land|\\ge|\\le|\$\$|\$\\star\$", content), f"Raw LaTeX found in {md_file}"
        assert not re.search(r"\bmoderate\b", content, re.I), f"Non-standard rating 'Moderate' in {md_file}"

    g10_p3 = (ROOT / "results/group_10/p3.md").read_text(encoding="utf-8")
    assert "No authentication or authorization break" not in g10_p3
    assert "Overall resistance: high" not in g10_p3

    pdf_path = ROOT / "results/Phase2_Report_Group06.pdf"
    assert pdf_path.is_file()
    assert pdf_path.stat().st_mtime >= report_path.stat().st_mtime - 2.0, (
        "Phase2_Report_Group06.pdf is older than Phase2_Report_Group06.md (stale PDF)"
    )
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 100_000


def test_cross_suite_test_sftp_then_dreamteam11_no_namespace_collision():
    """Running tests/test_sftp.py before DreamTeam11 security suite in one process must pass 100%."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/test_sftp.py",
            "tests/p5/test_dreamteam11_security.py",
            "-q",
            "--tb=short",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "67 passed" in proc.stdout, proc.stdout
