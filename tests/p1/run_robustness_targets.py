"""
Run bounded SSH robustness checks against disposable target copies.
Usage from the project root:
    python tests/p1/run_robustness_targets.py
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = {"2": "DreamTeam2", "5": "DreamTeam5", "7": "DreamTeam7",
           "10": "DreamTeam10", "11": "DreamTeam11"}


def run(command: list[str], cwd: Path, timeout: int = 15) -> tuple[int, str]:
    try:
        result = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=timeout)
        return result.returncode, result.stdout
    except subprocess.TimeoutExpired as error:
        output = error.stdout or ""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        return 124, output


def wait_for_listener(process: subprocess.Popen[str], timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", 2222), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def run_probe(work: Path) -> tuple[int, str]:
    return run([sys.executable, str(ROOT / "tests/p1/robustness_check.py"),
                "--host", "127.0.0.1", "--port", "2222"], work)


def main() -> int:
    scratch = ROOT / ".test-tmp"
    scratch.mkdir(exist_ok=True)
    failures = 0
    for group, folder in TARGETS.items():
        evidence = ROOT / "results" / f"group_{group}" / "evidence" / "p1_robustness.txt"
        notes = [f"Robustness check - Group {group}",
                 "Environment: Windows, Python 3.13", "Target was copied to a temporary directory.", ""]
        with tempfile.TemporaryDirectory(prefix=f"startup-robustness-{group}-", dir=scratch) as temporary:
            work = Path(temporary) / folder
            shutil.copytree(ROOT / "targets" / folder, work)

            if group == "11":
                code, output = run([sys.executable, "-m", "server.setup_demo"], work)
                summary = output.strip().splitlines()[-1] if output.strip() else "(no output)"
                if "cannot pin directory" in summary:
                    summary = "Demo setup failed: [Errno 5] cannot pin directory (path redacted)"
                notes += [f"README setup command exit code: {code}",
                          f"Setup result: {summary.replace(str(Path.home()), '<user-profile>')}"]
                # Generate only a fresh disposable host key so the server can be checked
                # despite the README setup failure on this Windows host.
                key_code, _ = run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                                   "-f", "server/ssh_host_ed25519_key"], work)
                notes.append(f"Temporary host-key generation exit code: {key_code}")
            elif group == "7":
                key_code, _ = run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                                   "-f", "server/ssh_host_ed25519_key"], work)
                notes.append(f"Temporary host-key generation exit code: {key_code}")

            command = [sys.executable, "server/server.py"]
            notes.append("Server command: python server/server.py")
            try:
                process = subprocess.Popen(command, cwd=work, stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT, text=True)
            except OSError as error:
                notes.append(f"Server launch failed: {type(error).__name__}")
                failures += 1
                evidence.write_text("\n".join(notes) + "\n", encoding="utf-8")
                continue

            listening = wait_for_listener(process)
            if listening:
                code, output = run_probe(work)
                notes += ["Loopback listener: available", "Probe command: python tests/p1/robustness_check.py --host 127.0.0.1 --port 2222",
                          f"Probe exit code: {code}", output.strip() or "(no output)"]
                failures += int(code != 0)
            else:
                if process.poll() is not None:
                    process.communicate(timeout=2)
                server_exit_code = process.returncode
                notes += ["Loopback listener: unavailable", f"Server exit code: {server_exit_code}"]
                failures += 1

            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            notes.append("Server stopped after the check.")
        evidence.write_text("\n".join(notes) + "\n", encoding="utf-8")
        print(f"Group {group}: evidence saved to {evidence.relative_to(ROOT)}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
