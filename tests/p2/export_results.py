"""Split a complete Person 2 JUnit run into portable, per-group evidence.

Run after pytest with junit_logging=all and junit_log_passing_tests=true.
This does not run tests or turn failing security assertions into passes.
"""

import argparse
from collections import Counter
from datetime import datetime
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import re
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo


ROOT = Path(__file__).resolve().parents[2]
GROUPS = (2, 5, 7, 10, 11)


def outcome(case):
    for tag in ("error", "failure", "skipped"):
        if case.find(tag) is not None:
            return tag
    return "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xml", type=Path, nargs="?", default=ROOT / "results/p2-results.xml")
    args = parser.parse_args()
    tree = ET.parse(args.xml)
    cases = list(tree.iter("testcase"))
    groups = {g: [c for c in cases if re.search(rf"\[group-{g}(?:-|\])", c.get("name", ""))]
              for g in GROUPS}
    if any(len(items) != 78 for items in groups.values()):
        raise SystemExit("Expected 78 cases for each of the five groups; refusing partial evidence export")
    if any(c.find("error") is not None or c.find("skipped") is not None for c in cases):
        raise SystemExit("Resolve setup errors/skipped groups before exporting the final evidence")

    for group, items in groups.items():
        dest = ROOT / f"results/group_{group}/evidence"
        dest.mkdir(parents=True, exist_ok=True)
        suite = ET.Element("testsuite", name=f"Person 2 / Group {group}", tests=str(len(items)),
                           failures=str(sum(outcome(c) == "failure" for c in items)))
        suite.extend(items)
        ET.ElementTree(suite).write(dest / "p2_results.xml", encoding="utf-8", xml_declaration=True)
        lines = [f"Group {group}: " + json.dumps(dict(Counter(outcome(c) for c in items))), ""]
        for case in items:
            lines.extend([f"{outcome(case).upper()}: {case.get('name')}",
                          *(child.text or "" for child in case), ""])
        (dest / "p2_output.log").write_text("\n".join(lines), encoding="utf-8")
        source = ROOT / f"targets/DreamTeam{group}"
        files = [p for p in source.rglob("*") if p.is_file() and p.suffix in {".py", ".json", ".csv"}
                 and "sftp_root" not in p.parts and "__pycache__" not in p.parts]
        manifest = {
            "exported_at": datetime.now(ZoneInfo("Europe/Amsterdam")).isoformat(),
            "run_timestamp": next(tree.iter("testsuite")).get("timestamp"),
            "environment": {"os": platform.platform(), "python": platform.python_version(),
                            **{p: version(p) for p in ("asyncssh", "cryptography", "pytest")}},
            "outcomes": dict(Counter(outcome(c) for c in items)),
            "source_sha256": {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in sorted(files)},
            "harness_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in sorted(Path(__file__).parent.glob("*.py"))},
            "method": "Copied submissions; disposable passwords and sentinels; original policy grants; loopback SSH; pinned fresh keys.",
            "race_scope": "Deterministic os.open interposition models local rename/symlink access; not a remote-only exploit or probability measurement.",
        }
        (dest / "p2_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Group {group}: {manifest['outcomes']}")


if __name__ == "__main__":
    main()
