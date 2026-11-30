"""Assemble available team contributions without claiming missing work is done."""

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parent
GROUPS = (2, 5, 7, 10, 11)


def main():
    missing = []
    sections = []
    for group in GROUPS:
        parts = [f"## Submission Group {group}\n"]
        for person in range(1, 6):
            path = ROOT / f"group_{group}/p{person}.md"
            text = path.read_text(encoding="utf-8")
            # Current unfilled templates contain metadata, headings and a comment.
            content = re.sub(r"<!--.*?-->", "", text, flags=re.S)
            paragraphs = [line for line in content.splitlines()
                          if line.strip() and not line.startswith(("#", "- **"))]
            if not paragraphs:
                missing.append(f"Group {group}, Person {person}")
                parts.append(f"### Person {person}: contribution pending\n")
                continue
            parts.append(f"### Person {person} contribution\n")
            if person != 2:
                parts.append("Historical team contribution; retained as supplied, not rerun or independently verified in the Person 2 evaluation.\n")
            text = re.sub(r"^# .*\n", "", text, count=1)
            text = re.sub(r"^(#{2,5}) ", lambda m: "#" * min(len(m[1]) + 2, 6) + " ", text, flags=re.M)
            # Resolve local Markdown links from the assembled report directory.
            text = re.sub(r"\]\((evidence/[^)]+)\)", rf"](group_{group}/\1)", text)
            parts.append(text)
        sections.append("\n".join(parts))
    header = """# Phase 2 peer evaluation - assembled team draft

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

"""
    header += "\n".join(f"- {item}" for item in missing) + "\n\n"
    header += "Final editing: obtain the missing sections, deduplicate overlapping Person 2/3/5 findings, reconcile claims against their evidence, and export the agreed report for the course channel.\n\n"
    (ROOT / "phase2_report.md").write_text(header + "\n\n".join(sections), encoding="utf-8")
    print(f"Wrote phase2_report.md; {len(missing)} contributions pending")


if __name__ == "__main__":
    main()
