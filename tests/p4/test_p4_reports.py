import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_p4_config_has_assigned_groups():
    config = json.loads((Path(__file__).resolve().parent / "groups.json").read_text())
    assert set(config) == {"g2", "g5", "g7", "g10", "g11"}
    for group, cfg in config.items():
        assert cfg["host"]
        assert cfg["port"] > 0
        assert cfg["creds"]
        assert cfg["standard_test"]["username"]
        assert cfg["standard_test"]["password"]


def test_group4_report_templates_exist():
    report_dir = ROOT / "results" / "group_4"
    for name in ("p1.md", "p2.md", "p4.md"):
        assert (report_dir / name).is_file()
