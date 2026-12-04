import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_p4_config_has_assigned_groups():
    config = json.loads((Path(__file__).resolve().parent / "groups.json").read_text())
    assert set(config) == {"g2", "g5", "g7", "g10", "g11"}
    for group, cfg in config.items():
        assert cfg["self_hosted"] is True
        assert cfg["host"] == "127.0.0.1"
        assert cfg["default_cli_port"] > 0
        assert cfg["users"]
        assert cfg["standard_test"]["ephemeral"] is True
        assert cfg["standard_test"]["username"]
        assert cfg["standard_test"]["password"]


def test_assigned_group_report_directories_exist():
    for group in (2, 5, 7, 10, 11):
        report_dir = ROOT / "results" / f"group_{group}"
        assert report_dir.is_dir()
        for name in ("p1.md", "p2.md", "p3.md", "p4.md", "p5.md"):
            assert (report_dir / name).is_file()
