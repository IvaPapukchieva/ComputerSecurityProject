"""Process/module import isolation helpers for tests/p5 security suites.

Prevents DreamTeam2/5/7/10/11 target imports from leaking across pytest test
modules or colliding with the repository's own ``server`` package used by
``tests/test_sftp.py`` (including PEP 420 namespace package vs ``server.py``
shadowing).
"""

from __future__ import annotations

from contextlib import contextmanager
import importlib
from pathlib import Path
import sys
from typing import Iterator

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TARGETS_ROOT = PROJECT_ROOT / "targets"

PEER_MODULE_ROOTS = (
    "server",
    "policy",
    "auth",
    "rbac",
    "jail",
    "audit",
    "loader",
    "client",
    "protocol",
    "handles",
    "setup_flag",
    "setup_demo",
    "setup_ctf",
    "e2e_support",
)


def _norm_case(path: str | Path) -> str:
    try:
        return str(Path(path).resolve()).casefold()
    except OSError:
        return str(path).casefold()


@contextmanager
def isolated_sys_paths(paths: list[Path]) -> Iterator[None]:
    """Temporarily replace conflicting repo/target sys.path entries and snapshot sys.modules."""
    orig_path = list(sys.path)
    saved_modules: dict[str, object] = {}
    for name in list(sys.modules):
        root = name.split(".", 1)[0]
        if root in PEER_MODULE_ROOTS:
            saved_modules[name] = sys.modules.pop(name)

    excluded = {
        _norm_case(PROJECT_ROOT),
        _norm_case(PROJECT_ROOT / "server"),
        _norm_case(PROJECT_ROOT / "client"),
    }
    targets_norm = _norm_case(TARGETS_ROOT)
    requested_norms = {_norm_case(p) for p in paths}

    clean_path: list[str] = []
    for entry in orig_path:
        if entry in ("", "."):
            continue
        enorm = _norm_case(entry)
        if enorm in excluded:
            continue
        if (enorm == targets_norm or enorm.startswith(targets_norm + "\\") or enorm.startswith(targets_norm + "/")) and enorm not in requested_norms:
            continue
        clean_path.append(entry)

    sys.path[:] = [str(p) for p in paths] + clean_path
    importlib.invalidate_caches()

    try:
        yield
    finally:
        for name in list(sys.modules):
            root = name.split(".", 1)[0]
            if root in PEER_MODULE_ROOTS:
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)  # type: ignore[arg-type]
        sys.path[:] = orig_path
        importlib.invalidate_caches()
