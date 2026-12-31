#!/usr/bin/env python3
"""Thin standalone CLI entrypoint for Autoclave (stdlib only)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True

_REPO_ROOT = Path(__file__).resolve().parents[1]
_AUDIT_SCRIPTS_DIR = _REPO_ROOT / "skills" / "skill-plugin-audit" / "scripts"
_OPTIMIZER_SCRIPTS_DIR = _REPO_ROOT / "skills" / "skill-trigger-optimizer" / "scripts"


def _ensure_sys_path(scripts_dir: Path) -> None:
    sys.dont_write_bytecode = True
    for entry in (str(_REPO_ROOT), str(scripts_dir)):
        if entry not in sys.path:
            sys.path.insert(0, entry)


def main(argv: list[str] | None = None) -> int:
    _ensure_sys_path(_AUDIT_SCRIPTS_DIR)
    import audit_tools

    return audit_tools.main(argv)


def optimize_main(argv: list[str] | None = None) -> int:
    _ensure_sys_path(_OPTIMIZER_SCRIPTS_DIR)
    import optimizer_tools

    return optimizer_tools.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
