#!/usr/bin/env python3
"""Thin standalone CLI entrypoint for Autoclave (stdlib only)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True

_REPO_ROOT = Path(__file__).resolve().parents[1]
_AUDIT_SCRIPTS_DIR = _REPO_ROOT / "skills" / "skill-plugin-audit" / "scripts"


def main(argv: list[str] | None = None) -> int:
    sys.dont_write_bytecode = True
    for entry in (str(_REPO_ROOT), str(_AUDIT_SCRIPTS_DIR)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    import audit_tools

    return audit_tools.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
