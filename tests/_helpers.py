"""Shared test loaders, module imports, and fixture helpers for autoclave tests."""

from __future__ import annotations

import importlib.util
import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType

sys.dont_write_bytecode = True

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
AUDIT_SCRIPTS_DIR = PLUGIN_ROOT / "skills" / "skill-plugin-audit" / "scripts"
OPT_SCRIPTS_DIR = PLUGIN_ROOT / "skills" / "skill-trigger-optimizer" / "scripts"
AUDIT_TOOLS_PATH = AUDIT_SCRIPTS_DIR / "audit_tools.py"
OPTIMIZER_TOOLS_PATH = OPT_SCRIPTS_DIR / "optimizer_tools.py"

for _d in (str(PLUGIN_ROOT), str(AUDIT_SCRIPTS_DIR), str(OPT_SCRIPTS_DIR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)


def _load_audit_tools() -> ModuleType:
    spec = importlib.util.spec_from_file_location("audit_tools_under_test", AUDIT_TOOLS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


audit_tools = _load_audit_tools()

import adherence  # noqa: E402,F401
import catalog  # noqa: E402,F401
import desc_hygiene  # noqa: E402,F401
from lib import constants, inventory, yaml_frontmatter  # noqa: E402,F401
import lint  # noqa: E402,F401
import lint_mcp  # noqa: E402,F401
import lint_python_ast  # noqa: E402,F401
import lint_security  # noqa: E402,F401
import optimizer_tools  # noqa: E402,F401
import scoring  # noqa: E402,F401
import verify  # noqa: E402,F401
import yaml_rewrite  # noqa: E402,F401


def run_audit_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = audit_tools.main(argv)
    return rc, out.getvalue(), err.getvalue()


def run_optimizer_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = optimizer_tools.main(argv)
    return rc, out.getvalue(), err.getvalue()


def make_skill(
    root: Path,
    folder: str,
    name: str | None = None,
    desc: str = "Use when testing.",
    body: str = "Body text.\n",
) -> Path:
    sdir = root / folder
    sdir.mkdir(parents=True, exist_ok=True)
    fm_name = folder if name is None else name
    p = sdir / "SKILL.md"
    p.write_text(f"---\nname: {fm_name}\ndescription: {desc}\n---\n\n{body}", encoding="utf-8")
    return sdir
