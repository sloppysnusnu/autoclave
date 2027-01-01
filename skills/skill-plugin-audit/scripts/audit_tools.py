#!/usr/bin/env python3
"""Deterministic CLI helper for the skill-plugin-audit skill (stdlib only).

Subcommands:
  snapshot         Capture SHA-256 hashes of all files under target roots.
  pin              Create or selectively update a TOFU hash-pin lockfile (pins.json).
  inventory        Scan installed skills, plugins, rules, hooks, and MCP configs.
  lint             Run static checks on skills/plugins/rules/hooks/MCP files.
  check-adherence  Verify a subagent transcript followed the SKILL.md procedure.
  verify           Verify an audit output directory (phase checkpoints, schemas,
                   evidence citations, snapshot integrity, and certification gates).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
for _p in (_PLUGIN_ROOT, _SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from adherence import VALID_ADHERENCE_ARMS, cmd_check_adherence  # noqa: E402
from lib.constants import (  # noqa: E402
    MAX_LINT_FILE_BYTES,
    MD_LINK_RE,
    SUPPORTED_HARNESSES,
    VALID_DEPTHS,
    VALID_SEVERITIES,
)
from lib.inventory import (  # noqa: E402
    VALID_TOKEN_MODES,
    cmd_inventory,
    cmd_snapshot,
    estimate_tokens,
    get_candidate_roots,
    parse_harnesses,
    parse_target_spec,
    resolve_target,
    scan_inventory,
)
from lib.yaml_frontmatter import (  # noqa: E402
    YAML_KEY_LINE_RE,
    advance_yaml_flow_and_quote_state,
    advance_yaml_quote_state,
    extract_yaml_key_and_val,
    parse_frontmatter,
    parse_frontmatter_mapping,
    split_frontmatter_block,
)
from lint import cmd_lint  # noqa: E402
from runner_checks import has_unpinned_runner  # noqa: E402
from sarif import build_sarif_report  # noqa: E402
from verify import cmd_verify  # noqa: E402


def cmd_pin(args: argparse.Namespace) -> int:
    """Lazy wrapper so non-pin commands skip parsing pins.py and pins_store.py."""
    from pins import cmd_pin as _cmd_pin

    return _cmd_pin(args)

__all__ = [
    "MAX_LINT_FILE_BYTES",
    "MD_LINK_RE",
    "SUPPORTED_HARNESSES",
    "VALID_ADHERENCE_ARMS",
    "VALID_DEPTHS",
    "VALID_SEVERITIES",
    "VALID_TOKEN_MODES",
    "YAML_KEY_LINE_RE",
    "advance_yaml_flow_and_quote_state",
    "advance_yaml_quote_state",
    "build_parser",
    "build_sarif_report",
    "cmd_check_adherence",
    "cmd_inventory",
    "cmd_lint",
    "cmd_pin",
    "cmd_snapshot",
    "cmd_verify",
    "estimate_tokens",
    "extract_yaml_key_and_val",
    "get_candidate_roots",
    "has_unpinned_runner",
    "main",
    "parse_frontmatter",
    "parse_frontmatter_mapping",
    "parse_harnesses",
    "parse_target_spec",
    "resolve_target",
    "scan_inventory",
    "split_frontmatter_block",
]

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Deterministic helper for skill-plugin-audit.")
    sub = p.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("snapshot", help="Hash audited roots (or a single target) and diff against a prior snapshot.")
    ps.add_argument("--out", required=True, help="Output JSON path.")
    ps.add_argument("--diff", help="Prior snapshot JSON to diff against.")
    ps.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    ps.add_argument("--home", help="Override home directory (for testing).")
    ps.add_argument("--harness", default="antigravity", help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (default: antigravity).")
    ps.add_argument("--workspace", help="Optional workspace directory for project-local harness roots.")
    ps.set_defaults(func=cmd_snapshot)

    pp = sub.add_parser("pin", help="Create or selectively update a TOFU pins.json lockfile for MCP schemas, configs, and assets.")
    pp.add_argument("--out", help="Output pins.json path (creation mode; mutually exclusive with --pins/--update).")
    pp.add_argument("--pins", help="Existing pins.json lockfile path (update mode; requires --update).")
    pp.add_argument("--update", metavar="SELECTOR", help="Re-approve a pinned entry (<server>/<tool>, <norm_path>#<server>, <norm_path>, or <server>/ prefix).")
    pp.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pp.add_argument("--home", help="Override home directory (for testing).")
    pp.add_argument("--harness", default="antigravity", help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (default: antigravity).")
    pp.add_argument("--workspace", help="Optional workspace directory for project-local harness roots.")
    pp.add_argument("--allow-errors", action="store_true", help="Allow creating a baseline pins.json even when static lint reports ERROR findings.")
    pp.add_argument("--allow-in-root", action="store_true", help="Allow writing pins.json inside a scanned root directory.")
    pp.add_argument("--include-disabled", action="store_true", help="Include disabled plugins and their skills in the pre-pin lint gate.")
    pp.add_argument("--exclude-tests", action="store_true", help="Skip test directories in the pre-pin lint gate.")
    pp.add_argument("--no-native", action="store_true", help="Disable the optional native SIMD/SWAR prefilter in the pre-pin lint gate.")
    pp.set_defaults(func=cmd_pin)

    pi = sub.add_parser("inventory", help="Discover skills, plugins, rules, stray items, and token budget.")
    pi.add_argument("--out", required=True, help="Output inventory.json path.")
    pi.add_argument("--budget-out", help="Optional output catalog_budget.json path.")
    pi.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pi.add_argument("--home", help="Override home directory (for testing).")
    pi.add_argument("--harness", default="antigravity", help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (default: antigravity).")
    pi.add_argument("--workspace", help="Optional workspace directory for project-local harness roots.")
    pi.add_argument(
        "--owner",
        action="append",
        default=[],
        help="Case-insensitive owner name/email/url to treat as OWNED even when plugin.json has author.",
    )
    pi.add_argument(
        "--token-mode",
        choices=sorted(VALID_TOKEN_MODES),
        default="content_aware",
        help="Token estimation mode for catalog_budget.json (default: content_aware; 'simple' uses ceil(chars/4)).",
    )
    pi.set_defaults(func=cmd_inventory)

    pl = sub.add_parser("lint", help="Run fast stdlib static checks on target skills/plugins.")
    pl.add_argument("--inventory", help="Existing inventory.json path (avoids rescanning).")
    pl.add_argument("--target", help="Optional target scope: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pl.add_argument("--out", help="Optional output JSON report path.")
    pl.add_argument("--stdout", action="store_true", help="Print full report to stdout even when --out is set.")
    pl.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Stdout output format: 'json' (default) or compact 'text' (--out always writes JSON).",
    )
    pl.add_argument("--sarif-out", help="Optional output SARIF 2.1.0 JSON path.")
    pl.add_argument(
        "--fail-on",
        choices=("error", "warning", "none"),
        default=None,
        help="Exit 1 when findings meet threshold: 'error' (default), 'warning', or 'none' (always exit 0 on findings).",
    )
    pl.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors (cannot be combined with --fail-on).")
    pl.add_argument("--include-disabled", action="store_true", help="Include disabled plugins and their skills on machine scope.")
    pl.add_argument("--skip-external-syntax", action="store_true", help="Skip external runtime syntax checks for .js/.mjs/.cjs/.sh/.ps1 scripts.")
    pl.add_argument("--skip-security-deep", action="store_true", help="Skip deep security checks (hooks RCE, MCP transport/posture, prompt-injection markers, Python AST sinks, JSON env secrets).")
    pl.add_argument("--skip-mcp-deep", action="store_true", help="Skip deep static MCP schema and CVE-class checks (tool name/schema/bloat, wildcard bind/Origin, shell exec, unsafe HTML/CSP, stdio shutdown).")
    pl.add_argument("--exclude-tests", action="store_true", help="Skip security, AST, JSON, Unicode, and MCP checks on files under test directories (tests/, __tests__/, test/).")
    pl.add_argument("--no-native", action="store_true", help="Disable the optional native SIMD/SWAR prefilter and use pure Python only.")
    pl.add_argument("--pins", help="Optional TOFU pins.json lockfile path to verify for MCP tool rug pulls, config drift, and silent edits.")
    pl.add_argument("--home", help="Override home directory (for testing).")
    pl.add_argument("--harness", default=None, help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (default: antigravity; validated against inventory.json when --inventory is passed).")
    pl.add_argument("--workspace", help="Optional workspace directory for project-local harness roots.")
    pl.set_defaults(func=cmd_lint)

    pv = sub.add_parser("verify", help="Run Phase 3 completeness gate and schema validation.")
    pv.add_argument("--audit-dir", required=True, help="Audit output directory containing raw/ and tdd/.")
    pv.add_argument("--depth", choices=sorted(VALID_DEPTHS), default="standard", help="Audit depth (default: standard).")
    pv.add_argument("--target", help="Optional target scope override: 'plugin:<name>' or 'skill:<slug-or-name>'.")
    pv.add_argument("--include-disabled", action="store_true", help="Include disabled plugins and their skills on machine scope.")
    pv.add_argument("--harness", default=None, help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (optional; validates against inventory.json when provided).")
    pv.add_argument("--workspace", help="Optional workspace directory for project-local harness roots.")
    pv.add_argument(
        "--check-deliverables",
        action="store_true",
        help="Also validate Phase 4 deliverables (MASTER_AUDIT_REPORT.md, audit_ledger.json, REMEDIATION_PLAN.md, domains/*.md) under standard depth.",
    )
    pv.add_argument(
        "--adherence",
        dest="adherence",
        action="store_true",
        default=True,
        help="Verify optional adherence block in tdd/<slug>.json when present (default: enabled).",
    )
    pv.add_argument(
        "--no-adherence",
        dest="adherence",
        action="store_false",
        help="Disable optional adherence block verification in tdd/<slug>.json.",
    )
    pv.set_defaults(func=cmd_verify)

    pa = sub.add_parser("check-adherence", help="Verify post-routing transcript adherence (SKILL.md, refs, scripts, tools).")
    pa.add_argument("--transcript", required=True, help="Path to worker transcript.jsonl.")
    pa.add_argument("--skill-path", required=True, help="Path to target SKILL.md.")
    pa.add_argument("--arm", choices=sorted(VALID_ADHERENCE_ARMS), default="green", help="TDD arm: 'green' (default) or 'red' (contamination check).")
    pa.add_argument("--inline-skill", action="store_true", help="SKILL.md was provided inline in the GREEN prompt; omit SKILL_NOT_READ check and emit skill_inline=true.")
    pa.add_argument("--audit-dir", help="Optional <AUDIT_DIR> scratch path excluded from RED contamination checks.")
    pa.add_argument("--required-tools", help="Optional comma-separated list of required tool names.")
    pa.add_argument("--forbidden-tools", help="Optional comma-separated list of forbidden tool names.")
    pa.add_argument("--required-refs", help="Optional comma-separated list of required reference files.")
    pa.add_argument("--out", help="Optional output JSON report path.")
    pa.set_defaults(func=cmd_check_adherence)

    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
