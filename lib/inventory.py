#!/usr/bin/env python3
"""Inventory scanning, token estimation, target resolution, and snapshotting."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from .constants import (
    SKIP_DIRS,
    SKILL_COMPANION_DIRS,
    SUPPORTED_HARNESSES,
    _strip_ext_path_prefix,
    get_candidate_roots,
    get_os_name,
    is_link_or_junction,
    parse_harnesses,
    parse_target_spec,
    read_json_object,
    read_jsonc_object,
    sha256_file,
)
from .yaml_frontmatter import parse_frontmatter, parse_frontmatter_mapping

_TOKEN_CHUNK_RE = re.compile(
    r"[A-Za-z0-9_]+|\r\n|[\r\n]|[ \t]+|[\u2e80-\U0010ffff]+|[\x80-\u2e7f]+|[\x21-\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7e]+|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+"
)
_ASCII_WEIGHT_TRANS: dict[int, int | None] = {
    cp: (
        None
        if (cp in (0x09, 0x20, 0x5F) or 0x30 <= cp <= 0x39 or 0x41 <= cp <= 0x5A or 0x61 <= cp <= 0x7A)
        else (0x32 if (cp < 0x20 or cp == 0x7F) else 0x31)
    )
    for cp in range(128)
}
VALID_TOKEN_MODES = {"content_aware", "simple"}


def estimate_tokens(text: str, mode: str = "content_aware") -> int:
    if mode not in VALID_TOKEN_MODES:
        raise ValueError(f"Invalid token mode: {mode!r} (expected one of {sorted(VALID_TOKEN_MODES)})")
    if not text:
        return 0
    if mode == "simple":
        return math.ceil(len(text) / 4)
    # Exact integer arithmetic in hundredths of a token to avoid IEEE-754 float ceil drift
    if text.isascii():
        non25 = text.translate(_ASCII_WEIGHT_TRANS)
        n50 = non25.count("2")
        n45 = len(non25) - n50
        hundredths = 25 * len(text) + 20 * n45 + 25 * n50 - 50 * text.count("\r\n")
        return max(1, (hundredths + 99) // 100)
    hundredths = 0
    for m in _TOKEN_CHUNK_RE.finditer(text):
        tok = m.group(0)
        ch0 = tok[0]
        cp = ord(ch0)
        if cp >= 0x2E80:
            hundredths += 100 * len(tok)
        elif cp >= 0x80:
            hundredths += 50 * len(tok)
        elif ch0 in "\r\n":
            hundredths += 50  # CRLF counts as 1 newline (0.50 tokens), same as LF
        elif ch0 in " \t":
            hundredths += 25 * len(tok)
        elif ch0.isalnum() or ch0 == "_":
            hundredths += 25 * len(tok)
        elif cp < 0x20 or cp == 0x7F:
            hundredths += 50 * len(tok)
        else:
            hundredths += 45 * len(tok)
    return max(1, (hundredths + 99) // 100)


def text_metrics(text: str, token_mode: str = "content_aware") -> dict[str, int]:
    chars = len(text)
    words = len(text.split())
    return {"chars": chars, "words": words, "est_tokens": estimate_tokens(text, mode=token_mode)}


def _author_text(author: Any) -> str:
    if isinstance(author, str):
        return author.strip()
    if isinstance(author, dict):
        return " ".join(str(v).strip() for v in author.values() if v is not None and str(v).strip())
    return ""


def _scan_skills_root(
    root: Path,
    ownership: str,
    enabled: bool,
    plugin_name: str | None,
    skills: list[dict[str, Any]],
    budget_entries: list[dict[str, Any]],
    stray_items: list[str],
    seen_slugs: set[str],
    seen_skill_dirs: set[str],
    token_mode: str,
    harness: str = "antigravity",
    include_budget: bool = True,
) -> int:
    if is_link_or_junction(root) or not root.is_dir():
        return 0

    def make_slug(base: str, prefix: str | None) -> str:
        cand = f"{prefix}--{base}" if prefix else base
        if cand not in seen_slugs:
            seen_slugs.add(cand)
            return cand
        idx = 2
        while f"{cand}-{idx}" in seen_slugs:
            idx += 1
        seen_slugs.add(f"{cand}-{idx}")
        return f"{cand}-{idx}"

    count = 0
    top_skill_md = root / "SKILL.md"
    has_top_level = (
        plugin_name is not None
        and not is_link_or_junction(top_skill_md)
        and top_skill_md.is_file()
    )
    if has_top_level:
        try:
            raw = top_skill_md.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            print(f"WARN: failed to read {top_skill_md}: {exc}", file=sys.stderr)
            raw = None
    else:
        raw = None
    if has_top_level and raw is not None:
        try:
            seen_skill_dirs.add(os.path.normcase(str(root.resolve(strict=True))))
        except (OSError, RuntimeError):
            pass
        fm_name, fm_desc, fm_len = parse_frontmatter(raw)
        body_text = raw[fm_len:]
        raw_slug_base = (fm_name or plugin_name).replace("/", "-").replace("\\", "-").strip() or plugin_name
        slug = make_slug(raw_slug_base, plugin_name)
        skills.append(
            {
                "slug": slug,
                "name": fm_name or plugin_name,
                "folder": "skills",
                "path": str(top_skill_md),
                "ownership": ownership,
                "enabled": enabled,
                "plugin": plugin_name,
                "harness": harness,
                "top_level": True,
            }
        )
        if include_budget:
            fm_text = f"{fm_name or plugin_name}: {fm_desc}"
            budget_entries.append(
                {
                    "slug": slug,
                    "kind": "skill",
                    "ownership": ownership,
                    "enabled": enabled,
                    "harness": harness,
                    "frontmatter": text_metrics(fm_text, token_mode=token_mode),
                    "body": text_metrics(body_text, token_mode=token_mode),
                }
            )
        count += 1

    for item in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if has_top_level and item == top_skill_md:
            continue
        if item.is_file():
            stray_items.append(str(item))
            continue
        if is_link_or_junction(item):
            try:
                resolved_item = item.resolve(strict=True)
            except (OSError, RuntimeError):
                stray_items.append(str(item))
                continue
            if not resolved_item.is_dir():
                stray_items.append(str(item))
                continue
        else:
            if not item.is_dir():
                continue
            try:
                resolved_item = item.resolve(strict=True)
            except (OSError, RuntimeError):
                stray_items.append(str(item))
                continue
        dir_key = os.path.normcase(str(resolved_item))
        if dir_key in seen_skill_dirs:
            continue
        resolved_skill_md = resolved_item / "SKILL.md"
        if is_link_or_junction(resolved_skill_md) or not resolved_skill_md.is_file():
            if has_top_level and not is_link_or_junction(item) and item.name.lower() in SKILL_COMPANION_DIRS:
                continue
            stray_items.append(str(item))
            continue
        seen_skill_dirs.add(dir_key)
        skill_md = item / "SKILL.md"
        try:
            raw = resolved_skill_md.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            print(f"WARN: failed to read {resolved_skill_md}: {exc}", file=sys.stderr)
            continue
        fm_name, fm_desc, fm_len = parse_frontmatter(raw)
        body_text = raw[fm_len:]
        slug = make_slug(item.name, plugin_name)
        skills.append(
            {
                "slug": slug,
                "name": fm_name or item.name,
                "folder": item.name,
                "path": str(skill_md),
                "ownership": ownership,
                "enabled": enabled,
                "plugin": plugin_name,
                "harness": harness,
            }
        )
        if include_budget:
            fm_text = f"{fm_name or item.name}: {fm_desc}"
            budget_entries.append(
                {
                    "slug": slug,
                    "kind": "skill",
                    "ownership": ownership,
                    "enabled": enabled,
                    "harness": harness,
                    "frontmatter": text_metrics(fm_text, token_mode=token_mode),
                    "body": text_metrics(body_text, token_mode=token_mode),
                }
            )
        count += 1
    return count


def _scan_plugins_root(
    root: Path,
    harness: str,
    cfg_plugins: dict[str, Any],
    owners: list[str],
    skills: list[dict[str, Any]],
    plugins: list[dict[str, Any]],
    plugin_errors: list[dict[str, str]],
    stray_items: list[str],
    budget_entries: list[dict[str, Any]],
    seen_slugs: set[str],
    seen_skill_dirs: set[str],
    token_mode: str,
    use_cfg_plugins: bool = False,
    include_budget: bool = True,
    target_plugin: str | None = None,
) -> set[str]:
    found_names: set[str] = set()
    if not root.is_dir() or is_link_or_junction(root):
        return found_names
    cfg_plugins_ci = {os.path.normcase(k): v for k, v in cfg_plugins.items()} if (use_cfg_plugins and os.name == "nt") else None
    for pdir in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if is_link_or_junction(pdir) or not pdir.is_dir():
            stray_items.append(str(pdir))
            continue
        pname = pdir.name
        found_names.add(pname)
        if target_plugin is not None and pname != target_plugin:
            continue
        raw_p_cfg = cfg_plugins.get(pname) if use_cfg_plugins else None
        if raw_p_cfg is None and cfg_plugins_ci is not None:
            raw_p_cfg = cfg_plugins_ci.get(os.path.normcase(pname))
        p_cfg = raw_p_cfg if isinstance(raw_p_cfg, dict) else {}

        pmeta: dict[str, Any] = {}
        parse_err: str | None = None
        pj = pdir / "plugin.json"
        if pj.is_file() and not is_link_or_junction(pj):
            try:
                pmeta = read_jsonc_object(pj)
            except Exception as exc:
                parse_err = str(exc)
                print(f"ERROR: malformed plugin.json in {pj}: {exc}", file=sys.stderr)
                plugin_errors.append({"plugin": pname, "path": str(pj), "error": parse_err})

        if isinstance(p_cfg.get("enabled"), bool):
            enabled = p_cfg["enabled"]
        else:
            enabled = not (pmeta.get("disabled") is True)

        if "installedFrom" in p_cfg:
            ownership = "MARKETPLACE"
        elif parse_err is not None:
            ownership = "UNKNOWN"
        else:
            ownership = "OWNED"
            atext = _author_text(pmeta.get("author"))
            if atext:
                alower = atext.lower()
                if not any(re.search(rf"(?<![a-z0-9_]){re.escape(o)}(?![a-z0-9_])", alower) for o in owners):
                    ownership = "THIRD_PARTY_LOCAL"

        scount = _scan_skills_root(
            pdir / "skills",
            ownership,
            enabled,
            pname,
            skills,
            budget_entries,
            stray_items,
            seen_slugs,
            seen_skill_dirs,
            token_mode,
            harness=harness,
            include_budget=include_budget,
        )
        rules_dir = pdir / "rules"
        if include_budget and rules_dir.is_dir() and not is_link_or_junction(rules_dir):
            for rf in sorted(
                [p for p in rules_dir.iterdir() if p.suffix.lower() in (".md", ".mdc")],
                key=lambda p: p.name.lower(),
            ):
                if is_link_or_junction(rf) or not rf.is_file():
                    continue
                try:
                    raw = rf.read_text(encoding="utf-8-sig", errors="replace")
                except OSError as exc:
                    print(f"WARN: failed to read {rf}: {exc}", file=sys.stderr)
                    continue
                m = text_metrics(raw, token_mode=token_mode)
                rf_map, _, _ = parse_frontmatter_mapping(raw)
                is_always_on = (
                    rf.name.upper() in ("AGENTS.MD", "GEMINI.MD", "CLAUDE.MD")
                    or rf_map.get("trigger") == "always_on"
                    or str(rf_map.get("alwaysApply", "")).strip().lower() == "true"
                )
                rkind = "always_on_rule" if is_always_on else "conditional_rule"
                budget_entries.append(
                    {
                        "slug": f"rule--{pname}--{rf.stem}",
                        "kind": rkind,
                        "ownership": ownership,
                        "enabled": enabled,
                        "harness": harness,
                        "frontmatter": m,
                        "body": m,
                    }
                )
        p_entry: dict[str, Any] = {
            "name": pname,
            "path": str(pdir),
            "ownership": ownership,
            "enabled": enabled,
            "skill_count": scount,
            "harness": harness,
        }
        m_name = pmeta.get("name")
        if isinstance(m_name, str) and m_name.strip() and m_name.strip() != pname:
            p_entry["manifest_name"] = m_name.strip()
        if parse_err:
            p_entry["parse_error"] = parse_err
        plugins.append(p_entry)
    return found_names


def _scan_rules_dir(
    rules_root: Path,
    slug_prefix: str,
    harness: str,
    budget_entries: list[dict[str, Any]],
    token_mode: str,
    extensions: tuple[str, ...] = (".md",),
) -> None:
    if not rules_root.is_dir() or is_link_or_junction(rules_root):
        return
    for rf in sorted(
        [p for p in rules_root.iterdir() if p.suffix.lower() in extensions],
        key=lambda p: p.name.lower(),
    ):
        if is_link_or_junction(rf) or not rf.is_file():
            continue
        try:
            raw = rf.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            print(f"WARN: failed to read {rf}: {exc}", file=sys.stderr)
            continue
        m = text_metrics(raw, token_mode=token_mode)
        rf_map, _, _ = parse_frontmatter_mapping(raw)
        is_always_on = (
            rf.name.upper() in ("AGENTS.MD", "GEMINI.MD", "CLAUDE.MD")
            or rf_map.get("trigger") == "always_on"
            or str(rf_map.get("alwaysApply", "")).strip().lower() == "true"
        )
        rkind = "always_on_rule" if is_always_on else "conditional_rule"
        budget_entries.append(
            {
                "slug": f"{slug_prefix}--{rf.stem}",
                "kind": rkind,
                "ownership": "OWNED",
                "enabled": True,
                "harness": harness,
                "frontmatter": m,
                "body": m,
            }
        )


def _scan_always_on_files(
    roots: dict[str, Path],
    keys: tuple[str, ...],
    harness: str,
    budget_entries: list[dict[str, Any]],
    token_mode: str,
) -> None:
    for key in keys:
        if key in roots and roots[key].is_file() and not is_link_or_junction(roots[key]):
            try:
                raw = roots[key].read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                print(f"WARN: failed to read {roots[key]}: {exc}", file=sys.stderr)
                continue
            m = text_metrics(raw, token_mode=token_mode)
            budget_entries.append(
                {
                    "slug": key,
                    "kind": "always_on_rule",
                    "ownership": "OWNED",
                    "enabled": True,
                    "harness": harness,
                    "frontmatter": m,
                    "body": m,
                }
            )


def _scan_mcp_json_file(
    mcp_path: Path,
    slug: str,
    harness: str,
    budget_entries: list[dict[str, Any]],
    token_mode: str,
) -> None:
    if not mcp_path.is_file() or is_link_or_junction(mcp_path):
        return
    try:
        raw = mcp_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        print(f"WARN: failed to read {mcp_path}: {exc}", file=sys.stderr)
        return
    metrics = text_metrics(raw, token_mode=token_mode)
    server_count = 0
    try:
        parsed_mcp = json.loads(raw)
        if isinstance(parsed_mcp, dict) and isinstance(parsed_mcp.get("mcpServers"), dict):
            server_count = len(parsed_mcp["mcpServers"])
    except json.JSONDecodeError as exc:
        print(f"WARN: malformed MCP config JSON {mcp_path}: {exc}", file=sys.stderr)
    budget_entries.append(
        {
            "slug": slug,
            "kind": "mcp_schema",
            "ownership": "OWNED",
            "enabled": True,
            "harness": harness,
            "server_count": server_count,
            "frontmatter": metrics,
            "body": metrics,
        }
    )


def _scan_agy_mcp_dir(
    mcp_dir: Path,
    plugins: list[dict[str, Any]],
    budget_entries: list[dict[str, Any]],
    token_mode: str,
) -> None:
    prefix_pairs: list[tuple[str, dict[str, Any]]] = []
    for p in plugins:
        if p.get("harness") not in (None, "antigravity"):
            continue
        prefix_pairs.append((p["name"], p))
        m_name = p.get("manifest_name")
        if isinstance(m_name, str) and m_name:
            prefix_pairs.append((m_name, p))
    prefix_pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    if not mcp_dir.is_dir() or is_link_or_junction(mcp_dir):
        return
    for sdir in sorted(mcp_dir.iterdir(), key=lambda p: p.name.lower()):
        if is_link_or_junction(sdir) or not sdir.is_dir():
            continue
        mcp_ownership = "OWNED"
        mcp_enabled = True
        for prefix, p in prefix_pairs:
            if sdir.name.startswith(f"{prefix}_"):
                mcp_ownership = p["ownership"]
                mcp_enabled = p["enabled"]
                break
        parts: list[str] = []
        tool_count = 0
        for tf in sorted(sdir.glob("*.json"), key=lambda p: p.name.lower()):
            if is_link_or_junction(tf) or not tf.is_file():
                continue
            try:
                parts.append(tf.read_text(encoding="utf-8-sig", errors="replace"))
            except OSError as exc:
                print(f"WARN: failed to read {tf}: {exc}", file=sys.stderr)
                continue
            tool_count += 1
        inst = sdir / "instructions.md"
        if inst.is_file() and not is_link_or_junction(inst):
            try:
                parts.append(inst.read_text(encoding="utf-8-sig", errors="replace"))
            except OSError as exc:
                print(f"WARN: failed to read {inst}: {exc}", file=sys.stderr)
        combined = "\n".join(parts)
        metrics = text_metrics(combined, token_mode=token_mode)
        budget_entries.append(
            {
                "slug": f"mcp--{sdir.name}",
                "kind": "mcp_schema",
                "ownership": mcp_ownership,
                "enabled": mcp_enabled,
                "harness": "antigravity",
                "tool_count": tool_count,
                "frontmatter": metrics,
                "body": metrics,
            }
        )


def scan_inventory(
    home: Path,
    owners: list[str],
    token_mode: str = "content_aware",
    harnesses: tuple[str, ...] | list[str] | str = ("antigravity",),
    workspace: Path | None = None,
    *,
    include_budget: bool = True,
    target_plugin: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    parsed_harnesses = parse_harnesses(harnesses)
    ws_path: Path | None = Path(workspace).expanduser() if workspace is not None else None
    if ws_path is not None:
        try:
            ws_resolved_str: str | None = str(ws_path.resolve(strict=False))
        except (OSError, RuntimeError):
            ws_resolved_str = str(ws_path)
    else:
        ws_resolved_str = None
    owners = [o.strip().lower() for o in (owners or []) if o and o.strip()]
    roots = get_candidate_roots(home, harnesses=parsed_harnesses, workspace=ws_path)
    cfg_plugins: dict[str, Any] = {}
    config_json_error: str | None = None
    if "config_json" in roots and roots["config_json"].is_file() and not is_link_or_junction(roots["config_json"]):
        try:
            cfg = read_json_object(roots["config_json"])
            if "plugins" in cfg:
                if isinstance(cfg["plugins"], dict):
                    cfg_plugins = cfg["plugins"]
                else:
                    config_json_error = f"config.json 'plugins' must be an object (got {type(cfg['plugins']).__name__})"
                    print(f"WARN: {config_json_error} in {roots['config_json']}", file=sys.stderr)
        except Exception as exc:
            config_json_error = str(exc)
            print(f"WARN: failed to parse {roots['config_json']}: {exc}", file=sys.stderr)

    skills: list[dict[str, Any]] = []
    plugins: list[dict[str, Any]] = []
    plugin_errors: list[dict[str, str]] = []
    stray_items: list[str] = []
    budget_entries: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()
    seen_skill_dirs: set[str] = set()

    # Antigravity roots
    if target_plugin is None:
        for key, ownership in (
            ("agents_skills", "OWNED"),
            ("ws_agents_skills", "OWNED"),
            ("config_skills", "OWNED"),
            ("builtin_skills", "BUILTIN"),
        ):
            if key in roots:
                _scan_skills_root(
                    roots[key], ownership, True, None, skills, budget_entries,
                    stray_items, seen_slugs, seen_skill_dirs, token_mode, harness="antigravity",
                    include_budget=include_budget,
                )

    plugin_dirs_on_disk: set[str] = set()
    if "config_plugins" in roots:
        plugin_dirs_on_disk = _scan_plugins_root(
            roots["config_plugins"], "antigravity", cfg_plugins, owners, skills, plugins,
            plugin_errors, stray_items, budget_entries, seen_slugs, seen_skill_dirs,
            token_mode, use_cfg_plugins=True, include_budget=include_budget, target_plugin=target_plugin,
        )
    for key in ("agents_plugins", "ws_agents_plugins", "ws_underscore_agents_plugins"):
        if key in roots:
            _scan_plugins_root(
                roots[key], "antigravity", cfg_plugins, owners, skills, plugins,
                plugin_errors, stray_items, budget_entries, seen_slugs, seen_skill_dirs,
                token_mode, use_cfg_plugins=False, include_budget=include_budget, target_plugin=target_plugin,
            )

    has_config_plugins_dir = (
        "config_plugins" in roots
        and roots["config_plugins"].is_dir()
        and not is_link_or_junction(roots["config_plugins"])
    )
    if has_config_plugins_dir:
        if os.name == "nt":
            disk_norm = {os.path.normcase(d) for d in plugin_dirs_on_disk}
            orphaned_keys = sorted(k for k in cfg_plugins.keys() if os.path.normcase(k) not in disk_norm)
        else:
            orphaned_keys = sorted(k for k in cfg_plugins.keys() if k not in plugin_dirs_on_disk)
    else:
        orphaned_keys = []

    if include_budget:
        _scan_always_on_files(roots, ("gemini_md", "agents_md"), "antigravity", budget_entries, token_mode)
        for key, prefix in (("config_rules", "rule--config"), ("agents_rules", "rule--agents"), ("ws_agents_rules", "rule--ws")):
            if key in roots:
                _scan_rules_dir(roots[key], prefix, "antigravity", budget_entries, token_mode, extensions=(".md",))
        if "agy_mcp_dir" in roots:
            _scan_agy_mcp_dir(roots["agy_mcp_dir"], plugins, budget_entries, token_mode)

    # Claude Code roots
    if target_plugin is None:
        for key in ("claude_skills", "ws_claude_skills"):
            if key in roots:
                _scan_skills_root(
                    roots[key], "OWNED", True, None, skills, budget_entries,
                    stray_items, seen_slugs, seen_skill_dirs, token_mode, harness="claude-code",
                    include_budget=include_budget,
                )
    if "claude_plugins" in roots:
        _scan_plugins_root(
            roots["claude_plugins"], "claude-code", cfg_plugins, owners, skills, plugins,
            plugin_errors, stray_items, budget_entries, seen_slugs, seen_skill_dirs, token_mode,
            include_budget=include_budget, target_plugin=target_plugin,
        )
    if include_budget:
        _scan_always_on_files(roots, ("claude_md", "ws_claude_md"), "claude-code", budget_entries, token_mode)
        if "ws_claude_commands" in roots:
            _scan_rules_dir(roots["ws_claude_commands"], "cmd--claude-code", "claude-code", budget_entries, token_mode, extensions=(".md",))
        if "ws_claude_mcp_json" in roots:
            _scan_mcp_json_file(roots["ws_claude_mcp_json"], "mcp--ws-claude", "claude-code", budget_entries, token_mode)

    # Cursor roots
    if target_plugin is None:
        for key in ("cursor_skills", "ws_cursor_skills"):
            if key in roots:
                _scan_skills_root(
                    roots[key], "OWNED", True, None, skills, budget_entries,
                    stray_items, seen_slugs, seen_skill_dirs, token_mode, harness="cursor",
                    include_budget=include_budget,
                )
    if include_budget:
        for key, prefix in (("cursor_rules", "rule--cursor"), ("ws_cursor_rules", "rule--ws-cursor")):
            if key in roots:
                _scan_rules_dir(roots[key], prefix, "cursor", budget_entries, token_mode, extensions=(".md", ".mdc"))
        _scan_always_on_files(roots, ("ws_cursorrules", "ws_cursor_agents_md"), "cursor", budget_entries, token_mode)
        for key, slug in (("cursor_mcp_json", "mcp--cursor"), ("ws_cursor_mcp_json", "mcp--ws-cursor")):
            if key in roots:
                _scan_mcp_json_file(roots[key], slug, "cursor", budget_entries, token_mode)

    # Codex roots
    if target_plugin is None:
        for key in ("codex_skills", "codex_agents_skills", "ws_codex_skills", "ws_codex_agents_skills"):
            if key in roots:
                _scan_skills_root(
                    roots[key], "OWNED", True, None, skills, budget_entries,
                    stray_items, seen_slugs, seen_skill_dirs, token_mode, harness="codex",
                    include_budget=include_budget,
                )
    if include_budget:
        _scan_always_on_files(roots, ("codex_agents_md", "ws_codex_agents_md"), "codex", budget_entries, token_mode)

    # Gemini CLI roots
    if "gemini_extensions" in roots:
        _scan_plugins_root(
            roots["gemini_extensions"], "gemini-cli", cfg_plugins, owners, skills, plugins,
            plugin_errors, stray_items, budget_entries, seen_slugs, seen_skill_dirs, token_mode,
            include_budget=include_budget, target_plugin=target_plugin,
        )
    if target_plugin is None:
        for key in ("gemini_skills", "ws_gemini_skills"):
            if key in roots:
                _scan_skills_root(
                    roots[key], "OWNED", True, None, skills, budget_entries,
                    stray_items, seen_slugs, seen_skill_dirs, token_mode, harness="gemini-cli",
                    include_budget=include_budget,
                )
    if include_budget:
        _scan_always_on_files(roots, ("gemini_cli_md", "ws_gemini_md"), "gemini-cli", budget_entries, token_mode)

    inv = {
        "os": get_os_name(),
        "target": "machine",
        "harnesses": list(parsed_harnesses),
        "workspace": ws_resolved_str,
        "roots_scanned": [str(p) for p in roots.values() if p.exists()],
        "candidate_roots": [str(p) for p in roots.values()],
        "skills": skills,
        "plugins": plugins,
        "plugin_errors": plugin_errors,
        "stray_items": sorted(stray_items),
        "orphaned_config_keys": orphaned_keys,
    }
    if config_json_error is not None:
        inv["config_json_error"] = config_json_error
    return inv, budget_entries


def resolve_target(inv: dict[str, Any], target_spec: str) -> dict[str, Any]:
    kind, ident = parse_target_spec(target_spec)
    plugins_list = inv.get("plugins")
    skills_list = inv.get("skills")
    if not isinstance(plugins_list, list) or not isinstance(skills_list, list):
        raise ValueError("Malformed inventory.json: missing 'plugins' or 'skills' list")
    if kind == "plugin":
        harness_qual: str | None = None
        plugin_ident = ident
        if ":" in ident:
            h_part, p_part = ident.split(":", 1)
            h_part = h_part.strip().lower()
            p_part = p_part.strip()
            if h_part not in SUPPORTED_HARNESSES or not p_part:
                raise ValueError(
                    f"Invalid harness-qualified plugin target {target_spec!r}: expected 'plugin:<harness>:<name>' "
                    f"with harness in {list(SUPPORTED_HARNESSES)}"
                )
            harness_qual = h_part
            plugin_ident = p_part
        matches = [
            p
            for p in plugins_list
            if isinstance(p, dict)
            and p.get("name") == plugin_ident
            and (harness_qual is None or p.get("harness") == harness_qual)
        ]
        if not matches:
            avail = [
                f"{p['harness']}:{p['name']}" if isinstance(p.get("harness"), str) and p.get("harness") else p["name"]
                for p in plugins_list
                if isinstance(p, dict) and "name" in p
            ]
            raise LookupError(f"Plugin {ident!r} not found. Available: {avail}")
        if len(matches) > 1:
            choices = [
                f"plugin:{p.get('harness', 'unknown')}:{p['name']}"
                for p in matches
            ]
            if len(set(choices)) < len(choices):
                paths = [str(p.get("path", "<unknown>")) for p in matches]
                raise LookupError(
                    f"Ambiguous plugin {ident!r}: duplicate installations within the same harness at {paths}. "
                    "Remove or rename one installation, or target an individual skill."
                )
            raise LookupError(
                f"Ambiguous plugin {ident!r}: duplicate entries across harnesses. "
                f"Disambiguate with one of: {choices}"
            )
        plugin = matches[0]
        if not isinstance(plugin.get("path"), str) or not plugin["path"].strip():
            raise ValueError(f"Malformed inventory.json: plugin {ident!r} missing 'path'")
        p_harness = plugin.get("harness")
        pskills = [
            s
            for s in skills_list
            if isinstance(s, dict)
            and s.get("plugin") == plugin["name"]
            and (p_harness is None or s.get("harness") == p_harness)
        ]
        spec_str = f"plugin:{harness_qual}:{plugin['name']}" if harness_qual else f"plugin:{plugin['name']}"
        return {
            "kind": "plugin",
            "spec": spec_str,
            "root_path": Path(plugin["path"]),
            "plugin": plugin,
            "skills": pskills,
        }

    # kind == "skill": match by slug first, then exact name
    slug_matches = [s for s in skills_list if isinstance(s, dict) and s.get("slug") == ident]
    if len(slug_matches) > 1:
        raise LookupError(f"Ambiguous skill slug {ident!r}: duplicate entries in inventory")
    if len(slug_matches) == 1:
        s = slug_matches[0]
        if not isinstance(s.get("path"), str) or not s["path"].strip():
            raise ValueError(f"Malformed inventory.json: skill {ident!r} missing 'path'")
        return {
            "kind": "skill",
            "spec": f"skill:{s['slug']}",
            "root_path": Path(s["path"]).parent,
            "plugin": None,
            "skills": [s],
        }
    name_matches = [s for s in skills_list if isinstance(s, dict) and (s.get("name") == ident or s.get("folder") == ident)]
    if len(name_matches) == 1:
        s = name_matches[0]
        if not isinstance(s.get("slug"), str) or not s["slug"].strip() or not isinstance(s.get("path"), str) or not s["path"].strip():
            raise ValueError(f"Malformed inventory.json: skill {ident!r} missing 'slug' or 'path'")
        return {
            "kind": "skill",
            "spec": f"skill:{s['slug']}",
            "root_path": Path(s["path"]).parent,
            "plugin": None,
            "skills": [s],
        }
    if len(name_matches) > 1:
        if any(not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in name_matches):
            raise ValueError(f"Malformed inventory.json: ambiguous skill {ident!r} has entry missing 'slug'")
        cands = [s["slug"] for s in name_matches]
        raise LookupError(f"Ambiguous skill {ident!r}; disambiguate with slug: {cands}")
    raise LookupError(f"Skill {ident!r} not found in inventory")


def _read_link_target(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError as exc:
        if not path.is_symlink():
            return "<junction>"
        return f"<unreadable-symlink: {exc}>"


def collect_hashes(
    roots: list[Path],
    target_label: str = "machine",
    follow_root_links: bool = False,
) -> dict[str, Any]:
    files: dict[str, str] = {}
    symlinks: dict[str, str] = {}
    skipped_dirs: list[str] = []
    visited_dirs: set[str] = set()

    def _walk_dir(start_dir: Path, follow_skill_dir_links: bool) -> None:
        try:
            resolved_start = start_dir.resolve(strict=True)
        except (OSError, RuntimeError):
            return
        start_key = os.path.normcase(str(resolved_start))
        if start_key in visited_dirs:
            return
        visited_dirs.add(start_key)

        for dirpath, dirnames, filenames in os.walk(resolved_start, followlinks=False):
            dp = Path(dirpath)
            kept: list[str] = []
            for d in sorted(dirnames):
                full_d = dp / d
                if d in SKIP_DIRS:
                    skipped_dirs.append(str(full_d))
                elif is_link_or_junction(full_d):
                    symlinks[str(full_d)] = _read_link_target(full_d)
                    is_legit_skills_dir = (
                        follow_skill_dir_links
                        and os.path.normcase(dp.name) == "skills"
                        and (
                            (target_label.startswith("plugin:") and dp.parent == resolved_start)
                            or (
                                target_label == "machine"
                                and (
                                    dp == resolved_start
                                    or (
                                        dp.parent.parent == resolved_start
                                        and os.path.normcase(resolved_start.name) in ("plugins", "extensions")
                                    )
                                )
                            )
                        )
                    )
                    if is_legit_skills_dir:
                        try:
                            target_d = full_d.resolve(strict=True)
                        except (OSError, RuntimeError):
                            continue
                        if target_d.is_dir():
                            _walk_dir(target_d, follow_skill_dir_links=False)
                else:
                    try:
                        d_key = os.path.normcase(str(full_d.resolve(strict=True)))
                    except (OSError, RuntimeError):
                        continue
                    if d_key not in visited_dirs:
                        visited_dirs.add(d_key)
                        kept.append(d)
            dirnames[:] = kept

            for fn in sorted(filenames):
                fp = dp / fn
                if is_link_or_junction(fp):
                    symlinks[str(fp)] = _read_link_target(fp)
                else:
                    try:
                        files[str(fp)] = sha256_file(fp)
                    except OSError as exc:
                        files[str(fp)] = f"<read-error: {exc}>"

    follow_skill_dir_links = target_label == "machine" or target_label.startswith("plugin:")
    for root in roots:
        if is_link_or_junction(root):
            symlinks[str(root)] = _read_link_target(root)
            if follow_root_links:
                try:
                    resolved_root = root.resolve(strict=True)
                except (OSError, RuntimeError):
                    continue
                if resolved_root.is_dir():
                    _walk_dir(resolved_root, follow_skill_dir_links=follow_skill_dir_links)
            continue
        if not root.exists():
            continue
        if root.is_file():
            try:
                files[str(root)] = sha256_file(root)
            except OSError as exc:
                files[str(root)] = f"<read-error: {exc}>"
            continue

        _walk_dir(
            root,
            follow_skill_dir_links=follow_skill_dir_links,
        )

    return {
        "os": get_os_name(),
        "target": target_label,
        "file_count": len(files),
        "files": files,
        "symlinks": symlinks,
        "skipped_dirs": sorted(skipped_dirs),
    }


def _diff_snapshots(pre: dict[str, Any], post: dict[str, Any]) -> dict[str, Any]:
    pre_target = pre.get("target", "machine")
    post_target = post.get("target", "machine")
    if pre_target != post_target:
        raise ValueError(f"snapshot target mismatch: pre={pre_target!r} vs post={post_target!r}")

    for label, snap in (("pre", pre), ("post", post)):
        if (
            "files" not in snap
            or "symlinks" not in snap
            or "skipped_dirs" not in snap
            or not isinstance(snap["files"], dict)
            or not isinstance(snap["symlinks"], dict)
            or not isinstance(snap["skipped_dirs"], list)
        ):
            raise ValueError(
                f"malformed {label} snapshot structure (expected dict files/symlinks and list skipped_dirs)"
            )

    pre_files_raw = pre.get("files", {})
    post_files_raw = post.get("files", {})
    pre_links_raw = pre.get("symlinks", {})
    post_links_raw = post.get("symlinks", {})
    pre_skipped_raw = pre.get("skipped_dirs", [])
    post_skipped_raw = post.get("skipped_dirs", [])

    norm = (
        (lambda s: _strip_ext_path_prefix(s).replace("/", "\\").lower())
        if (pre.get("os") == "Windows" or post.get("os") == "Windows")
        else (lambda s: s)
    )

    def _norm_map(d: dict[str, Any]) -> dict[str, tuple[str, str]]:
        out: dict[str, tuple[str, str]] = {}
        for k, v in d.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError(f"Malformed snapshot entry: key={k!r}, value={v!r} (expected strings)")
            nk = norm(k)
            if nk in out and out[nk][0] != k:
                raise ValueError(f"Case-colliding snapshot keys: {out[nk][0]!r} vs {k!r}")
            out[nk] = (k, v)
        return out

    pre_files_m = _norm_map(pre_files_raw)
    post_files_m = _norm_map(post_files_raw)
    added = sorted(post_files_m[k][0] for k in set(post_files_m) - set(pre_files_m))
    deleted = sorted(pre_files_m[k][0] for k in set(pre_files_m) - set(post_files_m))
    modified = sorted(
        post_files_m[k][0]
        for k in set(pre_files_m) & set(post_files_m)
        if pre_files_m[k][1] != post_files_m[k][1]
    )

    pre_links_m = _norm_map(pre_links_raw)
    post_links_m = _norm_map(post_links_raw)
    links_added = sorted(post_links_m[k][0] for k in set(post_links_m) - set(pre_links_m))
    links_deleted = sorted(pre_links_m[k][0] for k in set(pre_links_m) - set(post_links_m))
    links_changed = sorted(
        post_links_m[k][0]
        for k in set(pre_links_m) & set(post_links_m)
        if pre_links_m[k][1] != post_links_m[k][1]
    )

    def _norm_skipped(items: list[Any]) -> dict[str, str]:
        out: dict[str, str] = {}
        for s in items:
            if not isinstance(s, str):
                raise ValueError(f"Malformed snapshot skipped_dirs entry: {s!r} (expected string)")
            ns = norm(s)
            if ns not in out:
                out[ns] = s
        return out

    pre_skipped_m = _norm_skipped(pre_skipped_raw)
    post_skipped_m = _norm_skipped(post_skipped_raw)
    skipped_added = sorted(post_skipped_m[k] for k in set(post_skipped_m) - set(pre_skipped_m))
    skipped_deleted = sorted(pre_skipped_m[k] for k in set(pre_skipped_m) - set(post_skipped_m))

    has_diff = any(
        (added, deleted, modified, links_added, links_deleted, links_changed, skipped_added, skipped_deleted)
    )
    return {
        "status": "PASS" if not has_diff else "INTEGRITY_FAILED",
        "target": post_target,
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "symlinks_added": links_added,
        "symlinks_deleted": links_deleted,
        "symlinks_changed": links_changed,
        "skipped_dirs_added": skipped_added,
        "skipped_dirs_deleted": skipped_deleted,
    }


def cmd_snapshot(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    try:
        harnesses = parse_harnesses(getattr(args, "harness", "antigravity"))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    workspace = Path(args.workspace).expanduser() if getattr(args, "workspace", None) else None
    target_label = "machine"
    follow_root_links = False
    if args.target is not None and args.target.strip().lower() != "machine":
        inv, _ = scan_inventory(home, [], harnesses=harnesses, workspace=workspace, include_budget=False)
        try:
            resolved = resolve_target(inv, args.target)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        root_path: Path = resolved["root_path"]
        if is_link_or_junction(root_path):
            try:
                resolved_root = root_path.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                print(f"ERROR: target root {root_path} is a broken symlink/junction: {exc}", file=sys.stderr)
                return 2
            if not resolved_root.is_dir():
                print(f"ERROR: target root {root_path} resolves to non-directory {resolved_root}", file=sys.stderr)
                return 2
            follow_root_links = True
        roots = [root_path]
        target_label = resolved["spec"]
    else:
        roots = list(get_candidate_roots(home, harnesses=harnesses, workspace=workspace).values())

    pre: dict[str, Any] | None = None
    if args.diff:
        pre_path = Path(args.diff)
        if not pre_path.is_file():
            print(f"ERROR: --diff file not found: {pre_path}", file=sys.stderr)
            return 2
        try:
            pre = read_json_object(pre_path)
        except Exception as exc:
            print(f"ERROR: failed to parse --diff JSON {pre_path}: {exc}", file=sys.stderr)
            return 2

    snap = collect_hashes(roots, target_label=target_label, follow_root_links=follow_root_links)

    if pre is not None:
        try:
            report = _diff_snapshots(pre, snap)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "PASS" else 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")

    print(
        f"Snapshot written: {out_path} (target={target_label}, {snap['file_count']} files, "
        f"{len(snap['symlinks'])} symlinks, {len(snap['skipped_dirs'])} skipped dirs)"
    )
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    try:
        harnesses = parse_harnesses(getattr(args, "harness", "antigravity"))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    workspace = Path(args.workspace).expanduser() if getattr(args, "workspace", None) else None
    owners = [o.strip().lower() for o in (args.owner or []) if o and o.strip()]
    token_mode = getattr(args, "token_mode", "content_aware")
    inv, budget_entries = scan_inventory(
        home,
        owners,
        token_mode=token_mode,
        harnesses=harnesses,
        workspace=workspace,
    )

    if args.target is not None and args.target.strip().lower() != "machine":
        try:
            resolved = resolve_target(inv, args.target)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        inv["target"] = resolved["spec"]
        inv["target_skill_slugs"] = [s["slug"] for s in resolved["skills"]]
        inv["target_plugin"] = resolved["plugin"]["name"] if resolved["plugin"] else None

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(inv, indent=2), encoding="utf-8")

    if args.budget_out:
        always_on_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "always_on_rule" and e["enabled"]
        )
        cond_rule_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "conditional_rule" and e["enabled"]
        )
        disabled_rules_tokens = sum(
            e["frontmatter"]["est_tokens"]
            for e in budget_entries
            if e["kind"] in ("always_on_rule", "conditional_rule") and not e["enabled"]
        )
        enabled_skill_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "skill" and e["enabled"]
        )
        disabled_skill_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "skill" and not e["enabled"]
        )
        mcp_schema_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "mcp_schema" and e["enabled"]
        )
        disabled_mcp_schema_tokens = sum(
            e["frontmatter"]["est_tokens"] for e in budget_entries if e["kind"] == "mcp_schema" and not e["enabled"]
        )
        budget = {
            "formula": "content_aware_stdlib_v1" if token_mode == "content_aware" else "est_tokens = ceil(chars / 4)",
            "token_mode": token_mode,
            "always_on_rules_est_tokens": always_on_tokens,
            "conditional_rules_est_tokens": cond_rule_tokens,
            "disabled_rules_est_tokens": disabled_rules_tokens,
            "enabled_skill_frontmatter_est_tokens": enabled_skill_tokens,
            "disabled_skill_frontmatter_est_tokens": disabled_skill_tokens,
            "mcp_schema_est_tokens": mcp_schema_tokens,
            "disabled_mcp_schema_est_tokens": disabled_mcp_schema_tokens,
            "entries": budget_entries,
        }
        bpath = Path(args.budget_out)
        bpath.parent.mkdir(parents=True, exist_ok=True)
        bpath.write_text(json.dumps(budget, indent=2), encoding="utf-8")

    non_builtin = sum(1 for s in inv["skills"] if s["ownership"] != "BUILTIN")
    print(
        f"Inventory written: {out_path} (target={inv['target']}, {non_builtin} non-builtin skills, "
        f"{len(inv['skills']) - non_builtin} builtins, {len(inv['plugins'])} plugins, "
        f"{len(inv['plugin_errors'])} plugin errors, {len(inv['stray_items'])} stray, "
        f"{len(inv['orphaned_config_keys'])} orphaned keys)"
    )
    return 0
