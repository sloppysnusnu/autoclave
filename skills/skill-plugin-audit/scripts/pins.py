#!/usr/bin/env python3
"""Opt-in TOFU (Trust On First Use) hash-pinning for MCP schemas, configs, and assets (stdlib only)."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
for _p in (_PLUGIN_ROOT, _SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib.constants import (  # noqa: E402
    _path_within,
    get_candidate_roots,
    is_link_or_junction,
    parse_harnesses,
)
from lib.inventory import resolve_target, scan_inventory  # noqa: E402
from pins_store import (  # noqa: E402
    PIN_SCHEMA_VERSION,
    _cmp_key,
    _validate_pin_data,
    collect_pin_data,
    load_pins,
    normalize_pin_path,
    sha256_canonical,
    write_pins_atomic,
)


def _check_scope_match(pin_data: dict[str, Any], current_pin_data: dict[str, Any]) -> None:
    if pin_data["target"] != current_pin_data["target"]:
        raise ValueError(
            f"pin target mismatch: pinned={pin_data['target']!r} vs current={current_pin_data['target']!r}"
        )
    if sorted(pin_data["harnesses"]) != sorted(current_pin_data["harnesses"]):
        raise ValueError(
            f"pin harness mismatch: pinned={sorted(pin_data['harnesses'])!r} vs current={sorted(current_pin_data['harnesses'])!r}"
        )


def _norm_key_map(mapping: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    out: dict[str, tuple[str, Any]] = {}
    for k, v in mapping.items():
        nk = _cmp_key(normalize_pin_path(k))
        if nk in out and out[nk][0] != k:
            raise ValueError(f"Case-colliding pin keys: {out[nk][0]!r} vs {k!r}")
        out[nk] = (k, v)
    return out


def _norm_key_with_hash(k: str) -> str:
    low = k.lower()
    idx = low.rfind(".json#")
    if idx != -1:
        p = k[: idx + 5]
        suffix = k[idx + 6 :]
        return f"{_cmp_key(normalize_pin_path(p))}#{suffix}"
    return k


def _norm_server_key_map(mapping: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    out: dict[str, tuple[str, Any]] = {}
    for k, v in mapping.items():
        nk = _norm_key_with_hash(k)
        if nk in out and out[nk][0] != k:
            raise ValueError(f"Case-colliding server pin keys: {out[nk][0]!r} vs {k!r}")
        out[nk] = (k, v)
    return out


def _norm_tool_key_map(mapping: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    out: dict[str, tuple[str, Any]] = {}
    for k, v in mapping.items():
        nk = _norm_key_with_hash(k)
        if nk in out and out[nk][0] != k:
            raise ValueError(f"Case-colliding tool pin keys: {out[nk][0]!r} vs {k!r}")
        out[nk] = (k, v)
    return out


def _finding(severity: str, code: str, path: str, message: str) -> dict[str, Any]:
    return {"severity": severity, "code": code, "path": path, "message": message}


def verify_pins(pin_data: dict[str, Any], current_pin_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Compare pinned state against current state; return lint-shaped findings."""
    _validate_pin_data(pin_data, label="pinned")
    _validate_pin_data(current_pin_data, label="current")
    _check_scope_match(pin_data, current_pin_data)

    findings: list[dict[str, Any]] = []
    suppressed_file_keys: set[str] = set()

    pinned_tools = _norm_tool_key_map(pin_data["mcp_tools"])
    current_tools = _norm_tool_key_map(current_pin_data["mcp_tools"])
    for tk in sorted(pinned_tools):
        p_key, p_entry = pinned_tools[tk]
        p_src = normalize_pin_path(p_entry["source"])
        if tk not in current_tools:
            findings.append(_finding("ERROR", "PINNED_ITEM_REMOVED", p_src, f"Pinned MCP tool removed: {p_key}"))
            suppressed_file_keys.add(_cmp_key(p_src))
            continue
        _, c_entry = current_tools[tk]
        c_src = normalize_pin_path(c_entry["source"])
        drifted: list[str] = []
        if p_entry["description_sha256"] != c_entry["description_sha256"]:
            drifted.append("description")
        if p_entry["schema_sha256"] != c_entry["schema_sha256"]:
            drifted.append("schema")
        if p_entry["annotations_sha256"] != c_entry["annotations_sha256"]:
            drifted.append("annotations")
        if not drifted and p_entry["full_sha256"] != c_entry["full_sha256"]:
            drifted.append("full")
        if drifted:
            findings.append(
                _finding(
                    "ERROR",
                    "MCP_TOOL_RUG_PULL",
                    c_src,
                    f"MCP tool rug pull detected for {p_key} (changed: {', '.join(drifted)})",
                )
            )
            suppressed_file_keys.add(_cmp_key(p_src))
            suppressed_file_keys.add(_cmp_key(c_src))

    for tk in sorted(set(current_tools) - set(pinned_tools)):
        c_key, c_entry = current_tools[tk]
        c_src = normalize_pin_path(c_entry["source"])
        findings.append(_finding("WARNING", "UNPINNED_NEW_MCP_TOOL", c_src, f"Unpinned new MCP tool detected: {c_key}"))
        suppressed_file_keys.add(_cmp_key(c_src))

    pinned_servers = _norm_server_key_map(pin_data["mcp_servers"])
    current_servers = _norm_server_key_map(current_pin_data["mcp_servers"])
    for sk in sorted(pinned_servers):
        p_key, p_entry = pinned_servers[sk]
        p_src = normalize_pin_path(p_entry["source"])
        if sk not in current_servers:
            findings.append(_finding("ERROR", "PINNED_ITEM_REMOVED", p_src, f"Pinned MCP server removed: {p_key}"))
            suppressed_file_keys.add(_cmp_key(p_src))
            continue
        _, c_entry = current_servers[sk]
        c_src = normalize_pin_path(c_entry["source"])
        if p_entry["config_sha256"] != c_entry["config_sha256"]:
            findings.append(_finding("ERROR", "MCP_SERVER_CONFIG_DRIFT", c_src, f"MCP server config drift detected: {p_key}"))
            suppressed_file_keys.add(_cmp_key(p_src))
            suppressed_file_keys.add(_cmp_key(c_src))

    for sk in sorted(set(current_servers) - set(pinned_servers)):
        c_key, c_entry = current_servers[sk]
        c_src = normalize_pin_path(c_entry["source"])
        findings.append(_finding("WARNING", "UNPINNED_NEW_MCP_SERVER", c_src, f"Unpinned new MCP server detected: {c_key}"))
        suppressed_file_keys.add(_cmp_key(c_src))

    pinned_files = _norm_key_map(pin_data["files"])
    current_files = _norm_key_map(current_pin_data["files"])
    pinned_non_mcp = _norm_key_map(pin_data.get("non_mcp_files", {}))
    current_non_mcp = _norm_key_map(current_pin_data.get("non_mcp_files", {}))
    for fk in sorted(pinned_files):
        p_path, p_hash = pinned_files[fk]
        p_norm = normalize_pin_path(p_path)
        if fk not in current_files:
            findings.append(_finding("ERROR", "PINNED_ITEM_REMOVED", p_norm, f"Pinned file removed: {p_norm}"))
            continue
        c_path, c_hash = current_files[fk]
        in_p_nm = fk in pinned_non_mcp
        in_c_nm = fk in current_non_mcp
        has_both_non_mcp = "non_mcp_files" in pin_data and "non_mcp_files" in current_pin_data
        non_mcp_changed = (
            (in_p_nm and in_c_nm and pinned_non_mcp[fk][1] != current_non_mcp[fk][1])
            or (has_both_non_mcp and in_p_nm != in_c_nm and bool(pinned_non_mcp or current_non_mcp))
        )
        if p_hash != c_hash and (fk not in suppressed_file_keys or non_mcp_changed):
            c_norm = normalize_pin_path(c_path)
            findings.append(_finding("ERROR", "PINNED_FILE_MODIFIED", c_norm, f"Pinned file modified: {c_norm}"))

    return findings


def _ensure_out_outside_roots(out_path: Path, roots: list[Path], *, allow_in_root: bool) -> None:
    if allow_in_root:
        return
    out_res = Path(os.path.normcase(str(out_path.resolve(strict=False))))
    for root in roots:
        root_res = Path(os.path.normcase(str(root.resolve(strict=False))))
        if _path_within(out_res, root_res):
            raise ValueError(
                f"Refusing to write lockfile inside scanned root {root}: {out_path} "
                "(pass --allow-in-root to override)"
            )


def _source_has_unapproved_siblings(
    source_cmp: str,
    tools_by_src: dict[str, dict[str, dict[str, Any]]],
    cur_tools_by_src: dict[str, dict[str, dict[str, Any]]],
    servers_by_src: dict[str, dict[str, dict[str, Any]]],
    cur_servers_by_src: dict[str, dict[str, dict[str, Any]]],
) -> bool:
    t_pin_raw = tools_by_src.get(source_cmp, {})
    t_cur_raw = cur_tools_by_src.get(source_cmp, {})
    t_pin = _norm_tool_key_map(t_pin_raw)
    t_cur = _norm_tool_key_map(t_cur_raw)
    if set(t_pin) != set(t_cur):
        return True
    for k, (_, pv) in t_pin.items():
        _, cv = t_cur[k]
        if (
            pv["description_sha256"] != cv["description_sha256"]
            or pv["schema_sha256"] != cv["schema_sha256"]
            or pv["annotations_sha256"] != cv["annotations_sha256"]
            or pv["full_sha256"] != cv["full_sha256"]
        ):
            return True

    s_pin_raw = servers_by_src.get(source_cmp, {})
    s_cur_raw = cur_servers_by_src.get(source_cmp, {})
    s_pin = _norm_server_key_map(s_pin_raw)
    s_cur = _norm_server_key_map(s_cur_raw)
    if set(s_pin) != set(s_cur):
        return True
    for k, (_, pv) in s_pin.items():
        if pv["config_sha256"] != s_cur[k][1]["config_sha256"]:
            return True
    return False


def update_pin_entry(pin_path: Path, current_pin_data: dict[str, Any], selector: str) -> dict[str, Any]:
    """Re-approve a single pinned item (or <server>/ prefix) and atomically update pins.json."""
    sel = selector.strip()
    if not sel:
        raise ValueError("Empty --update selector")
    pin_data = load_pins(pin_path)
    _validate_pin_data(current_pin_data, label="current")
    _check_scope_match(pin_data, current_pin_data)

    new_files: dict[str, str] = dict(pin_data["files"])
    new_tools: dict[str, dict[str, Any]] = {k: dict(v) for k, v in pin_data["mcp_tools"].items()}
    new_servers: dict[str, dict[str, Any]] = {k: dict(v) for k, v in pin_data["mcp_servers"].items()}
    cur_files = current_pin_data["files"]
    cur_tools = current_pin_data["mcp_tools"]
    cur_servers = current_pin_data["mcp_servers"]

    is_prefix = sel.endswith("/") and len(sel) > 1
    matches: list[tuple[str, str]] = []  # (kind, canonical_key)

    if is_prefix:
        all_tool_keys = sorted(set(new_tools) | set(cur_tools))
        for k in all_tool_keys:
            if k.startswith(sel):
                matches.append(("tool", k))
        if not matches:
            raise ValueError(f"No MCP tools matched server prefix selector: {sel!r}")
    else:
        t_pin = _norm_tool_key_map(new_tools)
        t_cur = _norm_tool_key_map(cur_tools)
        sel_tool_norm = _norm_key_with_hash(sel)
        for tk in sorted(set(t_pin) | set(t_cur)):
            if tk == sel_tool_norm:
                orig_k = t_cur[tk][0] if tk in t_cur else t_pin[tk][0]
                matches.append(("tool", orig_k))

        s_pin = _norm_server_key_map(new_servers)
        s_cur = _norm_server_key_map(cur_servers)
        if "#" in sel:
            sel_srv_norm = _norm_key_with_hash(sel)
            for sk in sorted(set(s_pin) | set(s_cur)):
                if sk == sel_srv_norm:
                    orig_k = s_cur[sk][0] if sk in s_cur else s_pin[sk][0]
                    matches.append(("server", orig_k))

        f_pin = _norm_key_map(new_files)
        f_cur = _norm_key_map(cur_files)
        sel_file_norm = _cmp_key(normalize_pin_path(sel))
        for fk in sorted(set(f_pin) | set(f_cur)):
            if fk == sel_file_norm:
                orig_k = f_cur[fk][0] if fk in f_cur else f_pin[fk][0]
                matches.append(("file", orig_k))

        if not matches:
            raise ValueError(f"Selector matched 0 entries: {sel!r}")
        if len(matches) > 1:
            labels = [f"{kind}:{k}" for kind, k in matches]
            raise ValueError(f"Ambiguous selector {sel!r} matched {len(matches)} entries: {labels}")

    updated: list[str] = []
    removed: list[str] = []
    files_refreshed: list[str] = []
    files_left_untouched: list[str] = []
    affected_sources: dict[str, str] = {}  # cmp_key -> display norm_path
    new_non_mcp: dict[str, str] = dict(pin_data.get("non_mcp_files", {}))
    cur_non_mcp_map = _norm_key_map(current_pin_data.get("non_mcp_files", {}))
    pin_non_mcp_map = _norm_key_map(new_non_mcp)

    def _sync_non_mcp_for_key(fk_cmp: str) -> None:
        old_nm = pin_non_mcp_map.get(fk_cmp)
        if fk_cmp in cur_non_mcp_map:
            c_nm_path, c_nm_hash = cur_non_mcp_map[fk_cmp]
            if old_nm is not None and old_nm[0] != c_nm_path:
                new_non_mcp.pop(old_nm[0], None)
            new_non_mcp[c_nm_path] = c_nm_hash
            pin_non_mcp_map[fk_cmp] = (c_nm_path, c_nm_hash)
        elif old_nm is not None:
            new_non_mcp.pop(old_nm[0], None)
            pin_non_mcp_map.pop(fk_cmp, None)

    def _tool_cmp_key(k: str) -> str:
        return _norm_key_with_hash(k)

    def _server_cmp_key(k: str) -> str:
        return _norm_key_with_hash(k)

    def _file_cmp_key(k: str) -> str:
        return _cmp_key(normalize_pin_path(k))

    def _upsert_indexed(
        mapping: dict[str, Any],
        index: dict[str, str],
        key: str,
        value: Any,
        key_fn: Any,
    ) -> None:
        nk = key_fn(key)
        existing_k = index.get(nk)
        if existing_k is not None and existing_k != key:
            mapping.pop(existing_k, None)
        mapping[key] = value
        index[nk] = key

    def _delete_indexed(
        mapping: dict[str, Any],
        index: dict[str, str],
        key: str,
        key_fn: Any,
    ) -> None:
        mapping.pop(key, None)
        nk = key_fn(key)
        if index.get(nk) == key:
            index.pop(nk, None)

    new_tool_by_cmp = {_tool_cmp_key(ek): ek for ek in new_tools}
    new_srv_by_cmp = {_server_cmp_key(ek): ek for ek in new_servers}
    new_file_by_cmp = {_file_cmp_key(ek): ek for ek in new_files}

    for kind, key in matches:
        if kind == "tool":
            if key in cur_tools:
                old_nk = _tool_cmp_key(key)
                old_ek = new_tool_by_cmp.get(old_nk)
                if old_ek is not None:
                    old_src = normalize_pin_path(new_tools[old_ek]["source"])
                    affected_sources[_cmp_key(old_src)] = old_src
                _upsert_indexed(new_tools, new_tool_by_cmp, key, dict(cur_tools[key]), _tool_cmp_key)
                updated.append(key)
                src = normalize_pin_path(cur_tools[key]["source"])
                affected_sources[_cmp_key(src)] = src
            elif key in new_tools:
                src = normalize_pin_path(new_tools[key]["source"])
                affected_sources[_cmp_key(src)] = src
                _delete_indexed(new_tools, new_tool_by_cmp, key, _tool_cmp_key)
                removed.append(key)
        elif kind == "server":
            if key in cur_servers:
                old_nk = _server_cmp_key(key)
                old_sk = new_srv_by_cmp.get(old_nk)
                if old_sk is not None:
                    old_src = normalize_pin_path(new_servers[old_sk]["source"])
                    affected_sources[_cmp_key(old_src)] = old_src
                _upsert_indexed(new_servers, new_srv_by_cmp, key, dict(cur_servers[key]), _server_cmp_key)
                updated.append(key)
                src = normalize_pin_path(cur_servers[key]["source"])
                affected_sources[_cmp_key(src)] = src
            elif key in new_servers:
                src = normalize_pin_path(new_servers[key]["source"])
                affected_sources[_cmp_key(src)] = src
                _delete_indexed(new_servers, new_srv_by_cmp, key, _server_cmp_key)
                removed.append(key)
        elif kind == "file":
            f_cmp = _cmp_key(normalize_pin_path(key))
            if key in cur_files:
                _upsert_indexed(new_files, new_file_by_cmp, key, cur_files[key], _file_cmp_key)
                updated.append(key)
                files_refreshed.append(key)
            elif key in new_files:
                _delete_indexed(new_files, new_file_by_cmp, key, _file_cmp_key)
                removed.append(key)
                files_refreshed.append(key)
            _sync_non_mcp_for_key(f_cmp)
            # When approving an explicit file path, also sync its tools/servers (O(N) indexed lookup)
            cur_tool_cmp = {_tool_cmp_key(tk): (tk, tv) for tk, tv in cur_tools.items() if _cmp_key(normalize_pin_path(tv["source"])) == f_cmp}
            for tk in list(new_tools):
                if _cmp_key(normalize_pin_path(new_tools[tk]["source"])) == f_cmp and _tool_cmp_key(tk) not in cur_tool_cmp:
                    _delete_indexed(new_tools, new_tool_by_cmp, tk, _tool_cmp_key)
                    removed.append(tk)
            for tk_cmp, (tk, tv) in cur_tool_cmp.items():
                old_ek = new_tool_by_cmp.get(tk_cmp)
                existing = new_tools.get(old_ek) if old_ek is not None else None
                if existing != tv or tk not in new_tools:
                    _upsert_indexed(new_tools, new_tool_by_cmp, tk, dict(tv), _tool_cmp_key)
                    updated.append(tk)
            cur_srv_cmp = {_server_cmp_key(sk): (sk, sv) for sk, sv in cur_servers.items() if _cmp_key(normalize_pin_path(sv["source"])) == f_cmp}
            for sk in list(new_servers):
                if _cmp_key(normalize_pin_path(new_servers[sk]["source"])) == f_cmp and _server_cmp_key(sk) not in cur_srv_cmp:
                    _delete_indexed(new_servers, new_srv_by_cmp, sk, _server_cmp_key)
                    removed.append(sk)
            for sk_cmp, (sk, sv) in cur_srv_cmp.items():
                old_sk = new_srv_by_cmp.get(sk_cmp)
                existing = new_servers.get(old_sk) if old_sk is not None else None
                if existing != sv or sk not in new_servers:
                    _upsert_indexed(new_servers, new_srv_by_cmp, sk, dict(sv), _server_cmp_key)
                    updated.append(sk)

    def _group_by_src(mapping: dict[str, dict[str, Any]]) -> dict[str, dict[str, dict[str, Any]]]:
        grouped: dict[str, dict[str, dict[str, Any]]] = {}
        for k, v in mapping.items():
            sk = _cmp_key(normalize_pin_path(v["source"]))
            grouped.setdefault(sk, {})[k] = v
        return grouped

    tools_by_src = _group_by_src(new_tools)
    cur_tools_by_src = _group_by_src(cur_tools)
    servers_by_src = _group_by_src(new_servers)
    cur_servers_by_src = _group_by_src(cur_servers)

    f_pin_map = _norm_key_map(new_files)
    f_cur_map = _norm_key_map(cur_files)
    for src_cmp in sorted(affected_sources):
        src_norm = affected_sources[src_cmp]
        in_p_nm = src_cmp in pin_non_mcp_map
        in_c_nm = src_cmp in cur_non_mcp_map
        has_both_non_mcp = "non_mcp_files" in pin_data and "non_mcp_files" in current_pin_data
        non_mcp_drifted = (
            (in_p_nm and in_c_nm and pin_non_mcp_map[src_cmp][1] != cur_non_mcp_map[src_cmp][1])
            or (has_both_non_mcp and in_p_nm != in_c_nm and bool(pin_non_mcp_map or cur_non_mcp_map))
        )
        if non_mcp_drifted or _source_has_unapproved_siblings(
            src_cmp, tools_by_src, cur_tools_by_src, servers_by_src, cur_servers_by_src
        ):
            files_left_untouched.append(src_norm)
            continue
        if src_cmp in f_cur_map:
            c_path, c_hash = f_cur_map[src_cmp]
            if src_cmp in f_pin_map and f_pin_map[src_cmp][0] != c_path:
                del new_files[f_pin_map[src_cmp][0]]
            new_files[c_path] = c_hash
            _sync_non_mcp_for_key(src_cmp)
            files_refreshed.append(c_path)
        elif src_cmp in f_pin_map:
            old_path = f_pin_map[src_cmp][0]
            del new_files[old_path]
            _sync_non_mcp_for_key(src_cmp)
            removed.append(old_path)
            files_refreshed.append(old_path)

    if "non_mcp_files" not in pin_data:
        # Preserve legacy v1 lockfile mode: backfill non_mcp_files for unchanged files
        # so future MCP-only drift on untouched files does not trigger spurious PINNED_FILE_MODIFIED.
        for fk_c, (p_p, p_h) in _norm_key_map(new_files).items():
            c_ent = f_cur_map.get(fk_c)
            if c_ent is not None and c_ent[1] == p_h and fk_c in cur_non_mcp_map and fk_c not in pin_non_mcp_map:
                _sync_non_mcp_for_key(fk_c)
    new_pin_data = {
        "schema_version": PIN_SCHEMA_VERSION,
        "target": pin_data["target"],
        "harnesses": list(pin_data["harnesses"]),
        "files": new_files,
        "non_mcp_files": new_non_mcp,
        "mcp_tools": new_tools,
        "mcp_servers": new_servers,
    }
    write_pins_atomic(pin_path, new_pin_data)
    return {
        "status": "UPDATED",
        "selector": sel,
        "updated": sorted(set(updated)),
        "removed": sorted(set(removed)),
        "files_refreshed": sorted(set(files_refreshed)),
        "files_left_untouched": sorted(set(files_left_untouched)),
    }


def _resolve_pin_roots(args: argparse.Namespace, harnesses: tuple[str, ...]) -> tuple[list[Path], str, bool]:
    home = Path(args.home).expanduser() if getattr(args, "home", None) else Path.home()
    workspace = Path(args.workspace).expanduser() if getattr(args, "workspace", None) else None
    target_arg = getattr(args, "target", None)
    if target_arg is not None and target_arg.strip().lower() != "machine":
        inv, _ = scan_inventory(home, [], harnesses=harnesses, workspace=workspace, include_budget=False)
        resolved = resolve_target(inv, target_arg)
        root_path: Path = resolved["root_path"]
        follow_root_links = False
        if is_link_or_junction(root_path):
            try:
                resolved_root = root_path.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise ValueError(f"target root {root_path} is a broken symlink/junction: {exc}") from exc
            if not resolved_root.is_dir():
                raise ValueError(f"target root {root_path} resolves to non-directory {resolved_root}")
            follow_root_links = True
        return [root_path], resolved["spec"], follow_root_links
    return list(get_candidate_roots(home, harnesses=harnesses, workspace=workspace).values()), "machine", False


def cmd_pin(args: argparse.Namespace) -> int:
    """Create or selectively update a TOFU pins.json lockfile."""
    out_arg = getattr(args, "out", None)
    pins_arg = getattr(args, "pins", None)
    update_arg = getattr(args, "update", None)
    is_update = pins_arg is not None or update_arg is not None

    if is_update:
        if out_arg is not None:
            print("ERROR: --out cannot be combined with --pins or --update", file=sys.stderr)
            return 2
        if not pins_arg or not update_arg:
            print("ERROR: update mode requires both --pins <path> and --update <selector>", file=sys.stderr)
            return 2
    elif not out_arg:
        print("ERROR: creation mode requires --out <path> (or pass --pins and --update)", file=sys.stderr)
        return 2

    try:
        harnesses = parse_harnesses(getattr(args, "harness", "antigravity"))
        roots, target_label, follow_root_links = _resolve_pin_roots(args, harnesses)
    except (ValueError, LookupError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if is_update:
        try:
            current_pin_data = collect_pin_data(
                roots,
                target_label=target_label,
                harnesses=harnesses,
                follow_root_links=follow_root_links,
            )
            diff = update_pin_entry(Path(pins_arg), current_pin_data, update_arg)
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(diff, indent=2))
        return 0

    out_path = Path(out_arg)
    try:
        _ensure_out_outside_roots(out_path, roots, allow_in_root=bool(getattr(args, "allow_in_root", False)))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not getattr(args, "allow_errors", False):
        from lint import cmd_lint  # lazy import to avoid cycle with audit_tools

        lint_args = argparse.Namespace(
            inventory=None,
            target=getattr(args, "target", None),
            out=None,
            stdout=False,
            sarif_out=None,
            strict=False,
            include_disabled=bool(getattr(args, "include_disabled", False)),
            skip_external_syntax=False,
            skip_security_deep=False,
            skip_mcp_deep=False,
            exclude_tests=bool(getattr(args, "exclude_tests", False)),
            no_native=bool(getattr(args, "no_native", False)),
            home=getattr(args, "home", None),
            harness=getattr(args, "harness", "antigravity"),
            workspace=getattr(args, "workspace", None),
            pins=None,
        )
        lint_buf = io.StringIO()
        with contextlib.redirect_stdout(lint_buf):
            lint_rc = cmd_lint(lint_args)
        if lint_rc == 2:
            return 2
        if lint_rc != 0:
            err_n = "?"
            try:
                err_n = str(json.loads(lint_buf.getvalue()).get("error_count", "?"))
            except (json.JSONDecodeError, ValueError, TypeError, AttributeError):
                pass
            print(
                f"ERROR: refusing to write pins lockfile: lint reported {err_n} error(s) "
                "(pass --allow-errors to override)",
                file=sys.stderr,
            )
            return 1

    try:
        pin_data = collect_pin_data(
            roots,
            target_label=target_label,
            harnesses=harnesses,
            follow_root_links=follow_root_links,
        )
        write_pins_atomic(out_path, pin_data)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        f"Pin lockfile written: {out_path} (target={target_label}, "
        f"{len(pin_data['files'])} files, {len(pin_data['mcp_tools'])} mcp_tools, "
        f"{len(pin_data['mcp_servers'])} mcp_servers)"
    )
    return 0


__all__ = [
    "PIN_SCHEMA_VERSION",
    "cmd_pin",
    "collect_pin_data",
    "load_pins",
    "normalize_pin_path",
    "sha256_canonical",
    "update_pin_entry",
    "verify_pins",
    "write_pins_atomic",
]
