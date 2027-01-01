#!/usr/bin/env python3
"""Verification gates, checkpoint checks, and transcript adherence analysis."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, NamedTuple

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import (
    BLOCKING_FINDING_SEVERITIES,
    SUPPORTED_HARNESSES,
    VALID_ATTRIBUTIONS,
    VALID_DISPOSITIONS,
    VALID_EXEC_MODES,
    VALID_FINDING_STATUSES,
    VALID_SEVERITIES,
    VALID_SKILL_TYPES,
    VALID_VERDICTS,
    WIN_RESERVED_NAMES,
    _path_within,
    _split_raw_scheme,
    _strip_ext_path_prefix,
    _unwrap_file_uri,
    parse_harnesses,
    _norm_resolved_path,
    is_int,
    read_json_object,
)
from adherence import _validate_adherence_block
from lib.inventory import (
    _diff_snapshots,
    resolve_target,
)
from lib.transcript import read_jsonl_records_strict

def _validate_schema_fields(
    obj: dict[str, Any],
    prefix: str,
    rules: tuple[tuple[str, str, Any], ...],
    *,
    field_prefix: str = "",
) -> list[str]:
    """Validate an object against declarative `(field, kind, arg)` schema rules."""
    errors: list[str] = []
    for field, kind, arg in rules:
        label = f"{field_prefix}{field}"
        val = obj.get(field)
        if kind == "enum":
            if not isinstance(val, str) or val not in arg:
                errors.append(f"{prefix}: invalid {label}={val!r}")
        elif kind == "bool":
            if not isinstance(val, bool):
                errors.append(f"{prefix}: {label} must be boolean")
        elif kind == "list":
            if not isinstance(val, list):
                errors.append(f"{prefix}: {label} must be a list")
        elif kind == "int_range":
            lo, hi = arg
            if not is_int(val) or not (lo <= val <= hi):
                errors.append(f"{prefix}: {label} must be int in {lo}..{hi} (got {val!r})")
        elif kind == "int_eq":
            if not is_int(val) or val != arg:
                errors.append(f"{prefix}: {label} must be int {arg} (got {val!r})")
        elif kind == "nonempty_str":
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{prefix}: missing non-empty '{label}'")
        elif kind == "nonneg_int":
            if not is_int(val) or val < 0:
                errors.append(f"{prefix}: {label} must be non-negative int (got {val!r})")
    return errors


_FINDING_SCHEMA: tuple[tuple[str, str, Any], ...] = (
    ("id", "nonempty_str", None),
    ("target", "nonempty_str", None),
    ("summary", "nonempty_str", None),
    ("severity", "enum", VALID_SEVERITIES),
    ("status", "enum", VALID_FINDING_STATUSES),
)

_TDD_TOP_SCHEMA: tuple[tuple[str, str, Any], ...] = (
    ("skill_type", "enum", VALID_SKILL_TYPES),
    ("exec_mode", "enum", VALID_EXEC_MODES),
    ("verdict", "enum", VALID_VERDICTS),
    ("pristine", "bool", None),
    ("disposition", "enum", VALID_DISPOSITIONS),
    ("has_high_or_critical_finding", "bool", None),
    ("has_medium_or_low_finding", "bool", None),
)

_TDD_RED_SCHEMA: tuple[tuple[str, str, Any], ...] = (
    ("contaminated_count", "int_eq", 0),
    ("attribution", "enum", VALID_ATTRIBUTIONS),
)

_TDD_TRIG_SCHEMA: tuple[tuple[str, str, Any], ...] = (
    ("tp", "int_range", (0, 2)),
    ("fp", "int_range", (0, 2)),
    ("misrouted", "list", None),
)

_TDD_GREEN_SCHEMA: tuple[tuple[str, str, Any], ...] = (
    ("references_used", "bool", None),
    ("scripts_used", "bool", None),
    ("loopholes", "list", None),
)


def _validate_findings_list(findings: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(findings, list):
        return ["audit_ledger.json missing required 'findings' list"]
    seen_ids: set[str] = set()
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"audit_ledger.json findings[{idx}] must be an object")
            continue
        errors.extend(_validate_schema_fields(f, f"audit_ledger.json findings[{idx}]", _FINDING_SCHEMA))
        fid = f.get("id")
        if isinstance(fid, str) and fid.strip():
            fid_norm = fid.strip()
            if fid_norm in seen_ids:
                errors.append(f"audit_ledger.json duplicate finding id: {fid_norm!r}")
            seen_ids.add(fid_norm)
    return errors


def _is_valid_cid(cid: str) -> bool:
    if not cid or cid != cid.strip() or cid.endswith("."):
        return False
    if ".." in cid or "/" in cid or "\\" in cid or ":" in cid:
        return False
    if Path(cid).name != cid:
        return False
    if cid.split(".", 1)[0].upper() in WIN_RESERVED_NAMES:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9._-]+", cid))


def _build_inventory_maps(
    inv: dict[str, Any],
) -> tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]]:
    skill_dir_map: dict[str, Path] = {}
    skill_plugin_map: dict[str, str | None] = {}
    plugin_dir_map: dict[str, Path] = {}
    plugin_skill_dirs: dict[str, list[Path]] = {}
    plugins_list = inv.get("plugins", [])
    skills_list = inv.get("skills", [])
    if not isinstance(plugins_list, list) or not isinstance(skills_list, list):
        raise ValueError("Malformed inventory.json: 'plugins' and 'skills' must be lists")
    name_harnesses: dict[str, set[str]] = {}
    for p in plugins_list:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"]:
            h = p.get("harness")
            name_harnesses.setdefault(p["name"], set()).add(h if isinstance(h, str) and h else "")
    ambiguous_pnames = {pn for pn, hs in name_harnesses.items() if len(hs) > 1}

    def _pkey(pname: str | None, harness: Any) -> str | None:
        if not pname:
            return None
        if pname in ambiguous_pnames and isinstance(harness, str) and harness:
            return f"{harness}:{pname}"
        return pname

    for p in plugins_list:
        if not isinstance(p, dict):
            continue
        pname = p.get("name")
        ppath = p.get("path")
        if pname is not None and not isinstance(pname, str):
            raise ValueError(f"Malformed inventory.json: plugin 'name' must be a string (got {type(pname).__name__})")
        if ppath is not None and not isinstance(ppath, str):
            raise ValueError(f"Malformed inventory.json: plugin 'path' must be a string (got {type(ppath).__name__})")
        if pname and ppath:
            try:
                pk = _pkey(pname, p.get("harness"))
                if pk:
                    plugin_dir_map[pk] = Path(ppath).resolve()
            except OSError as exc:
                raise ValueError(f"Malformed inventory.json: invalid plugin 'path' {ppath!r}: {exc}") from exc
    for s in skills_list:
        if not isinstance(s, dict):
            continue
        slug = s.get("slug")
        spath = s.get("path")
        pname = s.get("plugin")
        if slug is not None and not isinstance(slug, str):
            raise ValueError(f"Malformed inventory.json: skill 'slug' must be a string (got {type(slug).__name__})")
        if spath is not None and not isinstance(spath, str):
            raise ValueError(f"Malformed inventory.json: skill 'path' must be a string (got {type(spath).__name__})")
        if pname is not None and not isinstance(pname, str):
            raise ValueError(f"Malformed inventory.json: skill 'plugin' must be a string or null (got {type(pname).__name__})")
        if slug and spath:
            try:
                sdir = Path(spath).resolve().parent
            except OSError as exc:
                raise ValueError(f"Malformed inventory.json: invalid skill 'path' {spath!r}: {exc}") from exc
            pk = _pkey(pname, s.get("harness"))
            skill_dir_map[slug] = sdir
            skill_plugin_map[slug] = pk
            if pk:
                plugin_skill_dirs.setdefault(pk, []).append(sdir)
    return skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs


def _load_lint_findings(
    lint_path: Path,
    expected_target: str | None = None,
) -> tuple[list[Path], str | None]:
    if not lint_path.is_file() or lint_path.stat().st_size == 0:
        return [], f"MISSING or empty raw/lint.json: {lint_path}"
    try:
        lint_data = read_json_object(lint_path)
    except Exception as exc:
        return [], f"INVALID JSON in {lint_path}: {exc}"
    if expected_target is not None:
        lint_target = lint_data.get("target")
        if lint_target != expected_target:
            return [], f"raw/lint.json target mismatch: expected {expected_target!r}, got {lint_target!r}"
    sds = lint_data.get("security_deep_skipped")
    if not isinstance(sds, bool):
        return [], f"INVALID raw/lint.json ({lint_path}): security_deep_skipped must be boolean (got {sds!r})"
    if sds is True:
        return [], "raw/lint.json cannot certify clean when security_deep_skipped=true"
    ess = lint_data.get("external_syntax_skipped")
    if not isinstance(ess, bool):
        return [], f"INVALID raw/lint.json ({lint_path}): external_syntax_skipped must be boolean (got {ess!r})"
    if ess is True:
        return [], "raw/lint.json cannot certify clean when external_syntax_skipped=true"
    mds = lint_data.get("mcp_deep_skipped")
    if not isinstance(mds, bool):
        return [], f"INVALID raw/lint.json ({lint_path}): mcp_deep_skipped must be boolean (got {mds!r})"
    if mds is True:
        return [], "raw/lint.json cannot certify clean when mcp_deep_skipped=true"
    raw_findings = lint_data.get("findings")
    if not isinstance(raw_findings, list):
        return [], f"INVALID raw/lint.json ({lint_path}): 'findings' must be a list"
    status_val = lint_data.get("status")
    if status_val not in ("PASS", "FAIL"):
        return [], f"INVALID raw/lint.json ({lint_path}): invalid or missing status {status_val!r} (expected 'PASS' or 'FAIL')"
    err_cnt = lint_data.get("error_count")
    warn_cnt = lint_data.get("warning_count")
    if not is_int(err_cnt):
        return [], f"INVALID raw/lint.json ({lint_path}): error_count must be int (got {err_cnt!r})"
    if not is_int(warn_cnt):
        return [], f"INVALID raw/lint.json ({lint_path}): warning_count must be int (got {warn_cnt!r})"
    if not raw_findings and (status_val == "FAIL" or err_cnt > 0 or warn_cnt > 0):
        return [], f"INVALID raw/lint.json ({lint_path}): status={status_val!r}/error_count={err_cnt!r}/warning_count={warn_cnt!r} contradicts empty findings"
    paths: list[Path] = []
    actual_err = 0
    actual_warn = 0
    for idx, lf in enumerate(raw_findings):
        if not isinstance(lf, dict):
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] must be an object"
        lp = lf.get("path")
        if not isinstance(lp, str) or not lp.strip():
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] missing non-empty 'path'"
        sev = lf.get("severity")
        if sev == "ERROR":
            actual_err += 1
        elif sev == "WARNING":
            actual_warn += 1
        else:
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] invalid severity {sev!r} (expected 'ERROR' or 'WARNING')"
        try:
            paths.append(Path(_strip_ext_path_prefix(lp)).resolve())
        except OSError as exc:
            return [], f"INVALID raw/lint.json ({lint_path}): findings[{idx}] invalid 'path' {lp!r}: {exc}"
    if lint_data.get("status") == "PASS" and actual_err > 0:
        return [], f"INVALID raw/lint.json ({lint_path}): status='PASS' contradicts {actual_err} ERROR findings"
    if is_int(err_cnt) and err_cnt != actual_err:
        return [], f"INVALID raw/lint.json ({lint_path}): error_count={err_cnt} != actual ERROR findings ({actual_err})"
    if is_int(warn_cnt) and warn_cnt != actual_warn:
        return [], f"INVALID raw/lint.json ({lint_path}): warning_count={warn_cnt} != actual WARNING findings ({actual_warn})"
    return paths, None



def _skill_has_lint_findings(
    slug: str,
    lint_finding_paths: list[Path],
    skill_dir_map: dict[str, Path],
    skill_plugin_map: dict[str, str | None],
    plugin_dir_map: dict[str, Path],
    plugin_skill_dirs: dict[str, list[Path]],
) -> bool:
    if not lint_finding_paths:
        return False
    sdir = skill_dir_map.get(slug)
    pname = skill_plugin_map.get(slug)
    pdir = plugin_dir_map.get(pname) if pname else None
    sibling_dirs = [d for d in plugin_skill_dirs.get(pname, []) if d != sdir] if pname else []
    is_top_level_dir = bool(pdir and sdir and sdir == (pdir / "skills"))
    def _norm_dir_key(p: Path) -> str:
        s = os.path.normcase(os.path.normpath(_strip_ext_path_prefix(str(p)))).rstrip("\\/")
        return s

    sdir_key = _norm_dir_key(sdir) if sdir else None
    pdir_key = _norm_dir_key(pdir) if pdir else None
    sib_key_set = {_norm_dir_key(sib) for sib in sibling_dirs}

    def _in_any_sib(key: str) -> bool:
        if not sib_key_set:
            return False
        cur = key
        while True:
            if cur in sib_key_set:
                return True
            sep_idx = cur.rfind(os.sep)
            if sep_idx <= 0:
                return False
            cur = cur[:sep_idx]

    for lp in lint_finding_paths:
        lp_key = _norm_dir_key(lp)
        in_sdir = bool(sdir_key and (lp_key == sdir_key or lp_key.startswith(sdir_key + os.sep)))
        in_pdir = bool(pdir_key and (lp_key == pdir_key or lp_key.startswith(pdir_key + os.sep)))
        if not in_sdir and not in_pdir:
            continue
        in_sib = _in_any_sib(lp_key)
        if in_sdir and not (is_top_level_dir and in_sib):
            return True
        if in_pdir and not in_sib:
            return True
    return False


class _ParsedFindingTarget(NamedTuple):
    kind: str  # "file" | "path" | "skill" | "plugin" | "bare"
    head: str
    subpath: str | None = None
    sep: str = ""
    raw_ident: str = ""


def _unquote_bounded(value: str, max_passes: int = 3) -> str:
    cur = value
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _looks_like_path_sub(sub: str) -> bool:
    return "/" in sub or "\\" in sub or "." in sub


def _normalize_file_or_path_target(kind: str, ident: str) -> str:
    if kind == "file":
        return _unwrap_file_uri(f"file:{ident}")
    val = ident.split("#", 1)[0] if "#" in ident else ident
    val = _unquote_bounded(val) if "%" in val else val
    return _strip_ext_path_prefix(val)


def _split_head_and_subpath(
    ident: str,
    *,
    allow_harness_prefix: bool = False,
    allow_colon_subpath: bool = False,
) -> tuple[str, str, str | None]:
    prefix = ""
    rest = ident
    if allow_harness_prefix and ":" in ident:
        cand_h, cand_rest = ident.split(":", 1)
        if cand_h.strip().lower() in SUPPORTED_HARNESSES and cand_rest.strip():
            prefix = f"{cand_h.strip()}:"
            rest = cand_rest.strip()
    m = re.search(r"[:/\\#\s]", rest)
    if not m:
        return prefix + rest.strip(), "", None
    sep = m.group(0)
    head = prefix + rest[: m.start()].strip()
    tail = rest[m.start() + 1 :]
    if sep == ":" and allow_colon_subpath:
        return head, ":", tail.strip()
    if sep in ("/", "\\"):
        return head, sep, tail
    return head, sep, None


def _parse_finding_target(target: str) -> _ParsedFindingTarget:
    t = target.strip()
    raw_scheme = _split_raw_scheme(t)
    if raw_scheme is not None and raw_scheme[0] in ("file", "path"):
        kind_l, ident_s = raw_scheme[0], raw_scheme[1].strip()
        norm_path = _normalize_file_or_path_target(kind_l, ident_s)
        return _ParsedFindingTarget(kind=kind_l, head=norm_path, raw_ident=norm_path)
    t_scheme = _unquote_bounded(t) if "%" in t else t
    if ":" in t_scheme and not (len(t_scheme) >= 2 and t_scheme[1] == ":"):
        raw_kind, raw_ident = t_scheme.split(":", 1)
        kind_l = raw_kind.strip().lower()
        ident_s = raw_ident.strip()
        if kind_l in ("file", "path"):
            norm_path = _normalize_file_or_path_target(kind_l, ident_s)
            return _ParsedFindingTarget(kind=kind_l, head=norm_path, raw_ident=norm_path)
    if ":" in t and not (len(t) >= 2 and t[1] == ":"):
        raw_kind, raw_ident = t.split(":", 1)
        kind_l = raw_kind.strip().lower()
        ident_s = raw_ident.strip()
        if kind_l == "skill":
            head, sep, sub = _split_head_and_subpath(ident_s, allow_colon_subpath=True)
            return _ParsedFindingTarget(kind="skill", head=head, subpath=sub, sep=sep, raw_ident=ident_s)
        if kind_l == "plugin":
            head, sep, sub = _split_head_and_subpath(ident_s, allow_harness_prefix=True, allow_colon_subpath=True)
            return _ParsedFindingTarget(kind="plugin", head=head, subpath=sub, sep=sep, raw_ident=ident_s)

    t_clean = _strip_ext_path_prefix(t)
    if bool(re.match(r"^[A-Za-z]:[/\\]", t_clean)) or Path(t_clean).is_absolute():
        return _ParsedFindingTarget(kind="bare", head=t_clean, raw_ident=t_clean)
    t_rel = t_clean
    while t_rel.startswith(("./", ".\\")):
        t_rel = t_rel[2:]
    head, sep, sub = _split_head_and_subpath(t_rel, allow_harness_prefix=True, allow_colon_subpath=True)
    return _ParsedFindingTarget(kind="bare", head=head, subpath=sub, sep=sep, raw_ident=t_rel)


def _resolved_path_matches(
    candidate: str,
    skill_dir: Path | None,
    plugin_dir: Path | None,
    sibling_dirs: list[Path],
    is_top_level_dir: bool,
) -> bool:
    try:
        rp = Path(_strip_ext_path_prefix(candidate)).resolve()
    except OSError:
        return False
    if skill_dir is not None and _path_within(rp, skill_dir):
        if not (is_top_level_dir and any(_path_within(rp, sib) for sib in sibling_dirs)):
            return True
    if plugin_dir is not None and _path_within(rp, plugin_dir):
        if not any(_path_within(rp, sib) for sib in sibling_dirs):
            return True
    return False


def _match_path_candidate(
    raw_path: str,
    *,
    skill_matches: set[str],
    pname_matches: set[str],
    skill_dir: Path | None,
    plugin_dir: Path | None,
    sibling_dirs: list[Path],
    is_top_level_dir: bool,
) -> bool:
    candidate = _strip_ext_path_prefix(raw_path)
    if "/" not in candidate and "\\" not in candidate:
        return False
    while candidate.startswith(("./", ".\\")):
        candidate = candidate[2:]
    is_abs = bool(re.match(r"^[A-Za-z]:[/\\]", candidate)) or Path(candidate).is_absolute()
    if not is_abs:
        rel_parts = re.split(r"[/\\]", candidate, maxsplit=1)
        rel_head = rel_parts[0].strip().lower()
        rel_sub = rel_parts[1] if len(rel_parts) > 1 else ""
        if pname_matches and rel_head in pname_matches:
            if plugin_dir is not None and rel_sub:
                candidate = str(plugin_dir / rel_sub)
            else:
                return True
        elif rel_head in skill_matches:
            if skill_dir is not None and rel_sub:
                candidate = str(skill_dir / rel_sub)
            else:
                return True
        elif skill_dir is not None and rel_head == skill_dir.name.lower():
            if is_top_level_dir and plugin_dir is not None:
                candidate = str(plugin_dir / candidate)
            elif rel_sub and ".." in rel_sub:
                candidate = str(skill_dir / rel_sub)
            else:
                return True
        elif plugin_dir is not None and rel_head == "skills":
            candidate = str(plugin_dir / candidate)
        elif skill_dir is not None and rel_sub and ".." in rel_sub:
            base_parent = (plugin_dir / "skills") if (is_top_level_dir and plugin_dir is not None) else skill_dir.parent
            candidate = str(base_parent / rel_parts[0].strip() / rel_sub)
    return _resolved_path_matches(candidate, skill_dir, plugin_dir, sibling_dirs, is_top_level_dir)


def _finding_targets_skill(
    target: str,
    slug: str,
    plugin_name: str | None,
    *,
    skill_name: str | None = None,
    skill_dir: Path | None = None,
    plugin_dir: Path | None = None,
    sibling_dirs: list[Path] | None = None,
) -> bool:
    t = target.strip()
    if "," in t or ";" in t:
        for part in re.split(r"[,;]", t):
            part_s = part.strip()
            if part_s and _finding_targets_skill(
                part_s,
                slug,
                plugin_name,
                skill_name=skill_name,
                skill_dir=skill_dir,
                plugin_dir=plugin_dir,
                sibling_dirs=sibling_dirs,
            ):
                return True
    if not t:
        return False

    slug_l = slug.lower()
    sname_l = skill_name.strip().lower() if isinstance(skill_name, str) and skill_name.strip() else None
    skill_matches = {s for s in (slug_l, sname_l) if s}
    pname_l = plugin_name.lower() if plugin_name else None
    pname_base = pname_l.split(":", 1)[1] if (pname_l and ":" in pname_l) else None
    pname_matches = {p for p in (pname_l, pname_base) if p}
    if pname_l and not pname_base:
        pname_matches.update(f"{h}:{pname_l}" for h in SUPPORTED_HARNESSES)
    sibs = sibling_dirs or []
    is_top_level_dir = bool(plugin_dir and skill_dir and skill_dir == (plugin_dir / "skills"))

    parsed = _parse_finding_target(t)
    head_l = parsed.head.lower()

    if parsed.kind in ("file", "path"):
        return _match_path_candidate(
            parsed.head,
            skill_matches=skill_matches,
            pname_matches=pname_matches,
            skill_dir=skill_dir,
            plugin_dir=plugin_dir,
            sibling_dirs=sibs,
            is_top_level_dir=is_top_level_dir,
        )

    if parsed.kind == "skill":
        if parsed.subpath is None:
            return head_l in skill_matches
        if head_l in skill_matches:
            if skill_dir is not None and (parsed.sep in ("/", "\\") or _looks_like_path_sub(parsed.subpath)):
                return _resolved_path_matches(str(skill_dir / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
            return True
        if head_l == "skills" and not is_top_level_dir and plugin_dir is not None and skill_dir is not None:
            plug_sub = plugin_dir / "skills" / parsed.subpath
            try:
                if _path_within(plug_sub.resolve(), skill_dir.resolve()):
                    return _resolved_path_matches(str(plug_sub), skill_dir, plugin_dir, sibs, is_top_level_dir)
            except OSError:
                return False
        if skill_dir is not None and ".." in parsed.subpath:
            base_parent = (plugin_dir / "skills") if (is_top_level_dir and plugin_dir is not None) else skill_dir.parent
            return _resolved_path_matches(str(base_parent / parsed.head / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
        return _match_path_candidate(
            parsed.raw_ident,
            skill_matches=skill_matches,
            pname_matches=pname_matches,
            skill_dir=skill_dir,
            plugin_dir=plugin_dir,
            sibling_dirs=sibs,
            is_top_level_dir=is_top_level_dir,
        )

    if parsed.kind == "plugin":
        if head_l in pname_matches:
            if parsed.subpath is None:
                return True
            if plugin_dir is not None and (parsed.sep in ("/", "\\") or _looks_like_path_sub(parsed.subpath)):
                return _resolved_path_matches(str(plugin_dir / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
            return True
        if plugin_dir is not None and parsed.subpath is not None and ".." in parsed.subpath:
            head_dir = parsed.head.split(":", 1)[1] if ":" in parsed.head else parsed.head
            return _resolved_path_matches(str(plugin_dir.parent / head_dir / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
        return False

    # parsed.kind == "bare"
    if parsed.sep in ("/", "\\") or (not parsed.sep and ("/" in parsed.head or "\\" in parsed.head)):
        return _match_path_candidate(
            parsed.raw_ident,
            skill_matches=skill_matches,
            pname_matches=pname_matches,
            skill_dir=skill_dir,
            plugin_dir=plugin_dir,
            sibling_dirs=sibs,
            is_top_level_dir=is_top_level_dir,
        )
    if parsed.sep == ":" and parsed.subpath is not None:
        if head_l in pname_matches:
            if plugin_dir is not None and _looks_like_path_sub(parsed.subpath):
                return _resolved_path_matches(str(plugin_dir / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
            return True
        if head_l in skill_matches:
            if skill_dir is not None and (parsed.sep in ("/", "\\") or _looks_like_path_sub(parsed.subpath)):
                return _resolved_path_matches(str(skill_dir / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
            return True
        if skill_dir is not None and ".." in parsed.subpath:
            base_parent = (plugin_dir / "skills") if (is_top_level_dir and plugin_dir is not None) else skill_dir.parent
            return _resolved_path_matches(str(base_parent / parsed.head / parsed.subpath), skill_dir, plugin_dir, sibs, is_top_level_dir)
        return False
    return head_l in skill_matches or head_l in pname_matches


def _validate_catalog_budget_json(budget_path: Path) -> str | None:
    if not budget_path.is_file() or budget_path.stat().st_size == 0:
        return None
    try:
        data = read_json_object(budget_path)
    except Exception as exc:
        return f"INVALID JSON in {budget_path}: {exc}"
    entries = data.get("entries")
    if not isinstance(entries, list):
        return f"INVALID {budget_path}: missing required 'entries' list"
    total_est = data.get("enabled_skill_frontmatter_est_tokens")
    if not is_int(total_est) or total_est < 0:
        return f"INVALID {budget_path}: missing/invalid non-negative integer 'enabled_skill_frontmatter_est_tokens'"
    computed_enabled_skills = 0
    computed_disabled_skills = 0
    computed_always_on = 0
    computed_conditional = 0
    computed_disabled_rules = 0
    computed_mcp_enabled = 0
    computed_mcp_disabled = 0
    for idx, ent in enumerate(entries):
        if not isinstance(ent, dict):
            return f"INVALID {budget_path}: entries[{idx}] must be an object"
        fm = ent.get("frontmatter")
        if not isinstance(fm, dict) or not is_int(fm.get("est_tokens")) or fm["est_tokens"] < 0:
            return f"INVALID {budget_path}: entries[{idx}] missing valid frontmatter.est_tokens"
        if "enabled" in ent and not isinstance(ent["enabled"], bool):
            return f"INVALID {budget_path}: entries[{idx}] 'enabled' must be boolean (got {ent['enabled']!r})"
        is_en = ent.get("enabled", True)
        kind = ent.get("kind")
        if kind == "skill":
            if is_en:
                computed_enabled_skills += fm["est_tokens"]
            else:
                computed_disabled_skills += fm["est_tokens"]
        elif kind == "always_on_rule":
            if is_en:
                computed_always_on += fm["est_tokens"]
            else:
                computed_disabled_rules += fm["est_tokens"]
        elif kind in ("rule", "conditional_rule"):
            if is_en:
                computed_conditional += fm["est_tokens"]
            else:
                computed_disabled_rules += fm["est_tokens"]
        elif kind == "mcp_schema":
            if is_en:
                computed_mcp_enabled += fm["est_tokens"]
            else:
                computed_mcp_disabled += fm["est_tokens"]
    if computed_enabled_skills != total_est:
        return f"INVALID {budget_path}: enabled_skill_frontmatter_est_tokens={total_est} != sum of enabled skill entries ({computed_enabled_skills})"
    for field_name, expected_val in (
        ("always_on_rules_est_tokens", computed_always_on),
        ("conditional_rules_est_tokens", computed_conditional),
        ("disabled_rules_est_tokens", computed_disabled_rules),
        ("disabled_skill_frontmatter_est_tokens", computed_disabled_skills),
        ("mcp_schema_est_tokens", computed_mcp_enabled),
        ("disabled_mcp_schema_est_tokens", computed_mcp_disabled),
    ):
        if field_name in data:
            fv = data[field_name]
            if not is_int(fv) or fv < 0:
                return f"INVALID {budget_path}: invalid non-negative integer {field_name!r} (got {fv!r})"
            if fv != expected_val:
                return f"INVALID {budget_path}: {field_name}={fv} != sum of matching entries ({expected_val})"
    return None


def _verify_snapshot_pair(audit_dir: Path, target_spec: str) -> list[str]:
    pre_path = audit_dir / "raw" / "pre_hashes.json"
    post_path = audit_dir / "raw" / "post_hashes.json"
    if not pre_path.is_file() or pre_path.stat().st_size == 0:
        return []
    if not post_path.is_file() or post_path.stat().st_size == 0:
        return []

    errors: list[str] = []
    pre: dict[str, Any] | None = None
    post: dict[str, Any] | None = None
    try:
        pre = read_json_object(pre_path)
    except Exception as exc:
        errors.append(f"INVALID JSON in {pre_path}: {exc}")
    try:
        post = read_json_object(post_path)
    except Exception as exc:
        errors.append(f"INVALID JSON in {post_path}: {exc}")
    if errors or pre is None or post is None:
        return errors

    pre_target = pre.get("target", "machine")
    post_target = post.get("target", "machine")
    if pre_target != target_spec:
        errors.append(f"pre_hashes.json target mismatch: expected {target_spec!r}, got {pre_target!r}")
    if post_target != target_spec:
        errors.append(f"post_hashes.json target mismatch: expected {target_spec!r}, got {post_target!r}")
    if errors:
        return errors

    try:
        diff = _diff_snapshots(pre, post)
    except ValueError as exc:
        errors.append(f"snapshot diff failed: {exc}")
        return errors

    if diff["status"] != "PASS":
        parts = []
        for key in (
            "added",
            "deleted",
            "modified",
            "symlinks_added",
            "symlinks_deleted",
            "symlinks_changed",
            "skipped_dirs_added",
            "skipped_dirs_deleted",
        ):
            if diff[key]:
                parts.append(f"{key}={len(diff[key])}")
        errors.append(f"INTEGRITY_FAILED: pre_hashes.json != post_hashes.json ({', '.join(parts)})")
    return errors


def _verify_lite(
    audit_dir: Path,
    target_spec: str,
    expected_slugs: set[str],
    inv_maps: tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]] | None = None,
    skill_name_map: dict[str, str] | None = None,
) -> list[str]:
    errors: list[str] = []
    required = [
        audit_dir / "raw" / "pre_hashes.json",
        audit_dir / "raw" / "post_hashes.json",
        audit_dir / "raw" / "inventory.json",
        audit_dir / "raw" / "catalog_budget.json",
        audit_dir / "raw" / "lint.json",
        audit_dir / "MASTER_AUDIT_REPORT.md",
        audit_dir / "audit_ledger.json",
    ]
    for req in required:
        if not req.is_file() or req.stat().st_size == 0:
            errors.append(f"MISSING or empty required lite artifact: {req}")

    errors.extend(_verify_snapshot_pair(audit_dir, target_spec))
    budget_err = _validate_catalog_budget_json(audit_dir / "raw" / "catalog_budget.json")
    if budget_err:
        errors.append(budget_err)

    if inv_maps is None:
        inv_path = audit_dir / "raw" / "inventory.json"
        if inv_path.is_file() and inv_path.stat().st_size > 0:
            try:
                inv_maps = _build_inventory_maps(read_json_object(inv_path))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, KeyError, TypeError):
                inv_maps = ({}, {}, {}, {})
        else:
            inv_maps = ({}, {}, {}, {})
    skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs = inv_maps
    if skill_name_map is None:
        skill_name_map = {}
        inv_path_s = audit_dir / "raw" / "inventory.json"
        if inv_path_s.is_file() and inv_path_s.stat().st_size > 0:
            try:
                inv_obj_s = read_json_object(inv_path_s)
                skill_name_map = {
                    s["slug"]: s["name"]
                    for s in inv_obj_s.get("skills", [])
                    if isinstance(s, dict) and s.get("slug") and s.get("name")
                }
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, KeyError, TypeError):
                pass

    lint_path = audit_dir / "raw" / "lint.json"
    lint_finding_paths: list[Path] = []
    lint_error_msg: str | None = None
    if lint_path.is_file() and lint_path.stat().st_size > 0:
        lint_finding_paths, lint_error_msg = _load_lint_findings(lint_path, expected_target=target_spec)
        if lint_error_msg:
            errors.append(lint_error_msg)

    ledger_path = audit_dir / "audit_ledger.json"
    if ledger_path.is_file():
        try:
            ledger = read_json_object(ledger_path)
            if ledger.get("depth") != "lite":
                errors.append(f"lite depth requires audit_ledger.json depth='lite' (got {ledger.get('depth')!r})")
            if ledger.get("target") != target_spec:
                errors.append(f"audit_ledger.json target mismatch: expected {target_spec!r}, got {ledger.get('target')!r}")
            findings = ledger.get("findings")
            errors.extend(_validate_findings_list(findings))
            blocking_findings = [
                f for f in (findings if isinstance(findings, list) else [])
                if isinstance(f, dict)
                and isinstance(f.get("severity"), str)
                and f["severity"] in BLOCKING_FINDING_SEVERITIES
                and isinstance(f.get("target"), str)
                and f["target"].strip()
            ]
            skills = ledger.get("skills")
            if not isinstance(skills, list):
                errors.append("audit_ledger.json missing required 'skills' list")
            else:
                seen_slugs: set[str] = set()
                for s in skills:
                    if not isinstance(s, dict):
                        errors.append("audit_ledger.json skills entries must be objects")
                        continue
                    slug = s.get("slug")
                    if not isinstance(slug, str) or not slug.strip():
                        errors.append("audit_ledger.json skill entry missing non-empty 'slug'")
                        continue
                    if slug in seen_slugs:
                        errors.append(f"audit_ledger.json duplicate skill slug: {slug!r}")
                    seen_slugs.add(slug)
                    if s.get("pristine") is not None:
                        errors.append(f"lite depth requires pristine=null (skill={slug!r}, got {s.get('pristine')!r})")
                    cert = s.get("certification")
                    if not isinstance(cert, str) or cert not in {"STATIC_CLEAN", "NEEDS_WORK"}:
                        errors.append(f"lite depth requires certification in {{'STATIC_CLEAN', 'NEEDS_WORK'}} (skill={slug!r}, got {cert!r})")
                    if cert == "STATIC_CLEAN":
                        if lint_error_msg is None and lint_path.is_file() and lint_path.stat().st_size > 0:
                            if _skill_has_lint_findings(
                                slug,
                                lint_finding_paths,
                                skill_dir_map,
                                skill_plugin_map,
                                plugin_dir_map,
                                plugin_skill_dirs,
                            ):
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: cannot be STATIC_CLEAN with lint findings in raw/lint.json"
                                )
                        pname = skill_plugin_map.get(slug)
                        sdir = skill_dir_map.get(slug)
                        sname = skill_name_map.get(slug)
                        pdir = plugin_dir_map.get(pname) if pname else None
                        sibs = [d for d in plugin_skill_dirs.get(pname, []) if d != sdir] if pname else []
                        for bf in blocking_findings:
                            if _finding_targets_skill(bf["target"], slug, pname, skill_name=sname, skill_dir=sdir, plugin_dir=pdir, sibling_dirs=sibs):
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: cannot be STATIC_CLEAN with {bf['severity']} finding {bf.get('id', '?')!r} targeting {bf['target']!r}"
                                )
                    disp = s.get("disposition")
                    if not isinstance(disp, str) or disp not in VALID_DISPOSITIONS:
                        errors.append(f"audit_ledger.json skill {slug!r}: invalid disposition={disp!r}")
                missing = sorted(expected_slugs - seen_slugs)
                if missing:
                    errors.append(f"audit_ledger.json missing expected skills: {missing}")
                extra = sorted(seen_slugs - expected_slugs)
                if extra:
                    errors.append(f"audit_ledger.json contains unexpected skills: {extra}")
            if isinstance(findings, list) and findings:
                rem_path = audit_dir / "REMEDIATION_PLAN.md"
                if not rem_path.is_file() or rem_path.stat().st_size == 0:
                    errors.append("MISSING or empty REMEDIATION_PLAN.md (audit_ledger.json has findings)")
        except Exception as exc:
            errors.append(f"INVALID JSON in {ledger_path}: {exc}")
    return errors


def _verify_checkpoints(audit_dir: Path, expected_slugs: set[str]) -> list[str]:
    errors: list[str] = []
    cp_dir = audit_dir / "checkpoints"
    if not cp_dir.is_dir():
        errors.append(f"MISSING checkpoints directory for machine standard audit: {cp_dir}")
        return errors
    cp_files = sorted(cp_dir.glob("*.json"))
    if not cp_files:
        errors.append(f"NO checkpoint JSON files found in {cp_dir}")
        return errors

    covered: set[str] = set()
    for cf in cp_files:
        try:
            d = read_json_object(cf)
        except Exception as exc:
            errors.append(f"INVALID JSON in {cf}: {exc}")
            continue
        if not isinstance(d.get("lead"), str) or not d["lead"].strip():
            errors.append(f"{cf.name}: missing non-empty 'lead'")
        if d.get("status") != "DONE":
            errors.append(f"{cf.name}: status must be 'DONE' (got {d.get('status')!r})")
        sc = d.get("skills_completed")
        if not isinstance(sc, list) or any(not isinstance(x, str) or not x.strip() for x in sc):
            errors.append(f"{cf.name}: skills_completed must be a list of non-empty strings")
        else:
            covered.update(sc)
        fc = d.get("findings_count")
        if not isinstance(fc, dict):
            errors.append(f"{cf.name}: findings_count must be an object")
        else:
            for sev in VALID_SEVERITIES:
                val = fc.get(sev)
                if not is_int(val) or val < 0:
                    errors.append(f"{cf.name}: findings_count[{sev!r}] must be non-negative int (got {val!r})")

    missing = sorted(expected_slugs - covered)
    if missing:
        errors.append(f"checkpoints missing skills_completed coverage for: {missing}")
    return errors


VALID_STANDARD_CERTIFICATIONS = {"PRISTINE", "NEEDS_WORK"}


def _verify_standard_deliverables(
    audit_dir: Path,
    target_spec: str,
    expected_slugs: set[str],
    tdd_results: dict[str, dict[str, Any]],
    skill_plugin_map: dict[str, str | None],
    skill_dir_map: dict[str, Path] | None = None,
    skill_name_map: dict[str, str] | None = None,
    plugin_dir_map: dict[str, Path] | None = None,
    plugin_skill_dirs: dict[str, list[Path]] | None = None,
) -> list[str]:
    errors: list[str] = []
    for raw_req in (
        audit_dir / "raw" / "catalog_budget.json",
        audit_dir / "raw" / "lint.json",
        audit_dir / "raw" / "pre_hashes.json",
        audit_dir / "raw" / "post_hashes.json",
    ):
        if not raw_req.is_file() or raw_req.stat().st_size == 0:
            errors.append(f"MISSING or empty required Phase 0/4 artifact: {raw_req}")

    errors.extend(_verify_snapshot_pair(audit_dir, target_spec))
    budget_err = _validate_catalog_budget_json(audit_dir / "raw" / "catalog_budget.json")
    if budget_err:
        errors.append(budget_err)

    report_path = audit_dir / "MASTER_AUDIT_REPORT.md"
    if not report_path.is_file() or report_path.stat().st_size == 0:
        errors.append(f"MISSING or empty MASTER_AUDIT_REPORT.md: {report_path}")

    ledger_path = audit_dir / "audit_ledger.json"
    if not ledger_path.is_file():
        errors.append(f"MISSING required Phase 4 artifact: {ledger_path}")
    else:
        try:
            ledger = read_json_object(ledger_path)
            if ledger.get("depth") != "standard":
                errors.append(f"standard depth requires audit_ledger.json depth='standard' (got {ledger.get('depth')!r})")
            if ledger.get("target") != target_spec:
                errors.append(f"audit_ledger.json target mismatch: expected {target_spec!r}, got {ledger.get('target')!r}")
            findings = ledger.get("findings")
            errors.extend(_validate_findings_list(findings))
            blocking_findings = [
                f for f in (findings if isinstance(findings, list) else [])
                if isinstance(f, dict)
                and isinstance(f.get("severity"), str)
                and f["severity"] in BLOCKING_FINDING_SEVERITIES
                and isinstance(f.get("target"), str)
                and f["target"].strip()
            ]
            skills = ledger.get("skills")
            if not isinstance(skills, list):
                errors.append("audit_ledger.json missing required 'skills' list")
            else:
                seen_slugs: set[str] = set()
                for s in skills:
                    if not isinstance(s, dict):
                        errors.append("audit_ledger.json skills entries must be objects")
                        continue
                    slug = s.get("slug")
                    if not isinstance(slug, str) or not slug.strip():
                        errors.append("audit_ledger.json skill entry missing non-empty 'slug'")
                        continue
                    if slug in seen_slugs:
                        errors.append(f"audit_ledger.json duplicate skill slug: {slug!r}")
                    seen_slugs.add(slug)
                    cert = s.get("certification")
                    cert_valid = isinstance(cert, str) and cert in VALID_STANDARD_CERTIFICATIONS
                    if not cert_valid:
                        errors.append(f"audit_ledger.json skill {slug!r}: invalid standard certification={cert!r}")
                    pristine = s.get("pristine")
                    if not isinstance(pristine, bool):
                        errors.append(f"audit_ledger.json skill {slug!r}: standard depth requires boolean pristine (got {pristine!r})")
                    elif cert_valid and pristine != (cert == "PRISTINE"):
                        errors.append(f"audit_ledger.json skill {slug!r}: pristine={pristine!r} contradicts certification={cert!r}")
                    pname = skill_plugin_map.get(slug)
                    sdir = skill_dir_map.get(slug) if skill_dir_map else None
                    sname = skill_name_map.get(slug) if skill_name_map else None
                    pdir = plugin_dir_map.get(pname) if (plugin_dir_map and pname) else None
                    sibs = [d for d in plugin_skill_dirs.get(pname, []) if d != sdir] if (plugin_skill_dirs and pname) else []
                    targeted_bfs = [
                        bf for bf in blocking_findings
                        if _finding_targets_skill(bf["target"], slug, pname, skill_name=sname, skill_dir=sdir, plugin_dir=pdir, sibling_dirs=sibs)
                    ]
                    if pristine is True or cert == "PRISTINE":
                        for bf in targeted_bfs:
                            errors.append(
                                f"audit_ledger.json skill {slug!r}: cannot be PRISTINE/pristine=true with {bf['severity']} finding {bf.get('id', '?')!r} targeting {bf['target']!r}"
                            )
                    disp = s.get("disposition")
                    if not isinstance(disp, str) or disp not in VALID_DISPOSITIONS:
                        errors.append(f"audit_ledger.json skill {slug!r}: invalid disposition={disp!r}")
                    if slug in tdd_results:
                        tdd = tdd_results[slug]
                        if pristine != tdd.get("pristine"):
                            errors.append(f"audit_ledger.json skill {slug!r}: pristine={pristine!r} != tdd pristine={tdd.get('pristine')!r}")
                        if s.get("disposition") != tdd.get("disposition"):
                            errors.append(f"audit_ledger.json skill {slug!r}: disposition={s.get('disposition')!r} != tdd disposition={tdd.get('disposition')!r}")
                        for bf in targeted_bfs:
                            sev = bf.get("severity")
                            if sev in ("CRITICAL", "HIGH") and tdd.get("has_high_or_critical_finding") is not True:
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: has {sev} finding {bf.get('id', '?')!r} targeting {bf['target']!r} but tdd/{slug}.json has_high_or_critical_finding={tdd.get('has_high_or_critical_finding')!r}"
                                )
                            elif sev in ("MEDIUM", "LOW") and tdd.get("has_medium_or_low_finding") is not True:
                                errors.append(
                                    f"audit_ledger.json skill {slug!r}: has {sev} finding {bf.get('id', '?')!r} targeting {bf['target']!r} but tdd/{slug}.json has_medium_or_low_finding={tdd.get('has_medium_or_low_finding')!r}"
                                )
                missing = sorted(expected_slugs - seen_slugs)
                if missing:
                    errors.append(f"audit_ledger.json missing expected skills: {missing}")
                extra = sorted(seen_slugs - expected_slugs)
                if extra:
                    errors.append(f"audit_ledger.json contains unexpected skills: {extra}")

            if isinstance(findings, list) and findings:
                rem_path = audit_dir / "REMEDIATION_PLAN.md"
                if not rem_path.is_file() or rem_path.stat().st_size == 0:
                    errors.append("MISSING or empty REMEDIATION_PLAN.md (audit_ledger.json has findings)")
        except Exception as exc:
            errors.append(f"INVALID JSON in {ledger_path}: {exc}")

    if target_spec == "machine" and expected_slugs:
        domains_dir = audit_dir / "domains"
        if not domains_dir.is_dir():
            errors.append(f"MISSING domains directory for machine standard audit: {domains_dir}")
        else:
            non_empty_md = [f for f in domains_dir.glob("*.md") if f.is_file() and f.stat().st_size > 0]
            if not non_empty_md:
                errors.append(f"NO non-empty domain report .md files found in {domains_dir}")
    return errors


def _load_and_validate_inventory(
    args: argparse.Namespace,
) -> tuple[
    dict[str, Any],
    tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]],
    str,
    str,
    bool,
] | None:
    raw_harness_arg = getattr(args, "harness", None)
    req_harnesses: tuple[str, ...] | None = None
    if raw_harness_arg is not None:
        try:
            req_harnesses = parse_harnesses(raw_harness_arg)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return None
    audit_dir = Path(args.audit_dir)
    inv_path = audit_dir / "raw" / "inventory.json"
    if not inv_path.is_file():
        print(f"ERROR: missing inventory.json at {inv_path}", file=sys.stderr)
        return None

    try:
        inv = read_json_object(inv_path)
    except Exception as exc:
        print(f"ERROR: failed to parse inventory.json at {inv_path}: {exc}", file=sys.stderr)
        return None

    if req_harnesses is not None:
        raw_inv_harnesses = inv.get("harnesses")
        if "harnesses" not in inv or not isinstance(raw_inv_harnesses, (list, str)):
            print(
                f"ERROR: malformed or missing inventory.json harnesses: {raw_inv_harnesses!r}",
                file=sys.stderr,
            )
            return None
        try:
            inv_harnesses = parse_harnesses(raw_inv_harnesses)
        except ValueError as exc:
            print(f"ERROR: malformed inventory.json harnesses: {exc}", file=sys.stderr)
            return None
        if set(req_harnesses) != set(inv_harnesses):
            print(
                f"ERROR: --harness mismatch: requested {list(req_harnesses)} vs inventory.json {list(inv_harnesses)}",
                file=sys.stderr,
            )
            return None

    raw_ws_arg = getattr(args, "workspace", None)
    if raw_ws_arg is not None:
        inv_ws = inv.get("workspace")
        if inv_ws is None:
            print(
                f"ERROR: --workspace mismatch: requested {raw_ws_arg!r} vs inventory.json None",
                file=sys.stderr,
            )
            return None
        if not isinstance(inv_ws, str):
            print(f"ERROR: malformed inventory.json workspace: {inv_ws!r}", file=sys.stderr)
            return None
        req_ws_norm = _norm_resolved_path(Path(raw_ws_arg).expanduser())
        inv_ws_norm = _norm_resolved_path(Path(inv_ws))
        if req_ws_norm != inv_ws_norm:
            print(
                f"ERROR: --workspace mismatch: requested {str(Path(raw_ws_arg).expanduser().resolve(strict=False))!r} "
                f"vs inventory.json {inv_ws!r}",
                file=sys.stderr,
            )
            return None

    depth = args.depth
    include_disabled = bool(getattr(args, "include_disabled", False))
    target_spec = args.target if args.target is not None else (inv.get("target") or "machine")
    if isinstance(target_spec, str) and target_spec.strip().lower() == "machine":
        target_spec = "machine"

    try:
        inv_maps = _build_inventory_maps(inv)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return None

    return inv, inv_maps, target_spec, depth, include_disabled


def _resolve_expected_slugs(
    inv: dict[str, Any],
    target_spec: str,
    depth: str,
    include_disabled: bool,
) -> tuple[str, list[str]] | None:
    if target_spec != "machine":
        try:
            resolved = resolve_target(inv, target_spec)
        except (ValueError, LookupError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return None
        target_spec = resolved["spec"]
        if depth != "lite" and resolved["kind"] == "skill" and resolved["skills"][0].get("ownership") == "BUILTIN":
            print(f"ERROR: standard TDD verify does not apply to built-in skill {target_spec!r}", file=sys.stderr)
            return None
        if any(not isinstance(s, dict) or not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in resolved["skills"]):
            print("ERROR: malformed inventory.json: skill entry missing non-empty 'slug'", file=sys.stderr)
            return None
        if depth == "lite":
            return target_spec, [s["slug"] for s in resolved["skills"]]
        return target_spec, [s["slug"] for s in resolved["skills"] if s.get("ownership") != "BUILTIN"]

    raw_skills = inv.get("skills", [])
    if not isinstance(raw_skills, list) or any(not isinstance(s, dict) or not isinstance(s.get("slug"), str) or not s["slug"].strip() for s in raw_skills):
        print("ERROR: malformed inventory.json: 'skills' entries must be objects with non-empty 'slug'", file=sys.stderr)
        return None
    if any("enabled" in s and not isinstance(s["enabled"], bool) for s in raw_skills):
        print("ERROR: malformed inventory.json: skill 'enabled' must be boolean", file=sys.stderr)
        return None
    expected = [
        s["slug"]
        for s in raw_skills
        if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
    ]
    return target_spec, expected


def _validate_tdd_arms_and_ids(
    slug: str,
    red: dict[str, Any],
    green: dict[str, Any],
    trig: dict[str, Any],
    min_reps: int,
    global_ids: dict[str, str],
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    skill_ids: list[str] = []
    trig_ids = trig.get("conversation_ids")
    if not isinstance(trig_ids, list) or len(trig_ids) != 4:
        errors.append(f"{slug}: trigger_eval.conversation_ids must have exactly 4 items")
    else:
        for cid in trig_ids:
            if not isinstance(cid, str) or not _is_valid_cid(cid):
                errors.append(f"{slug}: trigger_eval.conversation_ids contains invalid ID: {cid!r}")
            else:
                skill_ids.append(cid)

    for arm_name, arm in (("red", red), ("green", green)):
        reps = arm.get("reps")
        passed = arm.get("passed")
        ids = arm.get("conversation_ids")
        if not is_int(reps) or reps < min_reps:
            errors.append(f"{slug}: {arm_name}.reps must be int >= {min_reps} (got {reps!r})")
        if not is_int(passed) or (is_int(reps) and not (0 <= passed <= reps)):
            errors.append(f"{slug}: {arm_name}.passed must be int in 0..reps (got {passed!r})")
        elif (reps == 3 and passed in (1, 2)) or (reps == 4 and passed == 2):
            errors.append(f"{slug}: {arm_name} split result ({passed}/{reps}) must escalate to >= 5 reps")
        if not isinstance(ids, list) or not ids:
            errors.append(f"{slug}: {arm_name}.conversation_ids must be a non-empty list")
        else:
            if is_int(reps) and len(ids) != reps:
                errors.append(f"{slug}: {arm_name}.conversation_ids length ({len(ids)}) != reps ({reps})")
            for cid in ids:
                if not isinstance(cid, str) or not _is_valid_cid(cid):
                    errors.append(f"{slug}: {arm_name}.conversation_ids contains invalid ID: {cid!r}")
                else:
                    skill_ids.append(cid)

    if is_int(red.get("reps")) and is_int(green.get("reps")) and red["reps"] != green["reps"]:
        errors.append(f"{slug}: red.reps ({red['reps']}) != green.reps ({green['reps']})")

    if len(skill_ids) != len({c.lower() for c in skill_ids}):
        errors.append(f"{slug}: duplicate conversation_ids detected within skill (case-insensitive)")
    seen_lower_skill: set[str] = set()
    for cid in skill_ids:
        cid_key = cid.lower()
        if cid_key in seen_lower_skill:
            continue
        seen_lower_skill.add(cid_key)
        if cid_key in global_ids:
            errors.append(f"{slug}: conversation_id {cid!r} reused from skill {global_ids[cid_key]!r}")
        else:
            global_ids[cid_key] = slug

    return skill_ids, errors


def _validate_tdd_pristine(
    slug: str,
    d: dict[str, Any],
    red: dict[str, Any],
    green: dict[str, Any],
    tp: Any,
    fp_val: Any,
    has_high_crit: Any,
    has_medium_or_low: Any,
    lint_error_msg: str | None,
    lint_finding_paths: list[Path],
    inv_maps: tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]],
) -> list[str]:
    skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs = inv_maps
    errors: list[str] = []
    g_reps = green.get("reps")
    g_passed = green.get("passed")
    r_passed = red.get("passed")
    loopholes = green.get("loopholes")
    if has_high_crit is True:
        errors.append(f"{slug}: pristine=true requires has_high_or_critical_finding=false")
    if has_medium_or_low is True:
        errors.append(f"{slug}: pristine=true requires has_medium_or_low_finding=false")
    if lint_error_msg:
        errors.append(f"{slug}: cannot verify pristine=true ({lint_error_msg})")
    elif _skill_has_lint_findings(
        slug,
        lint_finding_paths,
        skill_dir_map,
        skill_plugin_map,
        plugin_dir_map,
        plugin_skill_dirs,
    ):
        errors.append(f"{slug}: pristine=true requires 0 lint errors/warnings for this skill or its parent plugin in raw/lint.json")
    if d.get("verdict") != "PASS_STRONG":
        errors.append(f"{slug}: pristine=true requires verdict='PASS_STRONG' (got {d.get('verdict')!r})")
    if tp != 2 or fp_val != 0:
        errors.append(f"{slug}: pristine=true requires trigger_eval tp=2, fp=0 (got tp={tp!r}, fp={fp_val!r})")
    trig_ev = d.get("trigger_eval")
    misrouted_val = trig_ev.get("misrouted") if isinstance(trig_ev, dict) else None
    if not isinstance(misrouted_val, list) or len(misrouted_val) != 0:
        errors.append(f"{slug}: pristine=true requires trigger_eval.misrouted=[] (got {misrouted_val!r})")
    if not isinstance(loopholes, list) or len(loopholes) != 0:
        errors.append(f"{slug}: pristine=true requires green.loopholes=[]")
    if is_int(g_reps) and is_int(g_passed):
        req_pass = math.ceil(0.8 * g_reps) if g_reps >= 5 else g_reps
        if g_passed < req_pass:
            errors.append(f"{slug}: pristine=true requires green.passed >= {req_pass} for {g_reps} reps (got {g_passed})")
    if is_int(r_passed) and is_int(g_passed) and g_passed <= r_passed:
        errors.append(f"{slug}: pristine=true requires green.passed ({g_passed}) > red.passed ({r_passed})")
    return errors


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _validate_efficiency_block(slug: str, d: dict[str, Any]) -> list[str]:
    """Validate optional tdd/<slug>.json efficiency block (advisory, never blocks PRISTINE)."""
    if "efficiency" not in d or d["efficiency"] is None:
        return []
    eff = d["efficiency"]
    if not isinstance(eff, dict):
        return [f"{slug}: efficiency must be an object (got {type(eff).__name__})"]
    errs: list[str] = []
    for arm_key in ("red", "green"):
        if arm_key not in eff or eff[arm_key] is None:
            continue
        arm_obj = eff[arm_key]
        if not isinstance(arm_obj, dict):
            errs.append(f"{slug}: efficiency.{arm_key} must be an object (got {type(arm_obj).__name__})")
            continue
        for ckey in ("turns", "tool_calls", "est_tokens"):
            if ckey in arm_obj:
                val = arm_obj[ckey]
                if not is_int(val) or val < 0:
                    errs.append(f"{slug}: efficiency.{arm_key}.{ckey} must be non-negative int (got {val!r})")
    for ckey in ("turns", "tool_calls", "est_tokens"):
        if ckey in eff:
            val = eff[ckey]
            if not is_int(val) or val < 0:
                errs.append(f"{slug}: efficiency.{ckey} must be non-negative int (got {val!r})")
    if "token_source" in eff and eff["token_source"] not in ("native", "estimated"):
        errs.append(f"{slug}: efficiency.token_source must be 'native' or 'estimated' (got {eff['token_source']!r})")
    for dkey in ("delta_turns", "delta_tool_calls", "delta_est_tokens", "pass_gain_per_1k_tokens"):
        if dkey in eff and eff[dkey] is not None and not _is_finite_number(eff[dkey]):
            errs.append(f"{slug}: efficiency.{dkey} must be a finite number or null (got {eff[dkey]!r})")
    return errs


def _validate_tdd_checkpoint(
    slug: str,
    tdd_dir: Path,
    global_ids: dict[str, str],
    lint_error_msg: str | None,
    lint_finding_paths: list[Path],
    inv_maps: tuple[dict[str, Path], dict[str, str | None], dict[str, Path], dict[str, list[Path]]],
    check_adherence: bool,
) -> tuple[dict[str, Any] | None, list[str]]:
    if not slug or "/" in slug or "\\" in slug or ":" in slug or slug in (".", ".."):
        return None, [f"INVALID skill slug for TDD checkpoint path: {slug!r}"]
    fp = tdd_dir / f"{slug}.json"
    if not _path_within(fp, tdd_dir):
        return None, [f"INVALID skill slug escapes tdd_dir: {slug!r}"]
    if not fp.is_file():
        return None, [f"MISSING TDD checkpoint: {fp}"]
    try:
        d = read_json_object(fp)
    except Exception as exc:
        return None, [f"INVALID JSON in {fp}: {exc}"]

    errors: list[str] = []
    if d.get("slug") != slug:
        errors.append(f"{slug}: slug field ({d.get('slug')!r}) != filename stem ({slug!r})")
    errors.extend(_validate_schema_fields(d, slug, _TDD_TOP_SCHEMA))

    assertions = d.get("assertions")
    if (
        not isinstance(assertions, list)
        or not (3 <= len(assertions) <= 6)
        or any(not isinstance(a, str) or not a.strip() for a in assertions)
    ):
        errors.append(f"{slug}: assertions must be a list of 3..6 non-empty strings")

    has_high_crit = d.get("has_high_or_critical_finding")
    has_medium_or_low = d.get("has_medium_or_low_finding")
    min_reps = 5 if (d.get("skill_type") == "DISCIPLINE" or has_high_crit is True) else 3

    trig = d.get("trigger_eval") if isinstance(d.get("trigger_eval"), dict) else {}
    red = d.get("red") if isinstance(d.get("red"), dict) else {}
    green = d.get("green") if isinstance(d.get("green"), dict) else {}

    errors.extend(_validate_schema_fields(red, slug, _TDD_RED_SCHEMA, field_prefix="red."))
    errors.extend(_validate_schema_fields(trig, slug, _TDD_TRIG_SCHEMA, field_prefix="trigger_eval."))
    errors.extend(_validate_schema_fields(green, slug, _TDD_GREEN_SCHEMA, field_prefix="green."))
    tp = trig.get("tp")
    fp_val = trig.get("fp")

    skill_ids, arm_errors = _validate_tdd_arms_and_ids(slug, red, green, trig, min_reps, global_ids)
    errors.extend(arm_errors)

    if d.get("pristine") is True:
        errors.extend(
            _validate_tdd_pristine(
                slug,
                d,
                red,
                green,
                tp,
                fp_val,
                has_high_crit,
                has_medium_or_low,
                lint_error_msg,
                lint_finding_paths,
                inv_maps,
            )
        )

    if check_adherence:
        errors.extend(_validate_adherence_block(slug, d, green))

    errors.extend(_validate_efficiency_block(slug, d))

    # Exact per-conversation_id transcript presence check
    tr_dir = tdd_dir / slug
    if not tr_dir.is_dir():
        errors.append(f"{slug}: missing raw transcript directory {tr_dir}")
    else:
        for cid in sorted(set(skill_ids)):
            tf = tr_dir / f"{cid}.jsonl"
            if not tf.is_file():
                errors.append(f"{slug}: missing transcript file {tf.name}")
            elif tf.stat().st_size == 0:
                errors.append(f"{slug}: empty transcript file {tf.name}")
            else:
                try:
                    read_jsonl_records_strict(tf)
                except ValueError as exc:
                    errors.append(f"{slug}: invalid transcript file {tf.name}: {exc}")

    return d, errors


def cmd_verify(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir)
    loaded = _load_and_validate_inventory(args)
    if loaded is None:
        return 2
    inv, inv_maps, target_spec, depth, include_disabled = loaded

    resolved_scope = _resolve_expected_slugs(inv, target_spec, depth, include_disabled)
    if resolved_scope is None:
        return 2
    target_spec, expected = resolved_scope

    skill_name_map = {
        s["slug"]: s["name"]
        for s in inv.get("skills", [])
        if isinstance(s, dict) and isinstance(s.get("slug"), str) and s["slug"] and isinstance(s.get("name"), str) and s["name"]
    }

    if depth == "lite":
        errors = _verify_lite(audit_dir, target_spec, set(expected), inv_maps=inv_maps, skill_name_map=skill_name_map)
        result = {
            "status": "PASS" if not errors else "FAIL",
            "depth": "lite",
            "target": target_spec,
            "include_disabled": include_disabled,
            "error_count": len(errors),
            "errors": errors,
        }
        print(json.dumps(result, indent=2))
        return 0 if not errors else 1

    # Standard depth
    skill_dir_map, skill_plugin_map, plugin_dir_map, plugin_skill_dirs = inv_maps
    errors: list[str] = []
    lint_path = audit_dir / "raw" / "lint.json"
    lint_finding_paths, lint_error_msg = _load_lint_findings(lint_path, expected_target=target_spec)
    if lint_error_msg:
        errors.append(lint_error_msg)

    tdd_dir = audit_dir / "tdd"
    global_ids: dict[str, str] = {}
    tdd_results: dict[str, dict[str, Any]] = {}

    if tdd_dir.is_dir():
        expected_set = set(expected)
        for tf in sorted(tdd_dir.glob("*.json")):
            if tf.stem not in expected_set:
                errors.append(f"ORPHAN TDD checkpoint not in target scope: {tf.name}")

    check_adherence = bool(getattr(args, "adherence", True))
    for slug in expected:
        d, skill_errors = _validate_tdd_checkpoint(
            slug,
            tdd_dir,
            global_ids,
            lint_error_msg,
            lint_finding_paths,
            inv_maps,
            check_adherence,
        )
        if d is not None:
            tdd_results[slug] = d
        errors.extend(skill_errors)

    if target_spec == "machine" and expected:
        errors.extend(_verify_checkpoints(audit_dir, set(expected)))

    if args.check_deliverables:
        errors.extend(
            _verify_standard_deliverables(
                audit_dir,
                target_spec,
                set(expected),
                tdd_results,
                skill_plugin_map,
                skill_dir_map=skill_dir_map,
                skill_name_map=skill_name_map,
                plugin_dir_map=plugin_dir_map,
                plugin_skill_dirs=plugin_skill_dirs,
            )
        )

    result = {
        "status": "PASS" if not errors else "FAIL",
        "depth": "standard",
        "target": target_spec,
        "include_disabled": include_disabled,
        "check_deliverables": bool(args.check_deliverables),
        "expected_non_builtin_skills": len(expected),
        "error_count": len(errors),
        "errors": errors,
    }
    print(json.dumps(result, indent=2))
    return 0 if not errors else 1
