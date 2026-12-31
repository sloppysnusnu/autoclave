#!/usr/bin/env python3
"""Candidate description validation, YAML frontmatter rewriting, diffing, and atomic apply-with-lint."""

from __future__ import annotations

from collections import Counter
import difflib
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from types import ModuleType
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib import inventory as _lib_inventory, yaml_frontmatter as _lib_yaml_frontmatter  # noqa: E402

import desc_hygiene
from catalog import (
    DEFAULT_AUDIT_TOOLS,
    _LINE_BREAK_CHARS,
    _USE_WHEN_RE,
    _WORKFLOW_LEAK_RE,
    load_audit_tools,
    strip_negative_clauses,
)


def _format_yaml_description_lines(new_desc: str, eol: str) -> list[str]:
    """Emit safe YAML frontmatter description lines (folded >- block when long or special chars)."""
    cleaned = " ".join(new_desc.strip().split())
    needs_block = (
        len(cleaned) > 80
        or cleaned.lower() in ("null", "true", "false", "yes", "no", "on", "off", "~")
        or ": " in cleaned
        or ":\t" in cleaned
        or cleaned.endswith(":")
        or "#" in cleaned
        or '"' in cleaned
        or "'" in cleaned
        or cleaned.startswith(("-", "?", ":", "[", "]", "{", "}", ",", ">", "|", "*", "&", "!", "%", "@", "`"))
    )
    if not needs_block:
        return [f"description: {cleaned}{eol}"]
    wrapped = textwrap.wrap(
        cleaned,
        width=86,
        break_long_words=False,
        break_on_hyphens=False,
    )
    lines = [f"description: >-{eol}"]
    for w in wrapped:
        lines.append(f"  {w}{eol}")
    return lines


def check_candidate_hard(
    name: str,
    desc: str,
    audit_tools_path: Path | None = None,
) -> list[dict[str, str]]:
    """Run hard structural gates before spending subagent calls."""
    errors: list[dict[str, str]] = []
    if not isinstance(name, str) or not name.strip():
        errors.append({"code": "NAME_EMPTY", "message": "Skill name is empty."})
    name = name if isinstance(name, str) else ""
    safe_name = name
    if not isinstance(desc, str):
        errors.append({"code": "DESC_EMPTY", "message": "Description must be a non-empty string."})
        return errors
    cleaned = desc.strip()
    if not cleaned:
        errors.append({"code": "DESC_EMPTY", "message": "Description is empty."})
        return errors
    if len(cleaned) > 500:
        errors.append(
            {
                "code": "DESC_TOO_LONG",
                "message": f"Description is {len(cleaned)} chars (max 500).",
            }
        )
    combined = len(safe_name) + 2 + len(cleaned)
    if combined > 1024:
        errors.append(
            {
                "code": "COMBINED_TOO_LONG",
                "message": f"len(name) + 2 + len(desc) is {combined} chars (max 1024).",
            }
        )
    if not _USE_WHEN_RE.search(strip_negative_clauses(cleaned)):
        errors.append(
            {
                "code": "MISSING_USE_WHEN",
                "message": "Description must include third-person 'Use when...' framing.",
            }
        )
    if _WORKFLOW_LEAK_RE.search(cleaned):
        errors.append(
            {
                "code": "WORKFLOW_LEAKAGE",
                "message": "Description leaks internal step-by-step workflow ('first...then', 'step 1', 'phase 0/1').",
            }
        )
    if any(ch in desc for ch in _LINE_BREAK_CHARS) or any(ch in safe_name for ch in _LINE_BREAK_CHARS):
        errors.append(
            {
                "code": "INVALID_YAML_SCALAR",
                "message": "Candidate name and description must be single logical strings without embedded line breaks.",
            }
        )
    elif "\x00" in safe_name or "\ufeff" in safe_name or safe_name != safe_name.strip() or "\x00" in desc or "\ufeff" in desc:
        errors.append(
            {
                "code": "INVALID_YAML_SCALAR",
                "message": "Candidate name/description must not have leading/trailing whitespace (name), BOM, or NUL bytes.",
            }
        )
    else:
        fm_mod = load_audit_tools(audit_tools_path) if audit_tools_path is not None else _lib_yaml_frontmatter
        desc_lines = "".join(_format_yaml_description_lines(cleaned, "\n"))
        sample_fm = f"---\nname: {name}\n{desc_lines}---\n"
        parsed_map, _, fm_errs = fm_mod.parse_frontmatter_mapping(sample_fm)
        if fm_errs or parsed_map.get("name") != name.strip() or parsed_map.get("description") != " ".join(cleaned.split()):
            errors.append(
                {
                    "code": "INVALID_YAML_SCALAR",
                    "message": "Description or name failed YAML frontmatter round-trip parse.",
                }
            )
    return errors


def run_unslop_advisory(
    baseline_desc: str,
    candidate_desc: str,
    unslop_path: Path | None = None,
    disabled: bool = False,
) -> dict[str, Any]:
    """Run built-in portable desc_hygiene checker; name retained for backwards compatibility (--no-unslop off-switch)."""
    _ = unslop_path  # retained for backwards-compatible signature
    if disabled:
        return {"skipped": True, "reason": "disabled via --no-unslop"}
    return desc_hygiene.check_description_hygiene(baseline_desc, candidate_desc)


def _unquote_yaml_key(raw_key: str) -> str:
    k = raw_key.strip()
    if len(k) >= 2 and k[0] == '"' and k[-1] == '"':
        val, err = _lib_yaml_frontmatter._parse_yaml_double_quoted(k)
        if err is None and val is not None:
            return val
        raise ValueError(f"Malformed double-quoted YAML key {k!r}: {err}")
    if len(k) >= 2 and k[0] == "'" and k[-1] == "'":
        return k[1:-1].replace("''", "'")
    return k


def _rewrite_flow_mapping_description(fm_content: str, new_desc: str) -> str | None:
    """Rewrite description in a single- or multi-line YAML flow-mapping frontmatter block, or return None if not a flow mapping."""
    n = len(fm_content)
    pos = 0
    while pos < n:
        if fm_content[pos] in " \t\r\n":
            pos += 1
        elif fm_content[pos] == "#":
            while pos < n and fm_content[pos] not in "\r\n":
                pos += 1
        else:
            break
    if pos >= n or fm_content[pos] != "{":
        return None

    open_idx = pos
    # Locate matching closing '}' and collect top-level comma-separated entry spans
    depth = 0
    in_quote: str | None = None
    last_ns = ""
    closed_q = False
    colon_after_closed_q = False
    saw_sep = False
    i = open_idx
    entry_starts = [open_idx + 1]
    entry_spans: list[tuple[int, int]] = []
    close_idx = -1
    while i < n:
        ch = fm_content[i]
        if in_quote is not None:
            if in_quote == '"':
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_quote = None
                    last_ns = '"'
                    closed_q = True
                    colon_after_closed_q = False
                    saw_sep = False
            else:
                if ch == "'" and i + 1 < n and fm_content[i + 1] == "'":
                    i += 2
                    continue
                if ch == "'":
                    in_quote = None
                    last_ns = "'"
                    closed_q = True
                    colon_after_closed_q = False
                    saw_sep = False
            i += 1
            continue
        if ch == "#":
            # In YAML flow context, '#' starts a comment when preceded by whitespace (or start of line/block)
            if i == 0 or fm_content[i - 1] in " \t\r\n":
                while i < n and fm_content[i] not in "\r\n":
                    i += 1
                saw_sep = True
                continue
        if ch in " \t\r\n":
            saw_sep = True
            i += 1
            continue
        if ch in ('"', "'"):
            can_open = last_ns in ("", "{", "[", ",") or (
                last_ns == ":" and (saw_sep or colon_after_closed_q)
            )
            if can_open:
                in_quote = ch
            else:
                last_ns = ch
            closed_q = False
            colon_after_closed_q = False
            saw_sep = False
            i += 1
            continue
        elif ch in ("{", "["):
            depth += 1
            last_ns = ch
            closed_q = False
            colon_after_closed_q = False
            saw_sep = False
        elif ch in ("}", "]"):
            depth -= 1
            last_ns = ch
            closed_q = False
            colon_after_closed_q = False
            saw_sep = False
            if depth == 0 and ch == "}":
                close_idx = i
                entry_spans.append((entry_starts[-1], i))
                break
        elif ch == "," and depth == 1:
            entry_spans.append((entry_starts[-1], i))
            entry_starts.append(i + 1)
            last_ns = ","
            closed_q = False
            colon_after_closed_q = False
            saw_sep = False
        elif ch == ":":
            last_ns = ":"
            colon_after_closed_q = closed_q
            closed_q = False
            saw_sep = False
        else:
            last_ns = ch
            closed_q = False
            colon_after_closed_q = False
            saw_sep = False
        i += 1

    if close_idx == -1:
        raise ValueError("Unterminated YAML flow mapping in frontmatter.")

    # Verify only whitespace/comments follow the closing '}'
    tail_i = close_idx + 1
    while tail_i < n:
        ch = fm_content[tail_i]
        if ch in " \t\r\n":
            tail_i += 1
        elif ch == "#":
            while tail_i < n and fm_content[tail_i] not in "\r\n":
                tail_i += 1
        else:
            return None

    desc_val_span: tuple[int, int] | None = None
    for s_idx, e_idx in entry_spans:
        seg = fm_content[s_idx:e_idx]
        # Skip leading whitespace & comment lines inside this entry
        j = 0
        sn = len(seg)
        while j < sn:
            if seg[j] in " \t\r\n":
                j += 1
            elif seg[j] == "#":
                while j < sn and seg[j] not in "\r\n":
                    j += 1
            else:
                break
        if j >= sn:
            continue
        # Parse key token up to ':' outside quotes
        k_start = j
        k_quote: str | None = None
        k_was_quoted = False
        colon_rel = -1
        while j < sn:
            c = seg[j]
            if k_quote is not None:
                if k_quote == '"' and c == "\\" and j + 1 < sn:
                    j += 2
                    continue
                if k_quote == "'" and c == "'" and j + 1 < sn and seg[j + 1] == "'":
                    j += 2
                    continue
                if c == k_quote:
                    k_quote = None
                    k_was_quoted = True
                j += 1
                continue
            if c == "#" and (j == k_start or seg[j - 1] in " \t\r\n"):
                while j < sn and seg[j] not in "\r\n":
                    j += 1
                continue
            if c in ('"', "'"):
                if j == k_start:
                    k_quote = c
                j += 1
                continue
            elif c == ":":
                if k_was_quoted or j + 1 >= sn or seg[j + 1] in " \t\r\n,}]":
                    colon_rel = j
                    break
            j += 1
        if colon_rel == -1:
            continue
        raw_k_slice = _lib_yaml_frontmatter.flow._strip_flow_comments(seg[k_start:colon_rel]).strip()
        key_name = _unquote_yaml_key(raw_k_slice)
        if key_name == "description":
            if desc_val_span is not None:
                raise ValueError("Duplicate top-level 'description:' key in YAML frontmatter.")
            v_start = colon_rel + 1
            while v_start < sn:
                if seg[v_start] in " \t\r\n":
                    v_start += 1
                elif seg[v_start] == "#" and v_start > colon_rel + 1 and seg[v_start - 1] in " \t\r\n":
                    while v_start < sn and seg[v_start] not in "\r\n":
                        v_start += 1
                else:
                    break
            last_content_end = v_start
            # Skip internal '#' comments through EOL while tracking the last real value token
            # so trailing comments after the value are preserved without truncating multi-line values.
            vq: str | None = None
            v_last_ns = ":"
            v_closed_q = False
            v_colon_after_cq = False
            v_saw_sep = True
            vi = v_start
            while vi < sn:
                vc = seg[vi]
                if vq is not None:
                    if vq == '"' and vc == "\\" and vi + 1 < sn:
                        last_content_end = vi + 2
                        vi += 2
                        continue
                    if vq == "'" and vc == "'" and vi + 1 < sn and seg[vi + 1] == "'":
                        last_content_end = vi + 2
                        vi += 2
                        continue
                    if vc == vq:
                        vq = None
                        v_last_ns = vc
                        v_closed_q = True
                        v_colon_after_cq = False
                        v_saw_sep = False
                    last_content_end = vi + 1
                    vi += 1
                    continue
                if vc in " \t\r\n":
                    v_saw_sep = True
                    vi += 1
                    continue
                if vc in ('"', "'"):
                    can_open_v = v_last_ns in ("", "{", "[", ",") or (
                        v_last_ns == ":" and (v_saw_sep or v_colon_after_cq)
                    )
                    if can_open_v:
                        vq = vc
                    else:
                        v_last_ns = vc
                    v_closed_q = False
                    v_colon_after_cq = False
                    v_saw_sep = False
                    last_content_end = vi + 1
                    vi += 1
                    continue
                elif vc == "#" and vi > v_start and seg[vi - 1] in " \t\r\n":
                    while vi < sn and seg[vi] not in "\r\n":
                        vi += 1
                    v_saw_sep = True
                    continue
                elif vc == ":":
                    v_last_ns = ":"
                    v_colon_after_cq = v_closed_q
                    v_closed_q = False
                    v_saw_sep = False
                else:
                    v_last_ns = vc
                    v_closed_q = False
                    v_colon_after_cq = False
                    v_saw_sep = False
                last_content_end = vi + 1
                vi += 1
            v_end = last_content_end
            desc_val_span = (s_idx + v_start, s_idx + v_end)

    if desc_val_span is None:
        raise ValueError("No top-level 'description:' key found in YAML frontmatter.")

    cleaned = " ".join(new_desc.strip().split())
    scalar = json.dumps(cleaned, ensure_ascii=False)
    vs, ve = desc_val_span
    if vs == ve and vs > 0 and fm_content[vs - 1] == ":":
        scalar = " " + scalar
    return fm_content[:vs] + scalar + fm_content[ve:]


def _skip_description_value_lines(
    fm_lines: list[str],
    start_idx: int,
    val_rest: str,
    audit_mod: ModuleType,
    adv_flow: Any,
) -> int:
    """Advance past all continuation lines belonging to a top-level `description:` value."""
    i = start_idx
    if val_rest.startswith(('"', "'")) and hasattr(audit_mod, "advance_yaml_quote_state"):
        q_open = audit_mod.advance_yaml_quote_state(val_rest, val_rest[0], 1)
        while q_open is not None and i < len(fm_lines):
            q_open = audit_mod.advance_yaml_quote_state(fm_lines[i].rstrip("\r\n"), q_open, 0)
            i += 1
        return i
    if val_rest.startswith(("{", "[")) and hasattr(audit_mod, "advance_yaml_flow_and_quote_state"):
        fq_open, fd, f_can_q, f_prev_cq = adv_flow(val_rest, None, 0, 0, True, False)
        while (fq_open is not None or fd > 0) and i < len(fm_lines):
            fq_open, fd, f_can_q, f_prev_cq = adv_flow(
                fm_lines[i].rstrip("\r\n"), fq_open, fd, 0, f_can_q, f_prev_cq
            )
            i += 1
        return i
    if (val_rest == "" or val_rest.startswith("#")) and hasattr(audit_mod, "advance_yaml_quote_state"):
        peek = i
        while peek < len(fm_lines):
            p_line = fm_lines[peek]
            p_strip = p_line.lstrip(" \t")
            if p_strip.strip() == "" or p_strip.startswith("#"):
                peek += 1
                continue
            p_noeol = p_strip.rstrip("\r\n")
            if hasattr(audit_mod, "YAML_KEY_LINE_RE") and audit_mod.YAML_KEY_LINE_RE.match(p_noeol):
                break
            if (len(p_line) - len(p_strip)) > 0 and p_strip.startswith(('"', "'")):
                p_val = p_strip.rstrip("\r\n")
                q_open = audit_mod.advance_yaml_quote_state(p_val, p_val[0], 1)
                i = peek + 1
                while q_open is not None and i < len(fm_lines):
                    q_open = audit_mod.advance_yaml_quote_state(fm_lines[i].rstrip("\r\n"), q_open, 0)
                    i += 1
                return i
            if (
                (len(p_line) - len(p_strip)) > 0
                and p_strip.startswith(("{", "["))
                and hasattr(audit_mod, "advance_yaml_flow_and_quote_state")
            ):
                p_val = p_strip.rstrip("\r\n")
                fq_open, fd, f_can_q, f_prev_cq = adv_flow(p_val, None, 0, 0, True, False)
                i = peek + 1
                while (fq_open is not None or fd > 0) and i < len(fm_lines):
                    fq_open, fd, f_can_q, f_prev_cq = adv_flow(
                        fm_lines[i].rstrip("\r\n"), fq_open, fd, 0, f_can_q, f_prev_cq
                    )
                    i += 1
                return i
            break
        else:
            return peek
    allow_col0_seq = val_rest == "" or val_rest.startswith("#")
    is_block_scalar = bool(re.match(r"^[>|](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#.*)?[ \t]*$", val_rest))
    while i < len(fm_lines):
        nxt = fm_lines[i]
        if is_block_scalar and nxt.startswith((" ", "\t")) and nxt.lstrip(" \t").startswith("#"):
            i += 1
            continue
        if nxt.strip() == "" or nxt.lstrip(" \t").startswith("#"):
            j = i + 1
            while j < len(fm_lines) and (
                fm_lines[j].strip() == ""
                or (
                    fm_lines[j].lstrip(" \t").startswith("#")
                    and not (is_block_scalar and fm_lines[j].startswith((" ", "\t")))
                )
            ):
                j += 1
            if j < len(fm_lines) and (
                fm_lines[j].startswith((" ", "\t"))
                or (allow_col0_seq and (fm_lines[j].startswith(("- ", "-\t")) or fm_lines[j].rstrip("\r\n") == "-"))
            ):
                i = j
                continue
            break
        if nxt.startswith((" ", "\t")) or (
            allow_col0_seq and (nxt.startswith(("- ", "-\t")) or nxt.rstrip("\r\n") == "-")
        ):
            i += 1
            continue
        break
    return i


def _extract_top_level_desc(line_noeol: str, audit_mod: ModuleType) -> tuple[bool, str]:
    """Return `(is_desc_line, val_rest)` for a column-0 frontmatter line."""
    km_top = audit_mod.YAML_KEY_LINE_RE.match(line_noeol) if hasattr(audit_mod, "YAML_KEY_LINE_RE") else None
    if km_top:
        if km_top.group(1) is not None:
            top_key = _unquote_yaml_key(f'"{km_top.group(1)}"')
        elif km_top.group(2) is not None:
            top_key = _unquote_yaml_key(f"'{km_top.group(2)}'")
        else:
            top_key = (km_top.group(3) or "").strip()
        if top_key == "description":
            return True, (km_top.group(4) or "").strip()
        return False, ""
    m_desc = re.match(r"""^(?:description|"description"|'description')[ \t]*:[ \t]*(.*)$""", line_noeol)
    if m_desc:
        return True, m_desc.group(1).strip()
    return False, ""


def replace_frontmatter_description(
    raw_text: str,
    new_desc: str,
    audit_mod: ModuleType | None = None,
) -> str:
    """Line-by-line indentation state machine to replace YAML frontmatter description safely."""
    if not isinstance(new_desc, str) or not new_desc.strip():
        raise ValueError("Replacement description cannot be empty.")
    if any(ch in new_desc for ch in _LINE_BREAK_CHARS):
        raise ValueError("Replacement description must be a single logical string without embedded line breaks.")
    if "\x00" in new_desc:
        raise ValueError("Replacement description must not contain NUL bytes.")
    if "\ufeff" in new_desc:
        raise ValueError("Replacement description must not contain BOM characters.")
    if audit_mod is None:
        audit_mod = _lib_yaml_frontmatter

    bom = "\ufeff" if raw_text.startswith("\ufeff") else ""
    body_text = raw_text[1:] if bom else raw_text
    if hasattr(audit_mod, "split_frontmatter_block"):
        fm_body, fm_len, unclosed = audit_mod.split_frontmatter_block(body_text)
        if fm_body is None:
            if unclosed:
                raise ValueError("Missing closing YAML frontmatter delimiter '---' or '...'.")
            raise ValueError("Missing opening YAML frontmatter delimiter '---'.")
        fm_block_lines = re.findall(r"[^\r\n]*(?:\r\n|\n|\r)|[^\r\n]+", body_text[:fm_len])
        opening_line = fm_block_lines[0]
        closing_line = fm_block_lines[-1]
        fm_lines = fm_block_lines[1:-1]
        tail_text = body_text[fm_len:]
    else:
        lines = body_text.splitlines(keepends=True)
        if not lines or not re.fullmatch(r"---[ \t]*", lines[0].rstrip("\r\n")):
            raise ValueError("Missing opening YAML frontmatter delimiter '---'.")
        closing_idx = -1
        for i in range(1, len(lines)):
            if re.fullmatch(r"(?:---|\.\.\.)[ \t]*", lines[i].rstrip("\r\n")):
                closing_idx = i
                break
        if closing_idx == -1:
            raise ValueError("Missing closing YAML frontmatter delimiter '---' or '...'.")
        opening_line = lines[0]
        closing_line = lines[closing_idx]
        fm_lines = lines[1:closing_idx]
        tail_text = "".join(lines[closing_idx + 1 :])
    eol = "\r\n" if opening_line.endswith("\r\n") else ("\r" if opening_line.endswith("\r") else "\n")
    flow_updated = _rewrite_flow_mapping_description("".join(fm_lines), new_desc)
    if flow_updated is not None:
        updated = "".join([opening_line, flow_updated, closing_line, tail_text])
        parsed_map, _, fm_errs = audit_mod.parse_frontmatter_mapping(updated)
        expected = " ".join(new_desc.strip().split())
        if fm_errs or parsed_map.get("description", "") != expected:
            raise ValueError(
                f"YAML round-trip verification failed: expected {expected!r}, parsed {parsed_map.get('description', '')!r}, errors={fm_errs!r}."
            )
        return bom + updated

    def _adv_flow(
        s: str, q: str | None, d: int, idx_s: int, can_q: bool, prev_cq: bool
    ) -> tuple[str | None, int, bool, bool]:
        if hasattr(audit_mod, "advance_yaml_flow_and_quote_state_ex"):
            return audit_mod.advance_yaml_flow_and_quote_state_ex(s, q, d, idx_s, can_q, prev_cq)
        return _lib_yaml_frontmatter.advance_yaml_flow_and_quote_state_ex(s, q, d, idx_s, can_q, prev_cq)

    new_fm: list[str] = []
    i = 0
    replaced = False
    in_quote: str | None = None
    flow_depth = 0
    flow_can_quote = True
    flow_prev_closed_q = False
    sub_block_scalar = False
    sub_block_indent = 0
    sub_pending = False
    sub_pending_indent = 0
    in_other_block = False
    while i < len(fm_lines):
        line = fm_lines[i]
        line_noeol = line.rstrip("\r\n")
        if in_quote is not None or flow_depth > 0:
            if hasattr(audit_mod, "advance_yaml_flow_and_quote_state"):
                if flow_depth > 0:
                    in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _adv_flow(
                        line_noeol, in_quote, flow_depth, 0, flow_can_quote, flow_prev_closed_q
                    )
                else:
                    in_quote = audit_mod.advance_yaml_quote_state(line_noeol, in_quote, 0)
            new_fm.append(line)
            i += 1
            continue
        stripped = line.lstrip(" \t")
        indent = len(line) - len(stripped)
        if in_other_block:
            if sub_block_scalar:
                if stripped.strip() == "" or indent > sub_block_indent:
                    new_fm.append(line)
                    i += 1
                    continue
                sub_block_scalar = False
            if stripped.strip() == "" or stripped.startswith("#"):
                new_fm.append(line)
                i += 1
                continue
            if indent > 0 or re.match(r"^-(?:[ \t]|$)", stripped):
                ls_n = stripped.rstrip("\r\n")
                sub_v = ""
                next_sub_pending = False
                next_sub_pending_indent = indent
                is_seq_line = ls_n.startswith(("- ", "-\t")) or ls_n == "-"
                has_key_on_line = False
                if is_seq_line:
                    seq_cur = ls_n
                    last_dash = indent
                    while seq_cur.startswith(("- ", "-\t")):
                        last_dash = indent + (len(ls_n) - len(seq_cur))
                        seq_cur = seq_cur[1:].lstrip(" \t")
                    if seq_cur == "" or seq_cur == "-" or seq_cur.startswith("#"):
                        next_sub_pending = True
                        next_sub_pending_indent = (
                            (indent + (len(ls_n) - len(seq_cur))) if seq_cur == "-" else last_dash
                        )
                    else:
                        sub_v = seq_cur
                        sub_blk_is_key = False
                        if hasattr(audit_mod, "YAML_KEY_LINE_RE"):
                            m_sn_seq = audit_mod.YAML_KEY_LINE_RE.match(sub_v)
                            if m_sn_seq:
                                _, sub_v, _ = audit_mod.extract_yaml_key_and_val(m_sn_seq)
                                sub_blk_is_key = True
                                has_key_on_line = True
                        if sub_v == "" or sub_v.startswith("#"):
                            next_sub_pending = True
                            next_sub_pending_indent = (indent + (len(ls_n) - len(seq_cur))) if sub_blk_is_key else last_dash
                elif hasattr(audit_mod, "YAML_KEY_LINE_RE"):
                    m_sn = audit_mod.YAML_KEY_LINE_RE.match(ls_n)
                    if m_sn:
                        _, sub_v, _ = audit_mod.extract_yaml_key_and_val(m_sn)
                        has_key_on_line = True
                        if sub_v == "" or sub_v.startswith("#"):
                            next_sub_pending = True
                            next_sub_pending_indent = indent
                    elif sub_pending:
                        sub_v = ls_n
                elif sub_pending:
                    sub_v = ls_n
                prev_sub_pending = sub_pending
                prev_sub_pending_indent = sub_pending_indent
                sub_pending = next_sub_pending
                sub_pending_indent = next_sub_pending_indent
                if re.match(r"^[>|](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#.*)?[ \t]*$", sub_v):
                    sub_block_scalar = True
                    if is_seq_line:
                        sub_block_indent = (indent + (len(ls_n) - len(seq_cur))) if sub_blk_is_key else last_dash
                    elif (not has_key_on_line) and prev_sub_pending:
                        sub_block_indent = prev_sub_pending_indent
                    else:
                        sub_block_indent = indent
                elif hasattr(audit_mod, "advance_yaml_flow_and_quote_state"):
                    if sub_v.startswith(('"', "'")):
                        in_quote = audit_mod.advance_yaml_quote_state(sub_v, sub_v[0], 1)
                    elif sub_v.startswith(("{", "[")):
                        in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _adv_flow(sub_v, None, 0, 0, True, False)
                new_fm.append(line)
                i += 1
                continue
            in_other_block = False
            sub_pending = False
            sub_pending_indent = 0
        if indent == 0 and (stripped.startswith(("- ", "-\t")) or stripped.rstrip("\r\n") == "-"):
            raw_s0 = stripped.rstrip("\r\n")
            seq_cur0 = raw_s0
            last_dash0 = 0
            while seq_cur0.startswith(("- ", "-\t")):
                last_dash0 = len(raw_s0) - len(seq_cur0)
                seq_cur0 = seq_cur0[1:].lstrip(" \t")
            sub_v0 = seq_cur0
            sub_blk0_is_key = False
            if hasattr(audit_mod, "YAML_KEY_LINE_RE") and sub_v0 and sub_v0 != "-" and not sub_v0.startswith("#"):
                m_s0 = audit_mod.YAML_KEY_LINE_RE.match(sub_v0)
                if m_s0:
                    _, sub_v0, _ = audit_mod.extract_yaml_key_and_val(m_s0)
                    sub_blk0_is_key = True
            if sub_v0 == "" or sub_v0 == "-" or sub_v0.startswith("#"):
                in_other_block = True
                sub_pending = True
                sub_pending_indent = (
                    (len(raw_s0) - len(seq_cur0))
                    if (sub_blk0_is_key or sub_v0 == "-")
                    else last_dash0
                )
                sub_block_scalar = False
            elif re.match(r"^[>|](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#.*)?[ \t]*$", sub_v0):
                in_other_block = True
                sub_block_scalar = True
                sub_block_indent = (len(raw_s0) - len(seq_cur0)) if sub_blk0_is_key else last_dash0
            elif hasattr(audit_mod, "advance_yaml_flow_and_quote_state"):
                if sub_v0.startswith(('"', "'")):
                    in_quote = audit_mod.advance_yaml_quote_state(sub_v0, sub_v0[0], 1)
                elif sub_v0.startswith(("{", "[")):
                    in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _adv_flow(sub_v0, None, 0, 0, True, False)
            new_fm.append(line)
            i += 1
            continue
        is_desc_line, val_rest = _extract_top_level_desc(line_noeol, audit_mod) if indent == 0 else (False, "")
        if is_desc_line:
            if replaced:
                raise ValueError("Duplicate top-level 'description:' key in YAML frontmatter.")
            replaced = True
            new_fm.extend(_format_yaml_description_lines(new_desc, eol))
            i = _skip_description_value_lines(fm_lines, i + 1, val_rest, audit_mod, _adv_flow)
            continue
        if indent == 0 and hasattr(audit_mod, "YAML_KEY_LINE_RE") and hasattr(audit_mod, "advance_yaml_flow_and_quote_state"):
            km_other = audit_mod.YAML_KEY_LINE_RE.match(line_noeol)
            if km_other:
                _, vr_other, _ = audit_mod.extract_yaml_key_and_val(km_other)
                if vr_other.startswith(('"', "'")):
                    in_quote = audit_mod.advance_yaml_quote_state(vr_other, vr_other[0], 1)
                elif vr_other.startswith(("{", "[")):
                    in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _adv_flow(vr_other, None, 0, 0, True, False)
                elif vr_other == "" or vr_other.startswith("#"):
                    in_other_block = True
                    sub_pending = True
                    sub_pending_indent = 0
                    sub_block_scalar = False
        new_fm.append(line)
        i += 1

    if not replaced:
        raise ValueError("No top-level 'description:' key found in YAML frontmatter.")

    updated = "".join([opening_line, *new_fm, closing_line, tail_text])
    parsed_map, _, fm_errs = audit_mod.parse_frontmatter_mapping(updated)
    expected = " ".join(new_desc.strip().split())
    if fm_errs or parsed_map.get("description", "") != expected:
        raise ValueError(
            f"YAML round-trip verification failed: expected {expected!r}, parsed {parsed_map.get('description', '')!r}, errors={fm_errs!r}."
        )
    return bom + updated


def unified_diff_text(before: str, after: str, path_label: str) -> str:
    diff_lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{path_label}",
        tofile=f"b/{path_label}",
    )
    return "".join(diff_lines)


def _validate_safe_slug(slug: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", slug) or ".." in slug:
        raise ValueError(f"Unsafe or invalid skill slug for lint output filename: {slug!r}")
    return slug


def apply_description_and_lint(
    skill_path: Path,
    slug: str,
    new_desc: str,
    out_dir: Path,
    audit_tools_path: Path | None = None,
    home: Path | None = None,
    owners: list[str] | None = None,
    harnesses: str = "antigravity",
    workspace: Path | None = None,
) -> dict[str, Any]:
    """Atomically apply YAML description update, lint, and roll back if lint fails."""
    safe_slug = _validate_safe_slug(slug)
    p = Path(skill_path)
    audit_path = Path(audit_tools_path) if audit_tools_path is not None else DEFAULT_AUDIT_TOOLS
    audit_mod = load_audit_tools(audit_tools_path) if audit_tools_path is not None else None
    inv_mod = audit_mod if audit_mod is not None else _lib_inventory
    fm_mod = audit_mod if audit_mod is not None else _lib_yaml_frontmatter

    harness_list = inv_mod.parse_harnesses(harnesses) if hasattr(inv_mod, "parse_harnesses") else None
    scan_kwargs: dict[str, Any] = {}
    if harness_list is not None:
        scan_kwargs["harnesses"] = harness_list
    if workspace is not None:
        scan_kwargs["workspace"] = Path(workspace).expanduser()
    inv_check, _ = inv_mod.scan_inventory(
        Path(home).expanduser() if home is not None else Path.home(),
        list(owners or []),
        **scan_kwargs,
    )
    resolved_check = inv_mod.resolve_target(inv_check, f"skill:{safe_slug}")
    resolved_skill = resolved_check["skills"][0]
    resolved_skill_path = Path(resolved_skill["path"]).resolve()
    if resolved_skill_path != p.resolve():
        raise ValueError(
            f"Slug 'skill:{safe_slug}' resolves to {resolved_skill_path}, which does not match --skill-path {p.resolve()}."
        )
    ownership = resolved_skill.get("ownership", "UNKNOWN")
    if ownership != "OWNED":
        raise ValueError(
            f"Refusing to apply description to non-OWNED skill '{safe_slug}' (ownership={ownership})."
        )

    before_bytes = p.read_bytes()
    before = before_bytes.decode("utf-8")
    after = replace_frontmatter_description(before, new_desc, fm_mod)

    def _error_multiset(findings_list: list[dict[str, Any]]) -> Counter[tuple[str, str, str]]:
        counts: Counter[tuple[str, str, str]] = Counter()
        for f in findings_list:
            if str(f.get("severity", "")).upper() != "ERROR":
                continue
            raw_p = str(f.get("path", ""))
            try:
                norm_p = os.path.normcase(str(Path(raw_p).resolve(strict=False))) if raw_p else ""
            except OSError:
                norm_p = os.path.normcase(raw_p)
            counts[(str(f.get("code", "")), norm_p, str(f.get("message", "")))] += 1
        return counts

    def _run_lint(target_out: Path, *, rollback_on_err: bool) -> dict[str, Any]:
        if target_out.exists():
            target_out.unlink()
        cmd = [
            sys.executable,
            "-B",
            str(audit_path),
            "lint",
            "--target",
            f"skill:{safe_slug}",
            "--skip-external-syntax",
            "--skip-security-deep",
            "--skip-mcp-deep",
            "--out",
            str(target_out),
        ]
        if home is not None:
            cmd.extend(["--home", str(home)])
        if harnesses and harnesses != "antigravity":
            cmd.extend(["--harness", str(harnesses)])
        if workspace is not None:
            cmd.extend(["--workspace", str(workspace)])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        except (subprocess.TimeoutExpired, OSError) as exc:
            if rollback_on_err:
                _rollback()
                raise RuntimeError(f"audit_tools.py lint failed ({exc}); rolled back {p}.") from exc
            raise RuntimeError(f"audit_tools.py baseline lint failed ({exc}); {p} was not modified.") from exc
        if proc.returncode not in (0, 1) or not target_out.is_file():
            if rollback_on_err:
                _rollback()
                raise RuntimeError(
                    f"audit_tools.py lint exited {proc.returncode} without writing {target_out}; rolled back {p}: {proc.stderr.strip()}"
                )
            raise RuntimeError(
                f"audit_tools.py baseline lint exited {proc.returncode} without writing {target_out}: {proc.stderr.strip()}"
            )
        try:
            data = json.loads(target_out.read_text(encoding="utf-8-sig"))
            if not isinstance(data, dict):
                raise ValueError(f"Expected JSON object, got {type(data).__name__}")
            raw_err_cnt = data.get("error_count")
            raw_warn_cnt = data.get("warning_count")
            if not isinstance(raw_err_cnt, int) or isinstance(raw_err_cnt, bool):
                raise ValueError(f"Missing or non-int 'error_count' in {target_out}")
            if not isinstance(raw_warn_cnt, int) or isinstance(raw_warn_cnt, bool):
                raise ValueError(f"Missing or non-int 'warning_count' in {target_out}")
            flist = data.get("findings", [])
            if not isinstance(flist, list):
                raise ValueError(f"Expected 'findings' list, got {type(flist).__name__}")
            if any(not isinstance(item, dict) for item in flist):
                raise ValueError("Expected every item in 'findings' to be a JSON object")
        except (OSError, UnicodeDecodeError, ValueError, TypeError, AttributeError) as exc:
            if rollback_on_err:
                _rollback()
                raise RuntimeError(f"audit_tools.py lint produced invalid JSON at {target_out} ({exc}); rolled back {p}.") from exc
            raise RuntimeError(f"audit_tools.py baseline lint produced invalid JSON at {target_out} ({exc}); {p} was not modified.") from exc
        return data

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    pre_lint_out = out_dir / f"pre_lint_{safe_slug}.json"
    lint_out = out_dir / f"post_lint_{safe_slug}.json"

    def _rollback() -> None:
        rb_tmp = p.with_name(f".{p.name}.{os.getpid()}.rb_tmp")
        try:
            rb_tmp.write_bytes(before_bytes)
            os.replace(rb_tmp, p)
        finally:
            if rb_tmp.exists():
                rb_tmp.unlink()

    pre_lint_data = _run_lint(pre_lint_out, rollback_on_err=False)
    pre_errors = _error_multiset(pre_lint_data.get("findings", []))

    tmp_path = p.with_name(f".{p.name}.{os.getpid()}.opt_tmp")
    try:
        tmp_path.write_text(after, encoding="utf-8", newline="")
        os.replace(tmp_path, p)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    lint_data = _run_lint(lint_out, rollback_on_err=True)
    error_count = lint_data["error_count"]
    warning_count = lint_data["warning_count"]
    findings = lint_data.get("findings", [])
    post_errors = _error_multiset(findings)
    new_errors = post_errors - pre_errors
    new_error_count = sum(new_errors.values())
    fm_warnings = [
        f
        for f in findings
        if str(f.get("code", "")).startswith("FM_")
        or str(f.get("code", "")) in ("MISSING_FM_NAME", "MISSING_FM_DESC")
    ]

    ok = new_error_count == 0 and len(fm_warnings) == 0
    rolled_back = False
    if not ok:
        _rollback()
        rolled_back = True
    return {
        "ok": ok,
        "rolled_back": rolled_back,
        "skill_path": str(p),
        "pre_lint_out": str(pre_lint_out),
        "lint_out": str(lint_out),
        "lint_error_count": error_count,
        "new_error_count": new_error_count,
        "lint_warning_count": warning_count,
        "fm_warnings": fm_warnings,
    }
