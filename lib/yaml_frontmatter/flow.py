#!/usr/bin/env python3
"""YAML 1.2 flow sequence and flow mapping validators/parsers (stdlib only)."""

from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True

from .scalars import (
    _is_flow_quote_start,
    _next_yaml_eol,
    _parse_yaml_double_quoted,
    _parse_yaml_single_quoted,
)

def _validate_flow_sequence(s: str, _depth: int = 0) -> list[str]:
    """Validate YAML flow sequence `[...]` brackets, quotes, commas, and nested flow collections."""
    if _depth >= 8:
        return ["Flow nesting depth exceeds maximum allowed (8)"]
    s_clean = s.strip()
    if not s_clean.startswith("["):
        return ["Invalid flow sequence (missing '[')"]
    seq_stack: list[str] = []
    seq_q: str | None = None
    seq_can_q = True
    seq_closed_q = False
    seq_matching = {"}": "{", "]": "["}
    si = 0
    close_pos = -1
    while si < len(s_clean):
        sc = s_clean[si]
        if seq_q == '"':
            if sc == "\\" and si + 1 < len(s_clean):
                si += 2
                continue
            if sc == '"':
                seq_q = None
                seq_can_q = False
                seq_closed_q = True
        elif seq_q == "'":
            if sc == "'" and si + 1 < len(s_clean) and s_clean[si + 1] == "'":
                si += 2
                continue
            if sc == "'":
                seq_q = None
                seq_can_q = False
                seq_closed_q = True
        else:
            if sc == "#" and (si == 0 or s_clean[si - 1] in (" ", "\t", "\n", "\r")):
                eol_i, next_si = _next_yaml_eol(s_clean, si)
                if eol_i == -1:
                    break
                si = next_si
                continue
            if sc in ('"', "'"):
                if seq_can_q:
                    seq_q = sc
                else:
                    seq_can_q = False
                seq_closed_q = False
            elif sc in ("{", "["):
                seq_stack.append(sc)
                seq_can_q = True
                seq_closed_q = False
            elif sc in ("}", "]"):
                if not seq_stack or seq_stack[-1] != seq_matching[sc]:
                    return ["Unbalanced or mismatched brackets in flow sequence"]
                seq_stack.pop()
                seq_can_q = False
                seq_closed_q = False
                if not seq_stack:
                    close_pos = si
                    raw_tail = s_clean[si + 1 :]
                    tail = raw_tail.strip()
                    if tail:
                        if not (raw_tail[0] in (" ", "\t", "\n", "\r") and tail.startswith("#")):
                            return ["Unexpected trailing content after closing ']' in flow sequence"]
                        # Verify no non-comment lines follow after the comment's newline (YAML 1.2 line breaks only)
                        for tln in re.split(r"\r\n|\n|\r", tail)[1:]:
                            ts = tln.strip()
                            if ts and not ts.startswith("#"):
                                return ["Unexpected trailing content after closing ']' in flow sequence"]
                    break
            elif sc == ",":
                seq_can_q = True
                seq_closed_q = False
            elif sc == ":":
                seq_can_q = seq_closed_q or si + 1 >= len(s_clean) or s_clean[si + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                seq_closed_q = False
            elif sc not in (" ", "\t", "\n", "\r"):
                seq_can_q = False
                seq_closed_q = False
        si += 1
    if seq_q is not None or seq_stack or close_pos == -1:
        return ["Unclosed flow sequence '[' in frontmatter"]
    inner = s_clean[1:close_pos]
    if not _strip_flow_comments(inner, allow_leading_comment=False).strip():
        return []
    entries: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    in_can_q = True
    in_closed_q = False
    depth = 0
    ei = 0
    while ei < len(inner):
        ch = inner[ei]
        if in_q == '"':
            buf.append(ch)
            if ch == "\\" and ei + 1 < len(inner):
                buf.append(inner[ei + 1])
                ei += 2
                continue
            if ch == '"':
                in_q = None
                in_can_q = False
                in_closed_q = True
        elif in_q == "'":
            buf.append(ch)
            if ch == "'" and ei + 1 < len(inner) and inner[ei + 1] == "'":
                buf.append("'")
                ei += 2
                continue
            if ch == "'":
                in_q = None
                in_can_q = False
                in_closed_q = True
        else:
            if ch == "#" and ei > 0 and inner[ei - 1] in (" ", "\t", "\n", "\r"):
                eol_i, next_ei = _next_yaml_eol(inner, ei)
                if eol_i == -1:
                    break
                buf.append("\n")
                ei = next_ei
                continue
            if ch in ('"', "'"):
                if in_can_q:
                    in_q = ch
                else:
                    in_can_q = False
                in_closed_q = False
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                in_can_q = True
                in_closed_q = False
                buf.append(ch)
            elif ch in ("]", "}"):
                depth -= 1
                in_can_q = False
                in_closed_q = False
                buf.append(ch)
            elif ch == "," and depth == 0:
                entries.append("".join(buf).strip())
                buf = []
                in_can_q = True
                in_closed_q = False
            else:
                if ch == ",":
                    in_can_q = True
                    in_closed_q = False
                elif ch == ":":
                    in_can_q = in_closed_q or ei + 1 >= len(inner) or inner[ei + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                    in_closed_q = False
                elif ch not in (" ", "\t", "\n", "\r"):
                    in_can_q = False
                    in_closed_q = False
                buf.append(ch)
        ei += 1
    entries.append("".join(buf).strip())
    errs: list[str] = []
    for idx_e, ent in enumerate(entries):
        if not ent:
            if idx_e == len(entries) - 1 and len(entries) > 1 and entries[idx_e - 1]:
                continue
            errs.append("Empty entry (consecutive or leading comma) in flow sequence")
            continue
        if ent.startswith('"'):
            _, qerr = _parse_yaml_double_quoted(ent)
            if qerr:
                errs.append(qerr)
        elif ent.startswith("'"):
            _, qerr = _parse_yaml_single_quoted(ent)
            if qerr:
                errs.append(qerr)
        elif ent.startswith("{"):
            _, merrs = _parse_flow_mapping(ent, _depth + 1)
            errs.extend(merrs)
        elif ent.startswith("["):
            errs.extend(_validate_flow_sequence(ent, _depth + 1))
        else:
            if ": " in ent or ":\t" in ent or ":\n" in ent or ":\r" in ent or ent.endswith(":"):
                errs.append(f"Unquoted ':' in flow sequence entry {ent!r}")
    return errs


def _strip_flow_comments(text: str, *, allow_leading_comment: bool = True) -> str:
    """Strip `# comment` outside quotes while preserving quote/flow state across lines."""
    stripped_chars: list[str] = []
    in_q: str | None = None
    can_q = True
    closed_q = False
    j = 0
    n_t = len(text)
    while j < n_t:
        c = text[j]
        if in_q == '"':
            stripped_chars.append(c)
            if c == "\\" and j + 1 < n_t:
                stripped_chars.append(text[j + 1])
                j += 2
                continue
            if c == '"':
                in_q = None
                can_q = False
                closed_q = True
        elif in_q == "'":
            stripped_chars.append(c)
            if c == "'" and j + 1 < n_t and text[j + 1] == "'":
                stripped_chars.append("'")
                j += 2
                continue
            if c == "'":
                in_q = None
                can_q = False
                closed_q = True
        else:
            if c in ('"', "'"):
                if can_q:
                    in_q = c
                else:
                    can_q = False
                closed_q = False
                stripped_chars.append(c)
            elif c == "#" and ((j == 0 and allow_leading_comment) or (j > 0 and text[j - 1] in (" ", "\t", "\n", "\r"))):
                while j < n_t and text[j] not in ("\n", "\r"):
                    j += 1
                continue
            else:
                if c in ("{", "[", ","):
                    can_q = True
                    closed_q = False
                elif c == ":":
                    can_q = closed_q or j + 1 >= n_t or text[j + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                    closed_q = False
                elif c not in (" ", "\t", "\n", "\r"):
                    can_q = False
                    closed_q = False
                stripped_chars.append(c)
        j += 1
    return "".join(stripped_chars)


def _check_flow_balance(s: str, *, strict_mismatch: bool = True) -> str | None:
    """Verify bracket/brace balance and no trailing content after the outer closer.

    Returns an error kind string (`'mismatch'`, `'trailing'`, `'unclosed'`) or `None` when balanced.
    """
    stack: list[str] = []
    outer_q: str | None = None
    outer_can_q = True
    outer_closed_q = False
    k_pos = 0
    n_s = len(s)
    matching_open = {"}": "{", "]": "["}
    while k_pos < n_s:
        ch = s[k_pos]
        if outer_q == '"':
            if ch == "\\" and k_pos + 1 < n_s:
                k_pos += 2
                continue
            if ch == '"':
                outer_q = None
                outer_can_q = False
                outer_closed_q = True
        elif outer_q == "'":
            if ch == "'" and k_pos + 1 < n_s and s[k_pos + 1] == "'":
                k_pos += 2
                continue
            if ch == "'":
                outer_q = None
                outer_can_q = False
                outer_closed_q = True
        else:
            if ch in ('"', "'"):
                if outer_can_q:
                    outer_q = ch
                else:
                    outer_can_q = False
                outer_closed_q = False
            elif ch in ("{", "["):
                stack.append(ch)
                outer_can_q = True
                outer_closed_q = False
            elif ch in ("}", "]"):
                outer_can_q = False
                outer_closed_q = False
                if not stack or stack[-1] != matching_open[ch]:
                    if strict_mismatch:
                        return "mismatch"
                else:
                    stack.pop()
                    if not stack and k_pos != n_s - 1:
                        return "trailing"
            elif ch == ",":
                outer_can_q = True
                outer_closed_q = False
            elif ch == ":":
                outer_can_q = outer_closed_q or k_pos + 1 >= n_s or s[k_pos + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                outer_closed_q = False
            elif ch not in (" ", "\t", "\n", "\r"):
                outer_can_q = False
                outer_closed_q = False
        k_pos += 1
    if strict_mismatch and stack:
        return "unclosed"
    return None


def _split_flow_mapping_parts(inner: str) -> tuple[list[str], bool]:
    """Split flow-mapping interior on top-level commas; returns `(parts, unclosed_quote)`."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    p_can_q = True
    p_closed_q = False
    depth = 0
    i = 0
    n_in = len(inner)
    while i < n_in:
        ch = inner[i]
        if in_quote == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n_in:
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = None
                p_can_q = False
                p_closed_q = True
        elif in_quote == "'":
            buf.append(ch)
            if ch == "'" and i + 1 < n_in and inner[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            if ch == "'":
                in_quote = None
                p_can_q = False
                p_closed_q = True
        else:
            if ch in ('"', "'"):
                if p_can_q:
                    in_quote = ch
                else:
                    p_can_q = False
                p_closed_q = False
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                p_can_q = True
                p_closed_q = False
                buf.append(ch)
            elif ch in ("]", "}"):
                depth -= 1
                p_can_q = False
                p_closed_q = False
                buf.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                p_can_q = True
                p_closed_q = False
            else:
                if ch == ",":
                    p_can_q = True
                    p_closed_q = False
                elif ch == ":":
                    p_can_q = p_closed_q or i + 1 >= n_in or inner[i + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                    p_closed_q = False
                elif ch not in (" ", "\t", "\n", "\r"):
                    p_can_q = False
                    p_closed_q = False
                buf.append(ch)
        i += 1
    if in_quote:
        return [], True
    parts.append("".join(buf).strip())
    return parts, False


def _find_flow_entry_colon(part: str) -> int:
    """Return index of YAML 1.2 key-value separator `:` at depth 0, or -1."""
    q_state: str | None = None
    q_can_q = True
    just_closed_q = False
    c_depth = 0
    k_i = 0
    n_p = len(part)
    while k_i < n_p:
        c = part[k_i]
        if q_state == '"':
            if c == "\\" and k_i + 1 < n_p:
                k_i += 2
                continue
            if c == '"':
                q_state = None
                just_closed_q = True
                q_can_q = False
        elif q_state == "'":
            if c == "'" and k_i + 1 < n_p and part[k_i + 1] == "'":
                k_i += 2
                continue
            if c == "'":
                q_state = None
                just_closed_q = True
                q_can_q = False
        else:
            if c in ('"', "'"):
                if q_can_q:
                    q_state = c
                else:
                    q_can_q = False
                just_closed_q = False
            elif c in ("[", "{"):
                c_depth += 1
                just_closed_q = False
                q_can_q = True
            elif c in ("]", "}"):
                c_depth = max(0, c_depth - 1)
                just_closed_q = False
                q_can_q = False
            elif c_depth == 0 and c == ":" and (
                just_closed_q
                or k_i + 1 == n_p
                or part[k_i + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
            ):
                return k_i
            elif c not in (" ", "\t", "\n", "\r"):
                was_closed_q = just_closed_q
                just_closed_q = False
                q_can_q = c == "," or (
                    c == ":"
                    and (
                        was_closed_q
                        or k_i + 1 >= n_p
                        or part[k_i + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                    )
                )
        k_i += 1
    return -1


def _parse_flow_mapping(text: str, _depth: int = 0) -> tuple[dict[str, str], list[str]]:
    """Parse a YAML flow mapping `{k: v, ...}` (string-first, nested-collection & comment aware)."""
    if _depth >= 8:
        return {}, ["Flow nesting depth exceeds maximum allowed (8)"]
    s = _strip_flow_comments(text).strip()
    errors: list[str] = []
    mapping: dict[str, str] = {}
    if not s.startswith("{"):
        return mapping, errors
    bal_err = _check_flow_balance(s, strict_mismatch=True)
    if bal_err == "mismatch":
        return mapping, ["Unbalanced or mismatched brackets in flow mapping"]
    if bal_err == "trailing":
        return mapping, ["Unexpected trailing content after closing '}' in flow mapping"]
    if bal_err == "unclosed" or not s.endswith("}"):
        return mapping, ["Unclosed flow mapping '{' in frontmatter"]
    inner = s[1:-1].strip()
    if not inner:
        return mapping, errors

    parts, unclosed_q = _split_flow_mapping_parts(inner)
    if unclosed_q:
        errors.append("Unclosed quote inside flow mapping")
        return mapping, errors

    for part_idx, part in enumerate(parts):
        if not part:
            if part_idx == len(parts) - 1 and len(parts) > 1 and parts[part_idx - 1]:
                continue
            errors.append("Empty entry (consecutive or lone comma) in flow mapping")
            continue
        colon_idx = _find_flow_entry_colon(part)
        if colon_idx == -1:
            errors.append(f"Invalid flow mapping entry (missing ':'): {part!r}")
            continue
        k_raw, v_raw = part[:colon_idx].strip(), part[colon_idx + 1 :]
        if k_raw.startswith('"'):
            k, kerr = _parse_yaml_double_quoted(k_raw)
            if kerr:
                errors.append(f"Flow key {k_raw!r}: {kerr}")
        elif k_raw.startswith("'"):
            k, kerr = _parse_yaml_single_quoted(k_raw)
            if kerr:
                errors.append(f"Flow key {k_raw!r}: {kerr}")
        else:
            k = k_raw.strip()
        if not k:
            errors.append(f"Empty key in flow mapping entry: {part!r}")
            continue
        if k in mapping:
            errors.append(f"Duplicate frontmatter key {k!r} in flow mapping")
            continue
        v_s = v_raw.strip()
        if v_s.startswith('"'):
            val, err = _parse_yaml_double_quoted(v_s)
            if err:
                errors.append(f"Key {k!r}: {err}")
        elif v_s.startswith("'"):
            val, err = _parse_yaml_single_quoted(v_s)
            if err:
                errors.append(f"Key {k!r}: {err}")
        elif v_s.startswith(("{", "[")):
            if _check_flow_balance(v_s, strict_mismatch=False) == "trailing":
                errors.append(f"Key {k!r}: Unexpected trailing content after nested flow collection")
            elif _depth >= 7:
                errors.append(f"Key {k!r}: Flow nesting depth exceeds maximum allowed (8)")
            else:
                if v_s.startswith("{"):
                    _, nested_errs = _parse_flow_mapping(v_s, _depth + 1)
                    for ne in nested_errs:
                        errors.append(f"Key {k!r}: {ne}")
                else:
                    for ne in _validate_flow_sequence(v_s, _depth + 1):
                        errors.append(f"Key {k!r}: {ne}")
            val = v_s.strip()
        else:
            val = v_s.strip()
            if ": " in val or ":\t" in val or ":\n" in val or ":\r" in val or val.endswith(":"):
                errors.append(f"Key {k!r}: Unquoted ':' in flow scalar value")
        mapping[k] = val
    return mapping, errors



__all__ = [
    "_is_flow_quote_start",
    "_parse_flow_mapping",
    "_strip_flow_comments",
    "_validate_flow_sequence",
]
