#!/usr/bin/env python3
"""YAML 1.2 scalar, quote, and block-scalar helpers for frontmatter parsing (stdlib only)."""

from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True

_YAML_DOUBLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "a": "\a",
    "v": "\v",
    "0": "\0",
    " ": " ",
    "\t": "\t",
    "e": "\x1b",
    "N": "\u0085",
    "_": "\u00a0",
    "L": "\u2028",
    "P": "\u2029",
}
_YAML_BLOCK_HEADER_RE = re.compile(
    r"^(?P<style>[>|])(?:(?P<chomp1>[+-])(?P<indent1>[1-9])?|(?P<indent2>[1-9])(?P<chomp2>[+-])?)?(?:[ \t]+#.*)?[ \t]*$"
)
_YAML_KEY_LINE_RE = re.compile(
    r"""^(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*(?:''[^']*)*)'|([^\s:"'\[\]{},#&*!|>%@`](?:[^:\s\r\n]|:(?![ \t\r\n]|$)|[ \t]+(?=(?:[^:#\s\r\n]|:(?![ \t\r\n]|$))))*))[ \t]*:(?:[ \t]+(.*)|[ \t]*)$"""
)



def _extract_yaml_key_and_val(km: re.Match[str]) -> tuple[str, str, str | None]:
    key_err: str | None = None
    if km.group(1) is not None:
        key, key_err = _parse_yaml_double_quoted('"' + km.group(1) + '"')
    elif km.group(2) is not None:
        key = km.group(2).replace("''", "'")
    else:
        key = km.group(3)
    val_part = (km.group(4) or "").lstrip(" \t")
    if not val_part.startswith(('"', "'")):
        val_part = val_part.rstrip(" \t")
    return key, val_part, key_err


def _validate_quoted_scalar_tail(rest_raw: str) -> str | None:
    """Validate text after a closing scalar quote; allow only whitespace and `#` comments."""
    j = 0
    rn = len(rest_raw)
    while j < rn:
        rc = rest_raw[j]
        if rc in (" ", "\t", "\r", "\n"):
            j += 1
            continue
        if rc == "#" and j > 0 and rest_raw[j - 1] in (" ", "\t", "\r", "\n"):
            while j < rn and rest_raw[j] not in ("\r", "\n"):
                j += 1
            continue
        return f"Trailing characters after closing quote: {rest_raw[j:].strip()!r}"
    return None


def _parse_yaml_double_quoted(raw: str) -> tuple[str, str | None]:
    """Parse a double-quoted YAML 1.2 scalar; returns (value, error_or_none)."""
    out: list[str] = []
    escaped_len = 0
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= n:
                return "".join(out), "Unclosed double-quoted scalar (trailing backslash)"
            nxt = raw[i + 1]
            if nxt == "\r":
                escaped_len = len(out)
                i += 3 if (i + 2 < n and raw[i + 2] == "\n") else 2
                while i < n and raw[i] in (" ", "\t"):
                    i += 1
                continue
            if nxt == "\n":
                escaped_len = len(out)
                i += 2
                while i < n and raw[i] in (" ", "\t"):
                    i += 1
                continue
            if nxt == "x" and i + 3 < n and re.fullmatch(r"[0-9A-Fa-f]{2}", raw[i + 2 : i + 4]):
                out.append(chr(int(raw[i + 2 : i + 4], 16)))
                escaped_len = len(out)
                i += 4
                continue
            if nxt == "u" and i + 5 < n and re.fullmatch(r"[0-9A-Fa-f]{4}", raw[i + 2 : i + 6]):
                cp4 = int(raw[i + 2 : i + 6], 16)
                if 0xD800 <= cp4 <= 0xDFFF:
                    return "".join(out), f"Surrogate Unicode escape \\u{raw[i + 2 : i + 6]}"
                out.append(chr(cp4))
                escaped_len = len(out)
                i += 6
                continue
            if nxt == "U" and i + 9 < n and re.fullmatch(r"[0-9A-Fa-f]{8}", raw[i + 2 : i + 10]):
                cp = int(raw[i + 2 : i + 10], 16)
                if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
                    return "".join(out), f"Out-of-range Unicode escape \\U{raw[i + 2 : i + 10]}"
                out.append(chr(cp))
                escaped_len = len(out)
                i += 10
                continue
            if nxt in ("x", "u", "U"):
                return "".join(out), f"Invalid or truncated \\{nxt} escape in double-quoted scalar"
            if nxt not in _YAML_DOUBLE_ESCAPES:
                return "".join(out), f"Invalid escape sequence \\{nxt} in double-quoted scalar"
            out.append(_YAML_DOUBLE_ESCAPES[nxt])
            escaped_len = len(out)
            i += 2
            continue
        if ch == '"':
            rest_raw = raw[i + 1 :]
            if rest_raw:
                tail_err = _validate_quoted_scalar_tail(rest_raw)
                if tail_err is not None:
                    return "".join(out), tail_err
            return "".join(out), None
        if ch in ("\r", "\n"):
            # YAML 1.2 §7.3.1: discard unescaped trailing s-white before folded line break
            while len(out) > escaped_len and out[-1] in (" ", "\t"):
                out.pop()
            newlines = 0
            while i < n and raw[i] in ("\r", "\n", " ", "\t"):
                if raw[i] == "\r":
                    newlines += 1
                    if i + 1 < n and raw[i + 1] == "\n":
                        i += 2
                        continue
                elif raw[i] == "\n":
                    newlines += 1
                i += 1
            out.append("\n" * (newlines - 1) if newlines > 1 else " ")
            continue
        out.append(ch)
        i += 1
    return "".join(out), "Unclosed double-quoted scalar"


def _parse_yaml_single_quoted(raw: str) -> tuple[str, str | None]:
    """Parse a single-quoted YAML 1.2 scalar; returns (value, error_or_none)."""
    out: list[str] = []
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "'":
            if i + 1 < n and raw[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            rest_raw = raw[i + 1 :]
            if rest_raw:
                tail_err = _validate_quoted_scalar_tail(rest_raw)
                if tail_err is not None:
                    return "".join(out), tail_err
            return "".join(out), None
        if ch in ("\r", "\n"):
            # YAML 1.2 §7.3.2: discard trailing s-white before folded line break
            while out and out[-1] in (" ", "\t"):
                out.pop()
            newlines = 0
            while i < n and raw[i] in ("\r", "\n", " ", "\t"):
                if raw[i] == "\r":
                    newlines += 1
                    if i + 1 < n and raw[i + 1] == "\n":
                        i += 2
                        continue
                elif raw[i] == "\n":
                    newlines += 1
                i += 1
            out.append("\n" * (newlines - 1) if newlines > 1 else " ")
            continue
        out.append(ch)
        i += 1
    return "".join(out), "Unclosed single-quoted scalar"


def _strip_inline_yaml_comment(s: str) -> str:
    """Linear-time removal of trailing `[ \t]+#.*` YAML inline comment (immune to O(n^2) whitespace backtracking)."""
    if "#" not in s:
        return s
    n = len(s)
    pos = 0
    while pos < n:
        idx = s.find("#", pos)
        if idx == -1:
            break
        if idx > 0 and s[idx - 1] in (" ", "\t"):
            return s[:idx].rstrip(" \t")
        pos = idx + 1
    return s


def _strip_yaml_scalar(val: str) -> str:
    v = val.strip()
    if not v or v.startswith("#"):
        return ""
    if v[0] == '"':
        parsed, _ = _parse_yaml_double_quoted(v)
        return parsed
    if v[0] == "'":
        parsed, _ = _parse_yaml_single_quoted(v)
        return parsed
    return _strip_inline_yaml_comment(v).strip()



def _assemble_block_scalar(
    raw_lines: list[str],
    style: str,
    chomp: str,
    explicit_indent: int | None,
) -> str:
    """Assemble a YAML 1.2 literal (|) or folded (>) block scalar.

    Note: for frontmatter string fields (name/description), default clip chomping omits the
    single trailing newline (matching strip `-`), while keep chomping (`+`) retains trailing newlines.
    """
    if not raw_lines:
        return ""
    indent = explicit_indent
    if indent is None:
        for ln in raw_lines:
            if ln.strip():
                indent = len(ln) - len(ln.lstrip(" "))
                break
    if indent is None:
        return "\n" * len(raw_lines) if chomp == "+" else ""

    stripped: list[str] = []
    for ln in raw_lines:
        if not ln.strip():
            stripped.append("")
        else:
            lead = len(ln) - len(ln.lstrip(" "))
            stripped.append(ln[min(indent, lead):])

    trailing_blanks = 0
    while stripped and stripped[-1] == "":
        stripped.pop()
        trailing_blanks += 1

    if not stripped:
        return "\n" * trailing_blanks if chomp == "+" else ""

    if style == "|":
        body = "\n".join(stripped)
    else:
        # Folded '>': join single newlines between non-more-indented non-empty lines with space;
        # preserve blank lines as paragraph breaks and preserve newlines around more-indented lines.
        out_parts: list[str] = []
        i = 0
        n = len(stripped)
        while i < n:
            cur = stripped[i]
            if cur == "":
                prev_more = i > 0 and stripped[i - 1].startswith(" ")
                blanks = 0
                while i < n and stripped[i] == "":
                    blanks += 1
                    i += 1
                next_more = i < n and stripped[i].startswith(" ")
                out_parts.append("\n" * (blanks + (1 if (prev_more or (next_more and out_parts)) else 0)))
                continue
            is_more = cur.startswith(" ")
            if out_parts and not out_parts[-1].endswith("\n"):
                prev_more = stripped[i - 1].startswith(" ") if i > 0 and stripped[i - 1] != "" else False
                out_parts.append("\n" if (is_more or prev_more) else " ")
            out_parts.append(cur)
            i += 1
        body = "".join(out_parts)

    if chomp == "+":
        return body + ("\n" * (1 + trailing_blanks))
    return body


def _advance_yaml_quote_state(s: str, quote_ch: str, start_idx: int = 0) -> str | None:
    """Scan `s[start_idx:]` while inside `quote_ch`; return None if closed on this line, else `quote_ch`."""
    i = start_idx
    n = len(s)
    while i < n:
        ch = s[i]
        if quote_ch == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                return None
        else:
            if ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                return None
        i += 1
    return quote_ch


def _advance_yaml_flow_and_quote_state_ex(
    s: str,
    in_quote: str | None,
    flow_depth: int,
    start_idx: int = 0,
    can_open_quote: bool = True,
    prev_closed_q: bool = False,
) -> tuple[str | None, int, bool, bool]:
    """Advance quote, `{`/`}` flow-depth, quote-start eligibility, and trailing closed-quote flag."""
    i = start_idx
    n = len(s)
    q = in_quote
    d = flow_depth
    last_ns = ""
    closed_q_before_colon = prev_closed_q
    colon_after_closed_q = False
    saw_sep_after_last_ns = False
    while i < n:
        ch = s[i]
        if q == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                q = None
                last_ns = '"'
                closed_q_before_colon = True
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
        elif q == "'":
            if ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                q = None
                last_ns = "'"
                closed_q_before_colon = True
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
        else:
            if ch == "#" and (i == 0 or s[i - 1] in (" ", "\t")):
                break
            if ch in (" ", "\t", "\r"):
                saw_sep_after_last_ns = True
            elif ch in ('"', "'"):
                at_line_lead = (last_ns == "")
                can_open = (
                    can_open_quote
                    if at_line_lead
                    else (
                        last_ns in ("{", "[", ",")
                        or (last_ns == ":" and (saw_sep_after_last_ns or colon_after_closed_q))
                    )
                )
                if can_open:
                    q = ch
                    i += 1
                    continue
                last_ns = ch
                closed_q_before_colon = False
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
            elif ch in ("{", "["):
                d += 1
                last_ns = ch
                closed_q_before_colon = False
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
            elif ch in ("}", "]") and d > 0:
                d -= 1
                last_ns = ch
                closed_q_before_colon = False
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
            elif ch == ":":
                last_ns = ch
                colon_after_closed_q = closed_q_before_colon
                closed_q_before_colon = False
                saw_sep_after_last_ns = False
            else:
                last_ns = ch
                closed_q_before_colon = False
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
        i += 1
    next_can_open = (last_ns in ("{", "[", ",", ":")) if last_ns else can_open_quote
    next_closed_q = closed_q_before_colon if last_ns else prev_closed_q
    return q, d, next_can_open, next_closed_q


def _advance_yaml_flow_and_quote_state(
    s: str,
    in_quote: str | None,
    flow_depth: int,
    start_idx: int = 0,
    can_open_quote: bool = True,
) -> tuple[str | None, int, bool]:
    """Advance quote, `{`/`}` flow-depth, and next-line quote-start eligibility across a single YAML line."""
    q, d, next_can_open, _ = _advance_yaml_flow_and_quote_state_ex(s, in_quote, flow_depth, start_idx, can_open_quote, False)
    return q, d, next_can_open


def _next_yaml_eol(text: str, pos: int) -> tuple[int, int]:
    """Find next line ending (CRLF, LF, or CR) at or after pos. Returns (line_end, next_pos)."""
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i + 1
        if ch == "\r":
            return i, (i + 2 if i + 1 < n and text[i + 1] == "\n" else i + 1)
        i += 1
    return -1, n



def _is_flow_quote_start(s: str, idx: int) -> bool:
    """Return True if a quote at `idx` in `s` starts a YAML flow quoted scalar (not mid-plain-scalar)."""
    lq: str | None = None
    last_ns = ""
    closed_q = False
    colon_after_closed_q = False
    saw_sep_after_last_ns = False
    k = 0
    while k < idx:
        ch = s[k]
        if lq == '"':
            if ch == "\\" and k + 1 < idx:
                k += 2
                continue
            if ch == '"':
                lq = None
                last_ns = '"'
                closed_q = True
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
        elif lq == "'":
            if ch == "'" and k + 1 < idx and s[k + 1] == "'":
                k += 2
                continue
            if ch == "'":
                lq = None
                last_ns = "'"
                closed_q = True
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
        else:
            if ch == "#" and (k == 0 or s[k - 1] in (" ", "\t", "\n", "\r")):
                nl = s.find("\n", k, idx)
                cr = s.find("\r", k, idx)
                if nl == -1 and cr == -1:
                    return False
                k = min(x for x in (nl, cr) if x != -1) + 1
                saw_sep_after_last_ns = True
                continue
            if ch in (" ", "\t", "\n", "\r"):
                saw_sep_after_last_ns = True
            elif ch in ('"', "'"):
                can_open = last_ns in ("", "{", "[", ",") or (
                    last_ns == ":" and (saw_sep_after_last_ns or colon_after_closed_q)
                )
                if can_open:
                    lq = ch
                else:
                    last_ns = ch
                closed_q = False
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
            elif ch == ":":
                last_ns = ":"
                colon_after_closed_q = closed_q
                closed_q = False
                saw_sep_after_last_ns = False
            else:
                last_ns = ch
                closed_q = False
                colon_after_closed_q = False
                saw_sep_after_last_ns = False
        k += 1
    if lq is not None:
        return False
    if last_ns in ("", "{", "[", ","):
        return True
    if last_ns == ":":
        return saw_sep_after_last_ns or colon_after_closed_q
    return False



__all__ = [
    "_is_flow_quote_start",
    "_YAML_BLOCK_HEADER_RE",
    "_YAML_DOUBLE_ESCAPES",
    "_YAML_KEY_LINE_RE",
    "_advance_yaml_flow_and_quote_state",
    "_advance_yaml_flow_and_quote_state_ex",
    "_advance_yaml_quote_state",
    "_assemble_block_scalar",
    "_extract_yaml_key_and_val",
    "_next_yaml_eol",
    "_parse_yaml_double_quoted",
    "_parse_yaml_single_quoted",
    "_strip_yaml_scalar",
]
