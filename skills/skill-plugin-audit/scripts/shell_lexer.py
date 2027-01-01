#!/usr/bin/env python3
"""Linear-time shell lexer and operator/pipe/subshell splitters (stdlib only)."""

from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True

_PIPE_WRAPPERS = {
    "sudo", "doas", "env", "nohup", "time", "command", "exec", "xargs", "timeout",
    "busybox", "nice", "setsid", "stdbuf", "ionice", "chrt", "taskset", "chroot", "&", "{", "(",
}
_PIPE_WRAPPER_VALUE_FLAGS_BY_CMD: dict[str, set[str]] = {
    "doas": {"-u", "-C"},
    "sudo": {
        "-a", "-u", "-U", "-g", "-p", "-h", "-D", "-R", "-T", "-C", "-r", "-t", "-c",
        "--auth-type", "--chroot", "--user", "--other-user", "--group", "--prompt", "--host", "--chdir",
    },
    "env": {"-u", "-C", "-a", "-S", "--unset", "--chdir", "--argv0", "--split-string"},
    "exec": {"-a"},
    "xargs": {
        "-a", "-n", "-L", "-I", "-d", "-E", "-s", "-P",
        "--arg-file", "--max-lines", "--max-chars", "--replace",
        "--max-args", "--max-procs", "--delimiter",
    },
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"},
    "chrt": {"-p", "--pid"},
    "taskset": {"-c", "-p", "--cpu-list", "--pid"},
    "chroot": {"--userspec", "--groups"},
}


def _is_ansi_c_quote_open(s: str, idx: int) -> bool:
    """Return True iff `s[idx]` is `'` preceded by an unescaped `$` (even backslash count)."""
    if idx <= 0 or s[idx - 1] != "$":
        return False
    bs = 0
    k = idx - 2
    while k >= 0 and s[k] == "\\":
        bs += 1
        k -= 1
    return (bs % 2) == 0


def _is_win_closing_bs_quote(
    s: str,
    bs_idx: int,
    q_start: int,
    *,
    has_drive_bs: bool | None = None,
    last_q: int | None = None,
) -> bool:
    """Detect Windows trailing-backslash closing quote (`\"C:\\tmp\\\" ...`) vs POSIX escaped quote."""
    n = len(s)
    if bs_idx + 1 >= n or s[bs_idx + 1] != '"':
        return False
    after = s[bs_idx + 2] if bs_idx + 2 < n else ""
    if after and after not in (" ", "\t", ";", "|", "&", ")", "}", ">", "<"):
        return False
    if has_drive_bs is True:
        return True
    if has_drive_bs is None and s.find(":\\", q_start, bs_idx + 1) != -1:
        return True
    lq = last_q if last_q is not None else s.rfind('"', bs_idx + 2)
    return lq <= bs_idx + 1


def _split_shell_words_linear(segment: str) -> list[str]:
    """O(n) quote-aware whitespace splitter (never raises on unmatched quotes)."""
    tokens: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    q_has_drive = False
    i = 0
    n = len(segment)
    last_dq = segment.rfind('"')
    while i < n:
        ch = segment[i]
        if in_q == '"':
            buf.append(ch)
            if not q_has_drive and ch == ":" and i + 1 < n and segment[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(segment, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    buf.append('"')
                    in_q = None
                    q_has_drive = False
                    i += 2
                    continue
                buf.append(segment[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
                q_has_drive = False
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(segment[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and segment[i + 1] in ('"', "'", "\\"):
                buf.append(ch)
                buf.append(segment[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(segment, i)) else ch
                q_start = i
                buf.append(ch)
            elif ch in (" ", "\t"):
                if buf:
                    tokens.append("".join(buf))
                    buf = []
            else:
                buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


_BRACE_PREV_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "time", "!", "-c", "eval"})


def _is_brace_group_open(src: str, idx: int, n: int, last_cb: int) -> bool:
    """Return True only when `{` at `idx` opens a POSIX brace group in command position."""
    if last_cb <= idx or not (idx + 1 >= n or src[idx + 1].isspace() or src[idx + 1] in (";", "\n")):
        return False
    p = idx - 1
    while p >= 0 and src[p] in (" ", "\t"):
        p -= 1
    if p < 0 or src[p] in (";", "|", "&", "(", "{", "\n", "\r"):
        return True
    w_end = p + 1
    while p >= 0 and (src[p].isalnum() or src[p] in ("_", "!", "-")):
        p -= 1
    return src[p + 1 : w_end] in _BRACE_PREV_KEYWORDS


def _split_top_level_ops(text: str) -> list[str]:
    """O(n) split on top-level `||`, `&&`, `;` outside quotes and `(...)`/`{...}` groups."""
    if ";" not in text and "&&" not in text and "||" not in text:
        return [text]
    parts: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    q_has_drive = False
    depth = 0
    i = 0
    n = len(text)
    last_dq = text.rfind('"')
    last_cb = text.rfind("}")
    while i < n:
        ch = text[i]
        if in_q == '"':
            buf.append(ch)
            if ch == ":" and i + 1 < n and text[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(text, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    buf.append('"')
                    in_q = None
                    q_has_drive = False
                    i += 2
                    continue
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
                q_has_drive = False
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'", ";", "|", "&", "\\", "(", ")", "{", "}"):
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(text, i)) else ch
                q_start = i
                buf.append(ch)
            elif ch == "(" or (ch == "{" and _is_brace_group_open(text, i, n, last_cb)):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif depth == 0 and ch == ";":
                parts.append("".join(buf))
                buf = []
            elif depth == 0 and i + 1 < n and text[i : i + 2] in ("||", "&&"):
                parts.append("".join(buf))
                buf = []
                i += 2
                continue
            else:
                buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _split_top_level_pipes(pipeline: str) -> list[str]:
    """O(n) split on top-level single `|` outside quotes and `(...)`/`{...}` groups."""
    if "|" not in pipeline:
        return [pipeline]
    segs: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    q_has_drive = False
    depth = 0
    i = 0
    n = len(pipeline)
    last_dq = pipeline.rfind('"')
    last_cb = pipeline.rfind("}")
    while i < n:
        ch = pipeline[i]
        if in_q == '"':
            buf.append(ch)
            if ch == ":" and i + 1 < n and pipeline[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(pipeline, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    buf.append('"')
                    in_q = None
                    q_has_drive = False
                    i += 2
                    continue
                buf.append(pipeline[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
                q_has_drive = False
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(pipeline[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and pipeline[i + 1] in ('"', "'", "|", ";", "&", "\\", "(", ")", "{", "}"):
                buf.append(ch)
                buf.append(pipeline[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(pipeline, i)) else ch
                q_start = i
                buf.append(ch)
            elif ch == "(" or (ch == "{" and _is_brace_group_open(pipeline, i, n, last_cb)):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif depth == 0 and ch == "|":
                if i > 0 and pipeline[i - 1] == ">":
                    buf.append("|")
                    i += 1
                    continue
                if i + 1 < n and pipeline[i + 1] == "|":
                    buf.append("||")
                    i += 2
                    continue
                segs.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
        i += 1
    segs.append("".join(buf))
    return segs


_BARE_REDIR_OP_RE = re.compile(r"^(?:\d*>>?|\d*<&?|\d*>&|&>>?)$")
_REDIR_TOKEN_RE = re.compile(r"^(?:\d*>>?|\d*<&?|\d*>&\d*|&>>?)\S*$")
_ATTACHED_REDIR_RE = re.compile(r"(?:\d*>>?|\d*<&?|\d*>&|&>>?)")


def _strip_attached_redir(tok: str) -> str:
    """Strip an unquoted attached redirection suffix (e.g. `>/dev/null`) without eating version digits or quoted payloads."""
    if ">" not in tok and "<" not in tok:
        return tok
    in_q: str | None = None
    q_start = 0
    q_has_drive = False
    last_dq = tok.rfind('"')
    i = 0
    n = len(tok)
    while i < n:
        ch = tok[i]
        if in_q == '"':
            if not q_has_drive and ch == ":" and i + 1 < n and tok[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(tok, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    in_q = None
                    q_has_drive = False
                    i += 2
                    continue
                i += 2
                continue
            if ch == '"':
                in_q = None
                q_has_drive = False
        elif in_q == "$'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(tok, i)) else ch
                q_start = i
                q_has_drive = False
            elif ch in (">", "<") or (ch == "&" and i + 1 < n and tok[i + 1] == ">"):
                return tok[:i]
        i += 1
    return tok


def _collapse_shell_continuations(
    text: str,
    *,
    strip_hash_lines: bool = False,
    collapse_pipe_newlines: bool = False,
) -> str:
    """Collapse shell/PowerShell/batch line continuations, optionally stripping `#` lines and pipe newlines."""
    src = (
        "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        if strip_hash_lines
        else text
    )
    collapsed = re.sub(r"[\\`^][ \t]*\r?\n", "", src)
    if collapse_pipe_newlines and "|" in collapsed:
        # Linear O(n) collapse of `|[ \t]*(?:#[^\r\n]*)?\r?\n[ \t]*` without regex backtracking
        lines = collapsed.splitlines(keepends=True)
        out_parts: list[str] = []
        i_ln = 0
        n_ln = len(lines)
        while i_ln < n_ln:
            ln = lines[i_ln]
            if ln.endswith(("\n", "\r")) and i_ln + 1 < n_ln and "|" in ln:
                body = ln.rstrip("\r\n")
                blen = len(body)
                pipe_cut = -1
                k = body.find("|")
                while k != -1:
                    m_end = k + 1
                    while m_end < blen and body[m_end] in (" ", "\t"):
                        m_end += 1
                    if m_end == blen or body[m_end] == "#":
                        pipe_cut = k + 1
                        break
                    k = body.find("|", m_end)
                if pipe_cut != -1:
                    out_parts.append(body[:pipe_cut] + " ")
                    i_ln += 1
                    lines[i_ln] = lines[i_ln].lstrip(" \t")
                    continue
            out_parts.append(ln)
            i_ln += 1
        collapsed = "".join(out_parts)
        collapsed = re.sub(r"\r?\n[ \t]*\|", " |", collapsed)
    return collapsed


_ANSI_C_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _decode_ansi_c_escapes(inner: str) -> str:
    """Decode bash ANSI-C $'...' escape sequences (hex, octal, Unicode, control, simple)."""
    if "\\" not in inner:
        return inner
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = inner[i + 1]
        if nxt in _ANSI_C_SIMPLE_ESCAPES:
            out.append(_ANSI_C_SIMPLE_ESCAPES[nxt])
            i += 2
        elif nxt == "x":
            m = re.match(r"[0-9A-Fa-f]{1,2}", inner[i + 2 : i + 4])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif nxt == "u":
            m = re.match(r"[0-9A-Fa-f]{1,4}", inner[i + 2 : i + 6])
            if m:
                cp = int(m.group(0), 16)
                out.append(chr(cp) if not (0xD800 <= cp <= 0xDFFF) else m.group(0))
                i += 2 + len(m.group(0))
            else:
                out.append("\\u")
                i += 2
        elif nxt == "U":
            m = re.match(r"[0-9A-Fa-f]{1,8}", inner[i + 2 : i + 10])
            if m:
                cp = int(m.group(0), 16)
                out.append(chr(cp) if cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF) else m.group(0))
                i += 2 + len(m.group(0))
            else:
                out.append("\\U")
                i += 2
        elif nxt in "01234567":
            m = re.match(r"[0-7]{1,3}", inner[i + 1 : i + 4])
            if m:
                out.append(chr(int(m.group(0), 8) & 0xFF))
                i += 1 + len(m.group(0))
            else:
                out.append(nxt)
                i += 2
        elif nxt == "c" and i + 2 < n:
            ctrl = inner[i + 2]
            out.append(chr(ord(ctrl) & 0x1F) if ctrl != "?" else "\x7f")
            i += 3
        else:
            out.append("\\" + nxt)
            i += 2
    return "".join(out)


def _is_single_quoted_span(tok: str, start_idx: int, quote_ch: str, allow_backslash: bool) -> bool:
    """Return True iff the quote opened at `start_idx` closes at `len(tok) - 1`."""
    i = start_idx + 1
    n = len(tok)
    while i < n:
        ch = tok[i]
        if allow_backslash and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote_ch:
            return i == n - 1
        i += 1
    return False


def _decode_inline_ansi_c_segments(tok: str) -> str:
    """Decode embedded `$'...'` ANSI-C escape segments inside composite tokens (e.g. `s$'\\x68'`)."""
    if "$'" not in tok:
        return tok
    out: list[str] = []
    i = 0
    n = len(tok)
    in_q: str | None = None
    sub_stack: list[str | None] = []
    while i < n:
        ch = tok[i]
        if in_q == '"':
            if ch == "\\" and i + 1 < n and not (sub_stack and sub_stack[-1] == "'"):
                out.append(ch)
                out.append(tok[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < n and tok[i + 1] == "(":
                sub_stack.append(None)
                out.append("$(")
                i += 2
                continue
            if sub_stack:
                inner_q = sub_stack[-1]
                if inner_q == "'":
                    out.append(ch)
                    if ch == "'":
                        sub_stack[-1] = None
                    i += 1
                    continue
                if inner_q == '"':
                    out.append(ch)
                    if ch == '"':
                        sub_stack[-1] = None
                    i += 1
                    continue
                if ch in ("'", '"'):
                    sub_stack[-1] = ch
                    out.append(ch)
                    i += 1
                    continue
                if ch == "(":
                    sub_stack.append(None)
                elif ch == ")":
                    sub_stack.pop()
                elif ch == "$" and i + 1 < n and tok[i + 1] == "'":
                    j = i + 2
                    while j < n:
                        c = tok[j]
                        if c == "\\" and j + 1 < n:
                            j += 2
                            continue
                        if c == "'":
                            break
                        j += 1
                    if j < n and tok[j] == "'":
                        out.append(_decode_ansi_c_escapes(tok[i + 2 : j]))
                        i = j + 1
                        continue
            out.append(ch)
            if ch == '"' and not sub_stack:
                in_q = None
            i += 1
        elif in_q == "'":
            out.append(ch)
            if ch == "'":
                in_q = None
            i += 1
        elif ch == "$" and i + 1 < n and tok[i + 1] == "'":
            j = i + 2
            while j < n:
                c = tok[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "'":
                    break
                j += 1
            if j < n and tok[j] == "'":
                out.append(_decode_ansi_c_escapes(tok[i + 2 : j]))
                i = j + 1
            else:
                out.append("$'")
                i += 2
        elif ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(tok[i + 1])
            i += 2
        elif ch in ('"', "'"):
            in_q = ch
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _unquote_shell_token(tok: str) -> str:
    if len(tok) >= 3 and tok[0] == "$" and tok[1] == tok[-1] and tok[1] in ("'", '"'):
        if tok[1] == "'":
            if _is_single_quoted_span(tok, 1, "'", allow_backslash=True):
                return _decode_ansi_c_escapes(tok[2:-1])
        else:
            if _is_single_quoted_span(tok, 1, '"', allow_backslash=True):
                return tok[2:-1]
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        if tok[0] == '"':
            if _is_single_quoted_span(tok, 0, '"', allow_backslash=True):
                return re.sub(r'\\(["\\$`])', r"\1", tok[1:-1])
        elif _is_single_quoted_span(tok, 0, "'", allow_backslash=False):
            return tok[1:-1]
    if "$'" in tok:
        return _decode_inline_ansi_c_segments(tok)
    return tok



def _extract_quoted_literals_linear(line: str) -> list[str]:
    """Extract double-, single-, and ANSI-C `$'...'` quoted contents (including unclosed trailing quotes) in O(n)."""
    out: list[str] = []
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch in ('"', "'"):
            is_ansi = ch == "'" and _is_ansi_c_quote_open(line, i)
            q = ch
            buf: list[str] = []
            i += 1
            while i < n:
                c = line[i]
                if is_ansi and c == "\\" and i + 1 < n:
                    buf.append(c)
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if q == '"' and c == "\\" and i + 1 < n:
                    nxt_c = line[i + 1]
                    if nxt_c in ('"', "\\", "$", "`", "\n"):
                        buf.append(nxt_c)
                    else:
                        buf.append(c)
                        buf.append(nxt_c)
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                buf.append(c)
                i += 1
            raw_val = "".join(buf)
            val = _decode_ansi_c_escapes(raw_val) if is_ansi else raw_val
            if val:
                out.append(val)
        else:
            i += 1
    return out



def _find_matching_group_end(s: str, start: int = 0, *, last_dq: int | None = None) -> int:
    """Given `s[start]` equal to `(` or `{`, return index of matching `)` or `}`, or -1."""
    n = len(s)
    if start < 0 or start >= n:
        return -1
    open_ch = s[start]
    close_ch = ")" if open_ch == "(" else "}"
    depth = 0
    in_q: str | None = None
    q_start = start
    q_has_drive = False
    i = start
    if last_dq is None:
        last_dq = s.rfind('"', start)
    while i < n:
        ch = s[i]
        if in_q == '"':
            if ch == ":" and i + 1 < n and s[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(s, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    in_q = None
                    q_has_drive = False
                    i += 2
                    continue
                i += 2
                continue
            if ch == '"':
                in_q = None
                q_has_drive = False
        elif in_q == "$'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and s[i + 1] in ('"', "'", "\\"):
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(s, i)) else ch
                q_start = i
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1



def _case_word_step(blob: str, idx: int, limit: int, case_depth: int) -> tuple[int, int]:
    """Advance past an identifier word in command position and update `case`/`esac` nesting depth."""
    j_w = idx
    while j_w < limit and (blob[j_w].isalnum() or blob[j_w] == "_"):
        j_w += 1
    word = blob[idx:j_w]
    if word == "case":
        prev_i = idx - 1
        while prev_i >= 0 and blob[prev_i] in (" ", "\t"):
            prev_i -= 1
        in_cmd_pos = prev_i < 0 or blob[prev_i] in (";", "&", "|", "(", "{", "\n", "\r")
        if not in_cmd_pos:
            pk = prev_i
            while pk >= 0 and (blob[pk].isalnum() or blob[pk] == "_"):
                pk -= 1
            if blob[pk + 1 : prev_i + 1] in ("then", "do", "else", "elif"):
                in_cmd_pos = True
        if in_cmd_pos:
            case_depth += 1
    elif word == "esac" and case_depth > 0:
        case_depth -= 1
    return j_w, case_depth


def _iter_subshell_spans_linear(
    text_blob: str, start_idx: int, end_idx: int | None = None, *, first_only: bool = False
) -> list[str]:
    """Extract `$(...)`, `` `...` ``, `<(...)`, and `>(...)` spans linearly while respecting quotes and nested `case ... esac`."""
    spans: list[str] = []
    n_t = len(text_blob) if end_idx is None else min(len(text_blob), end_idx)
    i_t = start_idx
    while i_t < n_t:
        ch = text_blob[i_t]
        if ch in ("$", "<", ">") and i_t + 1 < n_t and text_blob[i_t + 1] == "(":
            j_t = i_t + 2
            depth = 1
            case_stack: list[int] = [0]
            q_stack: list[str | None] = []
            in_q: str | None = None
            while j_t < n_t and depth > 0:
                cj = text_blob[j_t]
                if in_q == "'":
                    if cj == "'":
                        in_q = None
                elif in_q == "$'":
                    if cj == "\\" and j_t + 1 < n_t:
                        j_t += 2
                        continue
                    if cj == "'":
                        in_q = None
                elif in_q == '"':
                    if cj == "\\" and j_t + 1 < n_t:
                        j_t += 2
                        continue
                    if cj == "$" and j_t + 1 < n_t and text_blob[j_t + 1] == "(":
                        q_stack.append(in_q)
                        in_q = None
                        case_stack.append(0)
                        depth += 1
                        j_t += 2
                        continue
                    if cj == '"':
                        in_q = None
                else:
                    if cj == "\\" and j_t + 1 < n_t:
                        j_t += 2
                        continue
                    if cj == "'" and _is_ansi_c_quote_open(text_blob, j_t):
                        in_q = "$'"
                    elif cj in ("'", '"'):
                        in_q = cj
                    elif (cj.isalpha() or cj == "_") and (j_t == 0 or not (text_blob[j_t - 1].isalnum() or text_blob[j_t - 1] == "_")):
                        j_t, case_stack[-1] = _case_word_step(text_blob, j_t, n_t, case_stack[-1])
                        continue
                    elif cj == "(":
                        q_stack.append(None)
                        case_stack.append(0)
                        depth += 1
                    elif cj == ")":
                        if case_stack[-1] > 0:
                            j_t += 1
                            continue
                        if len(case_stack) > 1:
                            case_stack.pop()
                        depth -= 1
                        if q_stack:
                            in_q = q_stack.pop()
                j_t += 1
            end_span = j_t - 1 if depth == 0 else j_t
            spans.append(text_blob[i_t + 2 : end_span])
            if first_only:
                return spans
            i_t = j_t
            continue
        if ch == "`":
            j_t = i_t + 1
            while j_t < n_t:
                if text_blob[j_t] == "\\" and j_t + 1 < n_t:
                    j_t += 2
                    continue
                if text_blob[j_t] == "`":
                    break
                j_t += 1
            spans.append(text_blob[i_t + 1 : j_t])
            if first_only:
                return spans
            i_t = j_t + 1 if j_t < n_t else n_t
            continue
        i_t += 1
    return spans


def _command_segment_end(line: str, start_idx: int) -> int:
    """Return index of first top-level `;`, `&&`, `||`, `&`, or `|` outside quotes/subshells/backticks."""
    n_l = len(line)
    i_l = start_idx
    in_q: str | None = None
    in_bt = False
    depth = 0
    case_stack: list[int] = [0]
    q_stack: list[str | None] = []
    while i_l < n_l:
        ch = line[i_l]
        if in_q == "'":
            if ch == "'":
                in_q = None
        elif in_q == "$'":
            if ch == "\\" and i_l + 1 < n_l:
                i_l += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == '"':
            if ch == "\\" and i_l + 1 < n_l:
                i_l += 2
                continue
            if ch == "$" and i_l + 1 < n_l and line[i_l + 1] == "(":
                q_stack.append(in_q)
                in_q = None
                case_stack.append(0)
                depth += 1
                i_l += 2
                continue
            if ch == '"':
                in_q = None
        elif in_bt:
            if ch == "\\" and i_l + 1 < n_l:
                i_l += 2
                continue
            if ch == "`":
                in_bt = False
        else:
            if ch == "\\" and i_l + 1 < n_l:
                i_l += 2
                continue
            if ch == "'" and _is_ansi_c_quote_open(line, i_l):
                in_q = "$'"
            elif ch in ("'", '"'):
                in_q = ch
            elif ch == "`":
                in_bt = True
            elif (ch.isalpha() or ch == "_") and (i_l == 0 or not (line[i_l - 1].isalnum() or line[i_l - 1] == "_")):
                i_l, case_stack[-1] = _case_word_step(line, i_l, n_l, case_stack[-1])
                continue
            elif ch == "(":
                q_stack.append(None)
                case_stack.append(0)
                depth += 1
            elif ch == ")" and depth > 0:
                if case_stack[-1] > 0:
                    i_l += 1
                    continue
                if len(case_stack) > 1:
                    case_stack.pop()
                depth -= 1
                if q_stack:
                    in_q = q_stack.pop()
            elif depth == 0 and ch in (";", "|", "&"):
                if ch == "|" and i_l > 0 and line[i_l - 1] == ">":
                    i_l += 1
                    continue
                if ch == "&":
                    prev_c = line[i_l - 1] if i_l > 0 else ""
                    next_c = line[i_l + 1] if i_l + 1 < n_l else ""
                    if prev_c in (">", "<") or next_c == ">":
                        i_l += 1
                        continue
                return i_l
        i_l += 1
    return n_l


def _extract_embedded_subshells(text: str, _depth: int = 0, *, top_level_only: bool = False) -> list[str]:
    """Extract `$(...)`, `<(...)`, `>(...)`, and backtick `` `...` `` subshell inner strings (quote-aware)."""
    if _depth > 8 or ("$(" not in text and "<(" not in text and ">(" not in text and "`" not in text):
        return []
    out: list[str] = []
    i = 0
    n = len(text)
    in_single = False
    in_ansi_single = False
    in_double = False
    # Stack of (is_subshell, inner_start_idx, saved_single, saved_ansi, saved_double, in_case_pattern)
    stack: list[tuple[bool, int, bool, bool, bool, bool]] = []
    sub_depth = 0
    # Track per-frame `case ... in ... esac` depth so nested `(` groups + `case` patterns don't pop outer frames.
    case_stack: list[int] = [0]
    while i < n:
        ch = text[i]
        if (in_double or in_ansi_single) and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if not in_single and not in_ansi_single and not in_double and ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'", "(", ")", "`", "\\"):
            i += 2
            continue
        if ch == '"' and not in_single and not in_ansi_single:
            in_double = not in_double
            i += 1
            continue
        if ch == "'" and not in_double:
            if in_ansi_single:
                in_ansi_single = False
            elif in_single:
                in_single = False
            elif _is_ansi_c_quote_open(text, i):
                in_ansi_single = True
            else:
                in_single = True
            i += 1
            continue
        if not in_single and not in_ansi_single:
            if not in_double and (ch.isalpha() or ch == "_") and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                i, case_stack[-1] = _case_word_step(text, i, n, case_stack[-1])
                continue
            if (ch == "$" or (not in_double and ch in ("<", ">"))) and i + 1 < n and text[i + 1] == "(":
                stack.append((True, i + 2, in_single, in_ansi_single, in_double, case_stack[-1] > 0))
                sub_depth += 1
                case_stack.append(0)
                in_single = False
                in_ansi_single = False
                in_double = False
                i += 2
                continue
            if ch == "(" and not in_double:
                stack.append((False, i + 1, in_single, in_ansi_single, in_double, case_stack[-1] > 0))
                case_stack.append(0)
                i += 1
                continue
            if ch == ")" and stack and not in_double:
                if case_stack[-1] > 0:
                    # Inside a `case ... in ... esac` opened inside this frame: ignore pattern `)`
                    i += 1
                    continue
                is_sub, start_idx, sv_s, sv_a, sv_d, _ = stack.pop()
                if len(case_stack) > 1:
                    case_stack.pop()
                if is_sub:
                    sub_depth -= 1
                    if i > start_idx and (not top_level_only or sub_depth == 0):
                        out.append(text[start_idx:i])
                    in_single, in_ansi_single, in_double = sv_s, sv_a, sv_d
                i += 1
                continue
            if ch == "`":
                j = i + 1
                while j < n:
                    if text[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if text[j] == "`":
                        break
                    j += 1
                if j < n and text[j] == "`":
                    if not top_level_only or sub_depth == 0:
                        out.append(text[i + 1 : j])
                    i = j + 1
                    continue
        i += 1
    # If an unclosed `$(`/`<(`/`>(` swallowed the remainder due to an unmatched quote (e.g. `echo "$(" && echo $(cmd)`
    # or `echo "$('foo" && echo $(cmd)`), scan past the next subshell marker after the unclosed opener.
    if stack:
        earliest_start = stack[0][1]
        next_pos = earliest_start
        candidates = [text.find(m, earliest_start) for m in ("$(", "<(", ">(", "`")]
        valid_cands = [p for p in candidates if p != -1]
        if valid_cands:
            next_pos = min(valid_cands)
        seen_out = set(out)
        for sub in _extract_embedded_subshells(text[next_pos:], _depth + 1, top_level_only=top_level_only):
            if sub not in seen_out:
                seen_out.add(sub)
                out.append(sub)
    return out



def _strip_inline_shell_comment(line: str) -> str:
    """Strip unquoted inline `# ...` shell comment preceded by whitespace."""
    in_q: str | None = None
    in_bt = False
    q_start = 0
    q_has_drive = False
    i = 0
    n = len(line)
    last_dq = line.rfind('"')
    while i < n:
        ch = line[i]
        if in_q == '"':
            if ch == ":" and i + 1 < n and line[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(line, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    in_q = None
                    in_bt = False
                    q_has_drive = False
                    i += 2
                    continue
                i += 2
                continue
            if ch == "`":
                if in_bt:
                    in_bt = False
                    i += 1
                    continue
                if i + 1 < n and line[i + 1] == '"':
                    # PowerShell escaped quote `` `" `` inside double-quoted string
                    i += 2
                    continue
                in_bt = True
                i += 1
                continue
            if ch == '"':
                in_q = None
                in_bt = False
                q_has_drive = False
        elif in_q == "$'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(line, i)) else ch
                q_start = i
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i]
        i += 1
    return line



def _split_top_level_amps(text: str) -> list[str]:
    """O(n) split on top-level single `&` separator outside quotes, groups, and redirections."""
    if "&" not in text:
        return [text]
    parts: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    q_start = 0
    q_has_drive = False
    depth = 0
    i = 0
    n = len(text)
    last_dq = text.rfind('"')
    last_cb = text.rfind("}")
    while i < n:
        ch = text[i]
        if in_q == '"':
            buf.append(ch)
            if ch == ":" and i + 1 < n and text[i + 1] == "\\":
                q_has_drive = True
            if ch == "\\" and i + 1 < n:
                if _is_win_closing_bs_quote(text, i, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                    buf.append('"')
                    in_q = None
                    q_has_drive = False
                    i += 2
                    continue
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_q = None
                q_has_drive = False
        elif in_q == "$'":
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_q = None
        elif in_q == "'":
            buf.append(ch)
            if ch == "'":
                in_q = None
        else:
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'", ";", "|", "&", "\\", "(", ")", "{", "}"):
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            if ch in ('"', "'"):
                in_q = "$'" if (ch == "'" and _is_ansi_c_quote_open(text, i)) else ch
                q_start = i
                buf.append(ch)
            elif ch == "(" or (ch == "{" and _is_brace_group_open(text, i, n, last_cb)):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif depth == 0 and ch == "&":
                prev_ch = text[i - 1] if i > 0 else ""
                next_ch = text[i + 1] if i + 1 < n else ""
                p_ns = i - 1
                while p_ns >= 0 and text[p_ns] in (" ", "\t"):
                    p_ns -= 1
                prev_nonspace = text[p_ns] if p_ns >= 0 else ""
                if prev_ch not in (">", "<", "|", "&") and prev_nonspace != "|" and next_ch not in (">", "&"):
                    parts.append("".join(buf))
                    buf = []
                    i += 1
                    continue
                buf.append(ch)
            else:
                buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts



_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_TIMEOUT_ARG_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
_CHRT_PRIO_RE = re.compile(r"^\d+$")
_TASKSET_MASK_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")
_TASKSET_MASK_EXTRA_RE = re.compile(r"^(?:0x)?[0-9a-fA-F,:-]+$")


def _norm_wrapper_cmd_base(
    raw_tok: str,
    *,
    allow_posix_escape: bool = False,
    strip_exe: bool = False,
) -> str:
    """Normalize a command token to its lowercase basename."""
    norm = raw_tok.replace('"', "").replace("'", "").replace("`", "")
    sep = max(norm.rfind("/"), norm.rfind("\\"))
    base_low = (norm[sep + 1 :] if sep != -1 else norm).lower()
    if allow_posix_escape and "\\" in norm and not re.match(r"^[A-Za-z]:\\", norm):
        p_base = norm.replace("\\", "").rsplit("/", 1)[-1].lower()
        if p_base in _PIPE_WRAPPERS:
            base_low = p_base
    if strip_exe and base_low.endswith(".exe"):
        base_low = base_low[:-4]
    return base_low


def _join_bs_space_tokens(
    tokens: list[str],
    start_idx: int,
    *,
    initial: str | None = None,
) -> tuple[str, int]:
    """Rejoin unquoted POSIX backslash-escaped-space continuation tokens (e.g. `env -S npx\\ -y\\ pkg`)."""
    first = initial.strip() if initial is not None else tokens[start_idx].strip()
    extra_consumed = 0
    next_idx = start_idx + (0 if initial is not None else 1)
    if re.match(r"^[A-Za-z]:\\", first):
        return first, (0 if initial is not None else 1)
    parts: list[str] = [first]
    while next_idx + extra_consumed < len(tokens):
        tail = parts[-1]
        if not tail.endswith("\\"):
            break
        bs_count = 0
        bi = len(tail) - 1
        while bi >= 0 and tail[bi] == "\\":
            bs_count += 1
            bi -= 1
        if bs_count % 2 == 0:
            break
        parts[-1] = tail[:-1]
        parts.append(tokens[next_idx + extra_consumed].strip())
        extra_consumed += 1
    return " ".join(parts), (extra_consumed if initial is not None else 1 + extra_consumed)


def _extract_env_split_with_consumed(
    tokens: list[str],
    idx: int,
    stripped_lead: str,
    *,
    case_sensitive_short: bool = False,
) -> tuple[str, int] | None:
    """Parse `env -S/--split-string` payload and return `(payload, tokens_consumed)` or None."""
    low_arg = stripped_lead.lower()
    if low_arg.startswith("--split-string="):
        joined, extra = _join_bs_space_tokens(tokens, idx + 1, initial=stripped_lead.split("=", 1)[1])
        return _unquote_shell_token(joined), 1 + extra
    if case_sensitive_short:
        if stripped_lead in ("-S", "--split-string") or re.fullmatch(r"-[i0v]*S", stripped_lead):
            if idx + 1 < len(tokens):
                joined, used = _join_bs_space_tokens(tokens, idx + 1)
                return _unquote_shell_token(joined), 1 + used
            return "", 1
        m_cs = re.match(r"^-[i0v]*S(.+)$", stripped_lead)
        if m_cs:
            joined, extra = _join_bs_space_tokens(tokens, idx + 1, initial=m_cs.group(1).lstrip("="))
            return _unquote_shell_token(joined), 1 + extra
        return None
    if low_arg in ("-s", "--split-string") or re.fullmatch(r"-[i0v]*s", low_arg):
        if idx + 1 < len(tokens):
            joined, used = _join_bs_space_tokens(tokens, idx + 1)
            return _unquote_shell_token(joined), 1 + used
        return "", 1
    m_inline = re.match(r"^-[i0v]*s(.+)$", stripped_lead, flags=re.I)
    if m_inline:
        joined, extra = _join_bs_space_tokens(tokens, idx + 1, initial=m_inline.group(1).lstrip("="))
        return _unquote_shell_token(joined), 1 + extra
    return None


def _extract_env_split_payload(
    tokens: list[str],
    idx: int,
    stripped_lead: str,
    *,
    case_sensitive_short: bool = False,
) -> str | None:
    """Return the split-string payload for `env -S/--split-string`, or None."""
    res = _extract_env_split_with_consumed(
        tokens, idx, stripped_lead, case_sensitive_short=case_sensitive_short
    )
    return res[0] if res is not None else None


def _is_wrapper_value_flag(wrapper: str, tok: str) -> bool:
    """Return True if `tok` is a flag for `wrapper` that consumes the next argument."""
    val_flags = _PIPE_WRAPPER_VALUE_FLAGS_BY_CMD.get(wrapper, set())
    if tok in val_flags or (tok.startswith("--") and tok.lower() in val_flags):
        return True
    if len(tok) > 2 and tok.startswith("-") and not tok.startswith("--") and re.fullmatch(r"-[A-Za-z]+", tok):
        for i_c, ch in enumerate(tok[1:], start=1):
            if f"-{ch}" in val_flags:
                return i_c == len(tok) - 1
    return False


def _is_wrapper_positional_arg(wrapper: str, tok: str, *, taskset_extra: bool = False) -> bool:
    """Return True if `tok` is a positional control argument (duration/priority/mask) for `wrapper`."""
    if wrapper == "timeout":
        return bool(_TIMEOUT_ARG_RE.fullmatch(tok.lower()))
    if wrapper == "chrt":
        return bool(_CHRT_PRIO_RE.fullmatch(tok))
    if wrapper == "taskset":
        pat = _TASKSET_MASK_EXTRA_RE if taskset_extra else _TASKSET_MASK_RE
        return bool(pat.fullmatch(tok))
    return False


def _unwrap_wrapper_prefix(
    tokens: list[str],
    wrapper: str,
    start: int = 0,
    *,
    env_eq_any: bool = False,
    taskset_extra: bool = False,
    case_sensitive_env_s: bool = False,
    unquote: bool = True,
) -> tuple[int, tuple[str, int] | None]:
    """Skip flags, env assignments, and positional args following `wrapper`.

    Returns `(next_idx, env_split)` where `env_split` is `(payload, consumed)` if an
    `env -S/--split-string` directive was encountered at `next_idx`, else `None`.
    """
    idx = start
    n = len(tokens)
    chroot_root_seen = False
    while idx < n:
        raw = tokens[idx]
        tok = _unquote_shell_token(raw) if unquote else raw
        if wrapper == "env":
            env_split = _extract_env_split_with_consumed(
                tokens, idx, tok, case_sensitive_short=case_sensitive_env_s
            )
            if env_split is not None:
                return idx, env_split
        if _ENV_ASSIGN_RE.fullmatch(tok) or (env_eq_any and wrapper == "env" and "=" in tok):
            idx += 1
            continue
        if tok.startswith("-"):
            if _is_wrapper_value_flag(wrapper, tok) and idx + 1 < n:
                idx += 2
            else:
                idx += 1
            continue
        if wrapper == "chroot" and not chroot_root_seen:
            chroot_root_seen = True
            idx += 1
            continue
        if _is_wrapper_positional_arg(wrapper, tok, taskset_extra=taskset_extra):
            idx += 1
            continue
        break
    return idx, None


_WSL_VAL_FLAGS = frozenset({
    "-d", "--distribution", "-u", "--user", "--cd", "--exec", "-e", "--shell-type",
})
_BASH_SET_O_NAMES = frozenset({
    "allexport", "braceexpand", "emacs", "errexit", "errtrace", "functrace", "hashall",
    "histexpand", "history", "ignoreeof", "interactive-comments", "keyword", "monitor",
    "noclobber", "noexec", "noglob", "nolog", "notify", "nounset", "onecmd", "physical",
    "pipefail", "posix", "privileged", "verbose", "vi", "xtrace",
})
_PS_VAL_FLAGS = frozenset({
    "-executionpolicy", "/executionpolicy", "-ep", "/ep",
    "-windowstyle", "/windowstyle", "-w", "/w",
    "-inputformat", "/inputformat", "-if", "/if",
    "-outputformat", "/outputformat", "-of", "/of",
    "-workingdirectory", "/workingdirectory", "-wd", "/wd",
    "-configurationname", "/configurationname",
    "-settingsfile", "/settingsfile",
    "-version", "/version",
    "-custompipename", "/custompipename",
})
_POSIX_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_PS_SHELL_NAMES = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_CMD_SHELL_NAMES = frozenset({"cmd", "cmd.exe"})


def _unwrap_wsl_prefix(tokens: list[str], start: int = 0) -> int:
    """Return index of the first command token following `wsl`/`wsl.exe` flags."""
    wi = start
    n = len(tokens)
    while wi < n:
        wa = _unquote_shell_token(tokens[wi].strip())
        if wa == "--" or wa.lower() in ("-e", "--exec"):
            wi += 1
            break
        if wa.lower() in _WSL_VAL_FLAGS and wi + 1 < n:
            wi += 2
            continue
        if wa.startswith("-"):
            wi += 1
            continue
        break
    return wi


_PS_CMD_FLAG_PAT = r"[-/](?:c(?:o(?:m(?:m(?:a(?:n(?:d(?:w(?:i(?:t(?:h(?:a(?:r(?:g(?:s)?)?)?)?)?)?)?)?)?)?)?)?)?)?|cwa)"
_PS_CMD_FLAG_RE = re.compile(rf"^{_PS_CMD_FLAG_PAT}[:=]?$", flags=re.I)
_PS_CMD_FLAG_ATT_RE = re.compile(
    rf"""^{_PS_CMD_FLAG_PAT}(?:\s+|[:=]|(?=\$?["'`(]|[({{]))(.+)$""",
    flags=re.I | re.S,
)
_COMPLETE_EXEC_FLAG_RE = re.compile(
    rf"^(?:[-+][a-bd-zA-Z]*c[a-zA-Z]*|/[ck]|{_PS_CMD_FLAG_PAT})$",
    flags=re.I,
)
_FLAG_INNER_CHARS_RE = re.compile(r"^[A-Za-z-+/:=\\^]+$")


def _ps_flag_can_extend(cur_pref: str, clean_cand: str, s: str, after_idx: int) -> bool:
    """Return True if appending `clean_cand` extends `cur_pref` toward a PS -Command/-cwa flag."""
    if not clean_cand:
        return False
    combined = cur_pref + clean_cand
    if _PS_CMD_FLAG_RE.fullmatch(combined):
        return True
    if combined.lower() in ("-cw", "/cw"):
        p = after_idx
        n_s = len(s)
        while p < n_s:
            c = s[p]
            if c in ("`", "\\", "^"):
                p += 1
                continue
            if c in ('"', "'") and p + 1 < n_s and s[p + 1] == c:
                p += 2
                continue
            break
        if p < n_s:
            if s[p] in ("a", "A"):
                nxt = p + 1
                return nxt >= n_s or not (s[nxt].isascii() and s[nxt].isalpha())
            if s[p] in ('"', "'"):
                q = s[p]
                q_end = s.find(q, p + 1)
                if q_end != -1:
                    inner = s[p + 1 : q_end].replace("\\", "").replace("^", "")
                    if inner.lower() == "a":
                        nxt = q_end + 1
                        return nxt >= n_s or not (s[nxt].isascii() and s[nxt].isalpha())
    return False


def _ps_bt_can_extend(s: str, i: int, cur_pref: str) -> bool:
    """Return True if the backtick at `i` sits inside an obfuscated PS -Command/-cwa flag."""
    n_s = len(s)
    end_bt = i + 1
    while end_bt < n_s and s[end_bt] not in ("`", ":", "=", '"', "'", "(", "{", "$"):
        end_bt += 1
    if end_bt == i + 1:
        return False
    seg_clean = s[i + 1 : end_bt].replace("\\", "").replace("^", "")
    if not (seg_clean.isascii() and seg_clean.isalpha()):
        return False
    return _ps_flag_can_extend(cur_pref, seg_clean, s, end_bt)


def _deobf_shell_flag_token(raw: str) -> str:
    """Deobfuscate inline quotes/backslashes/carets in a leading shell flag prefix without touching attached payloads."""
    s = raw.strip()
    if not s:
        return s
    if s[0] not in ("-", "+", "/", '"', "'", "\\", "^", "`"):
        return s
    if len(s) >= 2 and s[0] in ('"', "'") and _is_single_quoted_span(s, 0, s[0], allow_backslash=(s[0] == '"')):
        s = _unquote_shell_token(s)
        if not s or s[0] not in ("-", "+", "/", '"', "'", "\\", "^", "`"):
            return s
    prefix: list[str] = []
    pref_len = 0
    first_ch = ""
    all_alpha_tail = True
    has_c = False
    i = 0
    n = len(s)

    def _append_pref(part: str) -> None:
        nonlocal pref_len, first_ch, all_alpha_tail, has_c
        if not part:
            return
        prefix.append(part)
        for pc in part:
            if pref_len == 0:
                first_ch = pc
            else:
                if not (pc.isascii() and pc.isalpha()):
                    all_alpha_tail = False
                elif pc in ("c", "C"):
                    has_c = True
            pref_len += 1

    while i < n:
        ch = s[i]
        if ch in ("(", "{"):
            break
        if ch == "$" and i + 1 < n and s[i + 1] in ('"', "'"):
            break
        if ch in (":", "="):
            _append_pref(ch)
            i += 1
            break
        if ch in ('"', "'"):
            if i + 1 < n and s[i + 1] == ch:
                if pref_len > 0:
                    if pref_len <= 16:
                        cur_pref = "".join(prefix)
                        if _COMPLETE_EXEC_FLAG_RE.fullmatch(cur_pref):
                            # Allow empty quotes inside PowerShell -Command/-CommandWithArgs prefixes
                            # (e.g. -Co""mmand, -Command""WithArgs) while still breaking sh -c""npx".
                            can_extend_ps = False
                            p_next = i + 2
                            while p_next + 1 < n and s[p_next] in ('"', "'") and s[p_next + 1] == s[p_next]:
                                p_next += 2
                            if p_next < n:
                                q_next = s[p_next]
                                if q_next in ('"', "'"):
                                    p_end = s.find(q_next, p_next + 1)
                                    cand = s[p_next + 1 : p_end] if p_end != -1 else ""
                                else:
                                    p_end = p_next
                                    while p_end < n and s[p_end].isascii() and (s[p_end].isalpha() or s[p_end] in ("\\", "^")):
                                        p_end += 1
                                    cand = s[p_next:p_end]
                                clean_cand = cand.replace("\\", "").replace("^", "")
                                if _ps_flag_can_extend(cur_pref, clean_cand, s, p_end + (1 if q_next in ('"', "'") and p_end != -1 else 0)):
                                    can_extend_ps = True
                            if not can_extend_ps:
                                break
                            i = p_next
                            continue
                    elif first_ch in ("-", "+") and all_alpha_tail and has_c:
                        break
                i += 2
                continue
            j = i + 1
            while j < n:
                if ch == '"' and s[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if s[j] == ch:
                    break
                j += 1
            if pref_len > 0:
                if pref_len <= 16:
                    cur_pref = "".join(prefix)
                    if _COMPLETE_EXEC_FLAG_RE.fullmatch(cur_pref):
                        can_extend_ps = False
                        if j < n and s[j] == ch:
                            cand_inner = s[i + 1 : j]
                            if cand_inner and _FLAG_INNER_CHARS_RE.fullmatch(cand_inner):
                                clean_cand = cand_inner.replace("\\", "").replace("^", "")
                                can_extend_ps = _ps_flag_can_extend(cur_pref, clean_cand, s, j + 1)
                        if not can_extend_ps:
                            break
                elif first_ch in ("-", "+") and all_alpha_tail and has_c:
                    break
            if j < n and s[j] == ch:
                inner = s[i + 1 : j]
                if inner and _FLAG_INNER_CHARS_RE.fullmatch(inner):
                    clean_inner = inner.replace("\\", "").replace("^", "")
                    _append_pref(clean_inner)
                    i = j + 1
                    if ":" in clean_inner or "=" in clean_inner:
                        break
                    continue
            break
        if (
            (
                ch in ("\\", "^")
                or (
                    ch == "`"
                    and not (
                        pref_len > 0
                        and (
                            (
                                pref_len <= 16
                                and _COMPLETE_EXEC_FLAG_RE.fullmatch(cur_bt_pref := "".join(prefix))
                                and not _ps_bt_can_extend(s, i, cur_bt_pref)
                            )
                            or (
                                pref_len > 16
                                and first_ch in ("-", "+")
                                and all_alpha_tail
                                and has_c
                            )
                        )
                    )
                )
            )
            and (i + 1 == n or s[i + 1].isalpha() or s[i + 1] in ("-", "+", "/", ":", "="))
        ):
            i += 1
            continue
        if ch.isalpha() or ch in ("-", "+", "/"):
            _append_pref(ch)
            i += 1
            continue
        break
    return "".join(prefix) + s[i:]


def _extract_eval_attached(raw: str) -> str | None:
    """Extract attached payload from `eval"..."`, `e""val"..."`, `\\eval"..."`, `/bin/eval$'...'`, `eval(...)`, etc."""
    s = raw.strip()
    if len(s) < 5 or "e" not in s.lower():
        return None
    if not any(ch in s for ch in ('"', "'", "(", "{")):
        return None
    prefix: list[str] = []
    first2 = ""
    tail5 = ""
    last_ch = ""
    i = 0
    n = len(s)

    def _append_eval_pref(part: str) -> None:
        nonlocal first2, tail5, last_ch
        if not part:
            return
        prefix.append(part)
        if len(first2) < 2:
            first2 = (first2 + part)[:2]
        tail5 = (tail5 + part.lower())[-5:]
        last_ch = part[-1]

    while i < n:
        ch = s[i]
        if ch in ("(", "{") or (ch == "$" and i + 1 < n and s[i + 1] in ('"', "'")):
            break
        if ch in ('"', "'"):
            if tail5 == "eval" or tail5 in ("/eval", "\\eval"):
                break
            if i + 1 < n and s[i + 1] == ch:
                i += 2
                continue
            j = i + 1
            while j < n:
                if ch == '"' and s[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if s[j] == ch:
                    break
                j += 1
            if j < n and s[j] == ch:
                inner = s[i + 1 : j]
                if inner and re.fullmatch(r"[A-Za-z0-9_./\\\-^]+", inner):
                    _append_eval_pref(inner.replace("\\", "").replace("^", ""))
                    i = j + 1
                    continue
            break
        if ch in ("\\", "^"):
            if i + 1 < n and s[i + 1].isalpha():
                if ch == "\\" and last_ch and (last_ch.isalnum() or last_ch in (":", "_", "-", ".")):
                    # Preserve Windows path separator before `eval`, or skip POSIX escape
                    if len(first2) == 2 and first2[0].isascii() and first2[0].isalpha() and first2[1] == ":":
                        _append_eval_pref(ch)
                        i += 1
                        continue
                i += 1
                continue
        if ch.isalnum() or ch in ("_", ".", "/", "-", ":"):
            _append_eval_pref(ch)
            i += 1
            continue
        break
    if (tail5 == "eval" or tail5 in ("/eval", "\\eval")) and i < n:
        tail = s[i:]
        if tail.startswith(('"', "'", "$'", '$"', "(", "{")):
            return tail
    return None


def _join_attached_shell_payload(raw_part: str, extra_tail: list[str]) -> str:
    """Reassemble attached flag+command payloads (including doubled cmd quotes and `(...)`/`{...}` groups)."""
    rp = raw_part.strip()
    if rp.startswith(("(", "{")):
        full_grp = " ".join([rp] + extra_tail) if extra_tail else rp
        close_idx = _find_matching_group_end(full_grp)
        if close_idx != -1:
            tail_after = full_grp[close_idx + 1 :].strip()
            return f"{full_grp[1:close_idx]} {tail_after}" if tail_after else full_grp[1:close_idx]
        return full_grp[1:]
    for qd in ('""', "''"):
        if rp.startswith(qd):
            tail_end = extra_tail[-1] if extra_tail else rp[len(qd) :]
            if tail_end.endswith(qd):
                joined_inner = " ".join([rp[1:]] + extra_tail)
                return joined_inner[:-1] if joined_inner.endswith(qd[0]) else joined_inner
    if rp and rp[0] in ('"', "'") and (len(rp) == 1 or rp[-1] != rp[0]):
        return _unquote_shell_token(" ".join([rp] + extra_tail).strip())
    payload = _unquote_shell_token(rp)
    return " ".join([payload] + extra_tail) if extra_tail else payload


def _scan_shell_exec_flag(
    shell_name: str,
    str_args: list[str],
    *,
    allow_attached: bool,
) -> tuple[int | None, str | None, bool]:
    """Single-pass flag scanner for `cmd`/`powershell`/`pwsh`/POSIX shells/`eval`.

    Returns `(flag_idx, attached_payload, skip_opt_arg)`.
    When `attached_payload` is not None, the command string was attached to the flag token.
    """
    if allow_attached:
        eval_att = _extract_eval_attached(_strip_attached_redir(shell_name.strip()))
        if eval_att is not None:
            return 0, _join_attached_shell_payload(eval_att, str_args), False

    sn = _strip_attached_redir(shell_name.strip()).lower()
    if sn == "eval":
        if not str_args:
            return None, None, False
        if _unquote_shell_token(str_args[0].strip()) == "--":
            return 0, None, False
        return (-1, None, False) if allow_attached else (None, None, False)

    if sn in _CMD_SHELL_NAMES:
        for i, a in enumerate(str_args):
            au = _deobf_shell_flag_token(_strip_attached_redir(a.strip()))
            al = au.lower()
            if al in ("/c", "/k"):
                return i, None, False
            if allow_attached and al.startswith(("/c", "/k")) and len(al) > 2:
                return i, _join_attached_shell_payload(au[2:], str_args[i + 1 :]), False
            if not al.startswith("/"):
                break
        return None, None, False

    if sn in _PS_SHELL_NAMES:
        skip_ps = False
        for i, a in enumerate(str_args):
            if skip_ps:
                skip_ps = False
                continue
            au = _deobf_shell_flag_token(_strip_attached_redir(a.strip()))
            al = au.lower()
            if re.match(r"^[-/]f(?:i(?:l(?:e)?)?)?(?:$|:|=)", al):
                break
            if al in _PS_VAL_FLAGS:
                skip_ps = True
                continue
            if _PS_CMD_FLAG_RE.fullmatch(au):
                return i, None, False
            if allow_attached:
                m_ps = _PS_CMD_FLAG_ATT_RE.match(au)
                if m_ps:
                    return i, _join_attached_shell_payload(m_ps.group(1), str_args[i + 1 :]), False
            if not al.startswith(("-", "/")):
                break
        return None, None, False

    if sn in _POSIX_SHELL_NAMES:
        skip_next = False
        for i, a in enumerate(str_args):
            if skip_next:
                skip_next = False
                continue
            a_raw = _strip_attached_redir(a.strip())
            au = _deobf_shell_flag_token(a_raw)
            if au == "--":
                break
            if re.fullmatch(r"[-+][a-bd-np-zA-NP-Z]*[oO]", au) or au in ("--rcfile", "--init-file"):
                skip_next = True
                continue
            if re.match(r"^[-+][a-bd-np-zA-NP-Z]*[oO].+$", au):
                if "O" in au:
                    continue
                after_o = au.split("o", 1)[1]
                if after_o.lower() in _BASH_SET_O_NAMES:
                    continue
                if re.fullmatch(r"[-+][a-zA-Z]+", au):
                    if "c" in after_o:
                        return i, None, True
                    skip_next = True
                continue
            if re.fullmatch(r"[-+][a-bd-zA-Z]*c[a-zA-Z]*[:=]?", au):
                if au.endswith((":", "=")):
                    return i, None, False
                skip_opt = au[-1] in ("o", "O") and len(set(au[1:])) == len(au[1:])
                return i, None, skip_opt
            if allow_attached:
                m_att_delim = re.match(
                    r"""^[-+][a-bd-zA-Z]*c[a-zA-Z]?(?:(?=\$?["'`(]|[({])|[:=])(.+)$""",
                    au,
                    flags=re.S,
                )
                if m_att_delim:
                    return i, _join_attached_shell_payload(m_att_delim.group(1), str_args[i + 1 :]), False
                m_att = re.match(r"^-[a-bd-zA-Z]*c(.+)$", au, flags=re.S)
                if m_att:
                    return i, _join_attached_shell_payload(m_att.group(1), str_args[i + 1 :]), False
            if not au.startswith(("-", "+")):
                break
        return None, None, False

    if sn == "any" and str_args:
        au = _deobf_shell_flag_token(_strip_attached_redir(str_args[0].strip()))
        al = au.lower()
        if (
            al in ("/c", "/k", "/command")
            or bool(re.fullmatch(r"[-+][a-bd-zA-Z]*c[a-zA-Z]*[:=]?", au))
            or bool(_PS_CMD_FLAG_RE.fullmatch(al))
        ):
            return 0, None, False
        if allow_attached:
            m_any = re.match(
                rf"""^(?:(?i:/[ck]|/command|{_PS_CMD_FLAG_PAT})|[-+][a-bd-zA-Z]*c[a-zA-Z]?)(?:[:=]|(?=\$?["'`(]|[({{]))(.+)$""",
                au,
                flags=re.S,
            )
            if m_any:
                return 0, _join_attached_shell_payload(m_any.group(1), str_args[1:]), False
        return None, None, False

    return None, None, False


def _find_shell_cmd_flag_index(shell_name: str, str_args: list[str]) -> int | None:
    """Return index of standalone command-exec flag (`/c`, `-c`, `-Command`, etc.) or None."""
    idx, _, _ = _scan_shell_exec_flag(shell_name, str_args, allow_attached=False)
    return idx


def _extract_shell_exec_payload(
    shell_name: str,
    str_args: list[str],
    *,
    skip_posix_post_flags: bool = False,
) -> tuple[bool, str, list[str]]:
    """Single-pass parser for `cmd`/`powershell`/`pwsh`/POSIX shell/`eval` command-exec flags.

    Returns `(found, payload_str, payload_tokens)`.
    """
    idx, attached, skip_opt_arg = _scan_shell_exec_flag(shell_name, str_args, allow_attached=True)
    if idx is None:
        return False, "", []
    if attached is not None:
        return True, attached, [attached] if attached else []
    tail = str_args[idx + 1 :]
    sn = _strip_attached_redir(shell_name.strip()).lower()
    is_posix_post = sn in _POSIX_SHELL_NAMES
    if not is_posix_post and sn == "any" and 0 <= idx < len(str_args):
        f0 = _deobf_shell_flag_token(_strip_attached_redir(str_args[idx].strip())).lower()
        is_posix_post = f0.startswith(("-", "+")) and not bool(_PS_CMD_FLAG_RE.fullmatch(f0))
    if is_posix_post:
        ti = 1 if (skip_opt_arg and tail) else 0
        if skip_posix_post_flags:
            while ti < len(tail):
                t0 = _unquote_shell_token(tail[ti].strip())
                if t0 == "--":
                    ti += 1
                    break
                if re.fullmatch(r"[-+][a-np-zA-NP-Z]*[oO]", t0) and ti + 1 < len(tail):
                    ti += 2
                    continue
                if re.fullmatch(r"[-+][a-zA-Z]+", t0):
                    ti += 1
                    continue
                break
        tail = tail[ti:]
    return True, " ".join(tail), tail


__all__ = [
    "_ATTACHED_REDIR_RE",
    "_BARE_REDIR_OP_RE",
    "_BASH_SET_O_NAMES",
    "_ENV_ASSIGN_RE",
    "_PIPE_WRAPPERS",
    "_PIPE_WRAPPER_VALUE_FLAGS_BY_CMD",
    "_PS_CMD_FLAG_PAT",
    "_PS_VAL_FLAGS",
    "_REDIR_TOKEN_RE",
    "_collapse_shell_continuations",
    "_command_segment_end",
    "_decode_inline_ansi_c_segments",
    "_deobf_shell_flag_token",
    "_extract_embedded_subshells",
    "_extract_env_split_payload",
    "_extract_env_split_with_consumed",
    "_extract_eval_attached",
    "_extract_quoted_literals_linear",
    "_extract_shell_exec_payload",
    "_find_matching_group_end",
    "_find_shell_cmd_flag_index",
    "_is_win_closing_bs_quote",
    "_is_wrapper_positional_arg",
    "_is_wrapper_value_flag",
    "_iter_subshell_spans_linear",
    "_norm_wrapper_cmd_base",
    "_scan_shell_exec_flag",
    "_split_shell_words_linear",
    "_split_top_level_amps",
    "_split_top_level_ops",
    "_split_top_level_pipes",
    "_strip_attached_redir",
    "_strip_inline_shell_comment",
    "_unquote_shell_token",
    "_unwrap_wrapper_prefix",
    "_unwrap_wsl_prefix",
]
