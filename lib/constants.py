#!/usr/bin/env python3
"""Shared constants and low-level path/hash/harness helpers for autoclave."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True


def get_os_name() -> str:
    """Fast OS name matching platform.system() without triggering Windows WMI queries."""
    p = sys.platform
    if p == "win32":
        return "Windows"
    if p == "darwin":
        return "Darwin"
    if p.startswith("linux"):
        return "Linux"
    return os.name


SKIP_DIRS = {"node_modules", ".git", "__pycache__"}
SKILL_COMPANION_DIRS = {"references", "scripts", "examples", "resources", "assets"}

VALID_SKILL_TYPES = {"DISCIPLINE", "TECHNIQUE", "PATTERN", "REFERENCE"}
VALID_EXEC_MODES = {"pure_text", "sandboxed"}
VALID_ATTRIBUTIONS = {"none", "native_model", "user_rules_overlap", "leaked_description"}
VALID_VERDICTS = {"PASS_STRONG", "PASS_REDUNDANT", "PARTIAL_NOISY", "FAIL_INEFFECTIVE"}
VALID_DISPOSITIONS = {"KEEP", "TIGHTEN", "SPLIT", "MERGE", "DEMOTE_TO_RULE", "RETIRE"}
VALID_DEPTHS = {"standard", "lite"}
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "BLOAT-SIMPLIFY"}
BLOCKING_FINDING_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_FINDING_STATUSES = {"VERIFIED", "UNVERIFIED"}
WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

MAX_LINT_FILE_BYTES = 2 * 1024 * 1024

INVISIBLE_CHARS_RE = re.compile(
    r"[\x00\x1b\x9b\u00ad\u034f\u061c\u115f\u1160\u180e\u200b\u200c\u200e\u200f"
    r"\u2028\u2029\u202a-\u202e\u2060-\u2069\u2800\u3164\ufe00-\ufe0e\ufeff\uffa0"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_UNICODE_TAG_RUN_RE = re.compile(r"[\U000e0000-\U000e007f]{2,}")
MD_LINK_RE = re.compile(
    r"(?<!!)\[(?:[^\[\]]|\[[^\[\]]*\])+\]\((<[^<>\r\n]+>(?:\s[^)\r\n]*)?|(?:[^()\s]|\((?:[^()\s]|\([^()\s]*\))*\))+(?:\s[^)\r\n]*)?)\)"
)
_FENCE_LINE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")


def iter_fenced_code_spans(text: str, pos: int = 0) -> list[tuple[int, int]]:
    """Linear-time CommonMark fenced code block `(start, end)` finder (immune to O(n^3) unclosed fences)."""
    spans: list[tuple[int, int]] = []
    n = len(text)
    if pos < 0:
        pos = 0
    # Align to start of current line if pos > 0
    if pos > 0:
        align_end = pos - 1 if (pos < n and text[pos] == "\n" and text[pos - 1] == "\r") else pos
        prev_nl = max(text.rfind("\n", 0, align_end), text.rfind("\r", 0, align_end))
        cur = 0 if prev_nl == -1 else prev_nl + 1
    else:
        cur = 0
    has_cr = "\r" in text
    has_nl = "\n" in text
    in_fence = False
    fence_ch = ""
    fence_len = 0
    fence_start = 0
    while cur < n:
        nl = text.find("\n", cur) if has_nl else -1
        cr = text.find("\r", cur, nl if nl != -1 else n) if has_cr else -1
        if cr != -1:
            line_end = cr + 2 if (cr + 1 < n and text[cr + 1] == "\n") else cr + 1
        elif nl != -1:
            line_end = nl + 1
        else:
            line_end = n
        line_raw = text[cur:line_end]
        line = line_raw.rstrip("\r\n")
        m = _FENCE_LINE_RE.match(line)
        if not in_fence:
            if m:
                marker = m.group(1)
                info = m.group(2)
                # CommonMark: backtick info strings cannot contain backticks
                if marker[0] == "~" or "`" not in info:
                    in_fence = True
                    fence_ch = marker[0]
                    fence_len = len(marker)
                    fence_start = cur
        else:
            if m:
                marker = m.group(1)
                rest = m.group(2)
                if marker[0] == fence_ch and len(marker) >= fence_len and rest.strip(" \t") == "":
                    spans.append((fence_start, line_end))
                    in_fence = False
                    fence_ch = ""
                    fence_len = 0
        cur = line_end
    if in_fence:
        spans.append((fence_start, n))
    return spans


def sub_fenced_code(text: str, repl) -> str:
    """Linear-time replacement of fenced code blocks (accepts string or callable(text_slice))."""
    spans = iter_fenced_code_spans(text)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    is_call = callable(repl)
    for s, e in spans:
        if s > pos:
            out.append(text[pos:s])
        out.append(repl(text[s:e]) if is_call else repl)
        pos = e
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)
def iter_inline_code_spans(text: str) -> list[tuple[int, int]]:
    """Linear-time inline code span `(start, end)` finder (immune to O(n^2) unmatched backtick runs)."""
    if "`" not in text:
        return []
    spans: list[tuple[int, int]] = []
    n = len(text)
    has_cr = "\r" in text
    has_nl = "\n" in text
    pos = 0
    while pos < n:
        nl = text.find("\n", pos) if has_nl else -1
        cr = text.find("\r", pos, nl if nl != -1 else n) if has_cr else -1
        if cr != -1:
            line_end = cr
            line_next = cr + 2 if (cr + 1 < n and text[cr + 1] == "\n") else cr + 1
        elif nl != -1:
            line_end = nl
            line_next = nl + 1
        else:
            line_end = n
            line_next = n
        scan_end = line_end
        if "`" in text[pos:scan_end]:
            # Collect all maximal backtick runs `(start, length)` on this line in O(line_len)
            runs: list[tuple[int, int]] = []
            by_len: dict[int, list[int]] = {}
            i = pos
            while i < scan_end:
                bt = text.find("`", i, scan_end)
                if bt == -1:
                    break
                j = bt + 1
                while j < scan_end and text[j] == "`":
                    j += 1
                rlen = j - bt
                idx_r = len(runs)
                runs.append((bt, rlen))
                by_len.setdefault(rlen, []).append(idx_r)
                i = j
            # Match each opening run to the next run of identical length in O(runs)
            cursors: dict[int, int] = {k: 0 for k in by_len}
            ri = 0
            nr = len(runs)
            while ri < nr:
                r_start, r_len = runs[ri]
                idxs = by_len[r_len]
                ci = cursors[r_len]
                while ci < len(idxs) and idxs[ci] <= ri:
                    ci += 1
                cursors[r_len] = ci
                if ci < len(idxs):
                    close_ri = idxs[ci]
                    c_start, c_len = runs[close_ri]
                    spans.append((r_start, c_start + c_len))
                    cursors[r_len] = ci + 1
                    ri = close_ri + 1
                else:
                    ri += 1
        pos = line_next
    return spans


def sub_inline_code(text: str, repl) -> str:
    """Linear-time replacement of inline code spans (accepts string or callable(text_slice))."""
    spans = iter_inline_code_spans(text)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    is_call = callable(repl)
    for s, e in spans:
        if s > pos:
            out.append(text[pos:s])
        out.append(repl(text[s:e]) if is_call else repl)
        pos = e
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def iter_html_comment_spans(text: str, pos: int = 0) -> list[tuple[int, int]]:
    """Linear-time HTML comment `(start, end)` finder (immune to O(N^2) unclosed `<!--`)."""
    spans: list[tuple[int, int]] = []
    n = len(text)
    while pos < n:
        s = text.find("<!--", pos)
        if s == -1:
            break
        e = text.find("-->", s + 4)
        if e == -1:
            break
        end = e + 3
        spans.append((s, end))
        pos = end
    return spans


def sub_html_comments(text: str, repl) -> str:
    """Linear-time replacement of `<!--...-->` spans (accepts string or callable(text_slice))."""
    spans = iter_html_comment_spans(text)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    is_call = callable(repl)
    for s, e in spans:
        if s > pos:
            out.append(text[pos:s])
        out.append(repl(text[s:e]) if is_call else repl)
        pos = e
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)

SUPPORTED_HARNESSES: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "cursor",
    "codex",
    "gemini-cli",
)

# Declarative table of (root_key, relative_parts_under_base) per harness.
HARNESS_HOME_ROOTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "antigravity": (
        ("agents_skills", (".agents", "skills")),
        ("config_skills", (".gemini", "config", "skills")),
        ("config_plugins", (".gemini", "config", "plugins")),
        ("builtin_skills", (".gemini", "antigravity", "builtin", "skills")),
        ("config_rules", (".gemini", "config", "rules")),
        ("agents_rules", (".agents", "rules")),
        ("agents_plugins", (".agents", "plugins")),
        ("gemini_md", (".gemini", "GEMINI.md")),
        ("agents_md", (".gemini", "AGENTS.md")),
        ("config_json", (".gemini", "config", "config.json")),
        ("config_hooks_json", (".gemini", "config", "hooks.json")),
        ("agents_hooks_json", (".agents", "hooks.json")),
        ("config_skills_json", (".gemini", "config", "skills.json")),
        ("config_plugins_json", (".gemini", "config", "plugins.json")),
        ("config_rules_json", (".gemini", "config", "rules.json")),
        ("mcp_config", (".gemini", "config", "mcp_config.json")),
        ("agy_mcp_config", (".gemini", "antigravity", "mcp_config.json")),
        ("agy_mcp_dir", (".gemini", "antigravity", "mcp")),
    ),
    "claude-code": (
        ("claude_skills", (".claude", "skills")),
        ("claude_plugins", (".claude", "plugins")),
        ("claude_md", (".claude", "CLAUDE.md")),
        ("claude_settings_json", (".claude", "settings.json")),
        ("claude_json", (".claude.json",)),
    ),
    "cursor": (
        ("cursor_skills", (".cursor", "skills")),
        ("cursor_rules", (".cursor", "rules")),
        ("cursor_mcp_json", (".cursor", "mcp.json")),
        ("cursor_hooks_json", (".cursor", "hooks.json")),
    ),
    "codex": (
        ("codex_skills", (".codex", "skills")),
        ("codex_agents_skills", (".agents", "skills")),
        ("codex_config_toml", (".codex", "config.toml")),
        ("codex_agents_md", (".codex", "AGENTS.md")),
    ),
    "gemini-cli": (
        ("gemini_extensions", (".gemini", "extensions")),
        ("gemini_skills", (".gemini", "skills")),
        ("gemini_cli_md", (".gemini", "GEMINI.md")),
        ("gemini_settings_json", (".gemini", "settings.json")),
    ),
}

HARNESS_WORKSPACE_ROOTS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "antigravity": (
        ("ws_agents_skills", (".agents", "skills")),
        ("ws_agents_rules", (".agents", "rules")),
        ("ws_agents_plugins", (".agents", "plugins")),
        ("ws_underscore_agents_plugins", ("_agents", "plugins")),
        ("ws_agents_hooks_json", (".agents", "hooks.json")),
    ),
    "claude-code": (
        ("ws_claude_skills", (".claude", "skills")),
        ("ws_claude_commands", (".claude", "commands")),
        ("ws_claude_settings_json", (".claude", "settings.json")),
        ("ws_claude_md", ("CLAUDE.md",)),
        ("ws_claude_mcp_json", (".mcp.json",)),
    ),
    "cursor": (
        ("ws_cursor_skills", (".cursor", "skills")),
        ("ws_cursor_rules", (".cursor", "rules")),
        ("ws_cursor_mcp_json", (".cursor", "mcp.json")),
        ("ws_cursor_hooks_json", (".cursor", "hooks.json")),
        ("ws_cursorrules", (".cursorrules",)),
        ("ws_cursor_agents_md", ("AGENTS.md",)),
    ),
    "codex": (
        ("ws_codex_skills", (".codex", "skills")),
        ("ws_codex_agents_skills", (".agents", "skills")),
        ("ws_codex_agents_md", ("AGENTS.md",)),
    ),
    "gemini-cli": (
        ("ws_gemini_skills", (".gemini", "skills")),
        ("ws_gemini_md", ("GEMINI.md",)),
        ("ws_gemini_settings_json", (".gemini", "settings.json")),
    ),
}


def parse_harnesses(raw: str | tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
    """Validate and normalize harness selection (CSV, sequence, or 'all')."""
    if raw is None:
        return ("antigravity",)
    if isinstance(raw, str):
        tokens = [tok.strip().lower() for tok in raw.split(",")]
    else:
        tokens = [str(tok).strip().lower() for tok in raw]
    if not tokens or any(not tok for tok in tokens):
        raise ValueError(
            f"Invalid --harness {raw!r}: expected non-empty CSV of "
            f"{', '.join(SUPPORTED_HARNESSES)} or 'all'."
        )
    has_all = False
    selected: list[str] = []
    for tok in tokens:
        if tok == "all":
            has_all = True
        elif tok in SUPPORTED_HARNESSES:
            if tok not in selected:
                selected.append(tok)
        else:
            raise ValueError(
                f"Unknown harness {tok!r}. Supported: {', '.join(SUPPORTED_HARNESSES)}, all"
            )
    if has_all:
        return SUPPORTED_HARNESSES
    return tuple(selected)


def _norm_resolved_path(path: Path) -> str:
    try:
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError):
        resolved = path
    return os.path.normcase(str(resolved))


def get_candidate_roots(
    home: Path,
    harnesses: tuple[str, ...] | list[str] | str = ("antigravity",),
    workspace: Path | None = None,
) -> dict[str, Path]:
    parsed = parse_harnesses(harnesses)
    ws = Path(workspace).expanduser() if workspace is not None else None
    roots: dict[str, Path] = {}
    seen_paths: set[str] = set()

    def _add(key: str, path: Path) -> None:
        norm = _norm_resolved_path(path)
        if norm in seen_paths:
            return
        seen_paths.add(norm)
        roots[key] = path

    for h in parsed:
        for key, parts in HARNESS_HOME_ROOTS.get(h, ()):
            _add(key, home.joinpath(*parts))
        if ws is not None:
            for key, parts in HARNESS_WORKSPACE_ROOTS.get(h, ()):
                _add(key, ws.joinpath(*parts))
    return roots


def is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def read_json_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"JSON root must be an object in {path}")
    return data


def strip_jsonc(text: str) -> str:
    """Strip // line comments, /* ... */ block comments, and trailing commas outside string literals."""
    no_comments: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            no_comments.append(ch)
            if ch == "\\" and i + 1 < n:
                no_comments.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            no_comments.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                if end == -1:
                    raise ValueError("Unterminated block comment in JSONC")
                nl_chars = [c for c in text[i : end + 2] if c in ("\n", "\r")]
                if nl_chars:
                    no_comments.extend(nl_chars)
                else:
                    no_comments.append(" ")
                i = end + 2
                continue
        no_comments.append(ch)
        i += 1

    cleaned = "".join(no_comments)
    out: list[str] = []
    i = 0
    n = len(cleaned)
    in_str = False
    while i < n:
        ch = cleaned[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            prev_ns = out[-1] if out else ""
            for k in range(len(out) - 1, -1, -1):
                if out[k] not in (" ", "\t", "\r", "\n"):
                    prev_ns = out[k]
                    break
            else:
                prev_ns = ""
            j = i + 1
            while j < n and cleaned[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and cleaned[j] in ("}", "]") and prev_ns not in ("{", "[", ",", ""):
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_jsonc_object(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8-sig")
    data = json.loads(strip_jsonc(raw))
    if not isinstance(data, dict):
        raise ValueError(f"JSON root must be an object in {path}")
    return data


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    if hasattr(os.path, "isjunction") and os.path.isjunction(path):  # Python 3.12+ Windows
        return True
    return False


def parse_target_spec(target: Any) -> tuple[str, str]:
    if not isinstance(target, str) or not target or ":" not in target:
        raise ValueError(f"Invalid --target {target!r}: expected 'plugin:<name>' or 'skill:<slug-or-name>' (raw paths are not allowed)")
    kind, ident = target.split(":", 1)
    kind = kind.strip().lower()
    ident = ident.strip()
    if kind not in ("plugin", "skill") or not ident or "/" in ident or "\\" in ident:
        raise ValueError(f"Invalid --target {target!r}: expected 'plugin:<name>' or 'skill:<slug-or-name>'")
    return kind, ident


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _strip_ext_path_prefix(raw: str) -> str:
    """Strip Windows extended-length device prefixes (`\\\\?\\`, `//?/`, `\\\\?\\UNC\\`)."""
    m_unc = re.match(r"(?i)^[/\\]{2}[?.][/\\]unc[/\\](.*)$", raw, flags=re.S)
    if m_unc:
        return "\\\\" + m_unc.group(1)
    if re.match(r"^[/\\]{2}[?.][/\\]", raw):
        return raw[4:]
    return raw


def _split_raw_scheme(raw: str) -> tuple[str, str] | None:
    """Split a leading scheme (e.g. `file:`, `path:`, including percent-encoded forms) without unquoting the body."""
    import urllib.parse

    _hex = "0123456789abcdefABCDEF"
    n = len(raw)
    i = 0
    sep_end = -1
    while i < n:
        ch = raw[i]
        if ch == ":":
            sep_end = i + 1
            break
        if ch == "%":
            k = i + 1
            reps = 0
            while reps < 2 and k + 2 <= n and raw[k : k + 2] == "25":
                k += 2
                reps += 1
            if k + 2 <= n and raw[k] == "3" and raw[k + 1] in "aA":
                sep_end = k + 2
                break
            if k + 2 <= n and raw[k] in _hex and raw[k + 1] in _hex:
                i = k + 2
                continue
            if i + 3 <= n and raw[i + 1] in _hex and raw[i + 2] in _hex:
                i += 3
                continue
            return None
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            i += 1
            continue
        return None
    if sep_end == -1 or i == 0:
        return None
    pfx = raw[:i]
    for _ in range(3):
        dec = urllib.parse.unquote(pfx)
        if dec == pfx:
            break
        pfx = dec
    scheme = pfx.strip().lower()
    if len(scheme) < 2 or not scheme.isalpha():
        return None
    return scheme, raw[sep_end:]


def _unwrap_file_uri(raw: str) -> str:
    """Unwrap `file:` / `file://` URIs (including Windows extended-length, localhost, percent-encoded, and backslash forms)."""
    import urllib.parse

    def _unquote_3(val: str) -> str:
        for _ in range(3):
            dec = urllib.parse.unquote(val)
            if dec == val:
                break
            val = dec
        return val

    s_norm = raw.replace("\\", "/")
    if not s_norm.lower().startswith("file:"):
        return _strip_ext_path_prefix(raw)

    after = s_norm[5:].split("#", 1)[0]
    if "?" in after:
        q_pos = after.find("?")
        before_q = _unquote_3(after[:q_pos]).replace("\\", "/")
        after_q_raw = after[q_pos + 1 :].split("?", 1)[0]
        after_q_head = _unquote_3(after_q_raw).replace("\\", "/")
        if before_q and after_q_head.startswith("/") and re.fullmatch(r"(?i)/+(?:localhost/+)?", before_q):
            after = after[: q_pos + 1] + after_q_raw
        else:
            after = after[:q_pos]

    dec = _unquote_3(after).replace("\\", "/")
    if not dec.startswith("//"):
        if dec.startswith("/?/"):
            return _strip_ext_path_prefix("//" + dec[1:])
        if re.match(r"^/+[A-Za-z]:", dec):
            dec = dec.lstrip("/")
        return _strip_ext_path_prefix(dec)

    body_dec = dec[2:]
    if not body_dec:
        return ""

    had_localhost = False
    rest = body_dec.lstrip("/")
    if not body_dec.startswith("/"):
        if body_dec.lower() == "localhost":
            return "/"
        if body_dec.lower().startswith("localhost/"):
            had_localhost = True
            rest = body_dec[10:].lstrip("/")
    elif rest.lower().startswith("localhost/"):
        after_lh = rest[10:].lstrip("/")
        if re.match(r"^(?:[A-Za-z]:|[?.]/)", after_lh):
            had_localhost = True
            rest = after_lh

    if rest.startswith("?/"):
        return _strip_ext_path_prefix("//" + rest)
    if rest.startswith("./") and (
        re.match(r"(?i)^(?:[A-Za-z]:|unc/)", rest[2:])
        or (not had_localhost and (not body_dec.startswith("/") or body_dec.startswith("//")))
    ):
        return _strip_ext_path_prefix("//" + rest)
    if re.match(r"^[A-Za-z]:(?:/|$)", rest):
        return _strip_ext_path_prefix(rest)
    if had_localhost:
        return "/" + rest
    if body_dec.startswith("/"):
        return body_dec
    return "//" + body_dec


def _path_within(child: Path, parent: Path) -> bool:
    try:
        c = Path(os.path.normpath(_strip_ext_path_prefix(str(child))))
        p = Path(os.path.normpath(_strip_ext_path_prefix(str(parent))))
        c.relative_to(p)
        return True
    except ValueError:
        return False

