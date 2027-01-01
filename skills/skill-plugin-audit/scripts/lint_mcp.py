#!/usr/bin/env python3
"""MCP security and schema analyzers."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import INVISIBLE_CHARS_RE, _is_loopback_host
from lib.inventory import estimate_tokens
from shell_lexer import (
    _PIPE_WRAPPERS,
    _extract_shell_exec_payload,
    _norm_wrapper_cmd_base,
    _split_shell_words_linear,
    _unquote_shell_token,
    _unwrap_wrapper_prefix,
    _unwrap_wsl_prefix,
)
from mcp_rules import (
    _CLOSING_SCRIPT_TAG,
    _MCP_CLOSING_SCRIPT_RE,
    _MCP_CSP_CONNECT_WILDCARD_RE,
    _MCP_DYNAMIC_INTERP_RE,
    _MCP_JS_AST_EXTS,
    _MCP_JS_AST_TIMEOUT_SECONDS,
    _MCP_JS_AST_VALID_CODES,
    _MCP_JS_HTTP_LISTEN_RE,
    _MCP_JS_HTTP_SERVER_RE,
    _MCP_JS_SDK_RE,
    _MCP_JS_STDIN_RE,
    _MCP_JS_STDIO_RE,
    _MCP_JS_STDIN_TEARDOWN_RE,
    _MCP_MARKER_KEYS,
    _MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE,
    _MCP_ORIGIN_DISABLED_RE,
    _MCP_ORIGIN_HOST_GUARD_RE,
    _MCP_PY_EMPTY_BIND_RE,
    _MCP_PY_FASTMCP_RE,
    _MCP_PY_HTTP_LISTEN_RE,
    _MCP_PY_HTTP_SERVER_RE,
    _MCP_PY_SHUTDOWN_GUARD_RE,
    _MCP_PY_STDIN_RE,
    _MCP_PY_STDIO_RE,
    _MCP_REPLACE_ESCAPE_RE,
    _MCP_SCRIPT_OPEN_RE,
    _MCP_SHELL_INTERP_RE,
    _MCP_SHELL_WILDCARD_RE,
    _MCP_SINGLE_TOOL_MAX_TOKENS,
    _MCP_TOOL_NAME_RE,
    _MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE,
    _MCP_UNSAFE_INLINE_RE,
    _MCP_URL_KEYS,
    _MCP_WILDCARD_BIND_CODE_RE,
)


def _has_mcp_marker_key(obj: Any, _depth: int = 0) -> bool:
    if _depth > 8:
        return False
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _MCP_MARKER_KEYS:
                return True
            if isinstance(v, (dict, list)) and _has_mcp_marker_key(v, _depth + 1):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)) and _has_mcp_marker_key(item, _depth + 1):
                return True
    return False


def _is_mcp_json_context(obj: Any, fp: Path) -> bool:
    name_l = fp.name.lower()
    if name_l in ("mcp_config.json", ".mcp.json", "mcp.json", "hooks.json") or fp.parent.name.lower() == "mcp" or fp.parent.parent.name.lower() == "mcp":
        return True
    return _has_mcp_marker_key(obj)



def _check_mcp_url_string(key_label: str, raw_url: str) -> tuple[str, str] | None:
    u = INVISIBLE_CHARS_RE.sub("", re.sub(r"[\x00-\x1f\x7f]+", "", raw_url.strip()))
    u = "".join(ch for ch in u if unicodedata.category(ch) != "Cf").strip()
    ul = u.lower()
    if ul.startswith(("javascript:", "vbscript:", "file:", "data:")):
        return ("ERROR", f"Unsafe URL scheme in '{key_label}': {u[:60]!r}")
    if ul.startswith(("http://", "ws://", "ftp://")):
        after_scheme = u.split("://", 1)[1]
        authority = re.split(r"[/?#]", after_scheme, maxsplit=1)[0]
        if "\\" in authority:
            return ("ERROR", f"Malformed/backslash URL authority in '{key_label}': {u[:60]!r}")
        try:
            parsed = urllib.parse.urlparse(u)
            host = parsed.hostname or ""
            _ = parsed.port
        except ValueError:
            return ("ERROR", f"Malformed URL in '{key_label}': {u[:60]!r}")
        if not host:
            return ("ERROR", f"Malformed URL (missing host) in '{key_label}': {u[:60]!r}")
        if not _is_loopback_host(host):
            return ("WARNING", f"Non-loopback cleartext {parsed.scheme}:// in '{key_label}': {host!r}")
    elif re.match(r"^(?:http|ws|ftp):(?:$|\\|[^/]|/(?:$|[^/]))", ul):
        return ("ERROR", f"Malformed cleartext URL in '{key_label}': {u[:60]!r}")
    return None


_MCP_ARG_SCHEME_RE = re.compile(r"""(?i)(?:https?://|wss?://|ftp://|javascript:|vbscript:|file:|data:)""")
_MCP_ARG_URL_TOK_RE = re.compile(
    r"""(?i)(?:https?://|wss?://|ftp://|javascript:|vbscript:|file:|data:)(?:\[[0-9A-Fa-f:.]+\]|[^\s,"'}\[\]])+"""
)


def _check_mcp_arg_token(arg: str) -> list[tuple[str, str]]:
    s = _unquote_shell_token(arg.strip())
    hits: list[tuple[str, str]] = []
    seen_msgs: set[tuple[str, str]] = set()
    for cand in (s, s.split("=", 1)[1].strip() if "=" in s else ""):
        if cand:
            h = _check_mcp_url_string("args", _unquote_shell_token(cand))
            if h and h not in seen_msgs:
                seen_msgs.add(h)
                hits.append(h)
    # Slice between consecutive scheme starts so embedded URLs (e.g. `?b=http://evil.com`)
    # are each checked once with total work strictly O(len(s)) (immune to `'http://' * 2000`).
    scheme_starts = [m.start() for m in _MCP_ARG_SCHEME_RE.finditer(s)]
    for idx_s, st in enumerate(scheme_starts):
        end_lim = scheme_starts[idx_s + 1] if idx_s + 1 < len(scheme_starts) else len(s)
        m_url = _MCP_ARG_URL_TOK_RE.match(s, st, end_lim)
        if m_url:
            h = _check_mcp_url_string("args", m_url.group(0))
            if h and h not in seen_msgs:
                seen_msgs.add(h)
                hits.append(h)
    return hits


def _find_mcp_transport_issues(obj: Any) -> list[tuple[str, str]]:
    """Returns list of (severity, message) for unsafe schemes or non-loopback http:// or ws:// URLs."""
    issues: list[tuple[str, str]] = []
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            children: list[Any] = []
            for k, v in cur.items():
                kl = str(k).lower()
                if kl in _MCP_URL_KEYS and isinstance(v, str):
                    hit = _check_mcp_url_string(str(k), v)
                    if hit:
                        issues.append(hit)
                elif kl in ("args", "command") and isinstance(v, list):
                    for arg in v:
                        if isinstance(arg, str):
                            issues.extend(_check_mcp_arg_token(arg))
                        elif isinstance(arg, (dict, list)):
                            children.append(arg)
                elif kl in ("args", "command") and isinstance(v, str):
                    for arg in _split_shell_words_linear(v):
                        issues.extend(_check_mcp_arg_token(arg))
                elif isinstance(v, (dict, list)):
                    children.append(v)
            if children:
                stack.extend(reversed(children))
        elif isinstance(cur, list):
            for item in reversed(cur):
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return issues



def _build_line_offsets(raw_text: str) -> list[int]:
    """Return sorted start offsets of each line in raw_text (1-indexed via bisect_right)."""
    offsets = [0]
    pos = 0
    while True:
        nl = raw_text.find("\n", pos)
        if nl == -1:
            break
        pos = nl + 1
        offsets.append(pos)
    return offsets


def _find_json_needle_line(
    raw_text: str,
    needle: str,
    *,
    start_line: int | None = None,
    line_offsets: list[int] | None = None,
) -> int | None:
    if not needle:
        return None
    if line_offsets is None:
        line_offsets = _build_line_offsets(raw_text)
    if start_line is not None and start_line > 1:
        start_pos = line_offsets[start_line - 1] if start_line - 1 < len(line_offsets) else len(raw_text)
    else:
        start_pos = 0
    candidates = [needle]
    if len(needle) >= 2 and needle[0] == '"' and needle[-1] == '"':
        esc_inner = json.dumps(needle[1:-1], ensure_ascii=True)
        if esc_inner not in candidates:
            candidates.append(esc_inner)
        esc_inner_u = json.dumps(needle[1:-1], ensure_ascii=False)
        if esc_inner_u not in candidates:
            candidates.append(esc_inner_u)
    esc = json.dumps(needle)[1:-1]
    if esc not in candidates:
        candidates.append(esc)
    idx = -1
    for cand in candidates:
        idx = raw_text.find(cand, start_pos)
        if idx != -1:
            break
    if idx == -1 and start_pos > 0:
        for cand in candidates:
            idx = raw_text.find(cand)
            if idx != -1:
                break
    if idx == -1:
        return None
    return bisect_right(line_offsets, idx)


def _iter_mcp_tool_defs(obj: Any, fp: Path) -> list[dict[str, Any]]:
    in_mcp_dir = (
        (fp.parent.name.lower() == "mcp" or fp.parent.parent.name.lower() == "mcp")
        and fp.name.lower() not in ("mcp_config.json", ".mcp.json", "config.json", "hooks.json")
    )
    tools: list[dict[str, Any]] = []
    stack: list[tuple[Any, bool]] = [(obj, True)]
    while stack:
        node, is_root = stack.pop()
        if isinstance(node, dict):
            if "tools" in node and isinstance(node["tools"], list):
                for item in node["tools"]:
                    if isinstance(item, dict):
                        tools.append(item)
                children: list[tuple[Any, bool]] = [
                    (v, False) for k, v in node.items() if k != "tools" and isinstance(v, (dict, list))
                ]
                if children:
                    stack.extend(reversed(children))
            elif "inputSchema" in node or "input_schema" in node:
                tools.append(node)
            elif is_root and in_mcp_dir and ("name" in node or "parameters" in node):
                tools.append(node)
            else:
                children = [(v, False) for v in node.values() if isinstance(v, (dict, list))]
                if children:
                    stack.extend(reversed(children))
        elif isinstance(node, list):
            children = []
            for item in node:
                if isinstance(item, dict):
                    if "inputSchema" in item or "input_schema" in item or (
                        is_root and in_mcp_dir and ("name" in item or "parameters" in item)
                    ):
                        tools.append(item)
                    else:
                        children.append((item, False))
                elif isinstance(item, list):
                    children.append((item, False))
            if children:
                stack.extend(reversed(children))
    return tools


def _find_mcp_tool_schema_issues(
    obj: Any,
    fp: Path,
    raw_text: str,
    *,
    line_offsets: list[int] | None = None,
) -> list[tuple[str, str, str, int | None]]:
    """Return list of (severity, code, message, line) for MCP tool schema defects."""
    hits: list[tuple[str, str, str, int | None]] = []

    def _lazy_line(needle: str, *, start_line: int | None = None) -> int | None:
        nonlocal line_offsets
        if line_offsets is None:
            line_offsets = _build_line_offsets(raw_text)
        return _find_json_needle_line(raw_text, needle, start_line=start_line, line_offsets=line_offsets)

    for tool in _iter_mcp_tool_defs(obj, fp):
        raw_name = tool.get("name")
        label = raw_name if isinstance(raw_name, str) and raw_name else "<unnamed>"
        name_needle = f'"{raw_name}"' if isinstance(raw_name, str) and raw_name else '"name"'
        _line_cache: list[int | None] = []

        def _get_line() -> int | None:
            if not _line_cache:
                _line_cache.append(_lazy_line(name_needle))
            return _line_cache[0]

        if not isinstance(raw_name, str) or not raw_name:
            hits.append(("ERROR", "MCP_TOOL_NAME_OVER_64", "MCP tool schema missing non-empty string 'name'", _get_line()))
        elif len(raw_name) > 64:
            hits.append(
                (
                    "ERROR",
                    "MCP_TOOL_NAME_OVER_64",
                    f"MCP tool name {raw_name[:32]!r}... is {len(raw_name)} chars (> 64)",
                    _get_line(),
                )
            )
        elif not _MCP_TOOL_NAME_RE.match(raw_name):
            hits.append(
                (
                    "ERROR",
                    "MCP_TOOL_NAME_OVER_64",
                    f"MCP tool name {raw_name!r} has invalid charset (allowed: [A-Za-z0-9_.-], 1-64 chars)",
                    _get_line(),
                )
            )

        desc = tool.get("description")
        if not isinstance(desc, str) or not desc.strip():
            hits.append(
                (
                    "WARNING",
                    "MCP_SCHEMA_INVALID_OR_BLOAT",
                    f"MCP tool {label!r} has missing or empty description",
                    _get_line(),
                )
            )

        schema_key: str | None = None
        for cand in ("inputSchema", "input_schema", "parameters"):
            if cand in tool:
                schema_key = cand
                break
        if schema_key is not None:
            schema = tool[schema_key]
            _schema_line_cache: list[int | None] = []

            def _get_schema_line() -> int | None:
                if not _schema_line_cache:
                    sl = _lazy_line(f'"{schema_key}"', start_line=_get_line())
                    _schema_line_cache.append(sl if sl is not None else _get_line())
                return _schema_line_cache[0]

            if not isinstance(schema, dict):
                hits.append(
                    (
                        "ERROR",
                        "MCP_SCHEMA_INVALID_OR_BLOAT",
                        f"MCP tool {label!r} {schema_key} must be a JSON object",
                        _get_schema_line(),
                    )
                )
            else:
                if schema.get("type") != "object":
                    hits.append(
                        (
                            "ERROR",
                            "MCP_SCHEMA_INVALID_OR_BLOAT",
                            f"MCP tool {label!r} {schema_key}.type must be 'object' (got {schema.get('type')!r})",
                            _get_schema_line(),
                        )
                    )
                props = schema.get("properties")
                if props is not None and not isinstance(props, dict):
                    hits.append(
                        (
                            "ERROR",
                            "MCP_SCHEMA_INVALID_OR_BLOAT",
                            f"MCP tool {label!r} {schema_key}.properties must be an object",
                            _get_schema_line(),
                        )
                    )
                req = schema.get("required")
                if req is not None:
                    if not isinstance(req, list) or any(not isinstance(r, str) for r in req):
                        hits.append(
                            (
                                "ERROR",
                                "MCP_SCHEMA_INVALID_OR_BLOAT",
                                f"MCP tool {label!r} {schema_key}.required must be a list of strings",
                                _get_schema_line(),
                            )
                        )
                    else:
                        defined_props = props if isinstance(props, dict) else {}
                        undef = [r for r in req if r not in defined_props]
                        if undef:
                            hits.append(
                                (
                                    "ERROR",
                                    "MCP_SCHEMA_INVALID_OR_BLOAT",
                                    f"MCP tool {label!r} {schema_key}.required references undefined property(ies): {', '.join(undef)}",
                                    _get_schema_line(),
                                )
                            )

        est_tokens = estimate_tokens(json.dumps(tool, separators=(",", ":")))
        if est_tokens > _MCP_SINGLE_TOOL_MAX_TOKENS:
            hits.append(
                (
                    "WARNING",
                    "MCP_SCHEMA_INVALID_OR_BLOAT",
                    f"MCP tool {label!r} schema is {est_tokens} est. tokens (> {_MCP_SINGLE_TOOL_MAX_TOKENS})",
                    _get_line(),
                )
            )
    return hits


_MCP_URL_SCHEME_PREFIX_RE = re.compile(r"^(?:https?|wss?|tcp)://", flags=re.I)
_MCP_JSON_BIND_EQ_RE = re.compile(r"(?i)^(?:--host|--hostname|--bind|--listen|-h|-b)=(.+)$")
_MCP_JSON_BIND_ATT_RE = re.compile(r"(?i)^(?:-h|-b)(.+)$")
_MCP_JSON_BIND_ENV_RE = re.compile(r"(?i)(?:^|_)(?:HOST(?:NAME)?|BIND(?:_URL)?|LISTEN(?:_URL)?|SERVER_URL)(?:_|$)")


def _is_wildcard_bind_addr(raw: str) -> bool:
    """Return True if `raw` (host, host:port, [ipv6]:port, or URL) binds an unspecified IPv4/IPv6 wildcard."""
    s = raw.strip()
    if s in ("0.0.0.0", "::", "::0"):
        return True
    if not s or s in ("127.0.0.1", "localhost", "::1"):
        return False
    if "://" in s and _MCP_URL_SCHEME_PREFIX_RE.match(s):
        try:
            host = urllib.parse.urlsplit(s).hostname or ""
        except ValueError:
            return False
    else:
        host = s
        for sep in ("/", "?", "#"):
            p = host.find(sep)
            if p != -1:
                host = host[:p]
        if "@" in host:
            host = host.rsplit("@", 1)[1]
        if host.startswith("["):
            end_br = host.find("]")
            if end_br == -1:
                return False
            host = host[1:end_br]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    if not host:
        return False
    if host in ("0.0.0.0", "::", "::0"):
        return True
    if host in ("127.0.0.1", "localhost", "::1"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_unspecified:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_unspecified)


def _has_ws(s: str) -> bool:
    return " " in s or "\t" in s or "\n" in s or "\r" in s or (not s.isascii() and any(ch.isspace() for ch in s))


def _find_mcp_json_wildcard_bind(
    obj: Any,
    raw_text: str,
    *,
    line_offsets: list[int] | None = None,
) -> list[tuple[str, str, int | None]]:
    """Detect wildcard 0.0.0.0 or :: (and equivalent IPv6/mapped) bind flags/env in MCP JSON server configs."""
    hits: list[tuple[str, str, int | None]] = []
    needle_cache: dict[str, int | None] = {}

    def _lazy_line(needle: str) -> int | None:
        nonlocal line_offsets
        if needle in needle_cache:
            return needle_cache[needle]
        if line_offsets is None:
            line_offsets = _build_line_offsets(raw_text)
        res = _find_json_needle_line(raw_text, needle, line_offsets=line_offsets)
        needle_cache[needle] = res
        return res

    def _scan_tokens(str_args: list[str], source: str) -> None:
        flat: list[str] = []
        for a in str_args:
            a_s = a.strip()
            if _has_ws(a_s):
                parts = _split_shell_words_linear(a)
                if len(parts) == 1:
                    p0 = parts[0].strip()
                    unq = _unquote_shell_token(p0)
                    if unq != p0 and _has_ws(unq):
                        parts = _split_shell_words_linear(unq)
                flat.extend(parts)
            else:
                flat.append(a)
        n_flat = len(flat)
        for i, tok in enumerate(flat):
            t_s = tok.strip()
            tl = (
                _unquote_shell_token(t_s)
                if (t_s and ("'" in t_s or '"' in t_s or "\\" in t_s))
                else t_s
            )
            if not tl.startswith("-"):
                continue
            m_eq = _MCP_JSON_BIND_EQ_RE.match(tl) if "=" in tl else None
            m_att = _MCP_JSON_BIND_ATT_RE.match(tl) if (m_eq is None and len(tl) > 2 and tl[1] in ("h", "H", "b", "B")) else None
            if m_eq:
                val = m_eq.group(1).strip()
                val_u = _unquote_shell_token(val) if (val and ("'" in val or '"' in val or "\\" in val)) else val
                if _is_wildcard_bind_addr(val_u):
                    line = _lazy_line(tok)
                    hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok})", line))
            elif m_att:
                val = m_att.group(1).strip()
                val_u = _unquote_shell_token(val) if (val and ("'" in val or '"' in val or "\\" in val)) else val
                if _is_wildcard_bind_addr(val_u):
                    line = _lazy_line(tok)
                    hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok})", line))
            elif tl.lower() in ("--host", "--hostname", "--bind", "--listen", "-h", "-b") and i + 1 < n_flat:
                nxt_raw = flat[i + 1].strip()
                nxt = (
                    _unquote_shell_token(nxt_raw)
                    if (nxt_raw and ("'" in nxt_raw or '"' in nxt_raw or "\\" in nxt_raw))
                    else nxt_raw
                )
                if _is_wildcard_bind_addr(nxt):
                    line = _lazy_line(nxt)
                    hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok} {nxt})", line))

    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            cmd = node.get("command")
            if isinstance(cmd, list):
                _scan_tokens([a for a in cmd if isinstance(a, str)], "command")
            elif isinstance(cmd, str):
                cmd_s = cmd.strip()
                if cmd_s:
                    _scan_tokens(_split_shell_words_linear(cmd) if _has_ws(cmd_s) else [cmd_s], "command")
            args = node.get("args")
            if isinstance(args, list):
                _scan_tokens([a for a in args if isinstance(a, str)], "args")
            elif isinstance(args, str):
                args_s = args.strip()
                if args_s:
                    _scan_tokens(_split_shell_words_linear(args) if _has_ws(args_s) else [args_s], "args")
            env = node.get("env")
            if isinstance(env, dict):
                for ek, ev in env.items():
                    if isinstance(ev, str) and _MCP_JSON_BIND_ENV_RE.search(str(ek)):
                        ev_u = _unquote_shell_token(ev.strip())
                        if _is_wildcard_bind_addr(ev_u):
                            line = _lazy_line(f'"{ek}"')
                            hits.append(("ERROR", f"MCP server env {ek!r} binds wildcard address ({ev.strip()})", line))
            children = [v for v in node.values() if isinstance(v, (dict, list))]
            if children:
                stack.extend(reversed(children))
        elif isinstance(node, list):
            for item in reversed(node):
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return hits


def _find_mcp_shell_exec_from_args(
    obj: Any,
    raw_text: str,
    *,
    line_offsets: list[int] | None = None,
) -> list[tuple[str, str, int | None]]:
    """Detect MCP server command/args invoking cmd /c, sh -c, powershell -c, or eval with interpolation/wildcards."""
    hits: list[tuple[str, str, int | None]] = []

    def _lazy_line(needle: str) -> int | None:
        nonlocal line_offsets
        if line_offsets is None:
            line_offsets = _build_line_offsets(raw_text)
        return _find_json_needle_line(raw_text, needle, line_offsets=line_offsets)

    def _norm_cmd_base(raw_cmd: str) -> str:
        return _norm_wrapper_cmd_base(_unquote_shell_token(raw_cmd.strip()), strip_exe=True)

    def _check_entry(cmd_val: Any, args_val: Any) -> None:
        if isinstance(cmd_val, str):
            tokens = _split_shell_words_linear(cmd_val)
        elif isinstance(cmd_val, list):
            tokens = [t for t in cmd_val if isinstance(t, str)]
        else:
            return
        if isinstance(args_val, list):
            tokens.extend(t for t in args_val if isinstance(t, str))
        elif isinstance(args_val, str):
            tokens.extend(_split_shell_words_linear(args_val))
        if not tokens:
            return

        # Unwrap common prefix wrappers via shared helper in shell_lexer.py
        idx = 0
        env_split_expansions = 0
        while idx < len(tokens):
            b = _norm_cmd_base(tokens[idx])
            if b == "wsl":
                idx = _unwrap_wsl_prefix(tokens, idx + 1)
                continue
            if b not in _PIPE_WRAPPERS:
                break
            start = idx + 1
            env_split: tuple[str, int] | None = None
            while True:
                next_idx, env_split = _unwrap_wrapper_prefix(
                    tokens,
                    b,
                    start,
                    env_eq_any=True,
                    taskset_extra=True,
                    case_sensitive_env_s=True,
                    unquote=True,
                )
                if env_split is None:
                    idx = next_idx
                    break
                split_payload, consumed = env_split
                if split_payload.strip():
                    env_split_expansions += 1
                    if env_split_expansions > 16:
                        idx = next_idx + consumed
                        env_split = None
                        break
                    tokens = ["env", *_split_shell_words_linear(split_payload), *tokens[next_idx + consumed :]]
                    idx = 0
                    break
                start = next_idx + consumed
            if env_split is not None and env_split[0].strip():
                continue
        if idx >= len(tokens):
            return
        tokens = tokens[idx:]

        base = _norm_cmd_base(tokens[0])
        rest = tokens[1:]
        is_eval = base == "eval"
        if is_eval:
            is_shell_exec = False
            payload = " ".join(rest)
        else:
            is_shell_exec, payload, _ = _extract_shell_exec_payload(base, rest)

        if not is_shell_exec and not is_eval:
            return

        payload_unq = _unquote_shell_token(payload.strip())
        has_eval_in_payload = bool(
            re.search(r"""(?:^|[;&|(\s])eval(?:\s|\$?["']|$)""", payload)
            or (payload_unq != payload and re.search(r"""(?:^|[;&|(\s])eval(?:\s|\$?["']|$)""", payload_unq))
        )
        has_interp = bool(_MCP_SHELL_INTERP_RE.search(payload))
        has_wildcard = bool(_MCP_SHELL_WILDCARD_RE.search(payload))

        if is_eval or has_eval_in_payload or has_interp or has_wildcard:
            reasons: list[str] = []
            if is_eval or has_eval_in_payload:
                reasons.append("eval")
            if has_interp:
                reasons.append("unvalidated interpolation")
            if has_wildcard:
                reasons.append("wildcard flag/glob")
            needle = rest[-1] if rest else tokens[0]
            line = _lazy_line(needle) or _lazy_line('"command"')
            hits.append(
                (
                    "ERROR",
                    f"MCP server command invokes shell '{base}' with {', '.join(reasons)}",
                    line,
                )
            )

    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if "command" in node:
                _check_entry(node.get("command"), node.get("args"))
            children = [v for v in node.values() if isinstance(v, (dict, list))]
            if children:
                stack.extend(reversed(children))
        elif isinstance(node, list):
            for item in reversed(node):
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return hits


_JS_REGEX_PREFIX_KW_RE = re.compile(
    r"\b(?:return|typeof|void|delete|in|of|case|throw|new|yield|await)\Z"
)


def _is_js_regex_context(src: str, slash_idx: int) -> bool:
    """Return True when `/` at `slash_idx` starts a JS/TS regex literal (not division)."""
    tail_chars: list[str] = []
    p_idx = slash_idx - 1
    while p_idx >= 0 and src[p_idx].isspace():
        p_idx -= 1
    while p_idx >= 0 and len(tail_chars) < 16:
        tail_chars.append(src[p_idx])
        p_idx -= 1
    tail_chars.reverse()
    prev_txt = "".join(tail_chars)
    prev_ch = prev_txt[-1] if prev_txt else ""
    if prev_txt.endswith(("++", "--")):
        return False
    return (
        not prev_ch
        or prev_ch in "=(,:;!&|?{[~^+-*%<>"
        or bool(_JS_REGEX_PREFIX_KW_RE.search(prev_txt))
    )


def _is_js_regex_context_chunks(chunks: list[str]) -> bool:
    """Return True when `/` after `chunks` starts a JS/TS regex literal (O(1) tail scan)."""
    tail_chars: list[str] = []
    for chunk in reversed(chunks):
        for ch in reversed(chunk):
            if not tail_chars and ch.isspace():
                continue
            tail_chars.append(ch)
            if len(tail_chars) >= 16:
                tail_chars.reverse()
                return _is_js_regex_context("".join(tail_chars), len(tail_chars))
    tail_chars.reverse()
    return _is_js_regex_context("".join(tail_chars), len(tail_chars))


_PY_STRIP_TOK_RE = re.compile(
    r'''"""(?:[^\\"]+|\\.|"(?!""))*(?:"""|\Z)|'''
    r"""'''(?:[^\\']+|\\.|'(?!''))*(?:'''|\Z)|"""
    r'''"(?:[^\\"\n]+|\\[^\n])*"?|'''
    r"""'(?:[^\\'\n]+|\\[^\n])*'?|"""
    r"""^[ \t]*#[^\n]*|#[^\n]*""",
    re.MULTILINE,
)

_JS_STRIP_TOK_RE = re.compile(
    r"""`(?:[^\\`]+|\\.)*(?:`|\Z)|"""
    r'''"(?:[^\\"\n]+|\\[^\n])*"?|'''
    r"""'(?:[^\\'\n]+|\\[^\n])*'?|"""
    r"""//[^\n]*|"""
    r"""/\*[\s\S]*?(?:\*/|\Z)|"""
    r"""/"""
)

_JS_BLOCK_STRIP_TOK_RE = re.compile(
    r"""\\`(?:[^\\]+|\\(?!`))*?(?:\\`|\Z)|"""
    r"""`(?:[^\\`]+|\\.)*(?:`|\Z)|"""
    r'''"(?:[^\\"\n]+|\\[^\n])*"?|'''
    r"""'(?:[^\\'\n]+|\\[^\n])*'?|"""
    r"""//[^\n]*|"""
    r"""/\*[\s\S]*?(?:\*/|\Z)|"""
    r"""/"""
)

_JS_REGEX_LIT_RE = re.compile(
    r"""/(?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*\])+/"""
)

_MCP_REPLACE_ESCAPE_HEAD_RE = re.compile(
    r"\s*" + _MCP_REPLACE_ESCAPE_RE.pattern,
    re.IGNORECASE,
)
_MCP_REPLACE_ESCAPE_TAIL_RE = re.compile(
    _MCP_REPLACE_ESCAPE_RE.pattern + r"\s*$",
    re.IGNORECASE,
)


def _line_at_offset(
    text: str,
    pos: int,
    line_offsets: list[int] | None,
) -> tuple[int, list[int]]:
    if line_offsets is None:
        line_offsets = _build_line_offsets(text)
    return bisect_right(line_offsets, pos), line_offsets


def _py_strip_repl(m: re.Match[str]) -> str:
    tok = m.group(0)
    return "" if tok.lstrip(" \t").startswith("#") else tok


def _strip_js_comments_linear(
    src: str,
    *,
    tok_re: re.Pattern[str] = _JS_STRIP_TOK_RE,
    preserve_block_newlines: bool = True,
) -> str:
    if "/" not in src:
        return src
    out: list[str] = []
    pos = 0
    n = len(src)
    unclosed_regex_line_end = -1
    while pos < n:
        m = tok_re.search(src, pos)
        if m is None:
            out.append(src[pos:])
            break
        start = m.start()
        if start > pos:
            out.append(src[pos:start])
        tok = m.group(0)
        ch0 = tok[0]
        if ch0 in ('"', "'", "`", "\\"):
            out.append(tok)
            pos = m.end()
        elif tok.startswith("//"):
            pos = m.end()
        elif tok.startswith("/*"):
            if preserve_block_newlines:
                nl = tok.count("\n")
                if nl:
                    out.append("\n" * nl)
                if tok.endswith("*/"):
                    out.append(" ")
            pos = m.end()
        else:
            # Bare `/` — check whether it starts a JS/TS regex literal
            if start >= unclosed_regex_line_end and _is_js_regex_context_chunks(out):
                m_rx = _JS_REGEX_LIT_RE.match(src, start)
                if m_rx is not None:
                    out.append(m_rx.group(0))
                    pos = m_rx.end()
                    continue
                nl_pos = src.find("\n", start)
                unclosed_regex_line_end = n if nl_pos == -1 else nl_pos
            out.append("/")
            pos = m.end()
    return "".join(out)


def _strip_single_line_comments(text: str, ext: str) -> str:
    src = text.replace("\r\n", "\n").replace("\r", "\n")
    if src.endswith("\n"):
        src = src[:-1]
    if ext == ".py":
        if "#" not in src:
            return src
        return _PY_STRIP_TOK_RE.sub(_py_strip_repl, src)
    return _strip_js_comments_linear(src, tok_re=_JS_STRIP_TOK_RE, preserve_block_newlines=True)


def _strip_block_comments_quote_aware(src: str, is_py_ext: bool) -> str:
    if is_py_ext:
        if "#" not in src:
            return src
        return _PY_STRIP_TOK_RE.sub(_py_strip_repl, src)
    return _strip_js_comments_linear(src, tok_re=_JS_BLOCK_STRIP_TOK_RE, preserve_block_newlines=False)


def _scan_balanced(text_s: str, open_ch: str, close_ch: str) -> int:
    """Return index immediately after the matching close_ch starting at index 0, or -1."""
    depth = 0
    in_q: str | None = None
    k_p = 0
    n_s = len(text_s)
    while k_p < n_s:
        cp = text_s[k_p]
        if in_q is not None:
            if cp == "\\" and k_p + 1 < n_s:
                k_p += 2
                continue
            if cp == in_q:
                in_q = None
            k_p += 1
            continue
        if cp in ('"', "'", "`"):
            in_q = cp
            k_p += 1
            continue
        if cp == open_ch:
            depth += 1
        elif cp == close_ch:
            depth -= 1
            if depth == 0:
                return k_p + 1
        k_p += 1
    return -1


def _split_stmts_quote_aware(src: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    i_s = 0
    n_s = len(src)
    while i_s < n_s:
        ch_s = src[i_s]
        if in_q is not None:
            buf.append(ch_s)
            if ch_s == "\\" and i_s + 1 < n_s:
                buf.append(src[i_s + 1])
                i_s += 2
                continue
            if ch_s == in_q:
                in_q = None
            i_s += 1
            continue
        if ch_s in ('"', "'", "`"):
            in_q = ch_s
            buf.append(ch_s)
            i_s += 1
            continue
        if ch_s == ";":
            if buf:
                parts.append("".join(buf))
                buf = []
            i_s += 1
            continue
        buf.append(ch_s)
        i_s += 1
    if buf:
        parts.append("".join(buf))
    return parts


def _build_stmt_dyn_escape_index(stmt: str) -> tuple[dict[int, int], dict[int, int], dict[int, bool]]:
    """Single-pass O(n) delimiter & top-level-operator index for `_is_dyn_escaped_by_replace`."""
    paren_map: dict[int, int] = {}
    brace_map: dict[int, int] = {}
    brace_top_op: dict[int, bool] = {}
    stack: list[tuple[str, int, bool, str | None]] = []  # (opener, idx, has_top_op, saved_q)
    in_q: str | None = None
    unclosed_regex_line_end = -1
    k = 0
    n = len(stmt)
    while k < n:
        ch = stmt[k]
        if in_q is not None:
            if ch == "\\" and k + 1 < n:
                k += 2
                continue
            # Inside <script> blocks extracted without outer JS backticks, quotes can wrap `${...}`.
            if ch == "$" and k + 1 < n and stmt[k + 1] == "{":
                stack.append(("{", k + 1, False, in_q))
                in_q = None
                k += 2
                continue
            if ch == in_q:
                in_q = None
            k += 1
            continue
        if ch in ('"', "'", "`"):
            in_q = ch
            k += 1
            continue
        if ch == "/" and k >= unclosed_regex_line_end and _is_js_regex_context(stmt, k):
            m_rx = _JS_REGEX_LIT_RE.match(stmt, k)
            if m_rx is not None:
                k = m_rx.end()
                continue
            nl_pos = stmt.find("\n", k)
            unclosed_regex_line_end = n if nl_pos == -1 else nl_pos
        if ch in ("(", "[", "{"):
            stack.append((ch, k, False, None))
        elif ch in (")", "]", "}"):
            want = "(" if ch == ")" else ("[" if ch == "]" else "{")
            if stack and stack[-1][0] == want:
                _, open_idx, has_op, saved_q = stack.pop()
                if want == "(":
                    paren_map[open_idx] = k
                elif want == "{":
                    brace_map[open_idx] = k
                    brace_top_op[open_idx] = has_op
                    if saved_q is not None:
                        in_q = saved_q
        elif stack and stack[-1][0] == "{" and not stack[-1][2]:
            if ch in ("+", "?", ",") or stmt[k : k + 2] in ("||", "&&", "??"):
                op_ch, op_idx, _, saved_q = stack[-1]
                stack[-1] = (op_ch, op_idx, True, saved_q)
        k += 1
    return paren_map, brace_map, brace_top_op


def _is_dyn_escaped_by_replace(
    s_text: str,
    dyn_match: re.Match[str],
    *,
    _index: tuple[dict[int, int], dict[int, int], dict[int, bool]] | None = None,
) -> bool:
    # Only treat a dynamic match as escaped when directly chained to .replace(/</g, <escape>)
    if _index is not None:
        paren_map, brace_map, brace_top_op = _index
        if dyn_match.group(0) == "JSON.stringify":
            open_p = dyn_match.end()
            if open_p >= len(s_text) or s_text[open_p] != "(":
                return False
            close_p = paren_map.get(open_p)
            if close_p is None:
                return False
            return bool(_MCP_REPLACE_ESCAPE_HEAD_RE.match(s_text, close_p + 1))
        if dyn_match.group(0) == "${":
            open_b = dyn_match.end() - 1
            close_b = brace_map.get(open_b)
            if close_b is None:
                return False
            if brace_top_op.get(open_b, False):
                return False
            end_trim = close_b
            while end_trim > open_b + 1 and s_text[end_trim - 1].isspace():
                end_trim -= 1
            win_start = max(open_b + 1, end_trim - 256)
            return bool(_MCP_REPLACE_ESCAPE_TAIL_RE.search(s_text, win_start, end_trim))
        return False
    tail_s = s_text[dyn_match.end() :]
    if dyn_match.group(0) == "JSON.stringify":
        end_p = _scan_balanced(tail_s, "(", ")")
        if end_p == -1:
            return False
        return bool(_MCP_REPLACE_ESCAPE_HEAD_RE.match(tail_s, end_p))
    if dyn_match.group(0) == "${":
        # Find matching `}` respecting nested braces and string quotes
        end_b = _scan_balanced("{" + tail_s, "{", "}")
        if end_b == -1:
            return False
        inner_expr = tail_s[: end_b - 2].strip()
        # Check whether the full inner expression is a single chained .replace(/</g, <escape>)
        # (rejecting any top-level ternary, logical, binary +, or comma operator).
        if _MCP_REPLACE_ESCAPE_TAIL_RE.search(inner_expr):
            top_d = 0
            in_q2: str | None = None
            unclosed_rx_end2 = -1
            k2 = 0
            n2 = len(inner_expr)
            has_top_op = False
            while k2 < n2:
                c2 = inner_expr[k2]
                if in_q2 is not None:
                    if c2 == "\\" and k2 + 1 < n2:
                        k2 += 2
                        continue
                    if c2 == in_q2:
                        in_q2 = None
                    k2 += 1
                    continue
                if c2 in ('"', "'", "`"):
                    in_q2 = c2
                    k2 += 1
                    continue
                if c2 == "/" and k2 >= unclosed_rx_end2 and _is_js_regex_context(inner_expr, k2):
                    m_rx = _JS_REGEX_LIT_RE.match(inner_expr, k2)
                    if m_rx is not None:
                        k2 = m_rx.end()
                        continue
                    nl_pos2 = inner_expr.find("\n", k2)
                    unclosed_rx_end2 = n2 if nl_pos2 == -1 else nl_pos2
                if c2 in ("(", "[", "{"):
                    top_d += 1
                elif c2 in (")", "]", "}"):
                    top_d = max(0, top_d - 1)
                elif top_d == 0 and (
                    c2 in ("+", "?", ",")
                    or inner_expr[k2 : k2 + 2] in ("||", "&&", "??")
                ):
                    has_top_op = True
                    break
                k2 += 1
            return not has_top_op
        return False
    return False


def _has_unbalanced_script_close(seg: str, _depth: int = 0) -> bool:
    if _depth > 4:
        return False
    events = sorted(
        [(m.start(), 1) for m in _MCP_SCRIPT_OPEN_RE.finditer(seg)]
        + [(m.start(), -1) for m in _MCP_CLOSING_SCRIPT_RE.finditer(seg)],
        key=lambda item: item[0],
    )
    depth = 0
    for _, delta in events:
        depth += delta
        if depth < 0:
            return True
    inner = seg[1:-1] if len(seg) >= 2 and seg[0] in ("'", '"', "`") and seg[-1] == seg[0] else ""
    if inner and _CLOSING_SCRIPT_TAG in inner.lower():
        for m_inner in _MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE.finditer(inner):
            if _has_unbalanced_script_close(m_inner.group(0), _depth + 1):
                return True
    return False


def _has_unescaped_closing_script(seg_text: str) -> bool:
    """Return True if any closing script tag in seg_text is not neutralized by an escape."""
    return _CLOSING_SCRIPT_TAG in seg_text.lower()


_JS_MCP_AST_SCRIPT = Path(__file__).resolve().parent / "js_mcp_ast.mjs"


def _parse_js_ast_raw_findings(raw_findings: Any) -> list[tuple[str, str, str, int]] | None:
    if not isinstance(raw_findings, list):
        return None
    out: list[tuple[str, str, str, int]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        sev = item.get("severity")
        code = item.get("code")
        msg = item.get("message")
        line = item.get("line")
        if (
            sev in ("ERROR", "WARNING")
            and isinstance(code, str)
            and code in _MCP_JS_AST_VALID_CODES
            and isinstance(msg, str)
            and isinstance(line, int)
            and not isinstance(line, bool)
            and line >= 1
        ):
            out.append((sev, code, msg, line))
    return out


def _run_js_mcp_ast(
    text: str,
    ext: str,
    *,
    skip_external_syntax: bool = False,
    timeout: float = _MCP_JS_AST_TIMEOUT_SECONDS,
    node_exe: str | None = None,
) -> list[tuple[str, str, str, int]] | None:
    """Run optional zero-dep Node AST helper for JS/TS MCP files.

    Returns a list of (severity, code, message, line) on success, or None to
    signal clean fallback to regex analysis when node is absent, disabled,
    times out, or fails.
    """
    if skip_external_syntax or ext not in _MCP_JS_AST_EXTS:
        return None
    exe = node_exe if node_exe is not None else shutil.which("node")
    if not exe or not _JS_MCP_AST_SCRIPT.is_file():
        return None
    node_env = {k: v for k, v in os.environ.items() if k.upper() != "NODE_OPTIONS"}
    try:
        proc = subprocess.run(
            [exe, str(_JS_MCP_AST_SCRIPT), "--ext", ext],
            input=text.encode("utf-8", errors="replace"),
            capture_output=True,
            timeout=timeout,
            check=False,
            env=node_env,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        payload = json.loads(proc.stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        return None
    return _parse_js_ast_raw_findings(payload.get("findings"))


def _run_js_mcp_ast_batch(
    items: list[dict[str, Any]],
    *,
    node_exe: str | None = None,
    timeout: float | None = None,
) -> dict[int, dict[str, Any]] | None:
    """Run js_mcp_ast.mjs --batch on multiple JS/TS items in a single Node process.

    Returns a map of item id -> result dict on success, or None on failure/timeout.
    """
    if not items:
        return {}
    exe = node_exe if node_exe is not None else shutil.which("node")
    if not exe or not _JS_MCP_AST_SCRIPT.is_file():
        return None
    eff_timeout = timeout if timeout is not None else min(60.0, max(_MCP_JS_AST_TIMEOUT_SECONDS, 1.5 * len(items) + 5.0))
    node_env = {k: v for k, v in os.environ.items() if k.upper() != "NODE_OPTIONS"}
    try:
        req_json = json.dumps({"items": items}, ensure_ascii=True)
        proc = subprocess.run(
            [exe, str(_JS_MCP_AST_SCRIPT), "--batch"],
            input=req_json.encode("ascii"),
            capture_output=True,
            timeout=eff_timeout,
            check=False,
            env=node_env,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        payload = json.loads(proc.stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        return None
    raw_results = payload.get("results")
    if not isinstance(raw_results, list):
        return None
    out: dict[int, dict[str, Any]] = {}
    for res in raw_results:
        if not isinstance(res, dict):
            continue
        rid = res.get("id")
        if isinstance(rid, int) and not isinstance(rid, bool):
            out[rid] = res
    return out


def _dedupe_mcp_code_hits(
    hits: list[tuple[str, str, int]],
) -> list[tuple[str, str, int]]:
    """Deduplicate (severity, message, line) hits by line, preferring ERROR over WARNING."""
    by_key: dict[tuple[int, str], tuple[str, str, int]] = {}
    for sev, msg, line in hits:
        kind = "origin" if "origin/host" in msg.lower() else "bind"
        key = (line, kind)
        prev = by_key.get(key)
        if prev is None or (prev[0] != "ERROR" and sev == "ERROR"):
            by_key[key] = (sev, msg, line)
    return list(by_key.values())


def _dedupe_mcp_ast_and_regex(
    ast_hits: list[tuple[str, str, str, int]],
    regex_hits: list[tuple[str, str, str, int]],
) -> list[tuple[str, str, str, int]]:
    """Merge AST and regex hits by (code, line, kind), preferring ERROR over WARNING."""
    by_key: dict[tuple[str, int, str], tuple[str, str, str, int]] = {}
    for item in (*ast_hits, *regex_hits):
        code, msg, line = item[1], item[2], item[3]
        kind = (
            "origin"
            if code == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN" and "origin/host" in msg.lower()
            else ("bind" if code == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN" else "")
        )
        key = (code, line, kind)
        prev = by_key.get(key)
        if prev is None or (prev[0] != "ERROR" and item[0] == "ERROR"):
            by_key[key] = item
    return list(by_key.values())


def _find_mcp_js_ast_issues(
    text: str,
    ext: str,
    *,
    skip_external_syntax: bool = False,
    timeout: float = _MCP_JS_AST_TIMEOUT_SECONDS,
    cleaned: str | None = None,
    line_offsets: list[int] | None = None,
    node_exe: str | None = None,
) -> list[tuple[str, str, str, int]]:
    """Return deduplicated JS/TS MCP security findings (AST pass with regex fallback)."""
    if ext not in _MCP_JS_AST_EXTS:
        return []
    ast_hits = _run_js_mcp_ast(
        text,
        ext,
        skip_external_syntax=skip_external_syntax,
        timeout=timeout,
        node_exe=node_exe,
    )
    if ast_hits is not None:
        return _dedupe_mcp_ast_and_regex(ast_hits, [])
    if cleaned is None:
        cleaned = _strip_single_line_comments(text, ext)
    fallback: list[tuple[str, str, str, int]] = []
    for sev, msg, line_no in _find_mcp_code_wildcard_and_origin_issues(
        text, ext, skip_external_syntax=True, cleaned=cleaned, line_offsets=line_offsets
    ):
        fallback.append((sev, "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN", msg, line_no))
    for sev, msg, line_no in _find_mcp_stdio_no_clean_shutdown(
        text, ext, skip_external_syntax=True, cleaned=cleaned, line_offsets=line_offsets
    ):
        fallback.append((sev, "MCP_STDIO_NO_CLEAN_SHUTDOWN", msg, line_no))
    return _dedupe_mcp_ast_and_regex([], fallback)


def _find_mcp_code_wildcard_and_origin_issues(
    text: str,
    ext: str,
    *,
    skip_external_syntax: bool = False,
    cleaned: str | None = None,
    line_offsets: list[int] | None = None,
) -> list[tuple[str, str, int]]:
    """Detect 0.0.0.0/:: wildcard binds and HTTP/SSE servers missing Origin/Host validation."""
    if ext in _MCP_JS_AST_EXTS and not skip_external_syntax:
        ast_hits = _run_js_mcp_ast(text, ext, skip_external_syntax=skip_external_syntax)
        if ast_hits is not None:
            return _dedupe_mcp_code_hits(
                [
                    (sev, msg, line_no)
                    for sev, code, msg, line_no in ast_hits
                    if code == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN"
                ]
            )
    hits: list[tuple[str, str, int]] = []
    if cleaned is None:
        cleaned = _strip_single_line_comments(text, ext)
    http_re = _MCP_PY_HTTP_SERVER_RE if ext == ".py" else _MCP_JS_HTTP_SERVER_RE

    cleaned_lower: str | None = None
    if "0.0.0.0" in cleaned or "::" in cleaned or ":0" in cleaned:
        cleaned_lower = cleaned.lower()
        if (
            "host" in cleaned_lower
            or ".listen" in cleaned_lower
            or ".bind" in cleaned_lower
            or "httpserver" in cleaned_lower
            or ".run" in cleaned_lower
        ):
            for m_bind in _MCP_WILDCARD_BIND_CODE_RE.finditer(cleaned):
                if not _is_wildcard_bind_addr(m_bind.group(1)):
                    continue
                bind_line, line_offsets = _line_at_offset(cleaned, m_bind.start(), line_offsets)
                hits.append(
                    (
                        "ERROR",
                        f"Local server binds wildcard address ({m_bind.group(1)}) instead of 127.0.0.1/localhost",
                        bind_line,
                    )
                )

    if ext == ".py" and ('""' in cleaned or "''" in cleaned):
        if cleaned_lower is None:
            cleaned_lower = cleaned.lower()
        if "httpserver" in cleaned_lower or ".bind" in cleaned_lower:
            for m_eb in _MCP_PY_EMPTY_BIND_RE.finditer(cleaned):
                bind_line, line_offsets = _line_at_offset(cleaned, m_eb.start(), line_offsets)
                hits.append(
                    (
                        "ERROR",
                        "Local server binds wildcard address ('') instead of 127.0.0.1/localhost",
                        bind_line,
                    )
                )

    run_http_re = True
    if ext == ".py":
        run_http_re = (
            "HTTPServer" in cleaned
            or "BaseHTTPRequestHandler" in cleaned
            or "FastAPI" in cleaned
            or "Starlette" in cleaned
            or "web.Application" in cleaned
            or "uvicorn.run" in cleaned
            or "transport" in cleaned
        )
    m_srv = http_re.search(cleaned) if run_http_re else None
    if m_srv is not None and (not _MCP_ORIGIN_HOST_GUARD_RE.search(cleaned) or _MCP_ORIGIN_DISABLED_RE.search(cleaned)):
        server_line, line_offsets = _line_at_offset(cleaned, m_srv.start(), line_offsets)
        hits.append(
            (
                "WARNING",
                "Local HTTP/SSE server lacks Origin/Host header validation (DNS-rebinding risk)",
                server_line,
            )
        )
    return hits


def _find_mcp_app_unsafe_html(
    text: str,
    ext: str,
    *,
    cleaned: str | None = None,
    line_offsets: list[int] | None = None,
) -> list[tuple[str, str, int]]:
    """Detect unescaped closing script tags in MCP App HTML/JS templates or permissive CSP (unsafe-inline + wildcard connect-src)."""
    hits: list[tuple[str, str, int]] = []
    if cleaned is None:
        cleaned = _strip_single_line_comments(text, ext) if ext in (".py", ".js", ".mjs", ".cjs", ".ts", ".mts") else text

    # 1. Permissive CSP: unsafe-inline + wildcard connect-src * (O(log n) nearest-neighbor via bisect)
    ui_positions = [m.start() for m in _MCP_UNSAFE_INLINE_RE.finditer(cleaned)]
    if ui_positions:
        n_ui = len(ui_positions)
        for m_csp in _MCP_CSP_CONNECT_WILDCARD_RE.finditer(cleaned):
            csp_pos = m_csp.start()
            bi = bisect_left(ui_positions, csp_pos)
            cands: list[tuple[int, int]] = []
            if bi < n_ui:
                cands.append((abs(csp_pos - ui_positions[bi]), ui_positions[bi]))
            if bi > 0:
                cands.append((abs(csp_pos - ui_positions[bi - 1]), ui_positions[bi - 1]))
            near_ui = min(cands)
            if near_ui[0] <= 500:
                line_no, line_offsets = _line_at_offset(cleaned, min(csp_pos, near_ui[1]), line_offsets)
                hits.append(
                    (
                        "ERROR",
                        "Permissive MCP App CSP combines 'unsafe-inline' with wildcard 'connect-" + "src *'",
                        line_no,
                    )
                )
                break

    # 2. Unescaped closing script tag inside quoted string or dynamic <script> template (non-overlapping O(n) scan)
    found_dyn = False
    is_py_ext = ext == ".py"
    if ext not in (".html", ".htm"):
        scan_pos = 0
        while True:
            m_open = _MCP_SCRIPT_OPEN_RE.search(cleaned, scan_pos)
            if m_open is None:
                break
            m_close = _MCP_CLOSING_SCRIPT_RE.search(cleaned, m_open.end())
            if m_close is None:
                break
            block = cleaned[m_open.start() : m_close.end()]
            scan_pos = m_close.end()
            unescaped_dyn = False
            block_no_comments = _strip_block_comments_quote_aware(block, is_py_ext)
            for stmt in _split_stmts_quote_aware(block_no_comments):
                dyn_idx: tuple[dict[int, int], dict[int, int], dict[int, bool]] | None = None
                for m_dyn in _MCP_DYNAMIC_INTERP_RE.finditer(stmt):
                    if dyn_idx is None:
                        dyn_idx = _build_stmt_dyn_escape_index(stmt)
                    if not _is_dyn_escaped_by_replace(stmt, m_dyn, _index=dyn_idx):
                        unescaped_dyn = True
                        break
                if unescaped_dyn:
                    break
            if unescaped_dyn:
                line_no, line_offsets = _line_at_offset(cleaned, m_open.start(), line_offsets)
                hits.append(
                    (
                        "ERROR",
                        f"MCP App template interpolates dynamic data into <script> without escaping '{_CLOSING_SCRIPT_TAG}'",
                        line_no,
                    )
                )
                found_dyn = True
                break

    if not found_dyn and _CLOSING_SCRIPT_TAG in cleaned.lower():
        for idx, ln in enumerate(cleaned.splitlines(), start=1):
            if _CLOSING_SCRIPT_TAG not in ln.lower():
                continue
            found_unescaped = False
            for m_q in _MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE.finditer(ln):
                seg = m_q.group(0)
                if not _has_unescaped_closing_script(seg):
                    continue
                if ext in (".html", ".htm"):
                    hits.append(
                        (
                            "ERROR",
                            f"Unescaped '{_CLOSING_SCRIPT_TAG}' inside script string literal in HTML template",
                            idx,
                        )
                    )
                    found_unescaped = True
                    break
                # In JS/TS/Py: flag if closing script tags ever outnumber preceding opening <script tags
                if _has_unbalanced_script_close(seg):
                    hits.append(
                        (
                            "ERROR",
                            f"Unescaped '{_CLOSING_SCRIPT_TAG}' literal in JS/Python template (escape as '<\\/script' or '\\u003c/script')",
                            idx,
                        )
                    )
                    found_unescaped = True
                    break
            if found_unescaped:
                break
        if (
            not any("script" in msg.lower() for _, msg, _ in hits)
            and ext not in (".html", ".htm")
        ):
            for m_ml in _MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE.finditer(cleaned):
                seg = m_ml.group(0)
                if not _has_unescaped_closing_script(seg) or not _has_unbalanced_script_close(seg):
                    continue
                line_no, line_offsets = _line_at_offset(cleaned, m_ml.start(), line_offsets)
                hits.append(
                    (
                        "ERROR",
                        f"Unescaped '{_CLOSING_SCRIPT_TAG}' literal in JS/Python template (escape as '<\\/script' or '\\u003c/script')",
                        line_no,
                    )
                )
                break
    return hits


def _find_mcp_stdio_no_clean_shutdown(
    text: str,
    ext: str,
    *,
    skip_external_syntax: bool = False,
    cleaned: str | None = None,
    line_offsets: list[int] | None = None,
) -> list[tuple[str, str, int]]:
    """Detect stdio MCP server spawning an HTTP listener without stdin end/close teardown handler."""
    if ext in _MCP_JS_AST_EXTS:
        if not skip_external_syntax:
            ast_hits = _run_js_mcp_ast(text, ext, skip_external_syntax=skip_external_syntax)
            if ast_hits is not None:
                return [
                    (sev, msg, line_no)
                    for sev, code, msg, line_no in ast_hits
                    if code == "MCP_STDIO_NO_CLEAN_SHUTDOWN"
                ]
        if cleaned is None:
            cleaned = _strip_single_line_comments(text, ext)
        if not ("StdioServerTransport" in cleaned or "process.stdin" in cleaned):
            return []
        if not (
            _MCP_JS_STDIO_RE.search(cleaned)
            or (
                _MCP_JS_STDIN_RE.search(cleaned)
                and _MCP_JS_SDK_RE.search(cleaned)
            )
        ):
            return []
        m_listen = _MCP_JS_HTTP_LISTEN_RE.search(cleaned)
        if not m_listen:
            return []
        if _MCP_JS_STDIN_TEARDOWN_RE.search(cleaned):
            return []
        line_no, line_offsets = _line_at_offset(cleaned, m_listen.start(), line_offsets)
        return [
            (
                "WARNING",
                "Node stdio MCP server spawns HTTP listener without process.stdin end/close teardown handler",
                line_no,
            )
        ]
    if cleaned is None:
        cleaned = _strip_single_line_comments(text, ext)
    if ext == ".py":
        if not ("stdio_server" in cleaned or "sys.stdin" in cleaned or "stdio" in cleaned):
            return []
        if not (
            _MCP_PY_STDIO_RE.search(cleaned)
            or (
                _MCP_PY_FASTMCP_RE.search(cleaned)
                and _MCP_PY_STDIN_RE.search(cleaned)
            )
        ):
            return []
        m_listen = _MCP_PY_HTTP_LISTEN_RE.search(cleaned)
        if not m_listen:
            return []
        if _MCP_PY_SHUTDOWN_GUARD_RE.search(cleaned):
            return []
        line_no, line_offsets = _line_at_offset(cleaned, m_listen.start(), line_offsets)
        return [
            (
                "WARNING",
                "Python stdio MCP server spawns HTTP listener without stdin/shutdown teardown handler",
                line_no,
            )
        ]
    return []
