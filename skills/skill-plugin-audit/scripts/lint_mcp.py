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
    elif re.match(r"^(?:http|ws|ftp):(?:\\|[^/]|/[^/])", ul):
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


def _find_mcp_tool_schema_issues(obj: Any, fp: Path, raw_text: str) -> list[tuple[str, str, str, int | None]]:
    """Return list of (severity, code, message, line) for MCP tool schema defects."""
    hits: list[tuple[str, str, str, int | None]] = []
    line_offsets: list[int] | None = None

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


def _is_wildcard_bind_addr(raw: str) -> bool:
    """Return True if `raw` (host, host:port, [ipv6]:port, or URL) binds an unspecified IPv4/IPv6 wildcard."""
    s = raw.strip()
    if not s:
        return False
    if re.match(r"^(?:https?|wss?|tcp)://", s, flags=re.I):
        try:
            host = urllib.parse.urlsplit(s).hostname or ""
        except ValueError:
            return False
    else:
        host = re.split(r"[/?#]", s, maxsplit=1)[0]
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
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_unspecified:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_unspecified)


def _find_mcp_json_wildcard_bind(obj: Any, raw_text: str) -> list[tuple[str, str, int | None]]:
    """Detect wildcard 0.0.0.0 or :: (and equivalent IPv6/mapped) bind flags/env in MCP JSON server configs."""
    hits: list[tuple[str, str, int | None]] = []

    def _scan_tokens(str_args: list[str], source: str) -> None:
        flat: list[str] = []
        for a in str_args:
            if any(ch.isspace() for ch in a.strip()):
                parts = _split_shell_words_linear(a)
                if len(parts) == 1:
                    unq = _unquote_shell_token(parts[0].strip())
                    if unq != parts[0].strip() and any(ch.isspace() for ch in unq):
                        parts = _split_shell_words_linear(unq)
                flat.extend(parts)
            else:
                flat.append(a)
        for i, tok in enumerate(flat):
            tl = _unquote_shell_token(tok.strip())
            m_eq = re.match(r"(?i)^(?:--host|--hostname|--bind|--listen|-h|-b)=(.+)$", tl)
            m_att = re.match(r"(?i)^(?:-h|-b)(.+)$", tl) if not m_eq else None
            if m_eq and _is_wildcard_bind_addr(_unquote_shell_token(m_eq.group(1).strip())):
                line = _find_json_needle_line(raw_text, tok)
                hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok})", line))
            elif m_att and _is_wildcard_bind_addr(_unquote_shell_token(m_att.group(1).strip())):
                line = _find_json_needle_line(raw_text, tok)
                hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok})", line))
            elif tl.lower() in ("--host", "--hostname", "--bind", "--listen", "-h", "-b") and i + 1 < len(flat):
                nxt = _unquote_shell_token(flat[i + 1].strip())
                if _is_wildcard_bind_addr(nxt):
                    line = _find_json_needle_line(raw_text, nxt)
                    hits.append(("ERROR", f"MCP server {source} bind wildcard address ({tok} {nxt})", line))

    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            cmd = node.get("command")
            if isinstance(cmd, list):
                _scan_tokens([a for a in cmd if isinstance(a, str)], "command")
            elif isinstance(cmd, str) and cmd.strip():
                _scan_tokens(_split_shell_words_linear(cmd), "command")
            args = node.get("args")
            if isinstance(args, list):
                _scan_tokens([a for a in args if isinstance(a, str)], "args")
            elif isinstance(args, str) and args.strip():
                _scan_tokens(_split_shell_words_linear(args), "args")
            env = node.get("env")
            if isinstance(env, dict):
                for ek, ev in env.items():
                    if isinstance(ev, str) and re.search(r"(?i)(?:^|_)(?:HOST(?:NAME)?|BIND(?:_URL)?|LISTEN(?:_URL)?|SERVER_URL)(?:_|$)", str(ek)):
                        ev_u = _unquote_shell_token(ev.strip())
                        if _is_wildcard_bind_addr(ev_u):
                            line = _find_json_needle_line(raw_text, f'"{ek}"')
                            hits.append(("ERROR", f"MCP server env {ek!r} binds wildcard address ({ev.strip()})", line))
            children = [v for v in node.values() if isinstance(v, (dict, list))]
            if children:
                stack.extend(reversed(children))
        elif isinstance(node, list):
            for item in reversed(node):
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return hits


def _find_mcp_shell_exec_from_args(obj: Any, raw_text: str) -> list[tuple[str, str, int | None]]:
    """Detect MCP server command/args invoking cmd /c, sh -c, powershell -c, or eval with interpolation/wildcards."""
    hits: list[tuple[str, str, int | None]] = []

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
            line = _find_json_needle_line(raw_text, needle) or _find_json_needle_line(raw_text, '"command"')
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


def _strip_single_line_comments(text: str, ext: str) -> str:
    prefix = "#" if ext == ".py" else "//"
    plen = len(prefix)
    is_py = ext == ".py"
    out_lines: list[str] = []
    ml_q: str | None = None
    in_block_comment = False
    for ln in text.splitlines():
        if ml_q is None and not in_block_comment and ln.lstrip().startswith(prefix):
            out_lines.append("")
            continue
        in_q: str | None = None
        esc = False
        buf: list[str] = []
        i = 0
        n = len(ln)
        unclosed_regex_failed = False
        while i < n:
            ch = ln[i]
            if in_block_comment:
                end_bc = ln.find("*/", i)
                if end_bc == -1:
                    break
                in_block_comment = False
                buf.append(" ")
                i = end_bc + 2
                continue
            if esc:
                esc = False
                buf.append(ch)
                i += 1
                continue
            if ml_q is not None:
                if ch == "\\":
                    esc = True
                    buf.append(ch)
                    i += 1
                    continue
                if ln.startswith(ml_q, i):
                    buf.append(ml_q)
                    i += len(ml_q)
                    ml_q = None
                    continue
                buf.append(ch)
                i += 1
                continue
            if in_q is not None:
                if ch == "\\":
                    esc = True
                elif ch == in_q:
                    in_q = None
                buf.append(ch)
                i += 1
                continue
            if not is_py and ln.startswith("/*", i):
                in_block_comment = True
                i += 2
                continue
            if is_py and (ln.startswith('"""', i) or ln.startswith("'''", i)):
                ml_q = ln[i : i + 3]
                buf.append(ml_q)
                i += 3
                continue
            if not is_py and ch == "`":
                ml_q = "`"
                buf.append(ch)
                i += 1
                continue
            if ch in ("'", '"'):
                in_q = ch
                buf.append(ch)
                i += 1
                continue
            if ln[i : i + plen] == prefix:
                break
            if not is_py and ch == "/":
                is_regex_ctx = _is_js_regex_context_chunks(buf)
                if is_regex_ctx and not unclosed_regex_failed:
                    # Scan JS/TS regex literal `/.../` so `//` inside regex does not truncate the line
                    j = i + 1
                    in_cc = False
                    r_esc = False
                    found_end = False
                    while j < n:
                        rc = ln[j]
                        if r_esc:
                            r_esc = False
                        elif rc == "\\":
                            r_esc = True
                        elif rc == "[":
                            in_cc = True
                        elif rc == "]" and in_cc:
                            in_cc = False
                        elif rc == "/" and not in_cc:
                            found_end = True
                            j += 1
                            break
                        j += 1
                    if found_end:
                        buf.append(ln[i:j])
                        i = j
                        continue
                    unclosed_regex_failed = True
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


_JS_MCP_AST_SCRIPT = Path(__file__).resolve().parent / "js_mcp_ast.mjs"


def _run_js_mcp_ast(
    text: str,
    ext: str,
    *,
    skip_external_syntax: bool = False,
    timeout: float = _MCP_JS_AST_TIMEOUT_SECONDS,
) -> list[tuple[str, str, str, int]] | None:
    """Run optional zero-dep Node AST helper for JS/TS MCP files.

    Returns a list of (severity, code, message, line) on success, or None to
    signal clean fallback to regex analysis when node is absent, disabled,
    times out, or fails.
    """
    if skip_external_syntax or ext not in _MCP_JS_AST_EXTS:
        return None
    node_exe = shutil.which("node")
    if not node_exe or not _JS_MCP_AST_SCRIPT.is_file():
        return None
    node_env = {k: v for k, v in os.environ.items() if k.upper() != "NODE_OPTIONS"}
    try:
        proc = subprocess.run(
            [node_exe, str(_JS_MCP_AST_SCRIPT), "--ext", ext],
            input=text,
            text=True,
            encoding="utf-8",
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
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        return None
    raw_findings = payload.get("findings")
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
) -> list[tuple[str, str, str, int]]:
    """Return deduplicated JS/TS MCP security findings (AST pass with regex fallback)."""
    if ext not in _MCP_JS_AST_EXTS:
        return []
    ast_hits = _run_js_mcp_ast(
        text,
        ext,
        skip_external_syntax=skip_external_syntax,
        timeout=timeout,
    )
    if ast_hits is not None:
        return _dedupe_mcp_ast_and_regex(ast_hits, [])
    fallback: list[tuple[str, str, str, int]] = []
    for sev, msg, line_no in _find_mcp_code_wildcard_and_origin_issues(
        text, ext, skip_external_syntax=True
    ):
        fallback.append((sev, "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN", msg, line_no))
    for sev, msg, line_no in _find_mcp_stdio_no_clean_shutdown(
        text, ext, skip_external_syntax=True
    ):
        fallback.append((sev, "MCP_STDIO_NO_CLEAN_SHUTDOWN", msg, line_no))
    return _dedupe_mcp_ast_and_regex([], fallback)


def _find_mcp_code_wildcard_and_origin_issues(
    text: str,
    ext: str,
    *,
    skip_external_syntax: bool = False,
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
    cleaned = _strip_single_line_comments(text, ext)
    lines = cleaned.splitlines()
    server_line: int | None = None
    http_re = _MCP_PY_HTTP_SERVER_RE if ext == ".py" else _MCP_JS_HTTP_SERVER_RE

    for m_bind in _MCP_WILDCARD_BIND_CODE_RE.finditer(cleaned):
        if not _is_wildcard_bind_addr(m_bind.group(1)):
            continue
        bind_line = cleaned.count("\n", 0, m_bind.start()) + 1
        hits.append(
            (
                "ERROR",
                f"Local server binds wildcard address ({m_bind.group(1)}) instead of 127.0.0.1/localhost",
                bind_line,
            )
        )

    if ext == ".py":
        for m_eb in _MCP_PY_EMPTY_BIND_RE.finditer(cleaned):
            bind_line = cleaned.count("\n", 0, m_eb.start()) + 1
            hits.append(
                (
                    "ERROR",
                    "Local server binds wildcard address ('') instead of 127.0.0.1/localhost",
                    bind_line,
                )
            )

    for idx, ln in enumerate(lines, start=1):
        if server_line is None and http_re.search(ln):
            server_line = idx
            break

    if server_line is not None and (not _MCP_ORIGIN_HOST_GUARD_RE.search(cleaned) or _MCP_ORIGIN_DISABLED_RE.search(cleaned)):
        hits.append(
            (
                "WARNING",
                "Local HTTP/SSE server lacks Origin/Host header validation (DNS-rebinding risk)",
                server_line,
            )
        )
    return hits


def _find_mcp_app_unsafe_html(text: str, ext: str) -> list[tuple[str, str, int]]:
    """Detect unescaped closing script tags in MCP App HTML/JS templates or permissive CSP (unsafe-inline + wildcard connect-src)."""
    hits: list[tuple[str, str, int]] = []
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
                line_no = cleaned.count("\n", 0, min(csp_pos, near_ui[1])) + 1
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
            def _strip_block_comments_quote_aware(src: str, is_py_ext: bool) -> str:
                out: list[str] = []
                in_q: str | None = None
                i_b = 0
                n_b = len(src)
                while i_b < n_b:
                    ch = src[i_b]
                    if in_q is not None:
                        out.append(ch)
                        if in_q == r"\`" and ch == "\\" and i_b + 1 < n_b and src[i_b + 1] == "`":
                            out.append("`")
                            in_q = None
                            i_b += 2
                            continue
                        if ch == "\\" and i_b + 1 < n_b:
                            out.append(src[i_b + 1])
                            i_b += 2
                            continue
                        if ch == in_q:
                            in_q = None
                        i_b += 1
                        continue
                    if ch in ('"', "'", "`"):
                        in_q = ch
                        out.append(ch)
                        i_b += 1
                        continue
                    if not is_py_ext and ch == "\\" and i_b + 1 < n_b and src[i_b + 1] == "`":
                        # Escaped backtick inside an outer JS template literal
                        in_q = r"\`"
                        out.append(ch)
                        out.append("`")
                        i_b += 2
                        continue
                    if is_py_ext and ch == "#":
                        nl = src.find("\n", i_b)
                        i_b = n_b if nl == -1 else nl
                        continue
                    if not is_py_ext and ch == "/" and i_b + 1 < n_b:
                        nxt = src[i_b + 1]
                        if nxt == "/":
                            nl = src.find("\n", i_b)
                            i_b = n_b if nl == -1 else nl
                            continue
                        if nxt == "*":
                            end_bc = src.find("*/", i_b + 2)
                            i_b = n_b if end_bc == -1 else end_bc + 2
                            continue
                    if not is_py_ext and ch == "/":
                        if _is_js_regex_context_chunks(out):
                            out.append(ch)
                            i_b += 1
                            in_cc = False
                            while i_b < n_b:
                                rc = src[i_b]
                                out.append(rc)
                                if rc == "\\" and i_b + 1 < n_b:
                                    out.append(src[i_b + 1])
                                    i_b += 2
                                    continue
                                if rc == "[":
                                    in_cc = True
                                elif rc == "]":
                                    in_cc = False
                                elif rc == "/" and not in_cc:
                                    i_b += 1
                                    break
                                elif rc == "\n":
                                    i_b += 1
                                    break
                                i_b += 1
                            continue
                    out.append(ch)
                    i_b += 1
                return "".join(out)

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

            def _is_dyn_escaped_by_replace(s_text: str, dyn_match: re.Match[str]) -> bool:
                # Only treat a dynamic match as escaped when directly chained to .replace(/</g, <escape>)
                tail_s = s_text[dyn_match.end() :]
                if dyn_match.group(0) == "JSON.stringify":
                    end_p = _scan_balanced(tail_s, "(", ")")
                    if end_p == -1:
                        return False
                    return bool(re.match(r"\s*" + _MCP_REPLACE_ESCAPE_RE.pattern, tail_s[end_p:], re.IGNORECASE))
                if dyn_match.group(0) == "${":
                    # Find matching `}` respecting nested braces and string quotes
                    end_b = _scan_balanced("{" + tail_s, "{", "}")
                    if end_b == -1:
                        return False
                    inner_expr = tail_s[: end_b - 2].strip()
                    # Check whether the full inner expression is a single chained .replace(/</g, <escape>)
                    # (rejecting any top-level ternary, logical, binary +, or comma operator).
                    if re.search(_MCP_REPLACE_ESCAPE_RE.pattern + r"\s*$", inner_expr, re.IGNORECASE):
                        top_d = 0
                        in_q2: str | None = None
                        k2 = 0
                        has_top_op = False
                        while k2 < len(inner_expr):
                            c2 = inner_expr[k2]
                            if in_q2 is not None:
                                if c2 == "\\" and k2 + 1 < len(inner_expr):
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
                            if c2 == "/":
                                if _is_js_regex_context(inner_expr, k2):
                                    k2 += 1
                                    in_cc2 = False
                                    while k2 < len(inner_expr):
                                        rc2 = inner_expr[k2]
                                        if rc2 == "\\" and k2 + 1 < len(inner_expr):
                                            k2 += 2
                                            continue
                                        if rc2 == "[":
                                            in_cc2 = True
                                        elif rc2 == "]":
                                            in_cc2 = False
                                        elif rc2 == "/" and not in_cc2:
                                            k2 += 1
                                            break
                                        k2 += 1
                                    continue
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

            block_no_comments = _strip_block_comments_quote_aware(block, ext == ".py")
            for stmt in _split_stmts_quote_aware(block_no_comments):
                for m_dyn in _MCP_DYNAMIC_INTERP_RE.finditer(stmt):
                    if not _is_dyn_escaped_by_replace(stmt, m_dyn):
                        unescaped_dyn = True
                        break
                if unescaped_dyn:
                    break
            if unescaped_dyn:
                line_no = cleaned.count("\n", 0, m_open.start()) + 1
                hits.append(
                    (
                        "ERROR",
                        f"MCP App template interpolates dynamic data into <script> without escaping '{_CLOSING_SCRIPT_TAG}'",
                        line_no,
                    )
                )
                found_dyn = True
                break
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

    if not found_dyn:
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
            and _CLOSING_SCRIPT_TAG in cleaned.lower()
        ):
            for m_ml in _MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE.finditer(cleaned):
                seg = m_ml.group(0)
                if not _has_unescaped_closing_script(seg) or not _has_unbalanced_script_close(seg):
                    continue
                line_no = cleaned.count("\n", 0, m_ml.start()) + 1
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
        cleaned = _strip_single_line_comments(text, ext)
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
        line_no = cleaned.count("\n", 0, m_listen.start()) + 1
        return [
            (
                "WARNING",
                "Node stdio MCP server spawns HTTP listener without process.stdin end/close teardown handler",
                line_no,
            )
        ]
    cleaned = _strip_single_line_comments(text, ext)
    if ext == ".py":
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
        line_no = cleaned.count("\n", 0, m_listen.start()) + 1
        return [
            (
                "WARNING",
                "Python stdio MCP server spawns HTTP listener without stdin/shutdown teardown handler",
                line_no,
            )
        ]
    return []
