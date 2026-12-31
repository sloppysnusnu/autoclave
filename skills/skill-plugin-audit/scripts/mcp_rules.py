#!/usr/bin/env python3
"""Declarative MCP transport, schema, and CVE-class regex/constant tables (stdlib only)."""

from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True


_MCP_URL_KEYS = {
    "url", "serverurl", "server_url", "httpurl", "http_url", "sseurl", "sse_url",
    "wsurl", "ws_url", "websocketurl", "websocket_url", "wssurl", "wss_url",
    "endpoint", "baseurl", "base_url", "streamablehttpurl", "streamable_http_url",
    "authorization_endpoint", "token_endpoint",
}
_MCP_MARKER_KEYS = {"mcpservers", "mcp_servers", "serverurl", "server_url", "sseurl", "sse_url", "streamablehttpurl", "streamable_http_url"}



_MCP_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_MCP_SINGLE_TOOL_MAX_TOKENS = 2000
_MCP_SHELL_INTERP_RE = re.compile(
    r"(?:\$\{[^{}]+\}|\$[A-Za-z_@*0-9][A-Za-z0-9_]*|\$\(|`|%[A-Za-z_0-9*]+%|\{\{[^{}]+\}\}|\{[A-Za-z_][A-Za-z0-9_.-]*\})"
)
_MCP_SHELL_WILDCARD_RE = re.compile(r"(?:^|[\s=:/\\])\*|\*(?:$|[\s;\"'|&/\\.])")
_MCP_WILDCARD_BIND_CODE_RE = re.compile(
    r"""(?i)(?:["']?host(?:name)?["']?\s*[:=]\s*|\.(?:listen|bind)\s*\((?:\s*\()?(?:[^;()]|\((?:[^;()]|\([^;()]*\))*\)){0,200}?|HTTPServer\s*\(\s*\(\s*|ThreadingHTTPServer\s*\(\s*\(\s*|(?:uvicorn|app|mcp)\.run\s*\((?:[^;()]|\((?:[^;()]|\([^;()]*\))*\)){0,200}?)["'`]((?:(?:https?|wss?|tcp)://)?(?:[^"'`\s/@]+@)?(?:0\.0\.0\.0(?::\d+)?|\[[0-9a-fA-F:.]+(?:%[A-Za-z0-9_.-]+)?\](?::\d+)?|[0-9a-fA-F:.]+(?:%[A-Za-z0-9_.-]+)?)(?:[/?#][^"'`\s]*)?)["'`]"""
)
_MCP_PY_EMPTY_BIND_RE = re.compile(
    r"""(?i)(?:HTTPServer\s*\(\s*\(\s*|ThreadingHTTPServer\s*\(\s*\(\s*|\.bind\s*\(\s*\(\s*)(["'])\1\s*,"""
)
_MCP_JS_HTTP_SERVER_RE = re.compile(
    r"""\b(?:https?\.createServer|createServer|express|fastify|Hono|StreamableHTTPServerTransport|SSEServerTransport)\s*\("""
)
_MCP_PY_HTTP_SERVER_RE = re.compile(
    r"""\b(?:ThreadingHTTPServer|HTTPServer|BaseHTTPRequestHandler|FastAPI|Starlette|web\.Application)\b|uvicorn\.run\s*\(|transport\s*=\s*["'](?:sse|streamable-http)["']"""
)
_MCP_ORIGIN_HOST_GUARD_RE = re.compile(
    r"""(?i)(?:headers\s*(?:\[\s*["'](?:origin|host)["']\s*\]|\.get\s*\(\s*["'](?:origin|host)["']|\.(?:origin|host)\b)|TrustedHostMiddleware|allowed_?hosts|allowed_?origins|enableDnsRebindingProtection|dns_?rebinding|validate_?origin|check_?origin|is_?allowed_?origin|host_?header)"""
)
_MCP_CSP_CONNECT_WILDCARD_RE = re.compile(
    r"""(?i)connect-src\s+(?:[^;"\n*]{0,500}[\s,])?\*(?:[\s,;\"']|$)"""
)
_CLOSING_SCRIPT_TAG = "<" + "/script"
_MCP_CLOSING_SCRIPT_RE = re.compile(r"(?i)" + re.escape(_CLOSING_SCRIPT_TAG))
_MCP_UNSAFE_INLINE_RE = re.compile(r"(?i)unsafe-inline")
_MCP_ORIGIN_DISABLED_RE = re.compile(
    r"""(?i)(?:allowed_?(?:hosts|origins)\s*[:=]\s*(?:["']\*["']|[\[\(\{][^\[\(\{\]\)\}]{0,500}["']\*["'][^\[\(\{\]\)\}]{0,500}[\]\)\}])|enable_?dns_?rebinding_?protection\s*[:=]\s*false\b)"""
)
_MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE = re.compile(
    r"""(?i)(?<!\\)(["'`])(?:\\(?!""" + _CLOSING_SCRIPT_TAG + r""")[^\n]|(?!\1|\\|""" + _CLOSING_SCRIPT_TAG + r""")[^\n])*?(?:\\)?"""
    + _CLOSING_SCRIPT_TAG
    + r"""(?:\\(?=""" + _CLOSING_SCRIPT_TAG + r""")|\\(?!""" + _CLOSING_SCRIPT_TAG + r""")[^\n]|(?!\1|\\)[^\n])*?\1"""
)
_MCP_SCRIPT_OPEN_RE = re.compile(r"(?i)<script\b[^<>]*>")
_MCP_DYNAMIC_INTERP_RE = re.compile(
    r"(?:\$\{|JSON\.stringify|\{\{|(?<!const )(?<!let )(?<!var )(?<!import )(?<!export )\{[A-Za-z_][A-Za-z0-9_.]*\})"
)
_MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE = re.compile(
    r"""(?is)(?<!\\)(`|\"\"\"|''')(?:\\(?!""" + _CLOSING_SCRIPT_TAG + r""").|(?!\1|\\|""" + _CLOSING_SCRIPT_TAG + r""").){0,8000}?(?:\\)?"""
    + _CLOSING_SCRIPT_TAG
    + r"""(?:\\(?=""" + _CLOSING_SCRIPT_TAG + r""")|\\(?!""" + _CLOSING_SCRIPT_TAG + r""").|(?!\1|\\).){0,8000}?\1"""
)
_MCP_REPLACE_ESCAPE_RE = re.compile(
    r"""\.replace\s*\(\s*/</g[ims]*\s*,\s*(?P<q>["'])(?:(?:\\\\)+(?:u003c|x3c)|&lt;)(?P=q)\s*\)""",
    re.IGNORECASE,
)
_MCP_JS_STDIO_RE = re.compile(r"""\bStdioServerTransport\b""")
_MCP_JS_STDIN_RE = re.compile(r"""\bprocess\.stdin\b""")
_MCP_JS_SDK_RE = re.compile(r"""\b(?:McpServer|@modelcontextprotocol/sdk)\b""")
_MCP_JS_HTTP_LISTEN_RE = re.compile(r"""\b(?:https?\.createServer|createServer)\s*\(|\.\s*listen\s*\(""")
_MCP_JS_STDIN_TEARDOWN_RE = re.compile(
    r"""\b(?:process\.)?stdin\.(?:on|once|addListener|addEventListener)\s*\(\s*["'](?:end|close)["']"""
)
_MCP_PY_STDIO_RE = re.compile(r"""\bstdio_server\b""")
_MCP_PY_FASTMCP_RE = re.compile(r"""\b(?:FastMCP|mcp\.server)\b""")
_MCP_PY_STDIN_RE = re.compile(r"""\b(?:sys\.stdin|transport\s*=\s*["']stdio["'])""")
_MCP_PY_HTTP_LISTEN_RE = re.compile(
    r"""\b(?:ThreadingHTTPServer|HTTPServer)\s*\(|uvicorn\.run\s*\(|\.\s*serve_forever\s*\("""
)
_MCP_PY_SHUTDOWN_GUARD_RE = re.compile(
    r"""\batexit\.register\b|signal\.signal\s*\(\s*signal\.SIGTERM\b|\bfinally\s*:[\s\S]{0,200}\.(?:shutdown|close)\s*\(|stdin[\s\S]{0,80}\b(?:close|end|eof)\b"""
    ,
    flags=re.I,
)


_MCP_JS_AST_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts"})
_MCP_JS_AST_TIMEOUT_SECONDS = 5.0
_MCP_JS_AST_VALID_CODES = frozenset(
    {
        "MCP_SHELL_EXEC_FROM_ARGS",
        "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
        "MCP_STDIO_NO_CLEAN_SHUTDOWN",
    }
)


__all__ = [
    "_CLOSING_SCRIPT_TAG",
    "_MCP_CLOSING_SCRIPT_RE",
    "_MCP_CSP_CONNECT_WILDCARD_RE",
    "_MCP_DYNAMIC_INTERP_RE",
    "_MCP_JS_AST_EXTS",
    "_MCP_JS_AST_TIMEOUT_SECONDS",
    "_MCP_JS_AST_VALID_CODES",
    "_MCP_JS_HTTP_LISTEN_RE",
    "_MCP_JS_HTTP_SERVER_RE",
    "_MCP_JS_SDK_RE",
    "_MCP_JS_STDIN_RE",
    "_MCP_JS_STDIO_RE",
    "_MCP_JS_STDIN_TEARDOWN_RE",
    "_MCP_MARKER_KEYS",
    "_MCP_MULTILINE_LITERAL_CLOSING_SCRIPT_RE",
    "_MCP_ORIGIN_DISABLED_RE",
    "_MCP_ORIGIN_HOST_GUARD_RE",
    "_MCP_PY_EMPTY_BIND_RE",
    "_MCP_PY_FASTMCP_RE",
    "_MCP_PY_HTTP_LISTEN_RE",
    "_MCP_PY_HTTP_SERVER_RE",
    "_MCP_PY_SHUTDOWN_GUARD_RE",
    "_MCP_PY_STDIN_RE",
    "_MCP_PY_STDIO_RE",
    "_MCP_REPLACE_ESCAPE_RE",
    "_MCP_SCRIPT_OPEN_RE",
    "_MCP_SHELL_INTERP_RE",
    "_MCP_SHELL_WILDCARD_RE",
    "_MCP_SINGLE_TOOL_MAX_TOKENS",
    "_MCP_TOOL_NAME_RE",
    "_MCP_UNESCAPED_CLOSING_SCRIPT_IN_QUOTE_RE",
    "_MCP_UNSAFE_INLINE_RE",
    "_MCP_URL_KEYS",
    "_MCP_WILDCARD_BIND_CODE_RE",
]
