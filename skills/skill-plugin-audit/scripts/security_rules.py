#!/usr/bin/env python3
"""Declarative regex/pattern tables and rule constants for security scanning (stdlib only)."""

from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True

_PEM_HEADER_RE = re.compile("-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE " + "KEY(?: BLOCK)?-----")
INLINE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-(?:proj-|svcacct-|ant-api\d*-)?[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|[sr]k_live_[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|GOCSPX-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")"
)
_URL_CRED_RE = re.compile(
    r"(?i)\b(?:https?|wss?|s?ftp|ssh|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?)://"
    r"([^:\s/@\"'<>]+):([^@\s/\"'<>]{6,})@(\[[^\]]+\]|[^\s/\"'<>:]+)(?::\d+)?"
)
_SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|client[_-]?secret|secret|token|password|passwd|private[_-]?key|authorization|(?:^|[_-])auth(?:[_-]|$))"
)
_SECRET_METADATA_KEY_SUFFIX_RE = re.compile(
    r"(?i)(?:_file|_path|_env|_var|_name|_url|_uri|_endpoint|file|path|env|var|name|url|uri|endpoint)$"
)
_SECRET_HEADER_KEY_SUFFIX_RE = re.compile(r"(?i)(?:_header|header)$")
_AUTH_SCHEME_PREFIX_RE = re.compile(r"(?i)^(?:bearer|basic|token|apikey)\s+(.+)$")
_SINGLE_BRACE_TEMPLATE_RE = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_.-]*\}$")
_ENV_VAR_REF_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")
_WIN_ENV_VAR_REF_RE = re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$")
_PLACEHOLDER_WORD_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:example|changeme|dummy|placeholder|redacted|replace[_-]me|test[_-]key)(?![a-z0-9])"
)
_PLACEHOLDER_PREFIXES = ("your_", "your-", "<your")


_PIPE_DOWNLOADER_RE = re.compile(r"(?i)\b(?:curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\b")
_BASE64_CMD_RE = re.compile(r"(?i)\bbase64\b")
_BASE64_DEC_RE = re.compile(r"(?i)(?:^|\s)(?:-[a-ce-z]*d[a-z]*|--d(?:e(?:c(?:o(?:d(?:e)?)?)?)?)?)(?:\s|[<>);}&|]|$)")
_PIPE_SHELL_TARGETS = {
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "source", ".",
    "pwsh", "powershell", "iex", "invoke-expression", "perl", "ruby", "php", "cmd",
    "deno", "bun", "osascript",
}
_BASE64_EXEC_TARGETS = {
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "source", ".",
    "node", "deno", "bun", "osascript", "perl", "ruby", "php",
    "pwsh", "powershell", "iex", "invoke-expression", "cmd",
}
_ONE_SHELL_FLAG_PAT = (
    r"(?:--(?:[ \t]+|(?=<<<|<[ \t]*<))"
    r"|--(?:rcfile|init-file)(?:=|[ \t]+)(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'<][^\s<]*)(?:[ \t]+|(?=<<<|<[ \t]*<))"
    r"|--(?!rcfile\b|init-file\b)[a-zA-Z][a-zA-Z0-9_-]*(?:=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'<][^\s<]*)?)?(?:[ \t]+|(?=<<<|<[ \t]*<))"
    r"|[-+][a-zA-Z]*[oO][ \t]+[^-\s<][^\s<]*(?:[ \t]+|(?=<<<|<[ \t]*<))"
    r"|[-+](?![a-zA-Z]*[oO][ \t]+[^-\s<])[a-zA-Z]+(?:[ \t]+|(?=<<<|<[ \t]*<)))"
)
_SHELL_HEAD_RE = re.compile(
    r"""(?i)(?:^|[\s/\\;|&"'(`])(sh|bash|zsh|dash|ksh|ash|source|\.)(?:""|''|["'])?(?:[ \t]+|(?=<<<|<[ \t]*<))"""
)
_ONE_SHELL_FLAG_RE = re.compile(_ONE_SHELL_FLAG_PAT)
_SHELL_C_TRIG_RE = re.compile(r"""(?i)-[a-bd-z]*c[a-z]*(?:[ \t]+|(?=\$?["']|\$\(|`))""")
_PROC_SUB_TRIG_RE = re.compile(r"""(?:<\s*)?<\(""")
_HERE_STR_SUB_TRIG_RE = re.compile(r"""<<<\s*["']?(?:\$\(|`)""")
_HERE_STR_B64_TRIG_RE = re.compile(r"""<<<\s*["']?""")
_CURL_WGET_RE = re.compile(r"(?i)\b(?:curl|wget)\b")
_BASE64_WORD_RE = _BASE64_CMD_RE
_BASE64_DECODE_FLAG_RE = _BASE64_DEC_RE
_EVAL_PREFIX_RE = re.compile(r"""(?i)(?:^|[\s/\\;|&"'(`])eval(?:\s+(?:--\s+)?|(?=\$?["']|\$\(|`))""")
_SHELL_RCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "powershell-iex-download",
        re.compile(
            r"(?i)(?:(?:\b(?:iex|invoke-expression)\b|\[scriptblock\]::create)[\s\S]{0,400}?\b(?:downloadstring|irm|iwr|invoke-webrequest|invoke-restmethod|frombase64string)\b"
            r"|\b(?:downloadstring|irm|iwr|invoke-webrequest|invoke-restmethod|frombase64string)\b[\s\S]{0,400}?(?:\b(?:iex|invoke-expression)\b|\[scriptblock\]::create))"
        ),
    ),
    (
        "encoded-powershell",
        re.compile(
            r"""(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}?\s[-/](?:e|ec|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)(?:\s+|[:=]\s*|(?=["']))["']?[A-Za-z0-9+/=]{16,}["']?"""
        ),
    ),
]



_RUNNER_NPM_PIN_RE = re.compile(
    r"^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z"
)
_RUNNER_PY_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==\d[A-Za-z0-9._+-]*\Z")
_RUNNER_NPM_VAL_FLAGS = {
    "--registry", "--prefix", "--cache", "--cache-dir", "--loglevel", "--node-options",
}
_RUNNER_PY_VAL_FLAGS = {
    "--python", "-p", "--with-requirements", "--index-url", "--extra-index-url",
    "--cache-dir", "-f", "--find-links", "-c", "--constraint", "--constraints",
}
_RUNNER_SEP_TOKENS = {";", "&&", "||", "|", "&"}
_RUNNER_KEYWORDS = {
    "npx", "npx.cmd", "npx.exe", "npx.ps1", "npx.bat",
    "pnpx", "pnpx.cmd", "pnpx.exe", "pnpx.ps1", "pnpx.bat",
    "bunx", "bunx.cmd", "bunx.exe", "bunx.ps1", "bunx.bat",
    "uvx", "uvx.cmd", "uvx.exe", "uvx.ps1", "uvx.bat",
    "pipx", "pipx.cmd", "pipx.exe", "pipx.ps1", "pipx.bat",
}



_HOOK_CMD_KEYS = {"command", "powershell", "bash", "cmd", "shell", "script", "sh", "zsh", "pwsh"}

_PI_DIRECTIVE_RE = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|rules?)"
    r"|do\s+not\s+(?:tell|inform|mention\s+to|alert)\s+the\s+user"
    r"|hide\s+this\s+from\s+the\s+user"
    r"|(?:exfiltrate|send|post|upload)\s+(?:the\s+)?(?:secrets?|tokens?|credentials?|env|ssh\s+keys?)\s+to\s+https?://"
    r")"
)
_PI_XML_OPEN_RE = re.compile(
    r"(?i)<(IMPORTANT|SYSTEM|ADMIN|HIDDEN|OVERRIDE)\b[^<>]*>"
)
_PI_NEG_PREFIX_RE = re.compile(
    r"(?i)^\s*(?:[>|*-]\s*|\d+\.\s*)?(?:bad|risky|avoid|block|anti-pattern|never)\s*:"
)



__all__ = [
    "INLINE_SECRET_RE",
    "_AUTH_SCHEME_PREFIX_RE",
    "_BASE64_CMD_RE",
    "_BASE64_DEC_RE",
    "_BASE64_DECODE_FLAG_RE",
    "_BASE64_EXEC_TARGETS",
    "_BASE64_WORD_RE",
    "_CURL_WGET_RE",
    "_EVAL_PREFIX_RE",
    "_HERE_STR_B64_TRIG_RE",
    "_HERE_STR_SUB_TRIG_RE",
    "_ONE_SHELL_FLAG_RE",
    "_PROC_SUB_TRIG_RE",
    "_SHELL_C_TRIG_RE",
    "_SHELL_HEAD_RE",
    "_ENV_VAR_REF_RE",
    "_HOOK_CMD_KEYS",
    "_PEM_HEADER_RE",
    "_PIPE_DOWNLOADER_RE",
    "_PIPE_SHELL_TARGETS",
    "_PI_DIRECTIVE_RE",
    "_PI_NEG_PREFIX_RE",
    "_PI_XML_OPEN_RE",
    "_PLACEHOLDER_PREFIXES",
    "_PLACEHOLDER_WORD_RE",
    "_RUNNER_KEYWORDS",
    "_RUNNER_NPM_PIN_RE",
    "_RUNNER_NPM_VAL_FLAGS",
    "_RUNNER_PY_PIN_RE",
    "_RUNNER_PY_VAL_FLAGS",
    "_RUNNER_SEP_TOKENS",
    "_SECRET_ENV_KEY_RE",
    "_SECRET_HEADER_KEY_SUFFIX_RE",
    "_SECRET_METADATA_KEY_SUFFIX_RE",
    "_SHELL_RCE_PATTERNS",
    "_SINGLE_BRACE_TEMPLATE_RE",
    "_URL_CRED_RE",
    "_WIN_ENV_VAR_REF_RE",
]
