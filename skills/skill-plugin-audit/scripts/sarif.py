#!/usr/bin/env python3
"""SARIF 2.1.0 report formatter for autoclave lint findings (stdlib only)."""

from __future__ import annotations

import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_CLOSING_SCRIPT_TAG = "</" + "script"

_RULE_DESCRIPTIONS: dict[str, str] = {
    "FM_YAML_ERROR": "Invalid YAML 1.2 syntax in SKILL.md frontmatter.",
    "FM_NAME_MISMATCH": "Frontmatter name does not match skill folder name.",
    "MISSING_FM_NAME": "SKILL.md frontmatter is missing required 'name' field.",
    "MISSING_FM_DESC": "SKILL.md frontmatter is missing required 'description' field.",
    "FM_DESC_TOO_LONG": "Frontmatter description exceeds 500 characters.",
    "FM_COMBINED_TOO_LONG": "Combined frontmatter name and description exceeds 1024 characters.",
    "SKILL_BODY_OVER_500_WORDS": "SKILL.md body exceeds 500 words.",
    "SKILL_BODY_OVER_24KB": "SKILL.md body exceeds 24,000-byte truncation cap.",
    "RULE_OVER_24KB": "Rule file exceeds 24,000-byte truncation cap.",
    "CROSS_HARNESS_NAME_COLLISION": "Same skill name/folder appears across multiple harnesses.",
    "BROKEN_REL_LINK": "Relative Markdown link points to a missing file.",
    "MISSING_SKILL_MD": "Expected SKILL.md file does not exist.",
    "PY_SYNTAX_ERROR": "Python script failed AST syntax parsing.",
    "JS_SYNTAX_ERROR": "JavaScript/ESM script failed syntax check.",
    "SH_SYNTAX_ERROR": "Shell script failed syntax check.",
    "PS1_SYNTAX_ERROR": "PowerShell script failed syntax check.",
    "SYNTAX_CHECK_TIMEOUT": "External syntax check timed out.",
    "SYNTAX_CHECK_ERROR": "External syntax check errored.",
    "PS51_MISSING_BOM": "Non-ASCII .ps1 script missing UTF-8 BOM for PowerShell 5.1.",
    "INVISIBLE_UNICODE": "Invisible, bidi-control, Unicode Tag, or raw ANSI control character detected.",
    "INLINE_SECRET": "Hardcoded secret, token, credential, or private key detected.",
    "UNPINNED_RUNNER": "Unpinned npx/pnpx/bunx/uvx/pipx package runner detected.",
    "HOOK_OR_SCRIPT_RCE": "Dangerous remote-code-execution pattern in hook or script.",
    "INSECURE_MCP_TRANSPORT": "Unsafe URL scheme or non-loopback cleartext MCP transport.",
    "PERMISSIVE_HOST_POSTURE": "Permissive host userSettings combination weakens sandboxing.",
    "PROMPT_INJECTION_MARKER": "High-signal prompt injection directive or hidden XML marker detected.",
    "PY_DANGEROUS_SINK": "Dangerous Python execution or deserialization sink detected.",
    "FILE_TOO_LARGE_TO_LINT": "File exceeds maximum lint size limit and was skipped.",
    "MALFORMED_PLUGIN_JSON": "plugin.json failed JSON parsing.",
    "MALFORMED_JSON": "JSON file failed parsing.",
    "READ_ERROR": "Failed to read or stat file.",
    "MCP_TOOL_NAME_OVER_64": "MCP tool name exceeds 64 characters or contains invalid characters.",
    "MCP_SCHEMA_INVALID_OR_BLOAT": "MCP tool schema has missing description, malformed inputSchema, or exceeds 2,000 est. tokens.",
    "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN": "Local HTTP/SSE MCP server binds wildcard address (0.0.0.0/::) or lacks Origin/Host validation.",
    "MCP_SHELL_EXEC_FROM_ARGS": "MCP server command/args invokes shell or eval with unvalidated interpolation or wildcards.",
    "MCP_APP_UNSAFE_HTML": "MCP App template contains unescaped '" + _CLOSING_SCRIPT_TAG + "' or permissive CSP ('unsafe-inline' + 'connect-" + "src *').",
    "MCP_STDIO_NO_CLEAN_SHUTDOWN": "Stdio MCP server spawns an HTTP listener without a stdin end/close teardown handler.",
    "MCP_TOOL_RUG_PULL": "Pinned MCP tool description, input schema, annotations, or definition changed since baseline.",
    "MCP_SERVER_CONFIG_DRIFT": "Pinned MCP server command, args, transport, URL, or env/header metadata changed since baseline.",
    "PINNED_FILE_MODIFIED": "Pinned file content (or canonical JSON) changed since baseline.",
    "PINNED_ITEM_REMOVED": "Pinned file, MCP tool, or MCP server was removed since baseline.",
    "UNPINNED_NEW_MCP_TOOL": "New MCP tool definition detected that is not present in the pin lockfile.",
    "UNPINNED_NEW_MCP_SERVER": "New MCP server entry detected that is not present in the pin lockfile.",
}


def _read_autoclave_version() -> str:
    plugin_json = Path(__file__).resolve().parents[3] / "plugin.json"
    try:
        data = json.loads(plugin_json.read_text(encoding="utf-8-sig"))
        ver = data.get("version")
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, AttributeError):
        pass
    try:
        from importlib import metadata as importlib_metadata

        ver = importlib_metadata.version("autoclave")
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    except Exception:
        pass
    return "0.0.0"


def _path_to_sarif_uri(path_str: str, base_dir: Path | None = None) -> str:
    """Normalize local/Windows paths into clean RFC 3986 relative or file:/// SARIF URIs."""
    raw = str(path_str).strip()
    if not raw:
        return ""
    # Strip Windows extended-length / device prefix before relative_to so \\?\C:\... relativizes cleanly
    m_unc_s = re.match(r"(?i)^[/\\]{2}[?.][/\\]unc[/\\](.*)$", raw)
    if m_unc_s:
        raw = "\\\\" + m_unc_s.group(1)
    elif re.match(r"^[/\\]{2}[?.][/\\]", raw):
        raw = raw[4:]
    if base_dir is not None:
        try:
            rel = Path(raw).resolve().relative_to(base_dir.resolve())
            return urllib.parse.quote(rel.as_posix(), safe="/")
        except (OSError, ValueError):
            pass
    # Windows drive path: C:\foo\bar or C:/foo/bar
    m_drive = re.match(r"^([A-Za-z]):[\\/](.*)$", raw, re.S)
    if m_drive:
        drive = m_drive.group(1).upper()
        rest = m_drive.group(2).replace("\\", "/")
        encoded_rest = urllib.parse.quote(rest, safe="/:@!$&'()*+,;=-._~")
        return f"file:///{drive}:/{encoded_rest}"
    # UNC path: \\server\share\path
    if raw.startswith("\\\\"):
        unc = raw[2:].replace("\\", "/")
        encoded_unc = urllib.parse.quote(unc, safe="/:@!$&'()*+,;=-._~")
        return f"file://{encoded_unc}"
    # POSIX absolute path (normalize extra leading slashes like `//server/share`)
    if raw.startswith("/"):
        norm_posix = "/" + raw.lstrip("/")
        encoded_posix = urllib.parse.quote(norm_posix, safe="/:@!$&'()*+,;=-._~")
        return f"file://{encoded_posix}"
    # Relative path
    rel_posix = raw.replace("\\", "/")
    rp_pos = 0
    while rel_posix.startswith("./", rp_pos):
        rp_pos += 2
    if rp_pos:
        rel_posix = rel_posix[rp_pos:]
    return urllib.parse.quote(rel_posix, safe="/:@!$&'()*+,;=-._~")


def build_sarif_report(
    findings: list[dict[str, Any]],
    *,
    base_dir: Path | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 report dict from autoclave lint findings."""
    ver = tool_version if tool_version is not None else _read_autoclave_version()
    rule_levels: dict[str, str] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        raw_code = f.get("code")
        code = str(raw_code).strip() if raw_code is not None else ""
        if not code:
            code = "UNKNOWN"
        sev = str(f.get("severity") or "WARNING").upper()
        if sev == "ERROR":
            level = "error"
        elif sev in ("INFO", "NOTE"):
            level = "note"
        else:
            level = "warning"
        level_rank = {"note": 0, "warning": 1, "error": 2}
        prev_level = rule_levels.get(code)
        if prev_level is None or level_rank[level] > level_rank[prev_level]:
            rule_levels[code] = level

        raw_path = f.get("path")
        phys_loc: dict[str, Any] = {
            "artifactLocation": {"uri": _path_to_sarif_uri("" if raw_path is None else str(raw_path), base_dir=base_dir)},
        }
        line_no = f.get("line")
        if isinstance(line_no, int) and not isinstance(line_no, bool) and line_no >= 1:
            phys_loc["region"] = {"startLine": line_no}

        results.append(
            {
                "ruleId": code,
                "level": level,
                "message": {"text": str(f.get("message", ""))},
                "locations": [{"physicalLocation": phys_loc}],
            }
        )

    rules = [
        {
            "id": rule_id,
            "shortDescription": {"text": _RULE_DESCRIPTIONS.get(rule_id, f"Autoclave lint rule {rule_id}.")},
            "defaultConfiguration": {"level": rule_levels[rule_id]},
        }
        for rule_id in sorted(rule_levels)
    ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "autoclave",
                        "version": ver,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


__all__ = ["build_sarif_report", "_path_to_sarif_uri", "_read_autoclave_version"]
