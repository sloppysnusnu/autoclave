#!/usr/bin/env python3
"""Static linter: unpinned runners, script syntax checks, file/dir linting, and cmd_lint."""

from __future__ import annotations

import argparse
import ast
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import (
    INVISIBLE_CHARS_RE,
    MAX_LINT_FILE_BYTES,
    SKIP_DIRS,
    _FENCE_LINE_RE,
    _path_within,
    get_candidate_roots,
    is_link_or_junction,
    parse_harnesses,
    read_json_object,
    strip_jsonc,
)
from lib.inventory import (
    resolve_target,
    scan_inventory,
)
from lint_mcp import (
    _find_mcp_app_unsafe_html,
    _find_mcp_code_wildcard_and_origin_issues,
    _find_mcp_js_ast_issues,
    _find_mcp_json_wildcard_bind,
    _find_mcp_shell_exec_from_args,
    _find_mcp_stdio_no_clean_shutdown,
    _find_mcp_tool_schema_issues,
    _find_mcp_transport_issues,
    _is_mcp_json_context,
)
from lint_python_ast import _find_python_ast_sinks
from lint_security import (
    _find_inline_secrets,
    _find_invisible_unicode_all,
    _find_json_env_secrets,
    _find_json_hooks_rce,
    _find_permissive_host_posture,
    _find_prompt_injection_markers,
    _find_shell_rce_hazards,
    _iter_json_strings,
)
from runner_checks import (
    _check_json_unpinned_runners,
    _check_runner_invocation,
    _extract_pkg_specs,
    _has_unpinned_shell_runner,
    _parse_npx_flags,
    has_unpinned_runner,
)
from sarif import build_sarif_report
from lib.yaml_frontmatter import parse_frontmatter_mapping


def _strip_code_spans(md_text: str) -> str:
    """Single-pass linear stripper for fenced code blocks, HTML comments, and inline code spans.

    Scans fences and HTML comments in one pass so `<!--` inside a fenced block
    cannot open a comment and fence markers inside a comment cannot open/close a fence.
    """
    out: list[str] = []
    n = len(md_text)
    pos = 0
    in_fence = False
    fence_ch = ""
    fence_len = 0
    fence_start = 0
    in_comment = False
    comment_start = 0

    while pos < n:
        if in_comment:
            e = md_text.find("-->", pos)
            if e == -1:
                break
            end = e + 3
            nl = md_text.count("\n", comment_start, end)
            out.append(" " if nl == 0 else ("\n" * nl))
            in_comment = False
            pos = end
            continue

        nl_idx = md_text.find("\n", pos)
        line_end = n if nl_idx == -1 else nl_idx + 1
        line_raw = md_text[pos:line_end]
        line = line_raw.rstrip("\r\n")
        m_fence = _FENCE_LINE_RE.match(line) if (pos == 0 or md_text[pos - 1] == "\n") else None

        if in_fence:
            if m_fence:
                marker = m_fence.group(1)
                rest = m_fence.group(2)
                if marker[0] == fence_ch and len(marker) >= fence_len and rest.strip(" \t") == "":
                    nl = md_text.count("\n", fence_start, line_end)
                    out.append("\n" * nl)
                    in_fence = False
                    fence_ch = ""
                    fence_len = 0
            pos = line_end
            continue

        if m_fence:
            marker = m_fence.group(1)
            info = m_fence.group(2)
            if marker[0] == "~" or "`" not in info:
                in_fence = True
                fence_ch = marker[0]
                fence_len = len(marker)
                fence_start = pos
                pos = line_end
                continue

        # Normal prose line: strip inline HTML comments and inline code spans in order
        # Pre-index backtick runs once in O(n) so comments containing backticks never shift pairings.
        lp = 0
        ln = len(line_raw)
        c_idx = line_raw.find("<!--", 0)
        bt_runs: list[tuple[int, int, int]] = []
        bt_by_len: dict[int, list[int]] = {}
        if "`" in line_raw:
            bi = 0
            while bi < ln:
                bi = line_raw.find("`", bi)
                if bi == -1:
                    break
                bj = bi + 1
                while bj < ln and line_raw[bj] == "`":
                    bj += 1
                k = bj - bi
                bt_runs.append((bi, bj, k))
                bt_by_len.setdefault(k, []).append(bi)
                bi = bj
        bt_pos = 0
        bt_len_pos: dict[int, int] = {k: 0 for k in bt_by_len}
        while lp < ln:
            if c_idx != -1 and c_idx < lp:
                c_idx = line_raw.find("<!--", lp)
            while bt_pos < len(bt_runs) and bt_runs[bt_pos][0] < lp:
                bt_pos += 1
            bt_idx = bt_runs[bt_pos][0] if bt_pos < len(bt_runs) else -1
            if c_idx == -1 and bt_idx == -1:
                out.append(line_raw[lp:])
                break
            if c_idx != -1 and (bt_idx == -1 or c_idx < bt_idx):
                if c_idx > lp:
                    out.append(line_raw[lp:c_idx])
                c_end = line_raw.find("-->", c_idx + 4)
                if c_end != -1:
                    out.append(" ")
                    lp = c_end + 3
                else:
                    in_comment = True
                    comment_start = pos + c_idx
                    lp = ln
                    break
            else:
                bt_start, bt_end, k = bt_runs[bt_pos]
                bt_pos += 1
                starts = bt_by_len[k]
                kp = bt_len_pos[k]
                while kp < len(starts) and starts[kp] < bt_end:
                    kp += 1
                bt_len_pos[k] = kp
                if kp < len(starts):
                    close_start = starts[kp]
                    bt_len_pos[k] = kp + 1
                    if bt_start > lp:
                        out.append(line_raw[lp:bt_start])
                    out.append("_")
                    lp = close_start + k
                else:
                    out.append(line_raw[lp:bt_end])
                    lp = bt_end
        pos = line_end

    if in_comment:
        out.append(md_text[comment_start:])
    if in_fence:
        out.append("\n" * md_text.count("\n", fence_start, n))
    return "".join(out)




SCRIPT_SYNTAX_TIMEOUT_SEC = 10

_PS1_PARSE_CMD = (
    "if (-not (Test-Path -LiteralPath $env:AUTOCLAVE_PS1_PATH -PathType Leaf)) { exit 2 }; "
    "$errs = $null; "
    "[void][System.Management.Automation.Language.Parser]::ParseFile("
    "$env:AUTOCLAVE_PS1_PATH, [ref]$null, [ref]$errs); "
    "if ($errs -and $errs.Count -gt 0) { "
    "$errs | ForEach-Object { Write-Output ($_.Extent.StartLineNumber.ToString() + ': ' + $_.Message) }; "
    "exit 1 }"
)


def _find_syntax_runtime(ext: str) -> tuple[str, str | None]:
    if ext in (".js", ".mjs"):
        return "node", shutil.which("node")
    if ext == ".sh":
        is_win = platform.system() == "Windows"
        for cand in ("bash", "sh"):
            exe = shutil.which(cand)
            if exe and is_win:
                norm = os.path.normcase(exe)
                if norm.endswith(os.path.normcase(f"\\system32\\{cand}.exe")):
                    exe = None
                    for p_dir in os.environ.get("PATH", "").split(os.pathsep):
                        if not p_dir:
                            continue
                        alt = Path(p_dir) / f"{cand}.exe"
                        if alt.is_file() and not os.path.normcase(str(alt)).endswith(os.path.normcase(f"\\system32\\{cand}.exe")):
                            exe = str(alt)
                            break
            if exe:
                return "bash/sh", exe
        return "bash/sh", None
    if ext == ".ps1":
        exe = shutil.which("pwsh") or shutil.which("powershell")
        return "pwsh/powershell", exe
    return "", None


def _check_external_script_syntax(
    fp: Path,
    ext: str,
    findings: list[dict[str, str]],
    skipped_syntax: list[dict[str, str]] | None = None,
) -> None:
    runtime_label, exe = _find_syntax_runtime(ext)
    if not exe:
        if skipped_syntax is not None:
            skipped_syntax.append(
                {
                    "path": str(fp),
                    "ext": ext,
                    "runtime": runtime_label,
                    "reason": f"{runtime_label} not found in PATH",
                }
            )
        return

    # Scrub preload/injection env vars before spawning syntax checkers
    clean_env = {k: v for k, v in os.environ.items() if k.upper() not in ("NODE_OPTIONS", "BASH_ENV", "ENV")}
    if ext in (".js", ".mjs"):
        cmd = [exe, "--check", "--", str(fp)]
        err_code = "JS_SYNTAX_ERROR"
        lang_label = "JavaScript"
    elif ext == ".sh":
        cmd = [exe, "-n", "--", str(fp)]
        err_code = "SH_SYNTAX_ERROR"
        lang_label = "Shell"
    elif ext == ".ps1":
        cmd = [exe, "-NoProfile", "-NonInteractive", "-Command", _PS1_PARSE_CMD]
        clean_env["AUTOCLAVE_PS1_PATH"] = str(fp)
        err_code = "PS1_SYNTAX_ERROR"
        lang_label = "PowerShell"
    else:
        return

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SCRIPT_SYNTAX_TIMEOUT_SEC,
            env=clean_env,
        )
    except subprocess.TimeoutExpired:
        findings.append(
            {
                "severity": "ERROR",
                "code": "SYNTAX_CHECK_TIMEOUT",
                "path": str(fp),
                "message": f"{lang_label} syntax check timed out after {SCRIPT_SYNTAX_TIMEOUT_SEC}s",
            }
        )
        return
    except OSError as exc:
        findings.append(
            {
                "severity": "ERROR",
                "code": "SYNTAX_CHECK_ERROR",
                "path": str(fp),
                "message": f"Failed to run {runtime_label} syntax check: {exc}",
            }
        )
        return

    if proc.returncode != 0:
        detail_lines = [
            ln.strip()
            for ln in ((proc.stderr or "") + "\n" + (proc.stdout or "")).splitlines()
            if ln.strip()
        ]
        summary = " | ".join(detail_lines[:3]) if detail_lines else f"exit code {proc.returncode}"
        code_out = "SYNTAX_CHECK_ERROR" if (ext == ".ps1" and proc.returncode == 2) else err_code
        findings.append(
            {
                "severity": "ERROR",
                "code": code_out,
                "path": str(fp),
                "message": f"{lang_label} syntax error: {summary}",
            }
        )


def _make_finding(
    severity: str,
    code: str,
    path: str,
    message: str,
    line: int | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "severity": severity,
        "code": code,
        "path": path,
        "message": message,
    }
    if isinstance(line, int) and not isinstance(line, bool) and line >= 1:
        item["line"] = line
    return item


def _extract_line_from_message(msg: str) -> int | None:
    m = re.search(r"\bline\s+(\d+)\b", msg)
    if m:
        val = int(m.group(1))
        return val if val >= 1 else None
    return None


TEST_DIRS = {"tests", "__tests__", "test"}
_MAX_MULTI_HITS_PER_FILE = 5
_TEST_IGNORE_PRAGMA_RE = re.compile(r"(?:#|//)\s*autoclave:\s*ignore=([A-Z0-9_, \t]+)")


def _parse_test_ignore_pragmas(text: str) -> dict[int, set[str]]:
    """Parse per-line `# autoclave: ignore=CODE1,CODE2` pragmas (honored only inside TEST_DIRS)."""
    ignored: dict[int, set[str]] = {}
    for line_no, line in enumerate(text.splitlines(), start=1):
        m = _TEST_IGNORE_PRAGMA_RE.search(line)
        if not m:
            continue
        codes = {tok.strip() for tok in m.group(1).split(",") if tok.strip()}
        if codes:
            ignored[line_no] = codes
    return ignored


def _extract_raw_json_string_literals_linear(text: str) -> set[str]:
    """Single-pass O(n) extractor for double-quoted JSON string interiors (no regex backtracking)."""
    out: set[str] = set()
    i = 0
    n = len(text)
    while i < n:
        q = text.find('"', i)
        if q == -1:
            break
        j = q + 1
        while j < n:
            ch = text[j]
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                out.add(text[q + 1 : j])
                i = j + 1
                break
            j += 1
        else:
            break
    return out


def _collect_json_unicode_escape_cps(text: str) -> set[str]:
    """Single-pass parity-aware extractor for JSON \\uXXXX escapes (including UTF-16 surrogate pairs)."""
    out: set[str] = set()
    i = 0
    n = len(text)
    while i < n:
        bs = text.find("\\", i)
        if bs == -1 or bs + 1 >= n:
            break
        nxt = text[bs + 1]
        if nxt == "u" and bs + 6 <= n:
            hex_hi = text[bs + 2 : bs + 6]
            try:
                hi = int(hex_hi, 16)
            except ValueError:
                i = bs + 2
                continue
            if 0xD800 <= hi <= 0xDBFF and bs + 12 <= n and text[bs + 6 : bs + 8] == "\\u":
                hex_lo = text[bs + 8 : bs + 12]
                try:
                    lo = int(hex_lo, 16)
                except ValueError:
                    out.add(f"{hi:x}")
                    i = bs + 6
                    continue
                if 0xDC00 <= lo <= 0xDFFF:
                    cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                    out.add(f"{cp:x}")
                    i = bs + 12
                    continue
            out.add(f"{hi:x}")
            i = bs + 6
        else:
            i = bs + 2
    return out


def _lint_json_decoded_strings(
    fp: Path,
    parsed: Any,
    text: str,
    uni_hits: list[tuple[int, str]],
    secret_hits: list[tuple[int, str]],
    findings: list[dict[str, Any]],
) -> None:
    """Scan decoded JSON string values for \\uXXXX-escaped invisible Unicode and inline secrets."""
    raw_uni_msgs = {msg.split(" detected at line ", 1)[0] for _, msg in uni_hits}
    # Precompute raw invisible chars and raw JSON string tokens once in O(N) so
    # per-decoded-string dedup never performs O(|text|) substring scans in a loop.
    raw_invis_chars: set[str] | None = None
    raw_esc_cps: set[str] | None = None
    seen_dec_uni: set[tuple[str, str]] = set()
    dec_uni_count = 0
    decoded_strings = _iter_json_strings(parsed)
    for js in decoded_strings:
        for _, d_msg in _find_invisible_unicode_all(js, max_hits=_MAX_MULTI_HITS_PER_FILE):
            if d_msg.split(" detected at line ", 1)[0] in raw_uni_msgs:
                if raw_invis_chars is None:
                    raw_invis_chars = set(INVISIBLE_CHARS_RE.findall(text))
                    if "\u200d" in text:
                        raw_invis_chars.add("\u200d")
                    raw_esc_cps = _collect_json_unicode_escape_cps(text)
                m_cp = re.search(r"(?:U\+|0x)([0-9A-F]{2,6})", d_msg)
                if m_cp:
                    cp_hex = f"{int(m_cp.group(1), 16):x}"
                    if chr(int(cp_hex, 16)) in raw_invis_chars and cp_hex not in (raw_esc_cps or set()):
                        continue
                elif raw_invis_chars and not any(0xE0000 <= int(c, 16) <= 0xE007F for c in (raw_esc_cps or set())):
                    continue
            sig = (js[:80], d_msg)
            if sig in seen_dec_uni:
                continue
            seen_dec_uni.add(sig)
            findings.append(_make_finding("ERROR", "INVISIBLE_UNICODE", str(fp), f"JSON-escaped {d_msg}", None))
            dec_uni_count += 1
            if dec_uni_count >= _MAX_MULTI_HITS_PER_FILE:
                break
        if dec_uni_count >= _MAX_MULTI_HITS_PER_FILE:
            break

    raw_sec_snips = {snip for _, snip in secret_hits}
    raw_str_lits: set[str] | None = None
    has_unicode_escape: bool | None = None
    seen_dec_sec: set[tuple[str, str]] = set()
    dec_sec_count = 0
    for js in decoded_strings:
        for d_line, snippet in _find_inline_secrets(js, max_hits=_MAX_MULTI_HITS_PER_FILE):
            if snippet in raw_sec_snips:
                if raw_str_lits is None:
                    raw_str_lits = _extract_raw_json_string_literals_linear(text)
                raw_js_esc = json.dumps(js, ensure_ascii=False)[1:-1]
                if raw_js_esc in raw_str_lits:
                    continue
                if has_unicode_escape is None:
                    has_unicode_escape = "\\u" in text or "\\U" in text
                if not has_unicode_escape:
                    continue
            sig = (js[:80], snippet)
            if sig in seen_dec_sec:
                continue
            seen_dec_sec.add(sig)
            findings.append(
                _make_finding(
                    "ERROR",
                    "INLINE_SECRET",
                    str(fp),
                    f"Possible hardcoded secret/token in decoded JSON string ({snippet})",
                    None,
                )
            )
            dec_sec_count += 1
            if dec_sec_count >= _MAX_MULTI_HITS_PER_FILE:
                break
        if dec_sec_count >= _MAX_MULTI_HITS_PER_FILE:
            break


def _lint_json_file(
    fp: Path,
    resolved: Path,
    text: str,
    uni_hits: list[tuple[int, str]],
    secret_hits: list[tuple[int, str]],
    findings: list[dict[str, Any]],
    reported_plugin_jsons: set[Path] | None,
    *,
    in_test_dir: bool,
    eff_skip_security: bool,
    eff_skip_mcp: bool,
) -> None:
    """Run JSON validity, runner, decoded-string, security, and MCP schema checks."""
    unpinned = False
    json_ok = False
    parsed: Any = None
    json_text = strip_jsonc(text) if fp.name.lower() == "plugin.json" else text
    try:
        if fp.name.lower() == "plugin.json":
            parsed = json.loads(json_text)
            if not isinstance(parsed, dict):
                raise ValueError(f"JSON root must be an object in {fp}")
        else:
            parsed = json.loads(json_text)
        json_ok = True
        if not in_test_dir:
            unpinned = _check_json_unpinned_runners(parsed)
    except Exception as exc:
        if not (reported_plugin_jsons and resolved in reported_plugin_jsons):
            findings.append({"severity": "ERROR", "code": "MALFORMED_JSON", "path": str(fp), "message": f"Invalid JSON: {exc}"})
    if not in_test_dir and not json_ok and not unpinned and has_unpinned_runner(text):
        unpinned = True
    if unpinned:
        findings.append({"severity": "WARNING", "code": "UNPINNED_RUNNER", "path": str(fp), "message": "Unpinned npx/pnpx/bunx/uvx/pipx runner detected"})
    if not json_ok:
        return
    if not in_test_dir:
        _lint_json_decoded_strings(fp, parsed, json_text, uni_hits, secret_hits, findings)
    is_mcp = _is_mcp_json_context(parsed, fp)
    if not eff_skip_security:
        for sk, snip in _find_json_env_secrets(parsed)[:5]:
            findings.append({"severity": "ERROR", "code": "INLINE_SECRET", "path": str(fp), "message": f"Hardcoded secret in JSON container key {sk!r} ({snip})"})
        rce_hits = _find_json_hooks_rce(parsed, _in_hooks=(fp.name.lower() == "hooks.json"))
        if rce_hits:
            findings.append({"severity": "ERROR", "code": "HOOK_OR_SCRIPT_RCE", "path": str(fp), "message": f"Dangerous hook command pattern(s): {', '.join(rce_hits)}"})
        if is_mcp:
            for sev, msg in _find_mcp_transport_issues(parsed):
                findings.append({"severity": sev, "code": "INSECURE_MCP_TRANSPORT", "path": str(fp), "message": msg})
        if fp.name.lower() == "config.json":
            posture_flags = _find_permissive_host_posture(parsed)
            if posture_flags:
                findings.append({"severity": "WARNING", "code": "PERMISSIVE_HOST_POSTURE", "path": str(fp), "message": f"Permissive userSettings combination: {', '.join(posture_flags)}"})
        if is_mcp:
            pi_json_text = json_text if fp.name.lower() == "plugin.json" else text
            for sev, msg in _find_prompt_injection_markers(pi_json_text, is_json=True, max_hits=_MAX_MULTI_HITS_PER_FILE):
                findings.append(_make_finding(sev, "PROMPT_INJECTION_MARKER", str(fp), msg, _extract_line_from_message(msg)))
    if not eff_skip_mcp:
        for sev, code, msg, line_no in _find_mcp_tool_schema_issues(parsed, fp, text):
            findings.append(_make_finding(sev, code, str(fp), msg, line_no))
        if is_mcp:
            for sev, msg, line_no in _find_mcp_json_wildcard_bind(parsed, text):
                findings.append(_make_finding(sev, "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN", str(fp), msg, line_no))
            for sev, msg, line_no in _find_mcp_shell_exec_from_args(parsed, text):
                findings.append(_make_finding(sev, "MCP_SHELL_EXEC_FROM_ARGS", str(fp), msg, line_no))


def _lint_code_syntax_and_mcp(
    fp: Path,
    ext: str,
    raw_bytes: bytes,
    text: str,
    findings: list[dict[str, Any]],
    ignored_by_line: dict[int, set[str]],
    *,
    skip_external_syntax: bool,
    eff_skip_security: bool,
    eff_skip_mcp: bool,
    skipped_syntax: list[dict[str, str]] | None,
) -> None:
    """Run Python AST / external syntax checks and code-level MCP CVE-class checks."""
    if ext == ".py":
        try:
            tree = ast.parse(raw_bytes, filename=str(fp))
        except SyntaxError as exc:
            findings.append(
                _make_finding(
                    "ERROR",
                    "PY_SYNTAX_ERROR",
                    str(fp),
                    f"Python syntax error at line {exc.lineno}: {exc.msg}",
                    exc.lineno if isinstance(exc.lineno, int) else None,
                )
            )
        else:
            if not eff_skip_security:
                sinks = _find_python_ast_sinks(tree)
                if sinks and ignored_by_line:
                    sinks = [
                        s for s in sinks
                        if "PY_DANGEROUS_SINK" not in ignored_by_line.get(_extract_line_from_message(s) or -1, ())
                    ]
                if sinks:
                    findings.append(
                        _make_finding(
                            "WARNING",
                            "PY_DANGEROUS_SINK",
                            str(fp),
                            f"Dangerous Python sink(s): {'; '.join(sinks[:5])}",
                            _extract_line_from_message(sinks[0]),
                        )
                    )
    elif ext in (".js", ".mjs", ".sh", ".ps1") and not skip_external_syntax:
        _check_external_script_syntax(fp, ext, findings, skipped_syntax)

    if not eff_skip_mcp:
        if ext == ".py":
            for sev, msg, line_no in _find_mcp_code_wildcard_and_origin_issues(
                text, ext, skip_external_syntax=skip_external_syntax
            ):
                findings.append(_make_finding(sev, "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN", str(fp), msg, line_no))
            for sev, msg, line_no in _find_mcp_stdio_no_clean_shutdown(
                text, ext, skip_external_syntax=skip_external_syntax
            ):
                findings.append(_make_finding(sev, "MCP_STDIO_NO_CLEAN_SHUTDOWN", str(fp), msg, line_no))
        elif ext in (".js", ".mjs", ".cjs", ".ts", ".mts"):
            for sev, code, msg, line_no in _find_mcp_js_ast_issues(
                text, ext, skip_external_syntax=skip_external_syntax
            ):
                findings.append(_make_finding(sev, code, str(fp), msg, line_no))
        if ext in (".html", ".htm", ".js", ".mjs", ".cjs", ".ts", ".mts", ".py"):
            for sev, msg, line_no in _find_mcp_app_unsafe_html(text, ext):
                findings.append(_make_finding(sev, "MCP_APP_UNSAFE_HTML", str(fp), msg, line_no))


def _lint_file(
    fp: Path,
    findings: list[dict[str, Any]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path] | None = None,
    *,
    skip_external_syntax: bool = False,
    skip_security_deep: bool = False,
    skip_mcp_deep: bool = False,
    in_test_dir: bool = False,
    allow_test_pragmas: bool = False,
    skipped_syntax: list[dict[str, str]] | None = None,
) -> None:
    file_findings_start = len(findings)
    if is_link_or_junction(fp) or not fp.is_file():
        return
    try:
        resolved = fp.resolve()
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return
    if resolved in seen_files:
        return
    seen_files.add(resolved)
    ext = fp.suffix.lower()
    text_exts = {
        ".md", ".mdc", ".py", ".ps1", ".js", ".mjs", ".cjs", ".ts", ".mts", ".json", ".html", ".htm",
        ".sh", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".xml", ".bat", ".cmd", ".txt",
    }
    if ext not in text_exts and fp.name.lower() not in (".env", ".cursorrules"):
        return
    try:
        fsize = fp.stat().st_size
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return
    if fsize > MAX_LINT_FILE_BYTES:
        findings.append(
            {
                "severity": "WARNING",
                "code": "FILE_TOO_LARGE_TO_LINT",
                "path": str(fp),
                "message": f"File is {fsize} bytes (> {MAX_LINT_FILE_BYTES}); skipped text/AST lint",
            }
        )
        return
    try:
        raw_bytes = fp.read_bytes()
    except OSError as exc:
        findings.append({"severity": "ERROR", "code": "READ_ERROR", "path": str(fp), "message": str(exc)})
        return

    if (
        (ext in (".md", ".mdc") and (fp.name in ("GEMINI.md", "AGENTS.md", "CLAUDE.md") or fp.parent.name == "rules"))
        or fp.name.lower() == ".cursorrules"
    ) and len(raw_bytes) > 24000:
        findings.append(
            {
                "severity": "WARNING",
                "code": "RULE_OVER_24KB",
                "path": str(fp),
                "message": f"Rule file is {len(raw_bytes)} bytes (> 24000); only the first 24000 bytes are loaded",
            }
        )

    if ext == ".ps1" and any(b >= 0x80 for b in raw_bytes) and not raw_bytes.startswith(b"\xef\xbb\xbf"):
        findings.append(
            {
                "severity": "WARNING",
                "code": "PS51_MISSING_BOM",
                "path": str(fp),
                "message": "Non-ASCII .ps1 file without UTF-8 BOM (PS 5.1 reads as Windows-1252)",
            }
        )

    text_bytes = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    text = text_bytes.decode("utf-8", errors="replace")
    ignored_by_line = _parse_test_ignore_pragmas(text) if allow_test_pragmas else {}
    eff_skip_security = skip_security_deep or in_test_dir
    eff_skip_mcp = skip_mcp_deep or in_test_dir

    uni_hits = [] if in_test_dir else _find_invisible_unicode_all(text, max_hits=_MAX_MULTI_HITS_PER_FILE)
    for uni_line, uni_msg in uni_hits:
        findings.append(_make_finding("ERROR", "INVISIBLE_UNICODE", str(fp), uni_msg, uni_line))

    secret_hits = [] if in_test_dir else _find_inline_secrets(text, max_hits=_MAX_MULTI_HITS_PER_FILE)
    for line_no, snippet in secret_hits:
        findings.append(_make_finding("ERROR", "INLINE_SECRET", str(fp), f"Possible hardcoded secret/token at line {line_no} ({snippet})", line_no))

    if ext == ".json":
        _lint_json_file(
            fp, resolved, text, uni_hits, secret_hits, findings, reported_plugin_jsons,
            in_test_dir=in_test_dir, eff_skip_security=eff_skip_security, eff_skip_mcp=eff_skip_mcp,
        )
    elif ext in {".sh", ".ps1", ".bat", ".cmd"}:
        if not in_test_dir and _has_unpinned_shell_runner(text):
            findings.append({"severity": "WARNING", "code": "UNPINNED_RUNNER", "path": str(fp), "message": "Unpinned npx/pnpx/bunx/uvx/pipx runner detected"})
        if not eff_skip_security:
            rce_hits = _find_shell_rce_hazards(text, skip_comments=True)
            if rce_hits:
                findings.append({"severity": "ERROR", "code": "HOOK_OR_SCRIPT_RCE", "path": str(fp), "message": f"Dangerous shell/script RCE pattern(s): {', '.join(rce_hits)}"})
    elif (ext in (".md", ".mdc", ".txt") or fp.name.lower() == ".cursorrules") and not eff_skip_security:
        for sev, msg in _find_prompt_injection_markers(text, max_hits=_MAX_MULTI_HITS_PER_FILE):
            findings.append(_make_finding(sev, "PROMPT_INJECTION_MARKER", str(fp), msg, _extract_line_from_message(msg)))

    _lint_code_syntax_and_mcp(
        fp, ext, raw_bytes, text, findings, ignored_by_line,
        skip_external_syntax=skip_external_syntax,
        eff_skip_security=eff_skip_security,
        eff_skip_mcp=eff_skip_mcp,
        skipped_syntax=skipped_syntax,
    )

    if ignored_by_line:
        findings[file_findings_start:] = [
            f for f in findings[file_findings_start:]
            if not (isinstance(f.get("line"), int) and not isinstance(f.get("line"), bool) and f.get("code") in ignored_by_line.get(f["line"], ()))
        ]


def _lint_dir_files(
    root: Path,
    findings: list[dict[str, Any]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path] | None = None,
    *,
    skip_external_syntax: bool = False,
    skip_security_deep: bool = False,
    skip_mcp_deep: bool = False,
    exclude_tests: bool = False,
    skipped_syntax: list[dict[str, str]] | None = None,
    exclude_dirs: set[Path] | None = None,
) -> None:
    if is_link_or_junction(root) or not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        try:
            rel_parts = dp.relative_to(root).parts
        except ValueError:
            rel_parts = ()
        is_test_file = any(part.lower() in TEST_DIRS for part in rel_parts)
        dir_in_test = exclude_tests and is_test_file
        def _safe_excluded(cand_dir: Path) -> bool:
            if not exclude_dirs:
                return False
            try:
                return cand_dir.resolve() in exclude_dirs
            except OSError:
                return False

        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in SKIP_DIRS
            and not is_link_or_junction(dp / d)
            and not _safe_excluded(dp / d)
        ]
        for fn in sorted(filenames):
            _lint_file(
                dp / fn,
                findings,
                seen_files,
                reported_plugin_jsons,
                skip_external_syntax=skip_external_syntax,
                skip_security_deep=skip_security_deep,
                skip_mcp_deep=skip_mcp_deep,
                in_test_dir=dir_in_test,
                allow_test_pragmas=is_test_file,
                skipped_syntax=skipped_syntax,
            )


def _resolve_lint_targets(
    inv: dict[str, Any],
    target_spec: Any,
    include_disabled: bool,
) -> tuple[str, Path | None, list[dict[str, Any]], list[dict[str, Any]]]:
    resolved_root_path: Path | None = None
    if isinstance(target_spec, str) and target_spec.strip().lower() == "machine":
        target_spec = "machine"
    if target_spec != "machine":
        resolved = resolve_target(inv, target_spec)
        target_spec = resolved["spec"]
        resolved_root_path = Path(resolved["root_path"])
        target_skills = resolved["skills"]
        target_plugins = [resolved["plugin"]] if resolved["plugin"] else []
        return target_spec, resolved_root_path, target_skills, target_plugins

    raw_skills = inv.get("skills", [])
    raw_plugins = inv.get("plugins", [])
    if not isinstance(raw_skills, list) or any(not isinstance(s, dict) for s in raw_skills):
        raise ValueError("malformed 'skills' in inventory JSON (expected list of objects)")
    if not isinstance(raw_plugins, list) or any(not isinstance(p, dict) for p in raw_plugins):
        raise ValueError("malformed 'plugins' in inventory JSON (expected list of objects)")
    for s in raw_skills:
        if "enabled" in s and not isinstance(s["enabled"], bool):
            raise ValueError(f"malformed inventory.json: skill 'enabled' must be boolean (got {s['enabled']!r})")
    for p in raw_plugins:
        if "enabled" in p and not isinstance(p["enabled"], bool):
            raise ValueError(f"malformed inventory.json: plugin 'enabled' must be boolean (got {p['enabled']!r})")
    target_skills = [
        s
        for s in raw_skills
        if s.get("ownership") != "BUILTIN" and (include_disabled or s.get("enabled", True))
    ]
    target_plugins = [
        p for p in raw_plugins if include_disabled or p.get("enabled", True)
    ]
    return target_spec, resolved_root_path, target_skills, target_plugins


def _collect_plugin_json_errors(
    inv: dict[str, Any],
    target_plugins: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> set[Path]:
    for tp in target_plugins:
        if (
            not isinstance(tp, dict)
            or not isinstance(tp.get("name"), str)
            or not isinstance(tp.get("path"), str)
            or not tp["path"].strip()
        ):
            raise ValueError("malformed plugin entry in inventory JSON (missing string 'name' or 'path')")
    target_plugin_names = {p["name"] for p in target_plugins}
    raw_plugin_errors = inv.get("plugin_errors", [])
    if not isinstance(raw_plugin_errors, list):
        raise ValueError("malformed plugin_errors in inventory JSON (expected list)")
    reported_plugin_jsons: set[Path] = set()
    for perr in raw_plugin_errors:
        if (
            not isinstance(perr, dict)
            or not isinstance(perr.get("plugin"), str)
            or not isinstance(perr.get("path"), str)
            or not isinstance(perr.get("error"), str)
        ):
            raise ValueError("malformed plugin_errors entry in inventory JSON")
        if perr["plugin"] in target_plugin_names:
            try:
                reported_plugin_jsons.add(Path(perr["path"]).resolve())
            except OSError:
                pass
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MALFORMED_PLUGIN_JSON",
                    "path": perr["path"],
                    "message": perr["error"],
                }
            )
    return reported_plugin_jsons


def _check_md_links(
    md_path: Path,
    md_body: str,
    findings: list[dict[str, Any]],
    line_offset: int = 0,
) -> None:
    cleaned = _strip_code_spans(md_body)
    # Strictly O(n) inline link scanner: avoids MD_LINK_RE quadratic backtracking on
    # lines containing a ')' before trailing unclosed `[a](x ` floods.
    for line_idx, line in enumerate(cleaned.splitlines(keepends=False)):
        if "](" not in line or ")" not in line:
            continue
        scan_pos = 0
        ln_len = len(line)
        last_gt = line.rfind(">")
        # Single-pass bracket & paren stacks + failed-angle/quote cursors so all branches are O(n).
        open_stack: list[int] = []
        match_open: dict[int, int] = {}
        paren_stack: list[int] = []
        match_paren: dict[int, int] = {}
        for bi, bch in enumerate(line):
            if bch == "[":
                open_stack.append(bi)
            elif bch == "]" and open_stack:
                match_open[bi] = open_stack.pop()
            elif bch == "(":
                paren_stack.append(bi)
            elif bch == ")" and paren_stack:
                match_paren[paren_stack.pop()] = bi
        # Memoize failed end_ang scans when no valid terminator exists in tail
        ang_fail_from = ln_len + 1
        while scan_pos < ln_len:
            sep = line.find("](", scan_pos)
            if sep == -1:
                break
            open_br = match_open.get(sep)
            if open_br is None or (open_br > 0 and line[open_br - 1] == "!"):
                scan_pos = sep + 2
                continue
            dst_start = sep + 2
            if dst_start >= ln_len:
                break
            href = ""
            if line[dst_start] == "<":
                if dst_start + 1 > last_gt or dst_start + 1 >= ang_fail_from:
                    scan_pos = dst_start + 1
                    continue
                end_ang = line.find(">", dst_start + 1)
                if end_ang == -1:
                    ang_fail_from = dst_start + 1
                    scan_pos = dst_start + 1
                    continue
                next_sep = line.find("](", end_ang + 1)
                close_p = line.find(")", end_ang + 1, next_sep if next_sep != -1 else ln_len)
                if close_p == -1:
                    # Do not swallow a subsequent link; skip only this angle-bracketed destination.
                    if next_sep == -1:
                        ang_fail_from = end_ang + 1
                    scan_pos = end_ang + 1
                    continue
                href = line[dst_start + 1 : end_ang].strip()
                scan_pos = close_p + 1
            else:
                close_p = match_paren.get(sep + 1, -1)
                if close_p == -1:
                    # Handle unclosed '(' inside a quoted link title (e.g. [a](missing.md "title (open"))
                    next_sep_dst = line.find("](", dst_start)
                    seg_end = next_sep_dst if next_sep_dst != -1 else ln_len
                    q_pos = line.find('"', dst_start, seg_end)
                    ws_end = -1
                    if q_pos != -1:
                        cand_close = line.find(")", q_pos + 1, seg_end)
                        if cand_close != -1:
                            inner_before_q = line[dst_start:q_pos].rstrip(" \t")
                            if inner_before_q and " " not in inner_before_q and "\t" not in inner_before_q:
                                href = inner_before_q
                                scan_pos = cand_close + 1
                                ws_end = 1
                    if ws_end == -1:
                        scan_pos = dst_start
                        continue
                else:
                    inner = line[dst_start:close_p]
                    ws_idx = len(inner)
                    for ii, ich in enumerate(inner):
                        if ich in (" ", "\t"):
                            ws_idx = ii
                            break
                    href = inner[:ws_idx].strip()
                    scan_pos = close_p + 1
            if (
                not href
                or href.startswith("#")
                or (re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", href) and not re.match(r"^[A-Za-z]:[/\\]", href))
                or "<" in href
                or ">" in href
            ):
                continue
            rel = urllib.parse.unquote(href.split("#", 1)[0].split("?", 1)[0])
            if not rel:
                continue
            try:
                if "\x00" in rel:
                    exists = False
                else:
                    target_file = (md_path.parent / rel).resolve()
                    exists = target_file.exists()
            except (OSError, ValueError):
                exists = False
            if not exists:
                link_line = line_offset + line_idx + 1
                findings.append(
                    _make_finding(
                        "ERROR",
                        "BROKEN_REL_LINK",
                        str(md_path),
                        f"Broken relative link: {href}",
                        link_line,
                    )
                )


def _lint_skill_entries(
    inv: dict[str, Any],
    target_spec: str,
    target_skills: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path],
    *,
    skip_external_syntax: bool,
    skip_security_deep: bool,
    skip_mcp_deep: bool,
    exclude_tests: bool,
    skipped_syntax: list[dict[str, str]],
) -> None:
    for s in target_skills:
        if not isinstance(s, dict) or not isinstance(s.get("path"), str) or not s["path"].strip():
            raise ValueError("malformed skill entry in inventory JSON (missing string 'path')")
        skill_md = Path(s["path"])
        skill_dir = skill_md.parent
        if not skill_md.is_file():
            findings.append({"severity": "ERROR", "code": "MISSING_SKILL_MD", "path": str(skill_md), "message": "SKILL.md missing"})
            continue

        skill_md_oversized = False
        try:
            if skill_md.stat().st_size > MAX_LINT_FILE_BYTES:
                skill_md_oversized = True
                raw = None
            else:
                raw = skill_md.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            findings.append(_make_finding("ERROR", "READ_ERROR", str(skill_md), f"Failed to read file: {exc}"))
            raw = None

        lint_skill_dir = skill_dir
        if is_link_or_junction(skill_dir):
            try:
                lint_skill_dir = skill_dir.resolve(strict=True)
            except (OSError, RuntimeError):
                lint_skill_dir = skill_dir

        if raw is not None:
            fm_map, fm_len, fm_errors = parse_frontmatter_mapping(raw)
            fm_name = fm_map.get("name", "")
            fm_desc = fm_map.get("description", "")
            body = raw[fm_len:]
            folder = skill_dir.name
            is_top_level = bool(s.get("top_level")) or (bool(s.get("plugin")) and folder == "skills")

            for fm_err in fm_errors:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "FM_YAML_ERROR",
                        "path": str(skill_md),
                        "message": fm_err,
                    }
                )

            if not fm_name:
                findings.append({"severity": "ERROR", "code": "MISSING_FM_NAME", "path": str(skill_md), "message": "Missing frontmatter name"})
            elif not is_top_level and fm_name != folder:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "FM_NAME_MISMATCH",
                        "path": str(skill_md),
                        "message": f"Frontmatter name {fm_name!r} != folder {folder!r}",
                    }
                )

            if not fm_desc:
                findings.append({"severity": "ERROR", "code": "MISSING_FM_DESC", "path": str(skill_md), "message": "Missing frontmatter description"})
            else:
                if len(fm_desc) > 500:
                    findings.append(
                        {
                            "severity": "WARNING",
                            "code": "FM_DESC_TOO_LONG",
                            "path": str(skill_md),
                            "message": f"description is {len(fm_desc)} chars (> 500)",
                        }
                    )
                if len(fm_name) + 2 + len(fm_desc) > 1024:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": "FM_COMBINED_TOO_LONG",
                            "path": str(skill_md),
                            "message": f"name + description is {len(fm_name) + 2 + len(fm_desc)} chars (> 1024)",
                        }
                    )

            body_words = len(body.split())
            if body_words > 500:
                findings.append(
                    {
                        "severity": "WARNING",
                        "code": "SKILL_BODY_OVER_500_WORDS",
                        "path": str(skill_md),
                        "message": f"SKILL.md body is {body_words} words (> 500)",
                    }
                )

            body_bytes = len(body.encode("utf-8"))
            if body_bytes > 24000:
                findings.append(
                    {
                        "severity": "WARNING",
                        "code": "SKILL_BODY_OVER_24KB",
                        "path": str(skill_md),
                        "message": f"SKILL.md body is {body_bytes} bytes (> 24000); only the first 24000 bytes are loaded",
                    }
                )

            _check_md_links(skill_md, body, findings, line_offset=raw[:fm_len].count("\n"))
        elif skill_md_oversized:
            # Let _lint_dir_files(lint_skill_dir, ...) emit canonical FILE_TOO_LARGE_TO_LINT
            # and still lint all sibling files (scripts/, references/, hooks/) in the skill dir.
            pass
        refs_dir = lint_skill_dir / "references"
        if refs_dir.is_dir() and not is_link_or_junction(refs_dir):
            for dirpath, dirnames, filenames in os.walk(refs_dir, followlinks=False):
                dp = Path(dirpath)
                dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not is_link_or_junction(dp / d)]
                for fn in sorted(filenames):
                    rf = dp / fn
                    if rf.suffix.lower() == ".md" and rf.is_file() and not is_link_or_junction(rf):
                        try:
                            if rf.stat().st_size > MAX_LINT_FILE_BYTES:
                                continue
                            rf_text = rf.read_text(encoding="utf-8-sig", errors="replace")
                        except OSError as exc:
                            findings.append(_make_finding("ERROR", "READ_ERROR", str(rf), f"Failed to read file: {exc}"))
                            continue
                        _check_md_links(rf, rf_text, findings)

        # Exclude sibling sub-skill directories when linting a top-level plugin skills/SKILL.md
        sibling_skill_dirs: set[Path] = set()
        if target_spec.startswith("skill:"):
            all_inv_skills = inv.get("skills", [])
            if isinstance(all_inv_skills, list):
                try:
                    cur_dir_res = lint_skill_dir.resolve()
                except OSError:
                    cur_dir_res = lint_skill_dir
                for other_s in all_inv_skills:
                    if not isinstance(other_s, dict) or not isinstance(other_s.get("path"), str):
                        continue
                    try:
                        other_dir_res = Path(other_s["path"]).parent.resolve()
                    except OSError:
                        continue
                    if other_dir_res != cur_dir_res and _path_within(other_dir_res, cur_dir_res):
                        sibling_skill_dirs.add(other_dir_res)

        _lint_dir_files(
            lint_skill_dir,
            findings,
            seen_files,
            reported_plugin_jsons,
            skip_external_syntax=skip_external_syntax,
            skip_security_deep=skip_security_deep,
            skip_mcp_deep=skip_mcp_deep,
            exclude_tests=exclude_tests,
            skipped_syntax=skipped_syntax,
            exclude_dirs=sibling_skill_dirs or None,
        )


def _lint_machine_roots(
    inv: dict[str, Any],
    include_disabled: bool,
    findings: list[dict[str, Any]],
    seen_files: set[Path],
    reported_plugin_jsons: set[Path],
    *,
    skip_external_syntax: bool,
    skip_security_deep: bool,
    skip_mcp_deep: bool,
    exclude_tests: bool,
    skipped_syntax: list[dict[str, str]],
) -> None:
    raw_roots = inv.get("roots_scanned", [])
    if not isinstance(raw_roots, list) or any(not isinstance(r, str) for r in raw_roots):
        raise ValueError("malformed 'roots_scanned' in inventory JSON (expected list of strings)")
    for root_str in raw_roots:
        rp = Path(root_str)
        if rp.is_file():
            _lint_file(
                rp,
                findings,
                seen_files,
                reported_plugin_jsons,
                skip_external_syntax=skip_external_syntax,
                skip_security_deep=skip_security_deep,
                skip_mcp_deep=skip_mcp_deep,
                in_test_dir=False,
                skipped_syntax=skipped_syntax,
            )
        elif rp.is_dir() and (
            rp.name in ("rules", "mcp", "commands") or (rp.name == "plugins" and rp.parent.name in (".agents", "_agents"))
        ):
            disabled_plugin_dirs: set[Path] = set()
            if not include_disabled and rp.name == "plugins" and rp.parent.name in (".agents", "_agents"):
                for pl in inv.get("plugins", []):
                    if isinstance(pl, dict) and not pl.get("enabled", True) and isinstance(pl.get("path"), str) and pl["path"].strip():
                        try:
                            disabled_plugin_dirs.add(Path(pl["path"]).resolve())
                        except OSError:
                            pass
            _lint_dir_files(
                rp,
                findings,
                seen_files,
                reported_plugin_jsons,
                skip_external_syntax=skip_external_syntax,
                skip_security_deep=skip_security_deep,
                skip_mcp_deep=skip_mcp_deep,
                exclude_tests=exclude_tests,
                skipped_syntax=skipped_syntax,
                exclude_dirs=disabled_plugin_dirs or None,
            )


def _check_cross_harness_collisions(
    inv: dict[str, Any],
    target_spec: str,
    target_skills: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> None:
    all_inv_skills = [s for s in inv.get("skills", []) if isinstance(s, dict)]
    inv_harnesses = inv.get("harnesses") if isinstance(inv.get("harnesses"), list) else []
    collision_pool = all_inv_skills if target_spec != "machine" else target_skills
    distinct_pool_harnesses = {str(s.get("harness", "antigravity")) for s in collision_pool}
    if len(inv_harnesses) <= 1 and len(distinct_pool_harnesses) <= 1:
        return
    target_keys = {
        str(s.get("name") or s.get("folder") or s.get("slug") or "").strip().lower()
        for s in target_skills
    }
    target_keys.discard("")
    groups: dict[str, list[dict[str, Any]]] = {}
    for s in collision_pool:
        s_name = str(s.get("name") or s.get("folder") or s.get("slug") or "").strip().lower()
        if s_name and s_name in target_keys:
            groups.setdefault(s_name, []).append(s)
    reported_collision_sets: set[tuple[str, ...]] = set()
    for key, items in sorted(groups.items()):
        h_set = sorted({str(it.get("harness", "antigravity")) for it in items})
        if len(h_set) > 1:
            path_sig = tuple(sorted(str(it.get("path", "")) for it in items))
            if path_sig in reported_collision_sets:
                continue
            reported_collision_sets.add(path_sig)
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "CROSS_HARNESS_NAME_COLLISION",
                    "path": str(items[0].get("path", "")),
                    "message": (
                        f"Skill {key!r} appears across multiple harnesses ({', '.join(h_set)}): "
                        + ", ".join(str(it.get("path", "")) for it in items)
                    ),
                }
            )


def _format_lint_text(report: dict[str, Any]) -> str:
    """Format a lint report dict as compact, plain-text terminal output."""
    lines: list[str] = []
    for f in report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") if f.get("severity") is not None else "INFO")
        code = str(f.get("code") if f.get("code") is not None else "UNKNOWN")
        raw_path = f.get("path")
        path = "" if raw_path is None else str(raw_path).strip()
        line_no = f.get("line")
        if path and isinstance(line_no, int) and not isinstance(line_no, bool) and line_no > 0:
            loc = f"{path}:{line_no}"
        else:
            loc = path
        raw_msg = f.get("message")
        msg = " ".join(("" if raw_msg is None else str(raw_msg)).splitlines()).strip()
        parts = [f"{sev:<7} {code}"]
        if loc:
            parts.append(loc)
        if msg:
            parts.append(msg)
        lines.append("  ".join(parts))

    skipped = report.get("skipped_syntax_checks")
    if isinstance(skipped, (list, tuple)) and skipped:
        lines.append(f"Skipped external syntax checks: {len(skipped)}")

    status = report.get("status")
    summary = (
        f"{'UNKNOWN' if status is None else status}: "
        f"{int(report.get('skills_checked') or 0)} skills, "
        f"{int(report.get('plugins_checked') or 0)} plugins, "
        f"{int(report.get('error_count') or 0)} errors, "
        f"{int(report.get('warning_count') or 0)} warnings"
    )
    lines.append(summary)
    return "\n".join(lines)


def _print_stdout_safe(text: str) -> None:
    """Print text to stdout without crashing on non-UTF-8 console encodings (e.g. Windows cp1252)."""
    try:
        print(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        print(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def cmd_lint(args: argparse.Namespace) -> int:
    output_format = getattr(args, "format", "json")
    if output_format not in ("json", "text"):
        print(f"ERROR: invalid --format {output_format!r} (expected 'json' or 'text')", file=sys.stderr)
        return 2
    raw_fail_on = getattr(args, "fail_on", None)
    strict_flag = bool(getattr(args, "strict", False))
    if strict_flag and raw_fail_on is not None:
        print("ERROR: --strict cannot be combined with --fail-on", file=sys.stderr)
        return 2
    if raw_fail_on is not None:
        if raw_fail_on not in ("error", "warning", "none"):
            print(f"ERROR: invalid --fail-on value: {raw_fail_on!r} (expected error, warning, or none)", file=sys.stderr)
            return 2
        fail_on = raw_fail_on
    elif strict_flag:
        fail_on = "warning"
    else:
        fail_on = "error"

    raw_harness_arg = getattr(args, "harness", None)
    req_harnesses: tuple[str, ...] | None = None
    if raw_harness_arg is not None:
        try:
            req_harnesses = parse_harnesses(raw_harness_arg)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    harnesses = req_harnesses if req_harnesses is not None else ("antigravity",)
    workspace = Path(args.workspace).expanduser() if getattr(args, "workspace", None) else None
    pins_arg = getattr(args, "pins", None)
    pin_data: dict[str, Any] | None = None
    if pins_arg:
        from pins import load_pins  # lazy import to avoid circular dependency

        try:
            pin_data = load_pins(Path(pins_arg))
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    home: Path | None = None
    if args.inventory:
        inv_path = Path(args.inventory)
        if not inv_path.is_file():
            print(f"ERROR: inventory file not found: {inv_path}", file=sys.stderr)
            return 2
        try:
            inv = read_json_object(inv_path)
        except Exception as exc:
            print(f"ERROR: failed to parse inventory JSON {inv_path}: {exc}", file=sys.stderr)
            return 2
        if req_harnesses is not None:
            raw_inv_harnesses = inv.get("harnesses")
            if "harnesses" not in inv or not isinstance(raw_inv_harnesses, (list, str)):
                print(
                    f"ERROR: malformed or missing inventory.json harnesses: {raw_inv_harnesses!r}",
                    file=sys.stderr,
                )
                return 2
            try:
                inv_harnesses = parse_harnesses(raw_inv_harnesses)
            except ValueError as exc:
                print(f"ERROR: malformed inventory.json harnesses: {exc}", file=sys.stderr)
                return 2
            if set(req_harnesses) != set(inv_harnesses):
                print(
                    f"ERROR: --harness mismatch: requested {list(req_harnesses)} vs inventory.json {list(inv_harnesses)}",
                    file=sys.stderr,
                )
                return 2
            harnesses = inv_harnesses
    else:
        home = Path(args.home).expanduser() if args.home else Path.home()
        inv, _ = scan_inventory(home, [], harnesses=harnesses, workspace=workspace)

    include_disabled = bool(getattr(args, "include_disabled", False))
    target_spec = args.target if args.target is not None else (inv.get("target") or "machine")
    skip_external_syntax = bool(getattr(args, "skip_external_syntax", False))
    skip_security_deep = bool(getattr(args, "skip_security_deep", False))
    skip_mcp_deep = bool(getattr(args, "skip_mcp_deep", False))
    exclude_tests = bool(getattr(args, "exclude_tests", False))
    findings: list[dict[str, Any]] = []
    skipped_syntax: list[dict[str, str]] = []
    seen_files: set[Path] = set()

    try:
        target_spec, resolved_root_path, target_skills, target_plugins = _resolve_lint_targets(
            inv, target_spec, include_disabled
        )
        reported_plugin_jsons = _collect_plugin_json_errors(inv, target_plugins, findings)
        _lint_skill_entries(
            inv,
            target_spec,
            target_skills,
            findings,
            seen_files,
            reported_plugin_jsons,
            skip_external_syntax=skip_external_syntax,
            skip_security_deep=skip_security_deep,
            skip_mcp_deep=skip_mcp_deep,
            exclude_tests=exclude_tests,
            skipped_syntax=skipped_syntax,
        )
        for p in target_plugins:
            p_root = Path(p["path"])
            if is_link_or_junction(p_root):
                try:
                    p_root = p_root.resolve(strict=True)
                except (OSError, RuntimeError):
                    continue
            _lint_dir_files(
                p_root,
                findings,
                seen_files,
                reported_plugin_jsons,
                skip_external_syntax=skip_external_syntax,
                skip_security_deep=skip_security_deep,
                skip_mcp_deep=skip_mcp_deep,
                exclude_tests=exclude_tests,
                skipped_syntax=skipped_syntax,
            )
        if target_spec == "machine":
            _lint_machine_roots(
                inv,
                include_disabled,
                findings,
                seen_files,
                reported_plugin_jsons,
                skip_external_syntax=skip_external_syntax,
                skip_security_deep=skip_security_deep,
                skip_mcp_deep=skip_mcp_deep,
                exclude_tests=exclude_tests,
                skipped_syntax=skipped_syntax,
            )
    except (ValueError, LookupError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    _check_cross_harness_collisions(inv, target_spec, target_skills, findings)

    if pin_data is not None:
        from pins import collect_pin_data, verify_pins  # lazy import

        try:
            if args.inventory:
                inv_harnesses = inv.get("harnesses")
                pin_harnesses = parse_harnesses(inv_harnesses) if inv_harnesses is not None else harnesses
            else:
                pin_harnesses = harnesses

            follow_root_links = False
            if target_spec != "machine":
                if resolved_root_path is None:
                    raise ValueError(f"Could not resolve target root for {target_spec!r}")
                if is_link_or_junction(resolved_root_path):
                    try:
                        resolved_target = resolved_root_path.resolve(strict=True)
                    except (OSError, RuntimeError) as exc:
                        raise ValueError(f"target root {resolved_root_path} is a broken symlink/junction: {exc}") from exc
                    if not resolved_target.is_dir():
                        raise ValueError(f"target root {resolved_root_path} resolves to non-directory {resolved_target}")
                    follow_root_links = True
                pin_roots = [resolved_root_path]
            elif args.inventory and not args.home:
                if "candidate_roots" in inv:
                    inv_roots = inv["candidate_roots"]
                    if not isinstance(inv_roots, list) or any(not isinstance(r, str) for r in inv_roots):
                        raise ValueError("malformed 'candidate_roots' in inventory JSON (expected list of strings)")
                else:
                    inv_roots = inv.get("roots_scanned", [])
                    if not isinstance(inv_roots, list) or any(not isinstance(r, str) for r in inv_roots):
                        raise ValueError("malformed 'roots_scanned' in inventory JSON (expected list of strings)")
                    print(
                        "WARNING: inventory JSON lacks 'candidate_roots'; falling back to 'roots_scanned' "
                        "(newly created harness roots will not be checked; pass --home or regenerate inventory)",
                        file=sys.stderr,
                    )
                pin_roots = [Path(r) for r in inv_roots]
                ws_arg = getattr(args, "workspace", None)
                if ws_arg:
                    ws_arg_res = Path(ws_arg).expanduser().resolve()
                    inv_ws_raw = inv.get("workspace")
                    inv_ws_res = (
                        Path(inv_ws_raw).expanduser().resolve()
                        if isinstance(inv_ws_raw, str) and inv_ws_raw.strip()
                        else None
                    )
                    if inv_ws_res is None or ws_arg_res != inv_ws_res:
                        ws_only = get_candidate_roots(Path.home(), harnesses=pin_harnesses, workspace=ws_arg_res)
                        seen_pr = {os.path.normcase(os.path.normpath(str(p))) for p in pin_roots}
                        for rk, rp in ws_only.items():
                            rp_norm = os.path.normcase(os.path.normpath(str(rp)))
                            if rk.startswith("ws_") and rp_norm not in seen_pr:
                                pin_roots.append(rp)
                                seen_pr.add(rp_norm)
            else:
                pin_home = home if home is not None else (Path(args.home).expanduser() if args.home else Path.home())
                inv_ws_raw = inv.get("workspace") if args.inventory else None
                pin_ws = (
                    workspace
                    if workspace is not None
                    else (Path(inv_ws_raw).expanduser() if isinstance(inv_ws_raw, str) and inv_ws_raw.strip() else None)
                )
                pin_roots = list(get_candidate_roots(pin_home, harnesses=pin_harnesses, workspace=pin_ws).values())

            current_pin_data = collect_pin_data(
                pin_roots,
                target_label=target_spec,
                harnesses=pin_harnesses,
                follow_root_links=follow_root_links,
            )
            findings.extend(verify_pins(pin_data, current_pin_data))
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    err_count = sum(1 for f in findings if f["severity"] == "ERROR")
    warn_count = sum(1 for f in findings if f["severity"] == "WARNING")
    if fail_on == "none":
        failed = False
    elif fail_on == "warning":
        failed = err_count > 0 or warn_count > 0
    else:
        failed = err_count > 0
    report = {
        "status": "FAIL" if failed else "PASS",
        "target": target_spec,
        "skills_checked": len(target_skills),
        "plugins_checked": len(target_plugins),
        "error_count": err_count,
        "warning_count": warn_count,
        "external_syntax_skipped": skip_external_syntax,
        "security_deep_skipped": skip_security_deep,
        "mcp_deep_skipped": skip_mcp_deep,
        "tests_included": not exclude_tests,
        "skipped_syntax_checks": skipped_syntax,
        "findings": findings,
    }
    def _write_text_atomic(dest: Path, content: str) -> None:
        if dest.is_dir():
            raise ValueError(f"Output path is a directory: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        import tempfile
        fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, dest)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    if args.out:
        _write_text_atomic(Path(args.out), json.dumps(report, indent=2))

    sarif_out = getattr(args, "sarif_out", None)
    if sarif_out:
        inv_ws_raw = inv.get("workspace") if args.inventory else None
        inv_ws = (
            Path(inv_ws_raw).expanduser()
            if isinstance(inv_ws_raw, str) and inv_ws_raw.strip()
            else None
        )
        sarif_base_dir = (
            workspace
            if workspace is not None
            else (resolved_root_path if resolved_root_path is not None else inv_ws)
        )
        sarif_doc = build_sarif_report(findings, base_dir=sarif_base_dir)
        _write_text_atomic(Path(sarif_out), json.dumps(sarif_doc, indent=2))

    if args.out and not getattr(args, "stdout", False):
        _print_stdout_safe(
            f"Lint report written: {args.out} "
            f"(status={report['status']}, target={target_spec}, "
            f"{len(target_skills)} skills, {len(target_plugins)} plugins, "
            f"{err_count} errors, {warn_count} warnings)"
        )
    elif output_format == "text":
        _print_stdout_safe(_format_lint_text(report))
    else:
        print(json.dumps(report, indent=2))
    return 1 if failed else 0
