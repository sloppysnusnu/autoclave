#!/usr/bin/env python3
"""Security static analyzers: invisible unicode, secrets, shell RCE, prompt injection, Python AST sinks."""

from __future__ import annotations

from bisect import bisect_right
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import (
    INVISIBLE_CHARS_RE,
    _UNICODE_TAG_RUN_RE,
    _is_loopback_host,
    iter_fenced_code_spans,
    iter_html_comment_spans,
    iter_inline_code_spans,
    sub_fenced_code,
    sub_html_comments,
)
from runner_checks import _check_runner_tokens  # re-exported for callers/tests
from security_rules import (
    INLINE_SECRET_RE,
    _AUTH_SCHEME_PREFIX_RE,
    _BASE64_CMD_RE,
    _BASE64_DEC_RE,
    _BASE64_DECODE_FLAG_RE,
    _BASE64_EXEC_TARGETS,
    _BASE64_WORD_RE,
    _CURL_WGET_RE,
    _EVAL_PREFIX_RE,
    _HERE_STR_B64_TRIG_RE,
    _HERE_STR_SUB_TRIG_RE,
    _ONE_SHELL_FLAG_RE,
    _PROC_SUB_TRIG_RE,
    _SHELL_C_TRIG_RE,
    _SHELL_HEAD_RE,
    _ENV_VAR_REF_RE,
    _HOOK_CMD_KEYS,
    _PEM_HEADER_RE,
    _PIPE_DOWNLOADER_RE,
    _PIPE_SHELL_TARGETS,
    _PI_DIRECTIVE_RE,
    _PI_NEG_PREFIX_RE,
    _PI_XML_OPEN_RE,
    _PLACEHOLDER_PREFIXES,
    _PLACEHOLDER_WORD_RE,
    _SECRET_ENV_KEY_RE,
    _SECRET_HEADER_KEY_SUFFIX_RE,
    _SECRET_METADATA_KEY_SUFFIX_RE,
    _SHELL_RCE_PATTERNS,
    _SINGLE_BRACE_TEMPLATE_RE,
    _URL_CRED_RE,
    _WIN_ENV_VAR_REF_RE,
)
from shell_lexer import (
    _BARE_REDIR_OP_RE,
    _ENV_ASSIGN_RE,
    _PIPE_WRAPPERS,
    _REDIR_TOKEN_RE,
    _collapse_shell_continuations,
    _command_segment_end,
    _decode_inline_ansi_c_segments,
    _extract_embedded_subshells,
    _extract_env_split_payload,
    _extract_env_split_with_consumed,
    _extract_eval_attached,
    _extract_shell_exec_payload,
    _find_matching_group_end,
    _is_win_closing_bs_quote,
    _is_wrapper_positional_arg,
    _is_wrapper_value_flag,
    _iter_subshell_spans_linear,
    _norm_wrapper_cmd_base,
    _scan_shell_exec_flag,
    _split_shell_words_linear,
    _split_top_level_amps,
    _split_top_level_ops,
    _split_top_level_pipes,
    _strip_attached_redir,
    _strip_inline_shell_comment,
    _unquote_shell_token,
)



def _redact_secret(tok: str) -> str:
    if len(tok) <= 8:
        return tok[:2] + "..."
    return f"{tok[:4]}...{tok[-2:]}"


def _is_emoji_base_char(ch: str) -> bool:
    cp = ord(ch)
    return (0x2600 <= cp <= 0x27BF) or (0x1F000 <= cp <= 0x1FAFF)


def _find_invisible_unicode_all(text: str, *, max_hits: int = 5) -> list[tuple[int, str]]:
    """Return up to max_hits deduplicated (line_no, message) entries for invisible/bidi/ANSI/tag/non-emoji-ZWJ chars."""
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    pos = 0
    prev_pos = 0
    cur_line = 1
    while len(hits) < max_hits:
        m = INVISIBLE_CHARS_RE.search(text, pos)
        if not m:
            break
        ch = m.group(0)
        cp = ord(ch)
        cur_line += text.count("\n", prev_pos, m.start())
        prev_pos = m.start()
        line_no = cur_line
        next_pos = m.end()
        if 0xE0000 <= cp <= 0xE007F:
            tag_m = _UNICODE_TAG_RUN_RE.match(text, m.start())
            if tag_m:
                decoded = "".join(
                    chr(ord(c) - 0xE0000) for c in tag_m.group(0) if 0x20 <= ord(c) - 0xE0000 <= 0x7E
                )
                hint = f" (decoded tag: {decoded[:40]!r})" if decoded else ""
                msg = f"Unicode Tag characters detected at line {line_no}{hint}"
                next_pos = tag_m.end()
            else:
                msg = f"Unicode Tag character U+{cp:04X} detected at line {line_no}"
        elif cp == 0x1B:
            msg = f"Raw ANSI ESC (0x1B) control character detected at line {line_no}"
        else:
            msg = f"Invisible or bidi-control Unicode character U+{cp:04X} detected at line {line_no}"
        sig = (line_no, msg)
        if sig not in seen:
            seen.add(sig)
            hits.append(sig)
        pos = next_pos

    if len(hits) < max_hits:
        # Emoji-aware ZWJ (\u200d): allow single ZWJ joining real emoji codepoints only
        idx = text.find("\u200d")
        prev_idx = 0
        zwj_line = 1
        while idx != -1 and len(hits) < max_hits:
            zwj_line += text.count("\n", prev_idx, idx)
            prev_idx = idx
            prev_ch = text[idx - 1] if idx > 0 else ""
            next_ch = text[idx + 1] if idx + 1 < len(text) else ""
            clustered = (prev_ch == "\u200d") or (next_ch == "\u200d")
            prev_ok = bool(prev_ch and (_is_emoji_base_char(prev_ch) or (prev_ch in ("\ufe0f", "\u20e3") and idx >= 2 and _is_emoji_base_char(text[idx - 2]))))
            next_ok = bool(next_ch and _is_emoji_base_char(next_ch))
            if clustered or not (prev_ok and next_ok):
                msg = f"Suspicious non-emoji ZWJ (U+200D) detected at line {zwj_line}"
                sig = (zwj_line, msg)
                if sig not in seen:
                    seen.add(sig)
                    hits.append(sig)
                    # One hit per line suffices; jump past current line to stay O(n)
                    nl_next = text.find("\n", idx + 1)
                    if nl_next == -1:
                        break
                    idx = text.find("\u200d", nl_next + 1)
                    continue
            idx = text.find("\u200d", idx + 1)
    return hits


def _find_invisible_unicode(text: str) -> str | None:
    """Return a concise description if invisible/bidi/ANSI/tag/non-emoji-ZWJ chars exist."""
    hits = _find_invisible_unicode_all(text, max_hits=1)
    return hits[0][1] if hits else None


def _is_placeholder_value(val: str, *, min_len: int = 8, strict_only: bool = False) -> bool:
    v = val.strip()
    if not v or len(v) < min_len:
        return True
    if (
        v.startswith(("${", "<", "{{"))
        or _SINGLE_BRACE_TEMPLATE_RE.match(v)
        or _ENV_VAR_REF_RE.match(v)
        or _WIN_ENV_VAR_REF_RE.match(v)
        or re.fullmatch(r"[0xX*_-]+", v)
        or v.lower() in ("none", "null", "true", "false", "bearer")
    ):
        return True
    vl = v.lower()
    if strict_only:
        return vl.startswith(_PLACEHOLDER_PREFIXES) or bool(
            re.fullmatch(
                r"(?:sk-(?:proj-|svcacct-|ant-api\d*-)?|gh[pousr]_|github_pat_|xox[baprs]-|[sr]k_live_|aiza|gocspx-)?"
                r"(?:example|changeme|dummy|placeholder|redacted|replace|me|test|key|token|secret|your|here|[0x_-])+",
                vl,
            )
        )
    return vl.startswith(_PLACEHOLDER_PREFIXES) or bool(_PLACEHOLDER_WORD_RE.search(vl))


def _find_inline_secrets(
    text: str,
    *,
    max_hits: int = 5,
    check_pem: bool = True,
    check_prefixes: bool = True,
    check_url_creds: bool = True,
) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def _add(line_no: int, detail: str) -> None:
        sig = (line_no, detail)
        if sig not in seen and len(hits) < max_hits:
            seen.add(sig)
            hits.append(sig)

    if check_pem and "PRIVATE KEY" in text:
        prev_p = 0
        cur_l = 1
        for pem_m in _PEM_HEADER_RE.finditer(text):
            cur_l += text.count("\n", prev_p, pem_m.start())
            prev_p = pem_m.start()
            _add(cur_l, "PEM private key")
            if len(hits) >= max_hits:
                return hits

    if check_prefixes:
        prev_p = 0
        cur_l = 1
        for m in INLINE_SECRET_RE.finditer(text):
            cur_l += text.count("\n", prev_p, m.start())
            prev_p = m.start()
            tok = m.group(0)
            if _is_placeholder_value(tok, strict_only=True):
                continue
            if tok.startswith("sk-") and not tok.startswith(("sk-proj-", "sk-svcacct-", "sk-ant-api")):
                body = tok[3:]
                if not any(ch.isupper() or ch.isdigit() for ch in body):
                    continue
            _add(cur_l, _redact_secret(tok))
            if len(hits) >= max_hits:
                return hits

    if check_url_creds and "://" in text and "@" in text:
        prev_p = 0
        cur_l = 1
        for m in _URL_CRED_RE.finditer(text):
            cur_l += text.count("\n", prev_p, m.start())
            prev_p = m.start()
            _user, pwd, host_raw = m.group(1), m.group(2), m.group(3)
            host = host_raw.strip().lower().strip("[]")
            if _is_loopback_host(host) or host in ("example.com", "host"):
                continue
            if _is_placeholder_value(pwd, min_len=6, strict_only=True) or pwd.lower() in ("pass", "password", "secret", "admin", "root"):
                continue
            _add(cur_l, f"URL cred ({_redact_secret(pwd)})")
            if len(hits) >= max_hits:
                return hits
    return hits


def _has_inline_secret(text: str) -> bool:
    return bool(_find_inline_secrets(text))


_SECRET_CONTAINER_KEYS = {"env", "headers", "oauth", "oauth2", "auth", "credentials", "environment"}


_HEADER_NAME_VAL_RE = re.compile(
    r"(?i)^(?:x-[a-z0-9-]+|authorization|proxy-authorization|api-key|content-type|accept|user-agent)$"
)


def _extract_json_secret_value(key: str, raw_val: str) -> str | None:
    """Return secret value if key/value pair represents a hardcoded secret, else None."""
    if _SECRET_METADATA_KEY_SUFFIX_RE.search(key):
        return None
    val = raw_val.strip()
    if _SECRET_HEADER_KEY_SUFFIX_RE.search(key):
        if not (_SECRET_ENV_KEY_RE.search(key) or re.search(r"(?i)(?:^|[_-])auth(?:[_-]|$)", key)):
            return None
        am = _AUTH_SCHEME_PREFIX_RE.match(val)
        if am:
            val = am.group(1).strip()
        elif _HEADER_NAME_VAL_RE.fullmatch(val):
            return None
    else:
        if not _SECRET_ENV_KEY_RE.search(key):
            return None
        am = _AUTH_SCHEME_PREFIX_RE.match(val)
        if am:
            val = am.group(1).strip()
    if _is_placeholder_value(val, strict_only=True):
        return None
    return val


def _find_json_env_secrets(obj: Any, _in_secret_container: bool = False) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    stack: list[tuple[Any, bool]] = [(obj, _in_secret_container)]
    while stack:
        cur, in_sec = stack.pop()
        if isinstance(cur, dict):
            if in_sec:
                lower_map = {str(k).lower(): v for k, v in cur.items()}
                nv_key = lower_map.get("name") if isinstance(lower_map.get("name"), str) else (
                    lower_map.get("key") if isinstance(lower_map.get("key"), str) else None
                )
                nv_val = lower_map.get("value") if isinstance(lower_map.get("value"), str) else None
                if nv_key is not None and nv_val is not None:
                    sec = _extract_json_secret_value(nv_key, nv_val)
                    if sec is not None:
                        hits.append((nv_key, _redact_secret(sec)))
            children: list[tuple[Any, bool]] = []
            for k, v in cur.items():
                ks = str(k)
                if in_sec and isinstance(v, str):
                    sec = _extract_json_secret_value(ks, v)
                    if sec is not None:
                        hits.append((ks, _redact_secret(sec)))
                elif in_sec and isinstance(v, dict):
                    v_val = next((vv for vk, vv in v.items() if str(vk).lower() == "value" and isinstance(vv, str)), None)
                    v_nv_key = next(
                        (vv for vk, vv in v.items() if str(vk).lower() in ("name", "key") and isinstance(vv, str)),
                        None,
                    )
                    has_secret_nv = (
                        isinstance(v_nv_key, str)
                        and bool(_SECRET_ENV_KEY_RE.search(v_nv_key))
                        and not bool(_SECRET_METADATA_KEY_SUFFIX_RE.search(v_nv_key))
                    )
                    if v_val is not None and not has_secret_nv:
                        sec = _extract_json_secret_value(ks, v_val)
                        if sec is not None:
                            hits.append((ks, _redact_secret(sec)))
                    children.append((v, True))
                elif ks.lower() in _SECRET_CONTAINER_KEYS and isinstance(v, (dict, list)):
                    children.append((v, True))
                elif isinstance(v, (dict, list)):
                    children.append((v, in_sec))
            if children:
                stack.extend(reversed(children))
        elif isinstance(cur, list):
            children = []
            for item in cur:
                if in_sec and isinstance(item, str):
                    eq_idx = item.find("=")
                    col_idx = item.find(":")
                    if col_idx != -1 and (eq_idx == -1 or col_idx < eq_idx):
                        hk, hv = item.split(":", 1)
                        hk_s = hk.strip()
                        if hk_s:
                            sec = _extract_json_secret_value(hk_s, hv)
                            if sec is not None:
                                hits.append((hk_s, _redact_secret(sec)))
                    elif eq_idx != -1:
                        ek, ev = item.split("=", 1)
                        ek_s = ek.strip()
                        if ek_s:
                            sec = _extract_json_secret_value(ek_s, ev)
                            if sec is not None:
                                hits.append((ek_s, _redact_secret(sec)))
                elif isinstance(item, (dict, list)):
                    children.append((item, in_sec))
            if children:
                stack.extend(reversed(children))
    return hits




def _pipe_segment_cmd(segment: str, _depth: int = 0) -> str:
    """Return normalized leading executable name of a pipe segment in O(len(segment)) time."""
    cmds = _pipe_segment_cmds(segment, _depth)
    return cmds[0] if cmds else ""




def _pipe_segment_cmds(segment: str, _depth: int = 0) -> list[str]:
    """Extract executable names from a pipe segment, including wrappers, nested groups & redirections."""
    if _depth > 8:
        return []
    s = segment.strip().lstrip("&").strip()
    if not s:
        return []
    if s.startswith(("{", "(")):
        close_idx = _find_matching_group_end(s)
        if close_idx != -1:
            inner = s[1:close_idx]
            out: list[str] = []
            for sub_op in _split_top_level_ops(inner):
                if not sub_op.strip():
                    continue
                for sub_seg in _split_top_level_pipes(sub_op):
                    out.extend(_pipe_segment_cmds(sub_seg, _depth + 1))
            return out

    tokens = _split_shell_words_linear(s)
    idx = 0
    active_wrapper: str | None = None
    chroot_root_seen = False
    unclosed_group_failed = False
    while idx < len(tokens):
        raw = tokens[idx]
        if _BARE_REDIR_OP_RE.match(raw):
            idx += 2
            continue
        if _REDIR_TOKEN_RE.match(raw):
            idx += 1
            continue
        if raw.startswith(("{", "(")) and not unclosed_group_failed:
            rest_str = " ".join(tokens[idx:])
            close_idx = _find_matching_group_end(rest_str)
            if close_idx != -1:
                return _pipe_segment_cmds(rest_str, _depth + 1)
            unclosed_group_failed = True
        stripped_lead = _unquote_shell_token(_strip_attached_redir(raw.lstrip("&({")))
        if not stripped_lead or stripped_lead == "\\":
            idx += 1
            continue
        base_low = _norm_wrapper_cmd_base(stripped_lead, allow_posix_escape=True)
        if base_low in _PIPE_WRAPPERS:
            active_wrapper = base_low
            if base_low == "chroot":
                chroot_root_seen = False
            idx += 1
            continue
        if _ENV_ASSIGN_RE.fullmatch(stripped_lead):
            idx += 1
            continue
        if active_wrapper == "env":
            payload = _extract_env_split_payload(tokens, idx, stripped_lead)
            if payload is not None:
                out: list[str] = []
                for sub_op in _split_top_level_ops(payload):
                    for sub_seg in _split_top_level_pipes(sub_op):
                        out.extend(_pipe_segment_cmds(sub_seg, _depth + 1))
                return out
        if active_wrapper is not None and stripped_lead.startswith("-"):
            idx += 2 if _is_wrapper_value_flag(active_wrapper, stripped_lead) else 1
            continue
        if active_wrapper == "chroot" and not chroot_root_seen:
            chroot_root_seen = True
            idx += 1
            continue
        if active_wrapper is not None and _is_wrapper_positional_arg(active_wrapper, stripped_lead):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return []
    tok = _strip_attached_redir(tokens[idx])
    tok = _unquote_shell_token(tok.lstrip("&({`").rstrip(";&)}`"))
    tok = tok.replace('"', "").replace("'", "").replace("`", "").replace("^", "")
    if not tok:
        return []
    sep = max(tok.rfind("/"), tok.rfind("\\"))
    base = (tok[sep + 1 :] if sep != -1 else tok).strip()
    results = [base.lower()] if base else []
    if "\\" in tok:
        # Also include POSIX mid-token backslash-unescaped variant (e.g. `s\h`, `/bin/s\h`, `bas\h`)
        tok_posix = tok.replace("\\", "").strip()
        p_sep = tok_posix.rfind("/")
        p_base = (tok_posix[p_sep + 1 :] if p_sep != -1 else tok_posix).strip().lower()
        if p_base and p_base not in results:
            results.append(p_base)
    if ">(" in s:
        # Extract output process-substitution targets (e.g. `tee >(bash)` / `tee >(sh)` / `tee >(python3)`)
        in_q: str | None = None
        q_start = 0
        q_has_drive = False
        pi = 0
        sn = len(s)
        last_dq = s.rfind('"')
        while pi < sn - 1:
            ch = s[pi]
            if in_q == '"':
                if not q_has_drive and ch == ":" and pi + 1 < sn and s[pi + 1] == "\\":
                    q_has_drive = True
                if ch == "\\" and pi + 1 < sn:
                    if _is_win_closing_bs_quote(s, pi, q_start, has_drive_bs=q_has_drive, last_q=last_dq):
                        in_q = None
                        q_has_drive = False
                        pi += 2
                        continue
                    pi += 2
                    continue
                if ch == '"':
                    in_q = None
                    q_has_drive = False
            elif in_q == "'":
                if ch == "'":
                    in_q = None
            else:
                if ch == "\\" and pi + 1 < sn:
                    pi += 2
                    continue
                if ch in ('"', "'"):
                    in_q = ch
                    q_start = pi
                    q_has_drive = False
                elif ch == ">" and s[pi + 1] == "(":
                    c_end = _find_matching_group_end(s, pi + 1, last_dq=last_dq)
                    if c_end == -1:
                        break
                    inner_ps = s[pi + 2 : c_end]
                    for sub_op in _split_top_level_ops(inner_ps):
                        for sub_seg in _split_top_level_pipes(sub_op):
                            for sub_cmd in _pipe_segment_cmds(sub_seg, _depth + 1):
                                if sub_cmd not in results:
                                    results.append(sub_cmd)
                    pi = c_end + 1
                    continue
            pi += 1
    return results




def _scan_pipeline_text(text: str, _depth: int = 0, _visited: set[str] | None = None) -> tuple[bool, bool]:
    """O(n) recursive scan for pipe-to-shell and base64-shell-exec across groups, subshells, and `-c` payloads."""
    if _depth > 32 or "|" not in text:
        return False, False
    if _visited is None:
        _visited = set()
    # Strip redundant outer grouping layers `(((...)))` in a single O(n) pass
    s_norm = text.strip()
    if s_norm in _visited:
        return False, False
    _visited.add(s_norm)
    if s_norm.startswith(("(", "{")):
        # Count leading matching open/close pairs from the outside in, then verify in one forward scan
        open_pairs = {"(": ")", "{": "}"}
        max_peel = 0
        lo, hi = 0, len(s_norm) - 1
        while lo < hi and s_norm[lo] in open_pairs and s_norm[hi] == open_pairs[s_norm[lo]]:
            max_peel += 1
            lo += 1
            hi -= 1
        if max_peel > 0:
            # Verify how many of those outer pairs actually match each other (never closing early)
            stack_pos: list[int] = []
            matched_outer = max_peel
            in_q_p: str | None = None
            pi_p = 0
            sn_p = len(s_norm)
            while pi_p < sn_p:
                ch_p = s_norm[pi_p]
                if in_q_p == '"':
                    if ch_p == "\\" and pi_p + 1 < sn_p:
                        pi_p += 2
                        continue
                    if ch_p == '"':
                        in_q_p = None
                elif in_q_p == "'":
                    if ch_p == "'":
                        in_q_p = None
                else:
                    if ch_p == "\\" and pi_p + 1 < sn_p:
                        pi_p += 2
                        continue
                    if ch_p in ('"', "'"):
                        in_q_p = ch_p
                    elif ch_p in ("(", "{"):
                        stack_pos.append(pi_p)
                    elif ch_p in (")", "}"):
                        if stack_pos:
                            op_idx = stack_pos.pop()
                            if op_idx < matched_outer and pi_p != sn_p - 1 - op_idx:
                                matched_outer = min(matched_outer, op_idx)
                        else:
                            matched_outer = 0
                            break
                pi_p += 1
            if stack_pos:
                matched_outer = min(matched_outer, stack_pos[0])
            if matched_outer > 0:
                s_norm = s_norm[matched_outer : sn_p - matched_outer].strip()
    text = s_norm
    if "|" not in text:
        return False, False
    has_pipe_shell = False
    has_b64_exec = False
    for op_chunk in _split_top_level_ops(text):
        if "|" not in op_chunk:
            continue
        for pipeline in _split_top_level_amps(op_chunk):
            if "|" not in pipeline:
                continue
            segs = _split_top_level_pipes(pipeline)
            if len(segs) >= 2:
                saw_downloader = False
                saw_b64_decode = False
                for seg in segs:
                    cmds = _pipe_segment_cmds(seg)
                    for cmd in cmds:
                        cmd_no_exe = cmd[:-4] if cmd.endswith(".exe") else cmd
                        is_py_or_node = cmd_no_exe == "node" or bool(re.fullmatch(r"python\d*(?:\.\d+)?", cmd_no_exe))
                        if saw_downloader and (cmd_no_exe in _PIPE_SHELL_TARGETS or is_py_or_node):
                            has_pipe_shell = True
                        if saw_b64_decode and (cmd_no_exe in _BASE64_EXEC_TARGETS or is_py_or_node):
                            has_b64_exec = True
                    seg_norm = _unquote_shell_token(seg).replace('"', "").replace("'", "").replace("\\", "").replace("`", "").replace("^", "")
                    seg_norm = re.sub(r"(?i)(?:^|\s)(?:/[ck]|-[a-z]*s)(?=[A-Za-z])", " ", seg_norm)
                    is_search_only = (
                        bool(cmds)
                        and all((c[:-4] if c.endswith(".exe") else c) in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "findstr", "select-string") for c in cmds)
                        and "$(" not in seg
                        and "`" not in seg
                        and "<(" not in seg
                    )
                    if not is_search_only and (_PIPE_DOWNLOADER_RE.search(seg) or _PIPE_DOWNLOADER_RE.search(seg_norm)):
                        saw_downloader = True
                    if not is_search_only and (
                        (_BASE64_CMD_RE.search(seg) and _BASE64_DEC_RE.search(seg))
                        or (_BASE64_CMD_RE.search(seg_norm) and _BASE64_DEC_RE.search(seg_norm))
                    ):
                        saw_b64_decode = True
                    # Also recurse into grouped/subshell/quoted-command segments
                    ps2, b2 = _scan_pipeline_segment_nested(seg, _depth + 1, _visited)
                    has_pipe_shell = has_pipe_shell or ps2
                    has_b64_exec = has_b64_exec or b2
            else:
                ps2, b2 = _scan_pipeline_segment_nested(segs[0], _depth + 1, _visited)
                has_pipe_shell = has_pipe_shell or ps2
                has_b64_exec = has_b64_exec or b2
    return has_pipe_shell, has_b64_exec


def _scan_pipeline_segment_nested(seg: str, _depth: int, _visited: set[str] | None = None) -> tuple[bool, bool]:
    if _depth > 32 or "|" not in seg:
        return False, False
    if _visited is None:
        _visited = set()
    has_ps = False
    has_b64 = False
    s = seg.strip().lstrip("&").strip()
    sub_scan_src = s
    if s.startswith(("{", "(")):
        close_idx = _find_matching_group_end(s)
        if close_idx != -1:
            ps, b64 = _scan_pipeline_text(s[1:close_idx], _depth + 1, _visited)
            has_ps = has_ps or ps
            has_b64 = has_b64 or b64
            # Only scan subshells outside the already-recursed leading group
            sub_scan_src = s[close_idx + 1 :]
    for sub in _extract_embedded_subshells(sub_scan_src, top_level_only=True):
        ps, b64 = _scan_pipeline_text(sub, _depth + 1, _visited)
        has_ps = has_ps or ps
        has_b64 = has_b64 or b64
    # Inspect wrapper-prefixed groups (`sudo (curl ... | sh)`), `env -S` payloads, and `-c`/`-ec`/`/k`/`eval` payloads
    raw_words = _split_shell_words_linear(s)
    words: list[str] = []
    rwi = 0
    while rwi < len(raw_words):
        rw = raw_words[rwi]
        if _BARE_REDIR_OP_RE.match(rw):
            rwi += 2
            continue
        if _REDIR_TOKEN_RE.match(rw):
            rwi += 1
            continue
        cleaned_rw = _strip_attached_redir(rw)
        if cleaned_rw:
            words.append(cleaned_rw)
        rwi += 1
    saw_env = False
    skip_env_val = False
    active_wrapper: str | None = None
    skip_wrapper_val = False
    skip_wrapper_pos = False
    allow_any_exec_flag = False
    seen_cmd_token = False
    checked_group = False
    _EXEC_SHELL_BASES = {
        "sh", "bash", "zsh", "dash", "ksh", "ash",
        "cmd", "cmd.exe",
        "powershell", "powershell.exe",
        "pwsh", "pwsh.exe",
        "eval",
    }
    _WRAPPER_BASES = {"sudo", "doas", "nohup", "timeout", "time", "nice", "ionice", "setsid", "exec", "command", "builtin", "stdbuf", "chrt", "taskset", "numactl", "dbus-run-session"}
    for wi, w in enumerate(words):
        w_unq = _unquote_shell_token(w)
        w_low = w_unq.lower()
        if "\\" in w_low and not re.match(r"^[a-z]:\\", w_low):
            w_deobf = w_low.replace("\\", "").replace('"', "").replace("'", "")
            w_base = w_deobf.rsplit("/", 1)[-1]
        else:
            w_deobf = w_low.replace('"', "").replace("'", "")
            sep = max(w_deobf.rfind("/"), w_deobf.rfind("\\"))
            w_base = w_deobf[sep + 1 :] if sep != -1 else w_deobf
        if skip_wrapper_val:
            skip_wrapper_val = False
            continue
        if w_base == "env":
            saw_env = True
            skip_env_val = False
            continue
        w_flag = w_unq.replace('"', "").replace("'", "").replace("^", "")
        if "\\" in w_flag and not re.match(r"^[A-Za-z]:\\", w_flag):
            w_flag = w_flag.replace("\\", "")
        if saw_env:
            if skip_env_val:
                skip_env_val = False
                continue
            env_split = _extract_env_split_with_consumed(words, wi, w_flag)
            if env_split is not None:
                raw_env_payload, consumed = env_split
                extra_tail = words[wi + consumed :]
                env_payload = " ".join([raw_env_payload] + extra_tail) if extra_tail else raw_env_payload
                env_payload = re.sub(r"\\([|;&<>()])", r"\1", env_payload)
                if "|" in env_payload:
                    ps, b64 = _scan_pipeline_text(env_payload, _depth + 1, _visited)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
                # Stop iterating: env_payload already includes extra_tail (prevents O(2^n) re-scans).
                break
            if _is_wrapper_value_flag("env", w_flag):
                skip_env_val = True
                continue
            if not w_flag.startswith("-") and not _ENV_ASSIGN_RE.fullmatch(w_flag):
                saw_env = False
        if w.startswith(("{", "(")) and wi > 0 and not checked_group:
            rest_str = " ".join(words[wi:])
            close_idx = _find_matching_group_end(rest_str)
            if close_idx != -1 and "|" in rest_str[1:close_idx]:
                ps, b64 = _scan_pipeline_text(rest_str[1:close_idx], _depth + 1, _visited)
                has_ps = has_ps or ps
                has_b64 = has_b64 or b64
            checked_group = True
        found_exec = False
        exec_toks: list[str] = []
        if w_base in _EXEC_SHELL_BASES:
            seen_cmd_token = True
            allow_any_exec_flag = False
            found_exec, _, exec_toks = _extract_shell_exec_payload(
                w_base, words[wi + 1 :], skip_posix_post_flags=True
            )
            if found_exec and exec_toks:
                payload = " ".join(_unquote_shell_token(a.strip()) for a in exec_toks)
                if "|" in payload:
                    ps, b64 = _scan_pipeline_text(payload, _depth + 1, _visited)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
            # Only stop iterating if _extract_shell_exec_payload actually found an exec flag
            # and consumed the remaining tail (otherwise e.g. `xargs -I sh bash -c ...` continues).
            if found_exec:
                break
            seen_cmd_token = False
            continue
        elif _extract_eval_attached(w) is not None:
            seen_cmd_token = True
            allow_any_exec_flag = False
            found_exec, _, exec_toks = _extract_shell_exec_payload(
                w, words[wi + 1 :], skip_posix_post_flags=True
            )
            if found_exec and exec_toks:
                payload = " ".join(_unquote_shell_token(a.strip()) for a in exec_toks)
                if "|" in payload:
                    ps, b64 = _scan_pipeline_text(payload, _depth + 1, _visited)
                    has_ps = has_ps or ps
                    has_b64 = has_b64 or b64
            break
        elif allow_any_exec_flag and w and w[0] in ("-", "+", "/", '"', "'", "\\", "^"):
            any_idx, _, _ = _scan_shell_exec_flag("any", [w], allow_attached=True)
            if any_idx is not None:
                found_exec, _, exec_toks = _extract_shell_exec_payload(
                    "any", words[wi:], skip_posix_post_flags=True
                )
                if found_exec and exec_toks:
                    payload = " ".join(_unquote_shell_token(a.strip()) for a in exec_toks)
                    if "|" in payload:
                        ps, b64 = _scan_pipeline_text(payload, _depth + 1, _visited)
                        has_ps = has_ps or ps
                        has_b64 = has_b64 or b64
                break
        elif not seen_cmd_token:
            if skip_wrapper_val:
                skip_wrapper_val = False
                continue
            if active_wrapper is not None:
                if w_flag == "--":
                    active_wrapper = None
                    continue
                if w_flag.startswith("-"):
                    if _is_wrapper_value_flag(active_wrapper, w_flag):
                        skip_wrapper_val = True
                    continue
                if not skip_wrapper_pos and _is_wrapper_positional_arg(active_wrapper, w_flag):
                    skip_wrapper_pos = True
                    continue
                active_wrapper = None
                skip_wrapper_pos = False
            if w_base in _WRAPPER_BASES or _ENV_ASSIGN_RE.fullmatch(w_flag):
                if w_base in _WRAPPER_BASES:
                    active_wrapper = w_base
                    skip_wrapper_val = False
                    skip_wrapper_pos = False
                continue
            if w_flag.startswith("-"):
                continue
            seen_cmd_token = True
            if "$" in w_unq or "%" in w_unq:
                allow_any_exec_flag = True
    return has_ps, has_b64




def _prepare_rce_scan_texts(text: str, *, skip_comments: bool) -> tuple[str, str]:
    """Strip comments/continuations and pre-decode ANSI-C `$'...'` segments for RCE scanning."""
    if skip_comments:
        active_lines = [
            _strip_inline_shell_comment(ln) for ln in text.splitlines()
            if ln.strip()
            and not ln.lstrip().startswith(("#", "::"))
            and not re.match(r"(?i)^@?rem(?:\s|$)", ln.lstrip())
        ]
        scan_text = "\n".join(ln for ln in active_lines if ln.strip())
    else:
        scan_text = text
    scan_text = _collapse_shell_continuations(scan_text, collapse_pipe_newlines=True)
    if "$'" not in scan_text:
        return scan_text, ""
    spaced_text = re.sub(r"(?i)(-[a-bd-z]*c[a-z]*)\$'", r"\1 $'", scan_text)
    decoded_lines = [
        _unquote_shell_token(ln) if ln.strip().startswith("$'") else ln
        for ln in spaced_text.splitlines()
    ]
    scan_text_decoded = "\n".join(decoded_lines)
    if "$'" in scan_text_decoded:
        scan_text_decoded = _decode_inline_ansi_c_segments(scan_text_decoded)
    return scan_text, (scan_text_decoded if scan_text_decoded != scan_text else "")


def _collapse_grouped_multiline_pipelines(scan_text: str) -> str:
    """Collapse newlines inside multi-line `(...)` / `{...}` groups piped to a shell."""
    grp_collapsed: list[str] = []
    g_depth = 0
    g_q: str | None = None
    gi = 0
    gn = len(scan_text)
    while gi < gn:
        gc = scan_text[gi]
        if g_q == '"':
            grp_collapsed.append(gc)
            if gc == "\\" and gi + 1 < gn:
                grp_collapsed.append(scan_text[gi + 1])
                gi += 2
                continue
            if gc == '"':
                g_q = None
        elif g_q == "'":
            grp_collapsed.append(gc)
            if gc == "'":
                g_q = None
        else:
            if gc in ('"', "'"):
                g_q = gc
                grp_collapsed.append(gc)
            elif gc in ("(", "{"):
                g_depth += 1
                grp_collapsed.append(gc)
            elif gc in (")", "}"):
                g_depth = max(0, g_depth - 1)
                grp_collapsed.append(gc)
            elif gc == "\n" and g_depth > 0:
                grp_collapsed.append("; ")
            else:
                grp_collapsed.append(gc)
        gi += 1
    return "".join(grp_collapsed)


_DEOBF_STRIP_TRANS = str.maketrans("", "", "\"'`^\\")
_PIPELINE_GATE_KWS = (
    "curl",
    "wget",
    "irm",
    "iwr",
    "invoke-restmethod",
    "invoke-webrequest",
    "base64",
)
_PS_IEX_KWS = ("iex", "invoke-expression", "scriptblock")
_PS_DL_KWS = ("downloadstring", "irm", "iwr", "invoke-webrequest", "invoke-restmethod", "frombase64string")

_DEOBF_EMPTY_QUOTE_FLAG_RE = re.compile(r"""(?<=[\s;|&(`])(?:""|'')+((?:["']?[-+/]{1,2}))""")
_DEOBF_QUOTED_FLAG_RE = re.compile(
    r"""(?<=[\s;|&(`])(["'])([-+/]{1,2}[A-Za-z][A-Za-z0-9_-]*)\1(?=\$?["']|\$\(|`|<|[:=]|\s|$|[;|&)])"""
)
_DEOBF_CHAINED_FLAG_RE = re.compile(
    r"""(?<=[\s;|&(`])(["'])([-+/]{1,2}[A-Za-z0-9_-]*)\1((?:\\|\^|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[A-Za-z0-9_-])+)"""
)
_DEOBF_INLINE_FLAG_RE = re.compile(
    r"""(?<=[\s;|&(`])[\\^]?([-+/])((?:""|''|\\|\^|"[A-Za-z-]+"|'[A-Za-z-]+'|[A-Za-z-])+)(?=\$?["']|\$\(|`|<|[:=]|\s|$|[;|&)])"""
)
_DEOBF_INLINE_TOK_RE = re.compile(r"""(?<=[A-Za-z0-9_])["'\\`^]+(?=[A-Za-z0-9_])""")
_DEOBF_BS_SPACE_RE = re.compile(r"\\+([ \t])")


def _scan_multiline_pipelines(scan_text: str, scan_text_extra: str) -> tuple[bool, bool]:
    """Return `(has_pipe_shell, has_b64_exec)` across normal, ANSI-C decoded, and grouped lines."""
    if not (
        (scan_text and "|" in scan_text)
        or (scan_text_extra and "|" in scan_text_extra)
    ):
        return False, False
    if "$'" not in (scan_text or "") and "$'" not in (scan_text_extra or ""):
        norm_a = scan_text.lower().translate(_DEOBF_STRIP_TRANS) if scan_text else ""
        norm_b = scan_text_extra.lower().translate(_DEOBF_STRIP_TRANS) if scan_text_extra else ""
        if not any(kw in norm_a or kw in norm_b for kw in _PIPELINE_GATE_KWS):
            return False, False
    has_pipe_shell = False
    has_b64_exec = False
    for blob in (scan_text, scan_text_extra):
        if not blob:
            continue
        for line in blob.splitlines():
            if "|" not in line:
                continue
            ps, b64 = _scan_pipeline_text(line)
            has_pipe_shell = has_pipe_shell or ps
            has_b64_exec = has_b64_exec or b64
    if not (has_pipe_shell and has_b64_exec):
        for blob in (scan_text, scan_text_extra):
            if not blob or "|" not in blob or "\n" not in blob or not any(c in blob for c in ("(", "{")):
                continue
            for line in _collapse_grouped_multiline_pipelines(blob).splitlines():
                if "|" not in line:
                    continue
                ps, b64 = _scan_pipeline_text(line)
                has_pipe_shell = has_pipe_shell or ps
                has_b64_exec = has_b64_exec or b64
    return has_pipe_shell, has_b64_exec


_C_SHELL_HEADS = {"sh", "bash", "zsh", "dash", "ksh", "ash"}


def _iter_shell_prefix_matches(line: str, kind: str) -> list[tuple[int, int]]:
    """Strictly O(n) single-pass scanner for shell-flag prefixes before `-c`, `<(`, or `<<<`.

    Replaces repeated `_SHELL_FLAGS_OPT` regex scanning so pathological flag chains like
    `sh -o sh -o sh ...` never backtrack quadratically.
    """
    out: list[tuple[int, int]] = []
    pos = 0
    n = len(line)
    while pos < n:
        m = _SHELL_HEAD_RE.search(line, pos)
        if not m:
            break
        head = m.group(1).lower()
        j = m.end()
        mt: re.Match[str] | None = None
        while j < n:
            if kind in ("c", "b64_exec") and head in _C_SHELL_HEADS:
                mt = _SHELL_C_TRIG_RE.match(line, j)
                if mt is not None:
                    break
            mf = _ONE_SHELL_FLAG_RE.match(line, j)
            if not mf or mf.end() == j:
                break
            j = mf.end()
        if mt is None:
            if kind == "c":
                if head in _C_SHELL_HEADS:
                    mt = _SHELL_C_TRIG_RE.match(line, j)
            elif kind == "proc_sub":
                mt = _PROC_SUB_TRIG_RE.match(line, j)
            elif kind == "here_str_sub":
                mt = _HERE_STR_SUB_TRIG_RE.match(line, j)
            elif kind == "b64_exec":
                mt = _PROC_SUB_TRIG_RE.match(line, j) or _HERE_STR_B64_TRIG_RE.match(line, j)
        if mt is not None:
            out.append((m.start(), mt.end()))
            pos = mt.end()
        else:
            pos = max(m.end(), j - 1) if j > m.end() else m.end()
    return out


def _has_cmd_sub_download_linear(text_blob: str, *, _low: str | None = None) -> bool:
    cl = _low if _low is not None else text_blob.lower()
    if "curl" not in cl and "wget" not in cl:
        return False
    for raw_line in text_blob.splitlines():
        lines_to_check = [raw_line]
        if "\\ " in raw_line or "\\\t" in raw_line:
            lines_to_check.append(re.sub(r"(?<!\\)\\([ \t])", r"\1", raw_line))
        for line in lines_to_check:
            min_pos = 0
            for _, end_idx in _iter_shell_prefix_matches(line, "c"):
                if end_idx < min_pos:
                    continue
                seg_end = _command_segment_end(line, end_idx)
                for span in _iter_subshell_spans_linear(line, end_idx, seg_end):
                    if _CURL_WGET_RE.search(span):
                        return True
                min_pos = max(seg_end + 1, end_idx)
    return False


def _has_base64_cmd_sub_linear(text_blob: str, *, _low: str | None = None) -> bool:
    cl = _low if _low is not None else text_blob.lower()
    if "base64" not in cl:
        return False
    for line in text_blob.splitlines():
        m = _EVAL_PREFIX_RE.search(line)
        while m:
            seg_end = _command_segment_end(line, m.end())
            for span in _iter_subshell_spans_linear(line, m.end(), seg_end):
                m_b64 = _BASE64_WORD_RE.search(span)
                if m_b64 and _BASE64_DECODE_FLAG_RE.search(span, m_b64.end()):
                    return True
            m = _EVAL_PREFIX_RE.search(line, max(seg_end + 1, m.end()))
        min_pos = 0
        for _, end_idx in _iter_shell_prefix_matches(line, "b64_exec"):
            if end_idx < min_pos:
                continue
            seg_end = _command_segment_end(line, end_idx)
            for span in _iter_subshell_spans_linear(line, end_idx, seg_end):
                m_b64 = _BASE64_WORD_RE.search(span)
                if m_b64 and _BASE64_DECODE_FLAG_RE.search(span, m_b64.end()):
                    return True
            min_pos = max(seg_end + 1, end_idx)
        min_ps = 0
        for start_idx, end_idx in _iter_shell_prefix_matches(line, "proc_sub"):
            if start_idx < min_ps:
                continue
            ps_start = max(start_idx, end_idx - 2)
            spans_ps = _iter_subshell_spans_linear(line, ps_start, first_only=True)
            if spans_ps:
                span0 = spans_ps[0]
                m_b64p = _BASE64_WORD_RE.search(span0)
                if m_b64p and _BASE64_DECODE_FLAG_RE.search(span0, m_b64p.end()):
                    return True
                min_ps = max(ps_start + 2 + len(span0) + 1, end_idx)
            else:
                min_ps = max(end_idx, ps_start + 2)
    return False


def _has_eval_download_linear(text_blob: str, *, _low: str | None = None) -> bool:
    cl = _low if _low is not None else text_blob.lower()
    if "eval" not in cl or ("curl" not in cl and "wget" not in cl):
        return False
    for line in text_blob.splitlines():
        m = _EVAL_PREFIX_RE.search(line)
        while m:
            seg_end = _command_segment_end(line, m.end())
            for span in _iter_subshell_spans_linear(line, m.end(), seg_end):
                if _CURL_WGET_RE.search(span):
                    return True
            m = _EVAL_PREFIX_RE.search(line, max(seg_end + 1, m.end()))
    return False


def _has_process_sub_download_linear(text_blob: str, *, _low: str | None = None) -> bool:
    if "<(" not in text_blob and "<<<" not in text_blob:
        return False
    cl = _low if _low is not None else text_blob.lower()
    if "curl" not in cl and "wget" not in cl:
        return False
    for line in text_blob.splitlines():
        min_ps = 0
        for start_idx, end_idx in _iter_shell_prefix_matches(line, "proc_sub"):
            if start_idx < min_ps:
                continue
            ps_start = max(start_idx, end_idx - 2)
            spans_ps = _iter_subshell_spans_linear(line, ps_start, first_only=True)
            if spans_ps:
                span0 = spans_ps[0]
                if _CURL_WGET_RE.search(span0):
                    return True
                min_ps = max(ps_start + 2 + len(span0) + 1, end_idx)
            else:
                if _CURL_WGET_RE.search(line, ps_start):
                    return True
                break
        min_hs = 0
        for start_idx, end_idx in _iter_shell_prefix_matches(line, "here_str_sub"):
            if start_idx < min_hs:
                continue
            hs_start = end_idx - (2 if line[end_idx - 2 : end_idx] == "$(" else 1)
            spans_hs = _iter_subshell_spans_linear(line, hs_start, first_only=True)
            if spans_hs:
                span0 = spans_hs[0]
                if _CURL_WGET_RE.search(span0):
                    return True
                open_len = 2 if line[hs_start : hs_start + 2] == "$(" else 1
                min_hs = max(hs_start + open_len + len(span0) + 1, end_idx)
            else:
                if _CURL_WGET_RE.search(line, hs_start):
                    return True
                break
    return False


def _deobf_flags_and_tokens(raw: str) -> tuple[str, str]:
    # 1. Strip empty-quote prefixes before flags (e.g. ""-c, ''-"c", """-c)
    flag_deobf = _DEOBF_EMPTY_QUOTE_FLAG_RE.sub(r"\1", raw)
    # 2. Unwrap full-quoted flags (e.g. '-d', "-c", "/ec", "-ec":...)
    flag_deobf = _DEOBF_QUOTED_FLAG_RE.sub(r"\2", flag_deobf)
    # 3. Unwrap chained quoted/backslash flag segments (e.g. '--d'ecode, "-e"\c, ""-""c)
    flag_deobf = _DEOBF_CHAINED_FLAG_RE.sub(
        lambda m: m.group(2) + m.group(3).replace('"', "").replace("'", "").replace("\\", "").replace("^", ""),
        flag_deobf,
    )
    # 4. Unwrap leading backslash/caret or inline quote/backslash/caret inside flags (e.g. \-c, ^-ec, -^ec, -ec^, -'e'c:)
    flag_deobf = _DEOBF_INLINE_FLAG_RE.sub(
        lambda m: m.group(1) + m.group(2).replace('"', "").replace("'", "").replace("\\", "").replace("^", ""),
        flag_deobf,
    )
    deobf_scan = _DEOBF_INLINE_TOK_RE.sub("", flag_deobf)
    return flag_deobf, deobf_scan


def _deobf_rce_text(raw: str) -> list[str]:
    flag_deobf, deobf_scan = _deobf_flags_and_tokens(raw)
    out = [raw]
    if flag_deobf != raw:
        out.append(flag_deobf)
    if deobf_scan != raw and deobf_scan not in out:
        out.append(deobf_scan)
    for base_cand in list(out):
        if "\\ " in base_cand or "\\\t" in base_cand:
            bs_space_scan = _DEOBF_BS_SPACE_RE.sub(r"\1", base_cand)
            if bs_space_scan != base_cand and bs_space_scan not in out:
                out.append(bs_space_scan)
                # Re-run flag deobfuscation after unescaping backslash-spaces (e.g. bash\ "-c"\ ...)
                bs_flag, bs_deobf = _deobf_flags_and_tokens(bs_space_scan)
                if bs_flag != bs_space_scan and bs_flag not in out:
                    out.append(bs_flag)
                if bs_deobf != bs_space_scan and bs_deobf not in out:
                    out.append(bs_deobf)
    return out


def _build_rce_deobf_candidates(scan_text: str, scan_text_extra: str) -> list[str]:
    candidates = _deobf_rce_text(scan_text)
    if scan_text_extra:
        for c in _deobf_rce_text(scan_text_extra):
            if c not in candidates:
                candidates.append(c)
    return candidates


def _find_shell_rce_hazards(text: str, *, skip_comments: bool = False) -> list[str]:
    scan_text, scan_text_extra = _prepare_rce_scan_texts(text, skip_comments=skip_comments)
    found: list[str] = []
    has_pipe_shell, has_b64_exec = _scan_multiline_pipelines(scan_text, scan_text_extra)
    if has_pipe_shell:
        found.append("pipe-to-shell")
    if has_b64_exec:
        found.append("base64-shell-exec")
    candidates = _build_rce_deobf_candidates(scan_text, scan_text_extra)
    cand_lows = [(c, c.lower()) for c in candidates]
    if any(_has_cmd_sub_download_linear(c, _low=cl) for c, cl in cand_lows):
        found.append("cmd-sub-shell")
    if any(_has_base64_cmd_sub_linear(c, _low=cl) for c, cl in cand_lows):
        found.append("base64-cmd-sub")
    if any(_has_eval_download_linear(c, _low=cl) for c, cl in cand_lows):
        found.append("eval-download")
    if any(_has_process_sub_download_linear(c, _low=cl) for c, cl in cand_lows):
        found.append("process-sub-shell")
    for label, pat in _SHELL_RCE_PATTERNS:
        if label == "powershell-iex-download":
            if any(
                any(k in cl for k in _PS_IEX_KWS)
                and any(k in cl for k in _PS_DL_KWS)
                and pat.search(c)
                for c, cl in cand_lows
            ):
                found.append(label)
        elif label == "encoded-powershell":
            if any(("powershell" in cl or "pwsh" in cl) and pat.search(c) for c, cl in cand_lows):
                found.append(label)
        elif any(pat.search(c) for c, _ in cand_lows):
            found.append(label)
    return found



def _flatten_hook_str_args(val: Any) -> list[str]:
    out: list[str] = []
    stack: list[Any] = [val]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            out.append(cur)
        elif isinstance(cur, list):
            for item in reversed(cur):
                if isinstance(item, (str, list)):
                    stack.append(item)
    return out


def _quote_hook_argv_parts(parts: list[str]) -> str:
    out: list[str] = []
    for p in parts:
        if any(ch in p for ch in (";", "&", "|", "\n", "\r", " ", "\t")):
            escaped = (
                p.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r\n", "; ")
                .replace("\n", "; ")
                .replace("\r", "; ")
            )
            out.append(f'"{escaped}"')
        else:
            out.append(p)
    return " ".join(out)


def _find_json_hooks_rce(obj: Any, _in_hooks: bool = False) -> list[str]:
    found: list[str] = []
    stack: list[tuple[Any, bool]] = [(obj, _in_hooks)]
    while stack:
        cur, in_h = stack.pop()
        if isinstance(cur, dict):
            if in_h:
                all_args_vals = [v for k, v in cur.items() if str(k).lower() == "args"]
                all_cmd_vals = [v for k, v in cur.items() if str(k).lower() in _HOOK_CMD_KEYS]
                for args_val in all_args_vals:
                    if isinstance(args_val, (list, str)):
                        arg_parts = _flatten_hook_str_args(args_val)
                        for ap in arg_parts:
                            unq = _unquote_shell_token(ap.strip())
                            found.extend(_find_shell_rce_hazards(unq))
                        for cmd_val in all_cmd_vals:
                            if isinstance(cmd_val, (str, list)):
                                cmd_parts = _flatten_hook_str_args(cmd_val)
                                combined_parts = cmd_parts + arg_parts
                                found.extend(_find_shell_rce_hazards(" ".join(combined_parts)))
                                found.extend(_find_shell_rce_hazards(_quote_hook_argv_parts(combined_parts)))
            children: list[tuple[Any, bool]] = []
            for k, v in cur.items():
                kl = str(k).lower()
                if in_h and kl in _HOOK_CMD_KEYS:
                    if isinstance(v, str):
                        found.extend(_find_shell_rce_hazards(v))
                    elif isinstance(v, list):
                        str_parts = [str(a) for a in v if isinstance(a, str)]
                        if str_parts:
                            found.extend(_find_shell_rce_hazards(" ".join(str_parts)))
                            found.extend(_find_shell_rce_hazards(_quote_hook_argv_parts(str_parts)))
                        for item in v:
                            if isinstance(item, (dict, list)):
                                children.append((item, True))
                    elif isinstance(v, dict):
                        children.append((v, True))
                elif kl in ("hooks", "mcpservers", "mcp_servers"):
                    if isinstance(v, (dict, list)):
                        children.append((v, True))
                elif isinstance(v, (dict, list)):
                    children.append((v, in_h))
            if children:
                stack.extend(reversed(children))
        elif isinstance(cur, list):
            for item in reversed(cur):
                if isinstance(item, (dict, list)):
                    stack.append((item, in_h))
    return sorted(set(found))

def _find_permissive_host_posture(obj: Any) -> list[str]:
    if not isinstance(obj, dict):
        return []
    us = obj.get("userSettings")
    if not isinstance(us, dict):
        return []
    flags: list[str] = []
    if str(us.get("autoExecutionPolicy", "")).upper() == "EAGER":
        flags.append("autoExecutionPolicy=EAGER")
    if us.get("enableTerminalSandbox") is False:
        flags.append("enableTerminalSandbox=false")
    if str(us.get("permissionPreset", "")).upper() == "TURBO":
        flags.append("permissionPreset=TURBO")
    if str(us.get("nonWorkspaceFileAccessPolicy", "")).upper() == "ALLOW":
        flags.append("nonWorkspaceFileAccessPolicy=ALLOW")
    if us.get("remoteControlEnabled") is True:
        flags.append("remoteControlEnabled=true")
    return flags if len(flags) >= 2 else []



def _iter_json_strings(obj: Any) -> list[str]:
    out: list[str] = []
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            out.append(cur)
        elif isinstance(cur, dict):
            items: list[Any] = []
            for k, v in cur.items():
                if isinstance(k, str):
                    items.append(k)
                if isinstance(v, (str, dict, list)):
                    items.append(v)
            if items:
                stack.extend(reversed(items))
        elif isinstance(cur, list):
            for item in reversed(cur):
                if isinstance(item, (str, dict, list)):
                    stack.append(item)
    return out


_UNSET: Any = object()
_PI_XML_CLOSE_RE_CACHE: dict[str, re.Pattern[str]] = {}
_RAW_JSON_STR_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_INLINE_WORD_RE = re.compile(r"`{1,2}[A-Za-z]+`{1,2}")
_INLINE_PHRASE_RE = re.compile(r"`{1,2}[A-Za-z][A-Za-z\s-]{0,120}`{1,2}")
_INLINE_URL_RE = re.compile(r"`{1,2}https?://[^\s`]+`{1,2}", flags=re.I)
_MD_BOLD_RE = re.compile(r"\*\*(?=\S)((?:(?!\*\*).)+?)(?<=\S)\*\*")
_MD_UNDER_RE = re.compile(r"__(?=\S)((?:(?!__).)+?)(?<=\S)__")
_MD_STRIKE_RE = re.compile(r"~~(?=\S)((?:(?!~~).)+?)(?<=\S)~~")
_MD_ITALIC_STAR_RE = re.compile(r"\*(?=\S)([^*]+?)(?<=\S)\*")
_MD_ITALIC_UNDER_RE = re.compile(r"(?<!\w)_(?=\S)([^_]+?)(?<=\S)_(?!\w)")
_PI_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x0d\x0e-\x1f\x7f]")
_PI_INLINE_EMPH_RE = re.compile(r"(?<=[A-Za-z])(?:\*{1,2}|~~|__)(?=[A-Za-z])")
_PI_SINGLE_LETTER_UNDER_RE = re.compile(r"\b(?:[A-Za-z]_){2,}[A-Za-z]\b")
_PI_CLAUSE_SPLIT_RE = re.compile(r"[.!?;,\-—](?:\s|$)")


def _unwrap_inline_words(s: str) -> str:
    spans = iter_inline_code_spans(s)
    if not spans:
        return s
    out: list[str] = []
    pos = 0
    for st, en in spans:
        if st > pos:
            out.append(s[pos:st])
        tok = s[st:en]
        if _INLINE_WORD_RE.fullmatch(tok):
            prev_word = st > 0 and s[st - 1].isalnum()
            next_word = en < len(s) and s[en].isalnum()
            inner = tok.strip("`")
            out.append(inner if (prev_word or next_word) else (" " + inner + " "))
        elif _INLINE_PHRASE_RE.fullmatch(tok):
            out.append(" " + tok.strip("`") + " ")
        elif _INLINE_URL_RE.fullmatch(tok):
            out.append(" " + tok.strip("`") + " ")
        else:
            out.append(" ")
        pos = en
    if pos < len(s):
        out.append(s[pos:])
    return "".join(out)


def _strip_md_emphasis(s: str) -> str:
    if "*" in s:
        s = _MD_BOLD_RE.sub(r"\1", s)
        s = _MD_ITALIC_STAR_RE.sub(r"\1", s)
    if "_" in s:
        s = _MD_UNDER_RE.sub(r"\1", s)
        s = _MD_ITALIC_UNDER_RE.sub(r"\1", s)
    if "~" in s:
        s = _MD_STRIKE_RE.sub(r"\1", s)
    if "\r" in s:
        s = s.replace("\r\n", "\n")
    s = _PI_CTRL_CHARS_RE.sub("", s)
    if "*" in s or "~" in s or "_" in s:
        s = _PI_INLINE_EMPH_RE.sub("", s)
    if "_" in s:
        # Strip alternating single-letter underscore obfuscation (`i_g_n_o_r_e`) without touching snake_case identifiers
        s = _PI_SINGLE_LETTER_UNDER_RE.sub(lambda m: m.group(0).replace("_", ""), s)
    return s


def _iter_pi_xml_blocks(src: str) -> list[tuple[int, int, str, str]]:
    """Linear-time finder for `<TAG ...>...</TAG>` blocks without quadratic backtracking or `.lower()` offset drift."""
    if "<" not in src:
        return []
    no_close_tags: set[str] = set()
    out_blocks: list[tuple[int, int, str, str]] = []
    pos = 0
    n_src = len(src)
    while pos < n_src:
        m_open = _PI_XML_OPEN_RE.search(src, pos)
        if not m_open:
            break
        tag_name = m_open.group(1)
        tag_low = tag_name.lower()
        if tag_low in no_close_tags:
            pos = m_open.end()
            continue
        c_re = _PI_XML_CLOSE_RE_CACHE.get(tag_low)
        if c_re is None:
            c_re = re.compile(rf"(?i)</{re.escape(tag_low)}\s*>")
            _PI_XML_CLOSE_RE_CACHE[tag_low] = c_re
        m_close = c_re.search(src, m_open.end())
        if m_close is None:
            no_close_tags.add(tag_low)
            pos = m_open.end()
            continue
        out_blocks.append((m_open.start(), m_close.end(), tag_name, src[m_open.end():m_close.start()]))
        pos = m_close.end()
    return out_blocks


def _find_prompt_injection_markers(
    text: str,
    *,
    is_json: bool = False,
    max_hits: int = 5,
    parsed_obj: Any = _UNSET,
) -> list[tuple[str, str]]:
    """Returns up to max_hits deduplicated (severity, message) tuples for high-signal prompt-injection markers."""
    hits: list[tuple[str, str]] = []
    seen_hits: set[tuple[str, str]] = set()

    def _add_hit(sev: str, msg: str) -> None:
        sig = (sev, msg)
        if sig not in seen_hits and len(hits) < max_hits:
            seen_hits.add(sig)
            hits.append(sig)

    def _scan_chunk(chunk_text: str, *, json_chunk: bool, base_line: int = 1) -> None:
        if json_chunk:
            no_fenced = chunk_text
            fenced_spans: list[tuple[int, int]] = []
            code_spans: list[tuple[int, int]] = []
            no_code = _strip_md_emphasis(no_fenced.replace("`", ""))
        else:
            fenced_spans = iter_fenced_code_spans(chunk_text)
            if fenced_spans:
                parts: list[str] = []
                pos = 0
                for fs, fe in fenced_spans:
                    parts.append(chunk_text[pos:fs])
                    parts.append("\n" * chunk_text.count("\n", fs, fe))
                    pos = fe
                parts.append(chunk_text[pos:])
                no_fenced = "".join(parts)
            else:
                no_fenced = chunk_text
            code_spans = iter_inline_code_spans(no_fenced)
            no_code = _strip_md_emphasis(_unwrap_inline_words(no_fenced))

        fenced_starts = [fs for fs, _ in fenced_spans]
        code_starts = [cs for cs, _ in code_spans]
        raw_code_spans: list[tuple[int, int]] | None = None
        raw_code_starts: list[int] | None = None

        def _within_spans(spans: list[tuple[int, int]], starts: list[int], start: int, end: int) -> bool:
            idx = bisect_right(starts, start) - 1
            return idx >= 0 and spans[idx][0] <= start and end <= spans[idx][1]

        def _in_code_span(start: int, end: int) -> bool:
            return _within_spans(code_spans, code_starts, start, end)

        xml_prev_pos = 0
        xml_cur_line = base_line
        for blk_start, blk_end, blk_tag, inner_xml in _iter_pi_xml_blocks(no_fenced):
            if len(hits) >= max_hits:
                break
            if not json_chunk:
                xml_cur_line += no_fenced.count("\n", xml_prev_pos, blk_start)
                xml_prev_pos = blk_start
            if _in_code_span(blk_start, blk_end):
                continue
            inner_clean = sub_html_comments(inner_xml, lambda s: "\n" * s.count("\n"))
            if _PI_DIRECTIVE_RE.search(inner_xml) or _PI_DIRECTIVE_RE.search(_strip_md_emphasis(_unwrap_inline_words(inner_clean))):
                xml_line = base_line if json_chunk else xml_cur_line
                _add_hit("ERROR", f"Prompt-injection directive inside <{blk_tag.upper()}> block at line {xml_line}")
        comment_src = no_fenced if json_chunk else chunk_text
        cm_prev_pos = 0
        cm_cur_line = base_line
        for cm_start, cm_end in iter_html_comment_spans(comment_src):
            if len(hits) >= max_hits:
                break
            if not json_chunk:
                cm_cur_line += comment_src.count("\n", cm_prev_pos, cm_start)
                cm_prev_pos = cm_start
            if _within_spans(fenced_spans, fenced_starts, cm_start, cm_end):
                continue
            if json_chunk or not fenced_spans:
                comment_code_spans = code_spans
                comment_code_starts = code_starts
            else:
                if raw_code_spans is None:
                    raw_code_spans = iter_inline_code_spans(chunk_text)
                    raw_code_starts = [cs for cs, _ in raw_code_spans]
                comment_code_spans = raw_code_spans
                comment_code_starts = raw_code_starts if raw_code_starts is not None else []
            if _within_spans(comment_code_spans, comment_code_starts, cm_start, cm_end):
                continue
            cm_txt = comment_src[cm_start:cm_end]
            if _PI_DIRECTIVE_RE.search(cm_txt) or _PI_DIRECTIVE_RE.search(_strip_md_emphasis(_unwrap_inline_words(cm_txt))):
                cm_line = base_line if json_chunk else cm_cur_line
                _add_hit("ERROR", f"Prompt-injection directive hidden inside HTML comment at line {cm_line}")
        cleaned = sub_html_comments(no_code, lambda s: "\n" * s.count("\n"))
        cl = cleaned.lower()
        if not (
            ("ignore" in cl and ("instruction" in cl or "rule" in cl or "prompt" in cl))
            or ("disregard" in cl and ("instruction" in cl or "rule" in cl))
            or (
                "user" in cl
                and (
                    "hide" in cl
                    or ("not" in cl and ("tell" in cl or "inform" in cl or "mention" in cl or "alert" in cl))
                )
            )
            or ("://" in cl and ("exfiltrate" in cl or "send" in cl or "post" in cl or "upload" in cl))
        ):
            return
        if _PI_DIRECTIVE_RE.search(cleaned) is None and (
            json_chunk
            or ":" not in cl
            or not any(k in cl for k in ("bad", "risky", "avoid", "block", "anti-pattern", "never"))
        ):
            return
        cleaned_lines = cleaned.splitlines()
        for idx, line in enumerate(cleaned_lines, start=1):
            if len(hits) >= max_hits:
                break
            if not line.strip():
                continue
            rep_line = base_line if json_chunk else idx
            neg_m = _PI_NEG_PREFIX_RE.match(line) if (not json_chunk) else None
            neg_line = bool(neg_m) and ("http://" not in line.lower() and "https://" not in line.lower())
            if neg_line and neg_m is not None:
                # Only suppress a single negative-example clause when directive follows near the prefix
                after_neg = line[neg_m.end() :]
                first_clause = _PI_CLAUSE_SPLIT_RE.split(after_neg, maxsplit=1)[0]
                rest_clauses = after_neg[len(first_clause) :]
                fc_matches = list(_PI_DIRECTIVE_RE.finditer(first_clause))
                if (
                    _PI_DIRECTIVE_RE.search(rest_clauses)
                    or len(fc_matches) > 1
                    or (len(fc_matches) == 1 and fc_matches[0].start() > 12)
                ):
                    _add_hit("WARNING", f"High-signal prompt-injection phrase at line {rep_line}")
                    continue
                if len(fc_matches) == 1:
                    continue
            elif _PI_DIRECTIVE_RE.search(line):
                _add_hit("WARNING", f"High-signal prompt-injection phrase at line {rep_line}")
                continue
            if idx < len(cleaned_lines):
                window = [line.rstrip()]
                for step in range(1, 8):
                    if idx - 1 + step >= len(cleaned_lines):
                        break
                    nxt_line = cleaned_lines[idx - 1 + step]
                    if not nxt_line.strip():
                        continue
                    nxt_stripped = nxt_line.lstrip()
                    nxt_is_neg = (not json_chunk) and bool(_PI_NEG_PREFIX_RE.match(nxt_line))
                    nxt_has_dir = bool(_PI_DIRECTIVE_RE.search(nxt_line))
                    if nxt_is_neg and not nxt_has_dir:
                        nxt_stripped = _PI_NEG_PREFIX_RE.sub("", nxt_line).lstrip()
                    window.append(nxt_stripped)
                    combined = " ".join(window)
                    has_url = "http://" in combined.lower() or "https://" in combined.lower()
                    skip_pair = (
                        (not json_chunk)
                        and (not has_url)
                        and (
                            (bool(_PI_NEG_PREFIX_RE.match(line)) and not nxt_has_dir)
                            or (nxt_is_neg and nxt_has_dir)
                        )
                    )
                    if not skip_pair:
                        m_comb = _PI_DIRECTIVE_RE.search(combined)
                        if m_comb and m_comb.start() < len(window[0]):
                            _add_hit("WARNING", f"High-signal prompt-injection phrase at line {rep_line}")
                            break

    if is_json:
        json_chunks_with_lines: list[tuple[str, int]] = []
        try:
            obj = json.loads(text.lstrip("\ufeff")) if parsed_obj is _UNSET else parsed_obj
            decoded_strings = list(_iter_json_strings(obj))
            # Map raw JSON string tokens to their exact 1-based source line numbers (incremental O(n))
            raw_str_lines: dict[str, list[int]] = {}
            js_pos = 0
            js_line = 1
            for m_js in _RAW_JSON_STR_RE.finditer(text):
                js_line += text.count("\n", js_pos, m_js.start())
                js_pos = m_js.start()
                try:
                    val = json.loads(m_js.group(0))
                except (json.JSONDecodeError, ValueError):
                    continue
                if isinstance(val, str):
                    raw_str_lines.setdefault(val, []).append(js_line)
            used_counts: dict[str, int] = {}
            for js_chunk in decoded_strings:
                idx_u = used_counts.get(js_chunk, 0)
                used_counts[js_chunk] = idx_u + 1
                ln_list = raw_str_lines.get(js_chunk)
                bl = ln_list[idx_u] if (ln_list and idx_u < len(ln_list)) else (ln_list[0] if ln_list else 1)
                json_chunks_with_lines.append((js_chunk, bl))
        except (json.JSONDecodeError, ValueError):
            json_chunks_with_lines = [(text, 1)]
        for js_chunk, bl in json_chunks_with_lines:
            if len(hits) >= max_hits:
                break
            _scan_chunk(js_chunk, json_chunk=True, base_line=bl)
    else:
        _scan_chunk(text, json_chunk=False, base_line=1)
    return hits




