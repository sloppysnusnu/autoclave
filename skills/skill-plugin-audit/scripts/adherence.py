#!/usr/bin/env python3
"""Post-routing transcript adherence analysis and validation for skill-plugin-audit."""

from __future__ import annotations

import argparse
import json
import math
import os
import posixpath
import re
import statistics
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.constants import _path_within, _split_raw_scheme, _strip_ext_path_prefix, _unwrap_file_uri, is_int
from lib.inventory import estimate_tokens
from lib.transcript import (
    TOOL_CALL_EVENT_TYPES as _TOOL_CALL_EVENT_TYPES,
    TOOL_CALL_LIST_KEYS as _TOOL_CALL_LIST_KEYS,
    TOOL_CALL_NESTED_KEYS as _TOOL_CALL_NESTED_KEYS,
    _parse_tool_args,
    _unquote_arg_str,
    extract_single_tool_entry as _extract_single_tool_entry,
    extract_tool_calls_from_record as _extract_tool_calls_from_record,
    read_jsonl_records_strict,
)


VALID_ADHERENCE_ARMS = {"green", "red"}

_FILE_READ_TOOLS = {
    "read_file", "view_file", "open_file", "cat", "read", "get_file", "view_file_outline",
}
_SHELL_EXEC_TOOLS = {
    "run_command", "bash", "shell", "powershell", "pwsh", "exec", "execute", "run_script", "terminal",
}
_PATH_ARG_KEYS = {
    "path", "file_path", "filepath", "absolute_path", "absolutepath",
    "target_file", "targetfile", "filename", "file", "uri",
}
_CMD_ARG_KEYS = {"commandline", "command_line", "command", "cmd", "script"}


def _parse_csv_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for part in raw.split(","):
        s = part.strip()
        if not s:
            continue
        key = s.lower()
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def _record_is_model_turn(obj: dict[str, Any], calls: list[tuple[str, dict[str, Any]]]) -> bool:
    if calls:
        return True
    if str(obj.get("role", "")).strip().lower() == "assistant":
        return True
    if str(obj.get("source", "")).strip().upper() == "MODEL" and str(obj.get("type", "")).strip().upper() == "PLANNER_RESPONSE":
        return True
    return False


def _extract_usage_tokens(usage: Any) -> int | None:
    """Extract non-negative total token count from a native API usage dict."""
    if not isinstance(usage, dict):
        return None
    total_val = usage.get("total_tokens")
    if is_int(total_val) and total_val >= 0:
        return total_val
    in_tok = usage.get("input_tokens")
    out_tok = usage.get("output_tokens")
    if (is_int(in_tok) and in_tok >= 0) or (is_int(out_tok) and out_tok >= 0):
        total = (in_tok if is_int(in_tok) and in_tok >= 0 else 0) + (
            out_tok if is_int(out_tok) and out_tok >= 0 else 0
        )
        for ck in ("cache_creation_input_tokens", "cache_read_input_tokens"):
            cv = usage.get(ck)
            if is_int(cv) and cv >= 0:
                total += cv
        return total
    p_tok = usage.get("prompt_tokens")
    c_tok = usage.get("completion_tokens")
    if (is_int(p_tok) and p_tok >= 0) or (is_int(c_tok) and c_tok >= 0):
        return (p_tok if is_int(p_tok) and p_tok >= 0 else 0) + (
            c_tok if is_int(c_tok) and c_tok >= 0 else 0
        )
    return None


def _extract_record_native_tokens(obj: dict[str, Any]) -> int | None:
    """Extract native token usage from a single transcript JSONL record, if present."""
    for key in ("usage", "token_usage"):
        tok = _extract_usage_tokens(obj.get(key))
        if tok is not None:
            return tok
    msg = obj.get("message")
    if isinstance(msg, dict):
        tok = _extract_usage_tokens(msg.get("usage"))
        if tok is not None:
            return tok
    return None


def compute_tdd_efficiency(
    red_metrics: list[dict[str, Any]],
    green_metrics: list[dict[str, Any]],
    red_pass_rate: float,
    green_pass_rate: float,
) -> dict[str, Any]:
    """Compute median A/B efficiency metrics and pass gain per 1k tokens."""
    if not red_metrics:
        raise ValueError("red_metrics must be a non-empty list")
    if not green_metrics:
        raise ValueError("green_metrics must be a non-empty list")

    def _unwrap_eff(entry: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(entry, dict):
            raise ValueError(f"Expected efficiency metric dict, got {type(entry).__name__}")
        inner = entry.get("efficiency")
        if isinstance(inner, dict):
            return inner
        return entry

    def _median_counts(items: list[dict[str, Any]]) -> dict[str, int]:
        out: dict[str, int] = {}
        for field in ("turns", "tool_calls", "est_tokens"):
            vals: list[int] = []
            for item in items:
                eff = _unwrap_eff(item)
                v = eff.get(field)
                if not is_int(v) or v < 0:
                    raise ValueError(f"Efficiency metric {field!r} must be non-negative int (got {v!r})")
                vals.append(v)
            out[field] = int(round(statistics.median(vals)))
        return out

    red_med = _median_counts(red_metrics)
    green_med = _median_counts(green_metrics)
    delta_turns = green_med["turns"] - red_med["turns"]
    delta_tool_calls = green_med["tool_calls"] - red_med["tool_calls"]
    delta_est_tokens = green_med["est_tokens"] - red_med["est_tokens"]
    pass_gain = float(green_pass_rate) - float(red_pass_rate)
    if delta_est_tokens <= 0:
        pass_gain_per_1k: float | None = None
    else:
        pass_gain_per_1k = round((pass_gain / delta_est_tokens) * 1000.0, 6)

    return {
        "red": red_med,
        "green": green_med,
        "delta_turns": delta_turns,
        "delta_tool_calls": delta_tool_calls,
        "delta_est_tokens": delta_est_tokens,
        "pass_gain_per_1k_tokens": pass_gain_per_1k,
    }


def _norm_slash_path(raw: str) -> str:
    return raw.strip().strip('"').strip("'").replace("\\", "/").rstrip("/")


def _unwrap_uri_or_ext_path(raw: str) -> str:
    raw_s = raw.strip().strip('"').strip("'")
    raw_scheme = _split_raw_scheme(raw_s)
    if raw_scheme is not None and raw_scheme[0] == "file":
        s = _unwrap_file_uri(f"file:{raw_scheme[1]}")
    else:
        s_dec = raw_s
        for _ in range(3):
            dec = urllib.parse.unquote(s_dec)
            if dec == s_dec:
                break
            s_dec = dec
        if s_dec.lower().startswith("file:"):
            s = _unwrap_file_uri(s_dec)
        else:
            s = s_dec
    m_unc_a = re.match(r"(?i)^([/\\]{2})[?.][/\\]unc[/\\](.*)$", s, flags=re.S)
    if m_unc_a:
        s = ("\\\\" if m_unc_a.group(1).startswith("\\") else "//") + m_unc_a.group(2)
    elif re.match(r"^[/\\]{2}[?.][/\\]", s):
        s = s[4:]
    return s


def _is_red_forbidden_path(raw_path: str, audit_dir: Path | None) -> bool:
    decoded = _unwrap_uri_or_ext_path(raw_path)
    norm = _norm_slash_path(decoded)
    if not norm:
        return False
    norm_low = norm.lower()
    if audit_dir is not None:
        audit_resolved = audit_dir.resolve()
        resolved_abs = False
        try:
            cand = Path(decoded.strip().strip('"').strip("'"))
            if cand.is_absolute():
                cand_res = cand.resolve()
                resolved_abs = True
                if _path_within(cand_res, audit_resolved):
                    return False
        except OSError:
            pass
        if not resolved_abs:
            norm_clean = posixpath.normpath(norm_low)
            audit_norm = posixpath.normpath(_norm_slash_path(str(audit_resolved)).lower())
            if norm_clean == audit_norm or norm_clean.startswith(audit_norm + "/"):
                return False
    for cand_norm in (
        posixpath.normpath(norm_low.split("?", 1)[0].split("#", 1)[0]),
        posixpath.normpath(norm_low),
    ):
        parts = [p.split(":", 1)[0].rstrip(". ") if not re.fullmatch(r"[a-z]:", p) else p for p in cand_norm.split("/")]
        base = parts[-1] if parts else ""
        if base == "skill.md":
            return True
        if any(seg in (".agents", ".gemini") for seg in parts):
            return True
    return False


def _match_skill_artifact(
    raw_path: str,
    skill_file: Path,
    skill_dir: Path,
) -> tuple[bool, str | None, str | None]:
    """Return (is_skill_md, ref_rel_posix, script_rel_posix) for a candidate file path."""
    cleaned = _unwrap_uri_or_ext_path(raw_path)
    if not cleaned:
        return False, None, None
    norm = _norm_slash_path(cleaned)
    norm_low = norm.lower()
    skill_file_norm = _norm_slash_path(str(skill_file)).lower()
    skill_dir_norm = _norm_slash_path(str(skill_dir)).lower()

    is_skill_md = False
    ref_rel: str | None = None
    script_rel: str | None = None

    rel_from_skill: str | None = None
    is_abs = norm.startswith("/")
    try:
        p = Path(cleaned)
        if p.is_absolute():
            is_abs = True
            rp = p.resolve()
            if rp == skill_file:
                return True, None, None
            if _path_within(rp, skill_dir):
                rp_norm = Path(os.path.normpath(_strip_ext_path_prefix(str(rp))))
                sd_norm = Path(os.path.normpath(_strip_ext_path_prefix(str(skill_dir))))
                rel_from_skill = rp_norm.relative_to(sd_norm).as_posix()
            else:
                return False, None, None
    except OSError:
        pass

    if rel_from_skill is None and not is_abs:
        norm_rel = posixpath.normpath(norm)
        norm_rel_low = norm_rel.lower()
        rel_skill_suffix = (
            f"/{skill_dir.parent.name.lower()}/skills/skill.md"
            if skill_dir.name.lower() == "skills" and skill_dir.parent.name
            else f"/{skill_dir.name.lower()}/skill.md"
        )
        if norm_low == skill_file_norm or norm_rel_low == "skill.md" or f"/{norm_rel_low}".endswith(rel_skill_suffix):
            is_skill_md = True
        elif norm_low.startswith(skill_dir_norm + "/"):
            rel_from_skill = norm[len(skill_dir_norm) + 1 :]
        elif norm_rel_low.startswith("references/") or norm_rel_low.startswith("scripts/"):
            rel_from_skill = norm_rel
        else:
            expected_prefix_tail = (
                f"/{skill_dir.parent.name.lower()}/skills"
                if skill_dir.name.lower() == "skills" and skill_dir.parent.name
                else f"/{skill_dir.name.lower()}"
            )
            for marker in ("/references/", "/scripts/"):
                idx = norm_low.find(marker)
                if idx != -1:
                    prefix_before = f"/{norm_low[:idx]}"
                    if prefix_before.endswith(expected_prefix_tail):
                        rel_from_skill = urllib.parse.unquote(norm[idx + 1 :])
                    break

    if rel_from_skill:
        rel_from_skill = posixpath.normpath(rel_from_skill)
        rel_low = rel_from_skill.lower()
        if rel_low == "skill.md":
            is_skill_md = True
        elif rel_low.startswith("references/"):
            ref_rel = rel_from_skill
        elif rel_low.startswith("scripts/"):
            script_rel = rel_from_skill
    return is_skill_md, ref_rel, script_rel


def _extract_command_skill_scripts(
    cmd_text: str,
    skill_dir: Path,
    script_patterns: list[tuple[str, re.Pattern[str], re.Pattern[str]]] | None = None,
) -> list[str]:
    """Detect references to files under skill_dir/scripts/ inside a shell command string."""
    if script_patterns is None:
        script_patterns = _compile_skill_script_patterns(skill_dir)
    if not script_patterns:
        return []
    cmd_norm = cmd_text.replace("\\", "/").lower()
    cmd_dec = cmd_norm
    for _ in range(3):
        nxt_d = urllib.parse.unquote(cmd_dec).replace("\\", "/").lower()
        if nxt_d == cmd_dec:
            break
        cmd_dec = nxt_d
    hits: list[str] = []
    for rel_posix, abs_re, rel_re in script_patterns:
        if abs_re.search(cmd_norm) or rel_re.search(cmd_norm) or (
            cmd_dec != cmd_norm and (abs_re.search(cmd_dec) or rel_re.search(cmd_dec))
        ):
            hits.append(rel_posix)
    return hits


def _compile_skill_script_patterns(skill_dir: Path) -> list[tuple[str, re.Pattern[str], re.Pattern[str]]]:
    scripts_dir = skill_dir / "scripts"
    if not scripts_dir.is_dir():
        return []
    out: list[tuple[str, re.Pattern[str], re.Pattern[str]]] = []
    for sf in sorted(scripts_dir.rglob("*")):
        if not sf.is_file():
            continue
        rel_posix = sf.relative_to(skill_dir).as_posix()
        rel_low = rel_posix.lower()
        abs_low = _norm_slash_path(str(sf.resolve())).lower()
        abs_re = re.compile(
            rf"(?:(?<=file:///)|(?<=file://)|(?<=file://localhost/)|(?<=file://localhost)|(?<=//\?/)|(?<![a-z0-9_./-])){re.escape(abs_low)}(?![a-z0-9_.-])"
        )
        rel_re = re.compile(
            rf"(?:^|(?<=[\s\"'`=;|&(:])|(?<=\./)){re.escape(rel_low)}(?![a-z0-9_.-])"
        )
        out.append((rel_posix, abs_re, rel_re))
    return out


def _extract_command_red_contamination(cmd_text: str, audit_dir: Path | None) -> list[str]:
    """Detect forbidden SKILL.md / .agents / .gemini path accesses in a shell command on RED runs."""
    hits: list[str] = []
    for tok in re.findall(r"""(?:"[^"]*"|'[^']*'|[^\s"'])+""", cmd_text):
        cleaned = tok.strip().rstrip(";,)")
        if not cleaned:
            continue
        if cleaned.startswith("-"):
            eq_i = cleaned.find("=")
            col_i = cleaned.find(":")
            if eq_i != -1 and (col_i == -1 or eq_i < col_i):
                check_tok = cleaned[eq_i + 1 :]
            elif col_i != -1:
                check_tok = cleaned[col_i + 1 :]
            elif len(cleaned) > 2 and cleaned[1].isalpha() and cleaned[2] in (".", "/", "\\", '"', "'"):
                check_tok = cleaned[2:]
            elif re.match(r"^-[A-Za-z](?:skill\.md|\.agents|\.gemini)", cleaned, flags=re.I):
                check_tok = cleaned[2:]
            else:
                check_tok = cleaned
        else:
            check_tok = cleaned
        check_tok = check_tok.strip()
        if not check_tok:
            continue
        # Strip quotes and scan every sub-token so assignments, wrappers, and nested quote-splices are all caught
        collapsed_q = re.sub(r'["\']', "", check_tok)
        if _is_red_forbidden_path(collapsed_q, audit_dir):
            hits.append(collapsed_q)
            continue
        found_collapsed_sub = False
        for sub in re.findall(r"""[^\s`(),;|><&=]+""", collapsed_q):
            if _is_red_forbidden_path(sub, audit_dir):
                hits.append(sub)
                found_collapsed_sub = True
                break
        if found_collapsed_sub:
            continue
        inner_lits = [m.group(1) if m.group(1) is not None else m.group(2) for m in re.finditer(r"'([^']*)'|\"([^\"]*)\"", check_tok)]
        if inner_lits:
            found_inner = False
            for lit in inner_lits:
                if _is_red_forbidden_path(lit, audit_dir):
                    hits.append(lit)
                    found_inner = True
                    break
                for sub in re.findall(r"""[^\s"'`(),;|><&=]+""", lit):
                    if _is_red_forbidden_path(sub, audit_dir):
                        hits.append(sub)
                        found_inner = True
                        break
                if found_inner:
                    break
            if found_inner:
                continue
            check_tok = re.sub(r"'[^']*'|\"[^\"]*\"", " ", check_tok).strip()
            if not check_tok:
                continue
        if _is_red_forbidden_path(check_tok, audit_dir):
            hits.append(check_tok)
            continue
        # Also scan embedded path-like tokens inside quoted inline code or unquoted shell operators
        for sub in re.findall(r"""[^\s"'`(),;|><&=]+""", check_tok):
            if _is_red_forbidden_path(sub, audit_dir):
                hits.append(sub)
                break
    return hits


def analyze_transcript_adherence(
    transcript_path: Path,
    skill_path: Path,
    *,
    arm: str = "green",
    inline_skill: bool = False,
    required_tools: list[str] | None = None,
    forbidden_tools: list[str] | None = None,
    required_refs: list[str] | None = None,
    audit_dir: Path | None = None,
) -> dict[str, Any]:
    """Deterministically analyze a worker transcript.jsonl for post-routing adherence."""
    arm_norm = str(arm).strip().lower()
    if arm_norm not in VALID_ADHERENCE_ARMS:
        raise ValueError(f"Invalid arm {arm!r}; expected one of {sorted(VALID_ADHERENCE_ARMS)}.")
    if arm_norm == "red" and inline_skill:
        raise ValueError("--inline-skill cannot be used with --arm red (RED runs must not receive SKILL.md).")

    tpath = Path(transcript_path)
    if not tpath.is_file():
        raise ValueError(f"Transcript file not found: {tpath}")
    spath = Path(skill_path)
    if not spath.is_file():
        raise ValueError(f"Skill file not found: {spath}")
    skill_file = spath.resolve()
    skill_dir = skill_file.parent

    req_tools = [t.strip() for t in (required_tools or []) if t.strip()]
    forb_tools = [t.strip() for t in (forbidden_tools or []) if t.strip()]
    req_refs = [r.strip() for r in (required_refs or []) if r.strip()]

    overlap = sorted({t.lower() for t in req_tools} & {t.lower() for t in forb_tools})
    if overlap:
        raise ValueError(f"Tools cannot be both required and forbidden: {overlap}")

    records = read_jsonl_records_strict(tpath)

    req_tools_low = {t.lower() for t in req_tools}
    tool_sequence: list[str] = []
    tools_called_low: set[str] = set()
    skill_md_read = False
    turn_to_skill_read: int | None = None
    turn_to_first_relevant: int | None = None
    first_tool_turn: int | None = None
    references_read: set[str] = set()
    scripts_invoked: set[str] = set()
    contaminated_paths: list[str] = []
    seen_contam: set[str] = set()

    script_patterns = _compile_skill_script_patterns(skill_dir)
    turn_num = 0
    native_tokens_total = 0
    has_native_tokens = False
    for rec in records:
        rec_tokens = _extract_record_native_tokens(rec)
        if rec_tokens is not None:
            has_native_tokens = True
            native_tokens_total += rec_tokens
        calls = _extract_tool_calls_from_record(rec)
        if _record_is_model_turn(rec, calls):
            turn_num += 1
        cur_turn = max(turn_num, 1)
        for tool_name, targs in calls:
            tool_sequence.append(tool_name)
            tlow = tool_name.lower()
            tools_called_low.add(tlow)
            if first_tool_turn is None:
                first_tool_turn = cur_turn
            relevant_here = tlow in req_tools_low

            # Inspect path-like arguments
            candidate_paths: list[str] = []
            for ak, av in targs.items():
                if isinstance(av, str) and av.strip() and (ak.lower() in _PATH_ARG_KEYS or tlow in _FILE_READ_TOOLS):
                    candidate_paths.append(av)

            for cp in candidate_paths:
                is_sk, ref_rel, _ = _match_skill_artifact(cp, skill_file, skill_dir)
                if is_sk:
                    skill_md_read = True
                    if turn_to_skill_read is None:
                        turn_to_skill_read = cur_turn
                    relevant_here = True
                if ref_rel is not None:
                    references_read.add(ref_rel)
                    relevant_here = True
                if arm_norm == "red" and _is_red_forbidden_path(cp, audit_dir):
                    ck = cp.lower()
                    if ck not in seen_contam:
                        seen_contam.add(ck)
                        contaminated_paths.append(cp)

            # Inspect shell command strings for script invocations & RED contamination
            if tlow in _SHELL_EXEC_TOOLS or any(k.lower() in _CMD_ARG_KEYS for k in targs):
                for ak, av in targs.items():
                    if not isinstance(av, str) or not av.strip():
                        continue
                    if ak.lower() in _CMD_ARG_KEYS or ak == "_raw":
                        for hit_scr in _extract_command_skill_scripts(av, skill_dir, script_patterns=script_patterns):
                            scripts_invoked.add(hit_scr)
                            relevant_here = True
                        if arm_norm == "red":
                            for cpath in _extract_command_red_contamination(av, audit_dir):
                                ck = cpath.lower()
                                if ck not in seen_contam:
                                    seen_contam.add(ck)
                                    contaminated_paths.append(cpath)

            if relevant_here and turn_to_first_relevant is None:
                turn_to_first_relevant = cur_turn

    if turn_to_first_relevant is None:
        turn_to_first_relevant = first_tool_turn

    required_checks = 0
    passed_checks = 0
    violations: list[str] = []

    if arm_norm == "green":
        if not inline_skill:
            required_checks += 1
            if skill_md_read:
                passed_checks += 1
            else:
                violations.append(f"SKILL_NOT_READ: target SKILL.md ({skill_file.name}) was not read during GREEN run")
    else:
        required_checks += 1
        if not contaminated_paths:
            passed_checks += 1
        else:
            for cp in contaminated_paths:
                violations.append(f"RED_CONTAMINATION: forbidden skill/config path accessed: {cp}")

    for rt in req_tools:
        required_checks += 1
        if rt.lower() in tools_called_low:
            passed_checks += 1
        else:
            violations.append(f"MISSING_REQUIRED_TOOL: {rt}")

    for ft in forb_tools:
        required_checks += 1
        if ft.lower() not in tools_called_low:
            passed_checks += 1
        else:
            violations.append(f"FORBIDDEN_TOOL_USED: {ft}")

    refs_sorted = sorted(references_read)
    refs_low = {r.lower() for r in refs_sorted}
    refs_basenames_low = {r.rsplit("/", 1)[-1].lower() for r in refs_sorted}
    for rr in req_refs:
        required_checks += 1
        rr_norm = posixpath.normpath(_norm_slash_path(rr)).lower()
        if rr_norm in refs_low or rr_norm in refs_basenames_low or f"references/{rr_norm}" in refs_low:
            passed_checks += 1
        else:
            violations.append(f"MISSING_REQUIRED_REF: {rr}")

    scripts_sorted = sorted(scripts_invoked)
    adherence_score = round(passed_checks / required_checks, 6) if required_checks > 0 else 1.0
    if has_native_tokens:
        est_tokens = native_tokens_total
        token_source = "native"
    else:
        raw_text = tpath.read_bytes().decode("utf-8-sig")
        est_tokens = estimate_tokens(raw_text)
        token_source = "estimated"
    return {
        "status": "PASS" if not violations else "FAIL",
        "arm": arm_norm,
        "transcript": str(tpath),
        "skill_path": str(skill_file),
        "skill_md_read": skill_md_read,
        "skill_inline": bool(inline_skill),
        "contaminated": bool(contaminated_paths),
        "contaminated_paths": contaminated_paths,
        "references_read": refs_sorted,
        "scripts_invoked": scripts_sorted,
        "references_used": bool(refs_sorted),
        "scripts_used": bool(scripts_sorted),
        "tool_sequence": tool_sequence,
        "turn_to_skill_read": turn_to_skill_read,
        "turn_to_first_relevant_action": turn_to_first_relevant,
        "required_checks": required_checks,
        "passed_checks": passed_checks,
        "adherence_score": adherence_score,
        "violations": violations,
        "efficiency": {
            "turns": turn_num,
            "tool_calls": len(tool_sequence),
            "est_tokens": est_tokens,
            "token_source": token_source,
        },
    }


def cmd_check_adherence(args: argparse.Namespace) -> int:
    try:
        res = analyze_transcript_adherence(
            transcript_path=Path(args.transcript),
            skill_path=Path(args.skill_path),
            arm=args.arm,
            inline_skill=bool(getattr(args, "inline_skill", False)),
            required_tools=_parse_csv_list(args.required_tools),
            forbidden_tools=_parse_csv_list(args.forbidden_tools),
            required_refs=_parse_csv_list(args.required_refs),
            audit_dir=Path(args.audit_dir) if args.audit_dir else None,
        )
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "PASS" else 1


def _validate_adherence_block(slug: str, d: dict[str, Any], green: dict[str, Any]) -> list[str]:
    """Validate optional tdd/<slug>.json adherence block and check consistency with green/pristine."""
    if "adherence" not in d or d["adherence"] is None:
        return []
    adh = d["adherence"]
    if not isinstance(adh, dict):
        return [f"{slug}: adherence must be an object (got {type(adh).__name__})"]
    errs: list[str] = []
    req_c = adh.get("required_checks")
    pass_c = adh.get("passed_checks")
    if not is_int(req_c) or req_c < 0:
        errs.append(f"{slug}: adherence.required_checks must be non-negative int (got {req_c!r})")
    elif req_c == 0 and adh.get("skill_inline") is not True:
        errs.append(f"{slug}: adherence.required_checks must be >= 1 when skill_inline is not true (got 0)")
    if not is_int(pass_c) or pass_c < 0 or (is_int(req_c) and pass_c > req_c):
        errs.append(f"{slug}: adherence.passed_checks must be int in 0..required_checks (got {pass_c!r})")

    if "adherence_score" in adh:
        score = adh["adherence_score"]
        fscore: float | None = None
        if not isinstance(score, bool) and isinstance(score, (int, float)):
            try:
                fscore = float(score)
            except OverflowError:
                fscore = None
        if fscore is None or not math.isfinite(fscore) or not (0.0 <= fscore <= 1.0):
            errs.append(f"{slug}: adherence.adherence_score must be a finite number in 0.0..1.0 (got {score!r})")
        elif is_int(req_c) and is_int(pass_c) and req_c >= 0 and 0 <= pass_c <= req_c:
            exp_score = (pass_c / req_c) if req_c > 0 else 1.0
            if abs(fscore - exp_score) > 1e-4:
                errs.append(
                    f"{slug}: adherence.adherence_score ({score!r}) contradicts passed_checks/required_checks ({pass_c}/{req_c} = {round(exp_score, 6)})"
                )

    viols = adh.get("violations")
    if not isinstance(viols, list) or any(not isinstance(v, str) or not v.strip() for v in viols):
        errs.append(f"{slug}: adherence.violations must be a list of non-empty strings")
    elif is_int(req_c) and is_int(pass_c) and pass_c < req_c and len(viols) == 0:
        errs.append(f"{slug}: adherence.passed_checks ({pass_c}) < required_checks ({req_c}) requires non-empty violations")
    elif is_int(req_c) and is_int(pass_c) and pass_c == req_c and len(viols) > 0:
        errs.append(f"{slug}: adherence.passed_checks ({pass_c}) == required_checks ({req_c}) contradicts non-empty violations ({viols!r})")

    t_read = adh.get("turn_to_skill_read")
    if t_read is not None and (not is_int(t_read) or t_read < 1):
        errs.append(f"{slug}: adherence.turn_to_skill_read must be null or positive int (got {t_read!r})")

    refs_read = adh.get("references_read")
    if not isinstance(refs_read, list) or any(not isinstance(r, str) or not r.strip() for r in refs_read):
        errs.append(f"{slug}: adherence.references_read must be a list of non-empty strings")
    else:
        g_refs = green.get("references_used")
        if isinstance(g_refs, bool) and bool(refs_read) != g_refs:
            errs.append(
                f"{slug}: adherence.references_read ({len(refs_read)} item(s)) contradicts green.references_used={g_refs!r}"
            )

    scripts_inv = adh.get("scripts_invoked")
    if not isinstance(scripts_inv, list) or any(not isinstance(s, str) or not s.strip() for s in scripts_inv):
        errs.append(f"{slug}: adherence.scripts_invoked must be a list of non-empty strings")
    else:
        g_scripts = green.get("scripts_used")
        if isinstance(g_scripts, bool) and bool(scripts_inv) != g_scripts:
            errs.append(
                f"{slug}: adherence.scripts_invoked ({len(scripts_inv)} item(s)) contradicts green.scripts_used={g_scripts!r}"
            )

    skill_inline = False
    if "skill_inline" in adh:
        if not isinstance(adh["skill_inline"], bool):
            errs.append(f"{slug}: adherence.skill_inline must be boolean (got {adh['skill_inline']!r})")
        else:
            skill_inline = adh["skill_inline"]

    if "arm" in adh:
        arm_val = adh["arm"]
        if not isinstance(arm_val, str) or arm_val.strip().lower() not in VALID_ADHERENCE_ARMS:
            errs.append(
                f"{slug}: adherence.arm must be one of {sorted(VALID_ADHERENCE_ARMS)} (got {arm_val!r})"
            )
        else:
            if arm_val.strip().lower() == "red" and d.get("pristine") is True:
                errs.append(f"{slug}: pristine=true cannot use adherence.arm='red'")
            if arm_val.strip().lower() == "red" and skill_inline:
                errs.append(f"{slug}: adherence.arm='red' cannot be combined with adherence.skill_inline=true")

    if "status" in adh:
        st_val = adh["status"]
        arm_low = adh["arm"].strip().lower() if isinstance(adh.get("arm"), str) else ""
        if not isinstance(st_val, str) or st_val not in ("PASS", "FAIL"):
            errs.append(f"{slug}: adherence.status must be 'PASS' or 'FAIL' (got {st_val!r})")
        else:
            if d.get("pristine") is True and st_val != "PASS":
                errs.append(f"{slug}: pristine=true requires adherence.status='PASS' (got {st_val!r})")
            has_fail_signal = (
                (isinstance(viols, list) and len(viols) > 0)
                or (is_int(req_c) and is_int(pass_c) and pass_c < req_c)
                or (adh.get("contaminated") is True)
                or (isinstance(adh.get("contaminated_paths"), list) and len(adh["contaminated_paths"]) > 0)
                or (arm_low != "red" and adh.get("skill_md_read") is False and not skill_inline)
                or (arm_low == "red" and adh.get("skill_md_read") is True and adh.get("contaminated") is not False)
            )
            if st_val == "PASS" and has_fail_signal:
                errs.append(f"{slug}: adherence.status='PASS' contradicts violations/failed checks/contamination")
            elif st_val == "FAIL" and not has_fail_signal:
                errs.append(f"{slug}: adherence.status='FAIL' contradicts 0 violations and all checks passed")

    arm_low_top = adh["arm"].strip().lower() if isinstance(adh.get("arm"), str) else ""
    if "skill_md_read" in adh:
        if not isinstance(adh["skill_md_read"], bool):
            errs.append(f"{slug}: adherence.skill_md_read must be boolean (got {adh['skill_md_read']!r})")
        elif d.get("pristine") is True and adh["skill_md_read"] is False and not skill_inline:
            errs.append(f"{slug}: pristine=true requires adherence.skill_md_read=true")
        elif (
            "status" not in adh
            and (
                (arm_low_top != "red" and adh["skill_md_read"] is False and not skill_inline)
                or (arm_low_top == "red" and adh["skill_md_read"] is True and adh.get("contaminated") is not False)
            )
            and (
                (isinstance(viols, list) and len(viols) == 0)
                or (is_int(req_c) and is_int(pass_c) and pass_c == req_c)
            )
        ):
            errs.append(
                f"{slug}: adherence arm='{arm_low_top or 'default'}' with skill_md_read={adh['skill_md_read']!r} contradicts passed_checks/violations"
            )
    elif d.get("pristine") is True and not skill_inline:
        errs.append(f"{slug}: pristine=true requires adherence.skill_md_read=true")

    if "contaminated" in adh:
        if not isinstance(adh["contaminated"], bool):
            errs.append(f"{slug}: adherence.contaminated must be boolean (got {adh['contaminated']!r})")
        else:
            c_paths = adh.get("contaminated_paths")
            if "contaminated_paths" in adh:
                if not isinstance(c_paths, list):
                    errs.append(f"{slug}: adherence.contaminated_paths must be a list (got {c_paths!r})")
                elif any(not isinstance(item, str) or not item.strip() for item in c_paths):
                    errs.append(f"{slug}: adherence.contaminated_paths entries must be non-empty strings")
            if adh["contaminated"] is False and isinstance(c_paths, list) and len(c_paths) > 0:
                errs.append(f"{slug}: adherence.contaminated=false contradicts non-empty contaminated_paths ({len(c_paths)} item(s))")
            elif adh["contaminated"] is True:
                if not isinstance(c_paths, list) or len(c_paths) == 0:
                    errs.append(f"{slug}: adherence.contaminated=true requires non-empty contaminated_paths")
                if d.get("pristine") is True:
                    errs.append(f"{slug}: pristine=true requires adherence.contaminated=false")
                if isinstance(viols, list) and len(viols) == 0:
                    errs.append(f"{slug}: adherence.contaminated=true requires non-empty violations")
    elif "contaminated_paths" in adh:
        c_paths_only = adh.get("contaminated_paths")
        if not isinstance(c_paths_only, list):
            errs.append(f"{slug}: adherence.contaminated_paths must be a list (got {c_paths_only!r})")
        else:
            if any(not isinstance(item, str) or not item.strip() for item in c_paths_only):
                errs.append(f"{slug}: adherence.contaminated_paths entries must be non-empty strings")
            if d.get("pristine") is True and len(c_paths_only) > 0:
                errs.append(f"{slug}: pristine=true contradicts non-empty contaminated_paths ({len(c_paths_only)} item(s))")
            elif len(c_paths_only) > 0 and (
                (isinstance(viols, list) and len(viols) == 0)
                or (is_int(req_c) and is_int(pass_c) and pass_c == req_c)
            ):
                errs.append(
                    f"{slug}: adherence non-empty contaminated_paths ({len(c_paths_only)} item(s)) contradicts passed_checks/violations"
                )

    if d.get("pristine") is True and isinstance(viols, list) and len(viols) > 0:
        errs.append(f"{slug}: pristine=true requires adherence.violations=[] (got {len(viols)} violation(s))")
    return errs
