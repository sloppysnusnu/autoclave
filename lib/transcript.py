"""Shared stdlib-only JSONL transcript reader and structured tool-call extractor."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

TOOL_CALL_EVENT_TYPES = {
    "tooluse",
    "toolcall",
    "toolinvocation",
    "toolrequest",
    "functioncall",
    "mcpcall",
    "mcptoolcall",
    "servertoolcall",
}
TOOL_CALL_NESTED_KEYS = (
    "tool_use",
    "toolUse",
    "tool_call",
    "toolCall",
    "function_call",
    "functionCall",
    "mcp_call",
    "mcpCall",
)
TOOL_CALL_LIST_KEYS = (
    "tool_calls",
    "toolCalls",
    "function_calls",
    "functionCalls",
    "tool_uses",
    "toolUses",
)


def read_jsonl_records_strict(path: Path) -> list[dict[str, Any]]:
    """Read a non-empty UTF-8-sig JSONL file into a list of dicts, raising ValueError on any error."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"Transcript file not found: {p}")
    try:
        raw = p.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to read UTF-8 transcript {p}: {exc}") from exc
    if not raw.strip():
        raise ValueError(f"Transcript file is empty: {p}")

    records: list[dict[str, Any]] = []
    for lineno, line in enumerate(re.split(r"\r\n|\n|\r", raw), start=1):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON on line {lineno} of {p}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object on line {lineno} of {p}, got {type(obj).__name__}")
        records.append(obj)

    if not records:
        raise ValueError(f"Transcript file contains no JSONL records: {p}")
    return records


def read_jsonl_records(path: Path) -> tuple[bool, list[dict[str, Any]]]:
    """Read a non-empty UTF-8-sig JSONL file; return (ok, records) without raising."""
    try:
        return True, read_jsonl_records_strict(path)
    except ValueError:
        return False, []


def is_tool_event_label(val: str) -> bool:
    """Return True if an event/type/kind string denotes a tool or function event."""
    v_flat = val.strip().lower().replace("_", "").replace("-", "")
    if not v_flat:
        return False
    if v_flat in ("tool", "function"):
        return True
    return any(
        tok in v_flat
        for tok in (
            "tooluse",
            "toolcall",
            "toolresult",
            "tooloutput",
            "toolinvocation",
            "toolrequest",
            "toolresponse",
            "functioncall",
            "functionresponse",
            "functionresult",
            "functionoutput",
            "mcpcall",
            "mcpresult",
            "mcpresponse",
        )
    )


def _unquote_arg_str(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            decoded = json.loads(s)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            pass
    return val


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return {str(k): (_unquote_arg_str(v) if isinstance(v, str) else v) for k, v in raw_args.items()}
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            return {}
        try:
            decoded = json.loads(s)
            if isinstance(decoded, dict):
                return {str(k): (_unquote_arg_str(v) if isinstance(v, str) else v) for k, v in decoded.items()}
        except json.JSONDecodeError:
            pass
        return {"_raw": raw_args}
    return {}


def extract_single_tool_entry(item: Any) -> tuple[str, dict[str, Any]] | None:
    """Extract (tool_name, parsed_args) from a single tool-call entry dict."""
    if not isinstance(item, dict):
        return None
    fn = item.get("function")
    if isinstance(fn, dict) and isinstance(fn.get("name"), str) and fn["name"].strip():
        fn_args = None
        for ak in ("arguments", "args", "input", "parameters", "params"):
            if ak in fn and fn[ak] is not None:
                fn_args = fn[ak]
                break
        return fn["name"].strip(), _parse_tool_args(fn_args)
    for name_key in ("tool_name", "toolName", "function_name", "functionName", "tool", "name"):
        raw_name = item.get(name_key)
        if isinstance(raw_name, str) and raw_name.strip():
            raw_args = None
            for ak in ("args", "arguments", "input", "parameters", "params"):
                if ak in item and item[ak] is not None:
                    raw_args = item[ak]
                    break
            return raw_name.strip(), _parse_tool_args(raw_args)
    return None


def extract_tool_calls_from_record(obj: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Extract all structured tool calls from a single parsed transcript JSONL record."""
    calls: list[tuple[str, dict[str, Any]]] = []
    seen_prior_shapes: set[tuple[str, str]] = set()

    def _sig(parsed: tuple[str, dict[str, Any]]) -> tuple[str, str]:
        return (parsed[0], json.dumps(parsed[1], sort_keys=True, default=str))

    for lk in TOOL_CALL_LIST_KEYS:
        seq = obj.get(lk)
        if isinstance(seq, list):
            shape_sigs: list[tuple[str, str]] = []
            for entry in seq:
                parsed = extract_single_tool_entry(entry)
                if parsed is not None:
                    sig = _sig(parsed)
                    if sig not in seen_prior_shapes:
                        calls.append(parsed)
                        shape_sigs.append(sig)
            seen_prior_shapes.update(shape_sigs)

    content = obj.get("content")
    if isinstance(content, list):
        shape_sigs = []
        for block in content:
            if not isinstance(block, dict):
                continue
            btype = str(block.get("type", "")).strip().lower().replace("_", "").replace("-", "")
            if btype in TOOL_CALL_EVENT_TYPES:
                parsed = extract_single_tool_entry(block)
                if parsed is not None:
                    sig = _sig(parsed)
                    if sig not in seen_prior_shapes:
                        calls.append(parsed)
                        shape_sigs.append(sig)
        seen_prior_shapes.update(shape_sigs)

    for nk in TOOL_CALL_NESTED_KEYS:
        nested = obj.get(nk)
        if isinstance(nested, dict):
            parsed = extract_single_tool_entry(nested)
            if parsed is not None:
                sig = _sig(parsed)
                if sig not in seen_prior_shapes:
                    calls.append(parsed)
                    seen_prior_shapes.add(sig)

    if not calls:
        # Flat single-event record shapes
        ev_labels = [
            str(obj.get(k) or "").strip().lower().replace("_", "").replace("-", "")
            for k in ("type", "event", "kind")
            if obj.get(k)
        ]
        is_result_event = any(
            any(tok in lbl for tok in ("result", "response", "output"))
            for lbl in ev_labels
        )
        is_call_event = any(lbl in TOOL_CALL_EVENT_TYPES for lbl in ev_labels)
        if not is_result_event and (
            (isinstance(obj.get("tool"), str) and bool(obj["tool"].strip()))
            or (isinstance(obj.get("tool_name"), str) and bool(obj["tool_name"].strip()))
            or (isinstance(obj.get("toolName"), str) and bool(obj["toolName"].strip()))
            or (isinstance(obj.get("function_name"), str) and bool(obj["function_name"].strip()))
            or (isinstance(obj.get("functionName"), str) and bool(obj["functionName"].strip()))
            or (is_call_event and isinstance(obj.get("name"), str) and bool(obj["name"].strip()))
            or (is_call_event and isinstance(obj.get("function"), dict))
        ):
            parsed = extract_single_tool_entry(obj)
            if parsed is not None:
                calls.append(parsed)
    return calls
