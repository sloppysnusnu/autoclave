#!/usr/bin/env python3
"""Worker transcript verification, batch routing scoring, train finalist selection, and holdout gate."""

from __future__ import annotations

import math
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib.transcript import (
    TOOL_CALL_LIST_KEYS,
    TOOL_CALL_NESTED_KEYS,
    extract_tool_calls_from_record,
    is_tool_event_label as _is_tool_event_label,
    read_jsonl_records,
)

_NON_TOOL_CONTAINER_KEYS = frozenset({"metadata"})
_TOOL_SCALAR_KEYS_LOWER = frozenset({
    "tool_name", "toolname", "tool_use_id", "tooluseid",
    "tool_output", "tooloutput", "tool_response", "toolresponse",
    "call_id", "callid", "tool_call_id", "toolcallid",
    "function_name", "functionname",
})
_TOOL_LIST_KEYS_LOWER = frozenset(k.lower() for k in TOOL_CALL_LIST_KEYS) | frozenset({
    "tool_results", "toolresults", "tool_outputs", "tooloutputs",
    "function_responses", "functionresponses",
    "tool_invocations", "toolinvocations", "mcp_calls", "mcpcalls",
    "mcp_results", "mcpresults",
})
_TOOL_NESTED_KEYS_LOWER = frozenset(k.lower() for k in TOOL_CALL_NESTED_KEYS) | frozenset({
    "tool_result", "toolresult", "tool_request", "toolrequest",
    "tool_invocation", "toolinvocation",
    "functionresponse", "function_response", "function_result", "functionresult",
    "mcp_result", "mcpresult",
})


def _count_transcript_tool_events(node: Any) -> int:
    """Iteratively count any tool call/use/result events in a parsed transcript JSON object."""
    count = 0
    stack: list[Any] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for lbl_k in ("type", "event", "kind"):
                if _is_tool_event_label(str(cur.get(lbl_k, ""))):
                    count += 1
                    break
            if str(cur.get("role", "")).lower() in ("tool", "function"):
                count += 1
            for k, v in cur.items():
                kl = str(k).lower()
                if kl in _NON_TOOL_CONTAINER_KEYS:
                    continue
                if kl == "tool":
                    if isinstance(v, list) and v:
                        count += len(v)
                    elif v is True or (isinstance(v, str) and v.strip()) or (isinstance(v, dict) and bool(v)):
                        count += 1
                elif kl in _TOOL_SCALAR_KEYS_LOWER:
                    if (isinstance(v, str) and v.strip()) or (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, (dict, list)) and bool(v)):
                        count += 1
                elif kl in _TOOL_LIST_KEYS_LOWER and v:
                    count += len(v) if isinstance(v, list) else 1
                elif kl in _TOOL_NESTED_KEYS_LOWER and v:
                    count += 1
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return count


def verify_worker_transcript(transcript_path: Path) -> tuple[bool, int]:
    """Verify worker transcript exists, is valid non-empty UTF-8 JSONL, and has zero tool calls."""
    ok, records = read_jsonl_records(transcript_path)
    if not ok:
        return False, 0
    read_file_count = 0
    for obj in records:
        events = _count_transcript_tool_events(obj)
        if events == 0:
            events = len(extract_tool_calls_from_record(obj))
        read_file_count += events
    return (read_file_count == 0), read_file_count


def _norm_route(val: Any) -> str:
    if val is None:
        return "NONE"
    s = str(val).strip()
    return s if s else "NONE"


def _parse_csv_skills(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [s.strip() for s in raw.split(",") if s.strip()]


def _validate_skill_str_list(val: Any, label: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"{label} must be a list of strings (got {type(val).__name__}).")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} must contain only non-empty strings (got {item!r}).")
        out.append(item.strip())
    return out


def _as_finite_float(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Invalid numeric {label}: {val!r}.")
    try:
        fv = float(val)
    except OverflowError as exc:
        raise ValueError(f"Invalid numeric {label}: {val!r}.") from exc
    if not math.isfinite(fv):
        raise ValueError(f"Invalid numeric {label}: {val!r}.")
    return fv


def _strict_nonneg_int(val: Any, field: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"Invalid {field}: expected non-negative integer (got {val!r})")
    return val


def _resolve_query_expected(q: dict[str, Any], mode: str, target_names: list[str], target_set: set[str]) -> tuple[str, str, bool]:
    qid = q["id"]
    if "expected" in q and q["expected"] is not None:
        if not isinstance(q["expected"], str) or not q["expected"].strip():
            raise ValueError(f"Query {qid!r} has blank or non-string 'expected': {q['expected']!r}.")
        expected = _norm_route(q["expected"])
    else:
        st = q.get("should_trigger")
        if not isinstance(st, bool):
            raise ValueError(f"Query {qid!r} must have boolean 'should_trigger' when 'expected' is omitted (got {st!r}).")
        if mode == "pair" and st:
            raise ValueError(f"Query {qid!r} in pair mode with should_trigger=True must specify explicit 'expected' target.")
        expected = target_names[0] if st else "NONE"
    exp_lower = expected.lower()
    if exp_lower != "none" and exp_lower not in target_set:
        raise ValueError(f"Query {qid!r} has invalid expected={expected!r}; must be 'NONE' or one of {target_names}.")
    return expected, exp_lower, (exp_lower in target_set)


def _normalize_rep_key(rep_id: Any) -> tuple[bool, Any]:
    if (rep_id is not None and not isinstance(rep_id, (int, str))) or isinstance(rep_id, bool):
        return False, None
    if rep_id is None:
        return True, None
    rep_s = str(rep_id).strip()
    if not rep_s:
        return True, None
    if rep_s.isascii() and rep_s.isdigit():
        return True, (rep_s.lstrip("0") or "0")
    return True, rep_s


def _extract_and_validate_run_route(
    r: dict[str, Any],
    max_turns: int,
    q_acc_set: set[str],
    target_set: set[str],
    trajectory_enabled: bool | None,
) -> tuple[str | None, list[str] | None]:
    """Validate status, trajectory, and routed_to consistency; return `(routed, raw_traj)` or `(None, None)` on error."""
    raw_status = r.get("status")
    if not isinstance(raw_status, str) or raw_status.strip().upper() != "OK":
        return None, None
    raw_traj: list[str] | None = None
    if "trajectory" in r and r["trajectory"] is not None:
        rt = r["trajectory"]
        if not isinstance(rt, list) or any(not isinstance(x, str) or not x.strip() for x in rt):
            return None, None
        raw_traj = [x.strip() for x in rt]
    raw_route = r.get("routed_to")
    if raw_route is None and (trajectory_enabled is not False) and raw_traj is not None:
        filt_tmp = [s for s in raw_traj[:max_turns] if s.lower() not in q_acc_set and s.lower() != "none"]
        return (filt_tmp[0] if filt_tmp else "NONE"), raw_traj
    if not isinstance(raw_route, str) or not raw_route.strip():
        return None, None
    routed = _norm_route(raw_route)
    if trajectory_enabled is not False and raw_traj is not None:
        bounded_chk = raw_traj[:max_turns]
        filt_chk = [s.lower() for s in bounded_chk if s.lower() not in q_acc_set and s.lower() != "none"]
        r_chk = routed.lower()
        traj_hit_target = any(s in target_set for s in filt_chk)
        if r_chk == "none":
            if filt_chk:
                return None, None
        elif r_chk in target_set:
            if not filt_chk or filt_chk[0] != r_chk:
                return None, None
        else:
            if r_chk in q_acc_set:
                bounded_lower = [s.lower() for s in bounded_chk]
                if not bounded_lower or bounded_lower[0] != r_chk or traj_hit_target:
                    return None, None
            elif not filt_chk or filt_chk[0] != r_chk:
                return None, None
    return routed, raw_traj


def _score_trajectory_run(
    raw_traj: list[str] | None,
    routed: str,
    r_lower: str,
    exp_lower: str,
    is_positive: bool,
    max_turns: int,
    q_acc_set: set[str],
    target_set: set[str],
) -> tuple[float, float, float, float]:
    """Return `(ep_val, reach_val, mrr_val, red_val)` for one valid run."""
    seq_src = raw_traj if raw_traj is not None else ([] if r_lower == "none" else [routed])
    filtered_seq = [s for s in seq_src[:max_turns] if s.lower() not in q_acc_set and s.lower() != "none"]
    if is_positive:
        ep_val = 1.0 if (filtered_seq and filtered_seq[0].lower() == exp_lower) else 0.0
        hit_idx = next((idx for idx, s in enumerate(filtered_seq, start=1) if s.lower() == exp_lower), None)
        reach_val = 1.0 if hit_idx is not None else 0.0
        mrr_val = (1.0 / hit_idx) if hit_idx is not None else 0.0
        red_val = float(max(0, len(filtered_seq) - 1))
        return ep_val, reach_val, mrr_val, red_val
    ep_val = 1.0 if (not filtered_seq or filtered_seq[0].lower() not in target_set) else 0.0
    reach_val = 1.0 if all(s.lower() not in target_set for s in filtered_seq) else 0.0
    return ep_val, reach_val, 0.0, float(len(filtered_seq))


def score_batch(
    mode: str,
    target_names: list[str],
    queries: list[dict[str, Any]],
    results: list[dict[str, Any]],
    *,
    max_turns: int = 3,
    acceptable_skills: list[str] | None = None,
    trajectory_enabled: bool | None = None,
) -> dict[str, Any]:
    """Score a batch of routing results without ever coercing ERROR into a passing negative."""
    if mode not in ("single", "pair"):
        raise ValueError(f"Invalid mode {mode!r}; expected 'single' or 'pair'.")
    if not target_names:
        raise ValueError("target_names must be non-empty.")
    if not queries:
        raise ValueError("queries must be non-empty.")
    if isinstance(max_turns, bool) or not isinstance(max_turns, int) or max_turns < 1:
        raise ValueError(f"max_turns must be a positive integer (got {max_turns!r}).")
    base_acceptable = _validate_skill_str_list(acceptable_skills, "acceptable_skills")
    if not isinstance(results, list) or any(not isinstance(r, dict) for r in results):
        raise ValueError("results must be a list of JSON objects.")

    has_any_trajectory = any(r.get("trajectory") is not None for r in results)
    use_traj = has_any_trajectory if trajectory_enabled is None else bool(trajectory_enabled)

    target_set = {t.lower() for t in target_names}
    by_qid: dict[str, list[dict[str, Any]]] = {}
    for q in queries:
        if not isinstance(q, dict):
            raise ValueError(f"Each query in eval_set must be a JSON object (got {type(q).__name__}).")
        qid = q.get("id")
        if not isinstance(qid, str) or not qid.strip() or qid in by_qid:
            raise ValueError(f"Duplicate, missing, or invalid query id in eval_set: {qid!r}")
        if "acceptable_skills" in q and q["acceptable_skills"] is not None:
            _validate_skill_str_list(q["acceptable_skills"], f"query {qid!r} acceptable_skills")
        by_qid[qid] = []
    for r in results:
        qid = r.get("query_id")
        if not isinstance(qid, str) or qid not in by_qid:
            raise ValueError(f"Result references unknown query_id {qid!r} not in active split.")
        by_qid[qid].append(r)

    query_passed = fp_count = fn_count = error_count = run_correct = run_total = run_fp_count = pos_run_total = 0
    ep_sum = reach_sum = mrr_sum = redundancy_sum = 0.0
    per_query: list[dict[str, Any]] = []

    for q in queries:
        qid = q["id"]
        q_runs = by_qid.get(qid, [])
        expected, exp_lower, is_positive = _resolve_query_expected(q, mode, target_names, target_set)
        q_acc_list = base_acceptable + _validate_skill_str_list(q.get("acceptable_skills"), f"query {qid!r} acceptable_skills")
        q_acc_set = {s.lower() for s in q_acc_list}
        overlap_acc = sorted(q_acc_set & target_set)
        if overlap_acc:
            raise ValueError(f"Query {qid!r} acceptable_skills must not contain target skill(s): {overlap_acc}")

        q_errors = q_valid = q_correct_runs = q_fp_runs = 0
        q_ep_sum = q_reach_sum = q_mrr_sum = q_red_sum = 0.0
        seen_reps: set[Any] = set()
        if not q_runs:
            q_errors += 1
            error_count += 1
        for r in q_runs:
            rep_ok, rep_key = _normalize_rep_key(r.get("rep"))
            if not rep_ok or rep_key in seen_reps:
                q_errors += 1
                error_count += 1
                continue
            seen_reps.add(rep_key)
            routed, raw_traj = _extract_and_validate_run_route(r, max_turns, q_acc_set, target_set, trajectory_enabled)
            if routed is None:
                q_errors += 1
                error_count += 1
                continue

            q_valid += 1
            run_total += 1
            r_lower = routed.lower()
            if is_positive:
                if r_lower == exp_lower:
                    q_correct_runs += 1
                    run_correct += 1
                elif mode == "pair" and r_lower in target_set and r_lower != exp_lower:
                    q_fp_runs += 1
                    run_fp_count += 1
            else:
                if r_lower in target_set:
                    q_fp_runs += 1
                    run_fp_count += 1
                else:
                    q_correct_runs += 1
                    run_correct += 1

            if use_traj:
                ep_val, reach_val, mrr_val, red_val = _score_trajectory_run(
                    raw_traj, routed, r_lower, exp_lower, is_positive, max_turns, q_acc_set, target_set
                )
                if is_positive:
                    pos_run_total += 1
                    mrr_sum += mrr_val
                    q_mrr_sum += mrr_val
                ep_sum += ep_val
                reach_sum += reach_val
                redundancy_sum += red_val
                q_ep_sum += ep_val
                q_reach_sum += reach_val
                q_red_sum += red_val

        if q_valid == 0:
            passed = False
        elif is_positive:
            passed = (
                (q_correct_runs / q_valid) >= 0.5
                and q_errors == 0
                and (mode != "pair" or (q_fp_runs / q_valid) < 0.5)
            )
            if not passed:
                if mode == "pair" and q_fp_runs > 0:
                    fp_count += 1
                elif q_errors == 0:
                    fn_count += 1
        else:
            fp_rate = q_fp_runs / q_valid
            passed = fp_rate < 0.5 and q_errors == 0
            if fp_rate >= 0.5:
                fp_count += 1

        if passed:
            query_passed += 1
        pq_entry: dict[str, Any] = {
            "query_id": qid,
            "expected": expected,
            "valid_runs": q_valid,
            "correct_runs": q_correct_runs,
            "fp_runs": q_fp_runs,
            "errors": q_errors,
            "passed": passed,
        }
        if use_traj:
            pq_entry["entrypoint_accuracy"] = round(q_ep_sum / q_valid, 6) if q_valid > 0 else 0.0
            pq_entry["trajectory_reachability"] = round(q_reach_sum / q_valid, 6) if q_valid > 0 else 0.0
            pq_entry["step_mrr"] = (round(q_mrr_sum / q_valid, 6) if q_valid > 0 else 0.0) if is_positive else None
            pq_entry["skill_redundancy"] = round(q_red_sum / q_valid, 6) if q_valid > 0 else 0.0
        per_query.append(pq_entry)

    out: dict[str, Any] = {
        "mode": mode,
        "query_passed": query_passed,
        "query_total": len(queries),
        "fp_count": fp_count,
        "fn_count": fn_count,
        "error_count": error_count,
        "run_correct": run_correct,
        "run_total": run_total,
        "run_fp_count": run_fp_count,
        "fail_fast": error_count > 1,
        "per_query": per_query,
    }
    if use_traj:
        out["max_turns"] = max_turns
        out["entrypoint_accuracy"] = round(ep_sum / run_total, 6) if run_total > 0 else 0.0
        out["trajectory_reachability"] = round(reach_sum / run_total, 6) if run_total > 0 else 0.0
        out["step_mrr"] = round(mrr_sum / pos_run_total, 6) if pos_run_total > 0 else 0.0
        out["skill_redundancy"] = round(redundancy_sum / run_total, 6) if run_total > 0 else 0.0
    return out


def select_train_finalist(
    candidates: list[dict[str, Any]],
    *,
    use_trajectory: bool = False,
) -> dict[str, Any]:
    """Select 1 train finalist by (error_count > 0 ASC, fp_count ASC, run_fp_count ASC, passed DESC, [trajectory_reachability DESC, step_mrr DESC], total_desc_len ASC)."""
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("Cannot select finalist from empty or non-list candidate collection.")
    seen_modes: set[str] = set()
    missing_mode = 0
    seen_denoms: dict[str, set[int]] = {"query_total": set(), "run_total": set()}
    missing_denoms: dict[str, int] = {"query_total": 0, "run_total": 0}
    for c in candidates:
        if not isinstance(c, dict):
            raise ValueError(f"Each candidate must be a JSON object (got {type(c).__name__}).")
        err_int = _strict_nonneg_int(c.get("error_count", 0), "error_count")
        if "train_fp_count" not in c and "fp_count" not in c:
            raise ValueError("Candidate missing required 'fp_count' (or 'train_fp_count').")
        if "train_passed" not in c and "query_passed" not in c:
            raise ValueError("Candidate missing required 'query_passed' (or 'train_passed').")
        if "total_desc_len" not in c:
            raise ValueError("Candidate missing required 'total_desc_len'.")
        fp_val = c["train_fp_count"] if "train_fp_count" in c else c["fp_count"]
        fp_int = _strict_nonneg_int(fp_val, "fp_count")
        rfp_int = _strict_nonneg_int(c.get("run_fp_count", 0), "run_fp_count")
        passed_val = c["train_passed"] if "train_passed" in c else c["query_passed"]
        passed_int = _strict_nonneg_int(passed_val, "passed")
        _strict_nonneg_int(c["total_desc_len"], "total_desc_len")
        for dkey in ("query_total", "run_total"):
            if dkey in c and c[dkey] is not None:
                dval = _strict_nonneg_int(c[dkey], dkey)
                if dkey == "query_total":
                    if dval <= 0:
                        raise ValueError(f"Invalid non-positive {dkey} in candidate: {dval}")
                    seen_denoms[dkey].add(dval)
                    if passed_int > dval:
                        raise ValueError(f"Candidate passed ({passed_int}) exceeds query_total ({dval}).")
                    if fp_int > dval:
                        raise ValueError(f"Candidate fp_count ({fp_int}) exceeds query_total ({dval}).")
                    if passed_int + fp_int > dval:
                        raise ValueError(
                            f"Candidate passed + fp_count ({passed_int} + {fp_int}) exceeds query_total ({dval})."
                        )
                elif dkey == "run_total":
                    if err_int == 0:
                        if dval <= 0:
                            raise ValueError(f"Invalid non-positive {dkey} in candidate: {dval}")
                        seen_denoms[dkey].add(dval)
                    if "run_correct" in c and c["run_correct"] is not None:
                        rc_int = _strict_nonneg_int(c["run_correct"], "run_correct")
                        if rc_int > dval:
                            raise ValueError(f"Candidate run_correct ({rc_int}) exceeds run_total ({dval}).")
                        if rc_int + rfp_int > dval:
                            raise ValueError(
                                f"Candidate run_correct + run_fp_count ({rc_int} + {rfp_int}) exceeds run_total ({dval})."
                            )
                    if rfp_int > dval:
                        raise ValueError(f"Candidate run_fp_count ({rfp_int}) exceeds run_total ({dval}).")
            else:
                if dkey == "query_total" or err_int == 0:
                    missing_denoms[dkey] += 1
        if "mode" in c and c["mode"] is not None:
            if c["mode"] not in ("single", "pair"):
                raise ValueError(f"Invalid mode in candidate: {c['mode']!r}")
            seen_modes.add(c["mode"])
        else:
            missing_mode += 1
        if use_trajectory:
            if c.get("trajectory_reachability") is None:
                raise ValueError("Candidate missing required 'trajectory_reachability' with use_trajectory=True.")
            if c.get("step_mrr") is None:
                raise ValueError("Candidate missing required 'step_mrr' with use_trajectory=True.")
            _as_finite_float(c["trajectory_reachability"], "trajectory_reachability")
            _as_finite_float(c["step_mrr"], "step_mrr")
    if len(seen_modes) > 1 or (seen_modes and missing_mode > 0):
        raise ValueError(f"Mismatched or partially missing candidate modes in train selection: {sorted(seen_modes)}")
    for dkey in ("query_total", "run_total"):
        if len(seen_denoms[dkey]) > 1 or (seen_denoms[dkey] and missing_denoms[dkey] > 0):
            raise ValueError(f"Mismatched or partially missing {dkey} in train selection: {sorted(seen_denoms[dkey])}")
    if all(_strict_nonneg_int(c.get("error_count", 0), "error_count") > 0 for c in candidates):
        raise ValueError("All training candidates have unresolved evaluation errors; cannot select a finalist.")

    def _key(c: dict[str, Any]) -> tuple[Any, ...]:
        has_err = _strict_nonneg_int(c.get("error_count", 0), "error_count") > 0
        fp = c["train_fp_count"] if "train_fp_count" in c else c["fp_count"]
        run_fp = int(c.get("run_fp_count", 0))
        passed = c["train_passed"] if "train_passed" in c else c["query_passed"]
        if use_trajectory:
            reach = float(c.get("trajectory_reachability", 0.0) or 0.0)
            mrr = float(c.get("step_mrr", 0.0) or 0.0)
            return (has_err, int(fp), run_fp, -int(passed), -reach, -mrr, int(c["total_desc_len"]))
        return (has_err, int(fp), run_fp, -int(passed), int(c["total_desc_len"]))

    return min(candidates, key=_key)


def evaluate_holdout_gate(
    baseline: dict[str, Any],
    finalist: dict[str, Any],
    *,
    use_trajectory: bool = False,
    allow_length_tiebreak: bool = False,
) -> dict[str, Any]:
    """Confirmatory held-out test gate: 0 FP regression + strictly better binary or continuous accuracy (optional trajectory/length tie-breakers)."""
    if not isinstance(baseline, dict) or not isinstance(finalist, dict):
        return {
            "accepted": False,
            "reason": f"Baseline and finalist must be JSON objects (got {type(baseline).__name__}, {type(finalist).__name__}).",
        }
    try:
        b_ec = _strict_nonneg_int(baseline.get("error_count", 0), "baseline error_count")
        f_ec = _strict_nonneg_int(finalist.get("error_count", 0), "finalist error_count")
        b_fp = _strict_nonneg_int(baseline["fp_count"], "baseline fp_count")
        f_fp = _strict_nonneg_int(finalist["fp_count"], "finalist fp_count")
        b_rfp = _strict_nonneg_int(baseline["run_fp_count"], "baseline run_fp_count")
        f_rfp = _strict_nonneg_int(finalist["run_fp_count"], "finalist run_fp_count")
    except (KeyError, ValueError) as exc:
        return {"accepted": False, "reason": str(exc)}
    if b_ec > 0:
        return {"accepted": False, "reason": "Baseline has unresolved worker errors on held-out test."}
    if f_ec > 0:
        return {"accepted": False, "reason": "Finalist has unresolved worker errors on held-out test."}
    if "mode" in baseline or "mode" in finalist:
        b_mode, f_mode = baseline.get("mode"), finalist.get("mode")
        if b_mode not in ("single", "pair") or f_mode not in ("single", "pair") or b_mode != f_mode:
            return {
                "accepted": False,
                "reason": f"Mode mismatch or invalid mode: baseline={b_mode!r} vs finalist={f_mode!r}.",
            }
    for denom, num_key in (("query_total", "query_passed"), ("run_total", "run_correct")):
        in_b, in_f = denom in baseline, denom in finalist
        if not in_b and not in_f:
            continue
        if in_b != in_f:
            return {
                "accepted": False,
                "reason": f"Denominator key {denom} missing on one side: baseline={baseline.get(denom)} vs finalist={finalist.get(denom)}.",
            }
        try:
            b_denom = _strict_nonneg_int(baseline[denom], f"baseline {denom}")
            f_denom = _strict_nonneg_int(finalist[denom], f"finalist {denom}")
            b_num = _strict_nonneg_int(baseline[num_key], f"baseline {num_key}")
            f_num = _strict_nonneg_int(finalist[num_key], f"finalist {num_key}")
        except (KeyError, ValueError) as exc:
            return {"accepted": False, "reason": str(exc)}
        if b_denom <= 0 or f_denom <= 0:
            return {
                "accepted": False,
                "reason": f"Invalid non-positive denominator on {denom}: baseline={b_denom} vs finalist={f_denom}.",
            }
        if b_denom != f_denom:
            return {
                "accepted": False,
                "reason": f"Denominator mismatch on {denom}: baseline={b_denom} vs finalist={f_denom}.",
            }
        if b_num > b_denom or f_num > f_denom:
            return {
                "accepted": False,
                "reason": f"Numerator {num_key} exceeds {denom}: baseline={b_num}/{b_denom} vs finalist={f_num}/{f_denom}.",
            }
        fp_key = "fp_count" if denom == "query_total" else "run_fp_count"
        b_fp_d = b_fp if denom == "query_total" else b_rfp
        f_fp_d = f_fp if denom == "query_total" else f_rfp
        if b_fp_d > b_denom or f_fp_d > f_denom:
            return {
                "accepted": False,
                "reason": f"Numerator {fp_key} exceeds {denom}: baseline={b_fp_d}/{b_denom} vs finalist={f_fp_d}/{f_denom}.",
            }
        if b_num + b_fp_d > b_denom or f_num + f_fp_d > f_denom:
            return {
                "accepted": False,
                "reason": (
                    f"Sum {num_key}+{fp_key} exceeds {denom}: "
                    f"baseline={b_num}+{b_fp_d}/{b_denom} vs finalist={f_num}+{f_fp_d}/{f_denom}."
                ),
            }
    if f_fp > b_fp or f_rfp > b_rfp:
        fp_res: dict[str, Any] = {
            "accepted": False,
            "reason": (
                f"FP regression blocked: query FP {b_fp}->{f_fp}, "
                f"run FP {b_rfp}->{f_rfp}."
            ),
        }
        try:
            fp_res["margin"] = {
                "delta_query_passed": _strict_nonneg_int(finalist["query_passed"], "finalist query_passed")
                - _strict_nonneg_int(baseline["query_passed"], "baseline query_passed"),
                "delta_run_correct": _strict_nonneg_int(finalist["run_correct"], "finalist run_correct")
                - _strict_nonneg_int(baseline["run_correct"], "baseline run_correct"),
                "delta_fp": f_fp - b_fp,
                "delta_run_fp": f_rfp - b_rfp,
            }
        except (KeyError, ValueError):
            pass
        return fp_res

    try:
        f_qp = _strict_nonneg_int(finalist["query_passed"], "finalist query_passed")
        b_qp = _strict_nonneg_int(baseline["query_passed"], "baseline query_passed")
        f_rc = _strict_nonneg_int(finalist["run_correct"], "finalist run_correct")
        b_rc = _strict_nonneg_int(baseline["run_correct"], "baseline run_correct")
        f_len = _strict_nonneg_int(finalist["total_desc_len"], "finalist total_desc_len")
        b_len = _strict_nonneg_int(baseline["total_desc_len"], "baseline total_desc_len")
    except (KeyError, ValueError) as exc:
        return {"accepted": False, "reason": str(exc)}

    margin = {
        "delta_query_passed": f_qp - b_qp,
        "delta_run_correct": f_rc - b_rc,
        "delta_fp": f_fp - b_fp,
        "delta_run_fp": f_rfp - b_rfp,
    }

    if f_qp > b_qp:
        return {"accepted": True, "reason": f"Higher held-out query pass ({b_qp}->{f_qp}) with 0 FP regression.", "margin": margin}
    if f_qp < b_qp:
        return {"accepted": False, "reason": f"Lower held-out query pass ({b_qp}->{f_qp}).", "margin": margin}
    if f_rc > b_rc:
        return {"accepted": True, "reason": f"Tied query pass ({f_qp}), higher continuous run accuracy ({b_rc}->{f_rc}).", "margin": margin}
    if f_rc < b_rc:
        return {"accepted": False, "reason": f"Tied query pass ({f_qp}), lower continuous run accuracy ({b_rc}->{f_rc}).", "margin": margin}
    if f_fp < b_fp:
        return {"accepted": True, "reason": f"Tied accuracy, lower query FP ({b_fp}->{f_fp}).", "margin": margin}
    if f_rfp < b_rfp:
        return {"accepted": True, "reason": f"Tied accuracy, lower run FP ({b_rfp}->{f_rfp}).", "margin": margin}
    if use_trajectory:
        for tkey in ("trajectory_reachability", "step_mrr"):
            if baseline.get(tkey) is None or finalist.get(tkey) is None:
                return {
                    "accepted": False,
                    "reason": f"Missing {tkey} on baseline or finalist with use_trajectory=True.",
                    "margin": margin,
                }
        try:
            f_tr = _as_finite_float(finalist["trajectory_reachability"], "finalist trajectory_reachability")
            b_tr = _as_finite_float(baseline["trajectory_reachability"], "baseline trajectory_reachability")
            f_mrr = _as_finite_float(finalist["step_mrr"], "finalist step_mrr")
            b_mrr = _as_finite_float(baseline["step_mrr"], "baseline step_mrr")
        except ValueError as exc:
            return {"accepted": False, "reason": str(exc), "margin": margin}
        if f_tr > b_tr:
            return {
                "accepted": True,
                "reason": f"Tied accuracy, higher trajectory_reachability ({b_tr}->{f_tr}).",
                "margin": margin,
            }
        if f_tr < b_tr:
            return {
                "accepted": False,
                "reason": f"Tied accuracy, lower trajectory_reachability ({b_tr}->{f_tr}).",
                "margin": margin,
            }
        if f_mrr > b_mrr:
            return {
                "accepted": True,
                "reason": f"Tied accuracy and reachability, higher step_mrr ({b_mrr}->{f_mrr}).",
                "margin": margin,
            }
        if f_mrr < b_mrr:
            return {
                "accepted": False,
                "reason": f"Tied accuracy and reachability, lower step_mrr ({b_mrr}->{f_mrr}).",
                "margin": margin,
            }
    if allow_length_tiebreak and f_len < b_len:
        return {"accepted": True, "reason": f"Tied scores, shorter description wins ({b_len}->{f_len} chars).", "margin": margin}
    return {"accepted": False, "reason": "No improvement over baseline on held-out test.", "margin": margin}
