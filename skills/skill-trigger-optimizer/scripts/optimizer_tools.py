#!/usr/bin/env python3
"""Deterministic helper CLI for the skill-trigger-optimizer companion skill."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_THIS_DIR = str(Path(__file__).resolve().parent)
_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
for _p in (_PLUGIN_ROOT, _THIS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import desc_hygiene  # noqa: E402,F401
from catalog import (  # noqa: E402,F401
    DEFAULT_AUDIT_TOOLS,
    extract_tdd_misrouted,
    load_audit_tools,
    load_catalog,
    rank_competitors_bm25,
    render_catalog_for_rep,
    resolve_owned_targets,
    strip_negative_clauses,
)
from scoring import (  # noqa: E402,F401
    _count_transcript_tool_events,
    _extract_and_validate_run_route,
    _is_tool_event_label,
    _parse_csv_skills,
    _strict_nonneg_int,
    _validate_skill_str_list,
    evaluate_holdout_gate,
    score_batch,
    select_train_finalist,
    verify_worker_transcript,
)
from yaml_rewrite import (  # noqa: E402,F401
    _format_yaml_description_lines,
    apply_description_and_lint,
    check_candidate_hard,
    replace_frontmatter_description,
    run_unslop_advisory,
    unified_diff_text,
)


def cmd_prepare(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    workspace = Path(args.workspace).expanduser() if getattr(args, "workspace", None) else None
    inv, catalog = load_catalog(
        home=home,
        owners=args.owner or [],
        include_disabled=args.include_disabled,
        inventory_path=Path(args.inventory) if args.inventory else None,
        audit_tools_path=Path(args.audit_tools) if args.audit_tools else None,
        harnesses=getattr(args, "harness", "antigravity"),
        workspace=workspace,
    )
    mode, targets = resolve_owned_targets(args.target, inv, catalog)
    target_slugs = {t["slug"] for t in targets}
    target_keys = {(str(t["slug"]).strip().lower(), str(t.get("harness", "")).strip().lower()) for t in targets}
    competitors = rank_competitors_bm25(target_slugs, catalog, top_k=args.top_k, target_keys=target_keys)

    misrouted: list[str] = []
    for tdd_p in args.tdd_json or []:
        misrouted.extend(extract_tdd_misrouted(Path(tdd_p)))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "catalog.json").write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    (out_dir / "competitors.json").write_text(json.dumps(competitors, indent=2), encoding="utf-8")

    fast = bool(getattr(args, "fast", False))
    if fast:
        expected_split = {"train": 8, "test": 4} if mode == "single" else {"train": 10, "test": 6}
    else:
        expected_split = {"train": 12, "test": 8} if mode == "single" else {"train": 15, "test": 9}
    budget = {"max_train_iters": 2 if fast else 4, "holdout_reps": 1 if fast else 3}

    scaffold = {
        "mode": mode,
        "fast": fast,
        "budget": budget,
        "targets": [
            {"slug": t["slug"], "name": t["name"], "path": t["path"], "baseline_description": t["description"]}
            for t in targets
        ],
        "top_competitors": competitors,
        "seeded_misrouted": misrouted,
        "expected_split": expected_split,
        "queries": [],
    }
    (out_dir / "eval_set_scaffold.json").write_text(json.dumps(scaffold, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "OK",
                "mode": mode,
                "fast": fast,
                "budget": budget,
                "expected_split": expected_split,
                "targets": [t["slug"] for t in targets],
                "catalog_count": len(catalog),
                "top_competitors": [c["slug"] for c in competitors],
                "seeded_misrouted_count": len(misrouted),
                "out_dir": str(out_dir),
            },
            indent=2,
        )
    )
    return 0


def cmd_check_candidate(args: argparse.Namespace) -> int:
    hard_errors = check_candidate_hard(
        args.name,
        args.desc,
        audit_tools_path=Path(args.audit_tools) if args.audit_tools else None,
    )
    advisory = run_unslop_advisory(
        baseline_desc=args.baseline_desc or "",
        candidate_desc=args.desc,
        disabled=args.no_unslop,
    )
    ok = len(hard_errors) == 0
    print(
        json.dumps(
            {
                "ok": ok,
                "name": args.name,
                "desc_chars": len(args.desc.strip()),
                "combined_chars": len(args.name) + 2 + len(args.desc.strip()),
                "hard_errors": hard_errors,
                "advisory": advisory,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def cmd_render_catalog(args: argparse.Namespace) -> int:
    catalog = json.loads(Path(args.catalog).read_text(encoding="utf-8-sig"))
    overrides = json.loads(Path(args.overrides).read_text(encoding="utf-8-sig")) if args.overrides else {}
    rendered = render_catalog_for_rep(catalog, overrides, args.query_id, args.rep)
    if args.format == "markdown":
        lines = [f"- {c['name']}: {c['description']}" for c in rendered]
        print("\n".join(lines))
    else:
        print(json.dumps(rendered, indent=2))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    eval_data = json.loads(Path(args.eval_set).read_text(encoding="utf-8-sig"))
    results = json.loads(Path(args.results).read_text(encoding="utf-8-sig"))
    overrides = json.loads(Path(args.overrides).read_text(encoding="utf-8-sig")) if args.overrides else {}
    queries = [q for q in eval_data.get("queries", []) if not args.split or q.get("split") == args.split]
    target_entries = eval_data.get("targets", [])
    targets = [t["name"] for t in target_entries]
    max_turns = args.max_turns if args.max_turns is not None else eval_data.get("max_turns", 3)
    eval_acc = eval_data.get("acceptable_skills")
    if eval_acc is not None:
        eval_acc = _validate_skill_str_list(eval_acc, "eval_set.acceptable_skills")
    else:
        eval_acc = []
    acc_skills = eval_acc + _parse_csv_skills(args.acceptable_skills)
    summary = score_batch(
        eval_data.get("mode", "single"),
        targets,
        queries,
        results,
        max_turns=max_turns,
        acceptable_skills=acc_skills,
        trajectory_enabled=args.trajectory,
    )
    if args.overrides:
        if not isinstance(overrides, dict):
            raise ValueError("overrides must be a JSON object mapping slug/name to description string.")
        for ok, ov in overrides.items():
            if not isinstance(ov, str):
                raise ValueError(f"Override value for {ok!r} must be a string (got {type(ov).__name__}).")
        if overrides:
            known_targets = {t.get("slug", "") for t in target_entries} | {t.get("name", "") for t in target_entries}
            known_targets.discard("")
            unknown_ov = sorted(k for k in overrides if k not in known_targets)
            if unknown_ov:
                raise ValueError(f"Unknown override key(s) not matching any target: {unknown_ov}")
    else:
        overrides = {}

    if args.desc_len is not None:
        total_desc_len = _strict_nonneg_int(args.desc_len, "--desc-len")
    else:
        total_desc_len = 0
        for t in target_entries:
            desc = overrides.get(t.get("slug", ""), overrides.get(t.get("name", ""), t.get("baseline_description", "")))
            total_desc_len += len(str(desc).strip())
    summary["total_desc_len"] = total_desc_len
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 2 if summary["fail_fast"] else 0


def build_rewriter_brief(
    eval_data: dict[str, Any],
    attempts_data: Any,
    competitors_data: Any,
) -> dict[str, Any]:
    """Build a sanitized train-only brief for a fresh Rewriter subagent (no test queries, no paths)."""
    if not isinstance(eval_data, dict):
        raise ValueError(f"eval_set must be a JSON object (got {type(eval_data).__name__}).")
    raw_targets = eval_data.get("targets", [])
    if not isinstance(raw_targets, list):
        raise ValueError("eval_set.targets must be a list.")
    targets = [
        {
            "slug": t.get("slug"),
            "name": t.get("name"),
            "baseline_description": str(t.get("baseline_description", "")),
        }
        for t in raw_targets
        if isinstance(t, dict)
    ]

    raw_queries = eval_data.get("queries", [])
    if not isinstance(raw_queries, list):
        raise ValueError("eval_set.queries must be a list.")
    mode_val = eval_data.get("mode", "single")
    single_target_name: str | None = None
    if mode_val == "single" and targets:
        t0 = targets[0]
        single_target_name = t0.get("name") or t0.get("slug")
    train_queries: dict[str, dict[str, Any]] = {}
    train_acceptable: dict[str, set[str]] = {}
    eval_acc_raw = eval_data.get("acceptable_skills")
    eval_acc_set = (
        {s.strip().lower() for s in eval_acc_raw if isinstance(s, str) and s.strip()}
        if isinstance(eval_acc_raw, list)
        else set()
    )
    for q in raw_queries:
        if not isinstance(q, dict) or q.get("split") != "train":
            continue
        qid = q.get("id")
        if not isinstance(qid, str) or not qid.strip():
            continue
        q_acc_raw = q.get("acceptable_skills")
        if isinstance(q_acc_raw, list):
            train_acceptable[qid] = {s.strip().lower() for s in q_acc_raw if isinstance(s, str) and s.strip()}
        exp_q = q.get("expected")
        if exp_q is None:
            if q.get("should_trigger") is False:
                exp_q = "NONE"
            elif q.get("should_trigger") is True and isinstance(single_target_name, str) and single_target_name:
                exp_q = single_target_name
        entry: dict[str, Any] = {
            "id": qid,
            "expected": exp_q,
            "prompt": str(q.get("prompt", "")),
        }
        if isinstance(q.get("competitor"), str) and q["competitor"].strip():
            entry["competitor"] = q["competitor"].strip()
        if qid in train_queries:
            raise ValueError(f"Duplicate train query id {qid!r} in eval_set.")
        train_queries[qid] = entry

    if isinstance(competitors_data, dict):
        raw_comps = competitors_data.get("top_competitors", competitors_data.get("competitors", []))
    else:
        raw_comps = competitors_data
    if not isinstance(raw_comps, list):
        raise ValueError("competitors must be a JSON list (or object containing top_competitors).")
    top_competitors: list[dict[str, Any]] = []
    for c in raw_comps[:3]:
        if not isinstance(c, dict):
            continue
        comp_out: dict[str, Any] = {
            "slug": c.get("slug"),
            "name": c.get("name"),
            "description": str(c.get("description", "")),
        }
        if "score" in c and isinstance(c["score"], (int, float)) and not isinstance(c["score"], bool):
            comp_out["score"] = c["score"]
        top_competitors.append(comp_out)

    if isinstance(attempts_data, dict):
        raw_attempts = attempts_data.get("attempts", [attempts_data])
    elif isinstance(attempts_data, list):
        raw_attempts = attempts_data
    else:
        raise ValueError("attempts must be a JSON list or object.")
    if not isinstance(raw_attempts, list):
        raise ValueError("attempts.attempts must be a list.")

    target_names_lower = {
        str(t.get("name") or t.get("slug") or "").strip().lower()
        for t in targets
        if str(t.get("name") or t.get("slug") or "").strip()
    }

    sanitized_attempts: list[dict[str, Any]] = []
    for att in raw_attempts:
        if not isinstance(att, dict):
            continue
        att_out: dict[str, Any] = {}
        for k in ("id", "iter", "query_passed", "query_total", "fp_count", "fn_count", "run_correct", "run_fp_count"):
            if k in att:
                att_out[k] = att[k]
        if isinstance(att.get("overrides"), dict):
            att_out["overrides"] = {
                str(ok): str(ov) for ok, ov in att["overrides"].items() if isinstance(ov, str)
            }
        elif isinstance(att.get("description"), str):
            att_out["description"] = att["description"]

        raw_misses = att.get("misses")
        if raw_misses is None:
            if "results" in att:
                raw_misses = att.get("results", [])
            elif "per_query" in att:
                raise ValueError(
                    "Attempt entry contains 'per_query' (raw score output) without 'misses' or 'results'; "
                    "pass train attempt records with 'misses' or 'results'."
                )
            else:
                raw_misses = []
        if not isinstance(raw_misses, list):
            raise ValueError(
                f"Attempt {att.get('id', '?')!r} 'misses' must be a list (got {type(raw_misses).__name__})."
            )
        misses_out: list[dict[str, Any]] = []
        seen_misses: set[tuple[str, Any, Any]] = set()
        max_turns_raw = eval_data.get("max_turns", 3)
        max_turns_val = max_turns_raw if isinstance(max_turns_raw, int) and not isinstance(max_turns_raw, bool) and max_turns_raw > 0 else 3
        traj_enabled = eval_data.get("trajectory_enabled")
        if not isinstance(traj_enabled, bool):
            traj_enabled = None
        for mr in raw_misses:
                if not isinstance(mr, dict):
                    continue
                qid = mr.get("query_id") or mr.get("id")
                if not isinstance(qid, str) or qid not in train_queries:
                    continue
                tq = train_queries[qid]
                routed = mr.get("routed_to")
                status = mr.get("status", "OK")
                status_ok = isinstance(status, str) and status.strip().upper() == "OK"
                exp_val = tq.get("expected")
                if exp_val is None and tq.get("should_trigger") is False:
                    exp_val = "NONE"
                q_acc_set = eval_acc_set | train_acceptable.get(qid, set())
                mr_check = mr if "status" in mr else {**mr, "status": "OK"}
                resolved_route, _ = _extract_and_validate_run_route(
                    mr_check, max_turns_val, q_acc_set, target_names_lower, traj_enabled
                )
                if (
                    resolved_route is None
                    and status_ok
                    and "trajectory" not in mr
                    and (routed is None or (isinstance(routed, str) and not routed.strip()))
                ):
                    resolved_route = "NONE"
                if resolved_route is not None:
                    if isinstance(exp_val, str) and exp_val.strip().upper() == "NONE":
                        routed_match = resolved_route.strip().lower() not in target_names_lower
                    else:
                        routed_match = (
                            resolved_route.strip().lower() == exp_val.strip().lower()
                            if isinstance(exp_val, str)
                            else resolved_route == exp_val
                        )
                    if routed_match:
                        continue
                routed_out = routed if routed is not None else resolved_route
                routed_key = (
                    (type(routed_out).__name__, routed_out)
                    if isinstance(routed_out, (str, int, float, bool, type(None)))
                    else ("json", json.dumps(routed_out, sort_keys=True, default=str))
                )
                status_key = (
                    (type(status).__name__, status)
                    if isinstance(status, (str, int, float, bool, type(None)))
                    else ("json", json.dumps(status, sort_keys=True, default=str))
                )
                sig = (qid, routed_key, status_key)
                if sig in seen_misses:
                    continue
                seen_misses.add(sig)
                miss_entry: dict[str, Any] = {
                    "query_id": qid,
                    "prompt": tq["prompt"],
                    "expected": exp_val,
                    "routed_to": routed_out,
                }
                if not status_ok:
                    miss_entry["status"] = status
                misses_out.append(miss_entry)
        att_out["misses"] = misses_out
        sanitized_attempts.append(att_out)

    return {
        "mode": eval_data.get("mode", "single"),
        "targets": targets,
        "top_competitors": top_competitors,
        "train_queries": list(train_queries.values()),
        "attempts": sanitized_attempts,
    }


def cmd_rewriter_brief(args: argparse.Namespace) -> int:
    eval_data = json.loads(Path(args.eval_set).read_text(encoding="utf-8-sig"))
    attempts_data = json.loads(Path(args.attempts).read_text(encoding="utf-8-sig"))
    competitors_data = json.loads(Path(args.competitors).read_text(encoding="utf-8-sig"))
    brief = build_rewriter_brief(eval_data, attempts_data, competitors_data)
    if args.format == "text":
        lines: list[str] = [f"Mode: {brief['mode']}", "Targets:"]
        for t in brief["targets"]:
            lines.append(f"- {t['name']} ({t['slug']}): {t['baseline_description']}")
        lines.append("Top-3 BM25 Competitors:")
        for c in brief["top_competitors"]:
            lines.append(f"- {c['name']}: {c['description']}")
        lines.append("Train Attempts & Misses:")
        for a in brief["attempts"]:
            label = a.get("id", a.get("iter", "attempt"))
            lines.append(f"- [{label}] passed={a.get('query_passed')} fp={a.get('fp_count')} fn={a.get('fn_count')}")
            for m in a["misses"]:
                st_part = f" status={m['status']!r}" if "status" in m else ""
                lines.append(
                    f"  - {m['query_id']}{st_part} expected={m['expected']!r} routed_to={m['routed_to']!r} prompt={m['prompt']!r}"
                )
        print("\n".join(lines))
    else:
        print(json.dumps(brief, indent=2))
    return 0


def cmd_select(args: argparse.Namespace) -> int:
    use_traj = bool(getattr(args, "trajectory", False))
    allow_len = bool(getattr(args, "allow_length_tiebreak", False))
    if args.mode == "train":
        if not args.candidates:
            raise ValueError("--candidates is required for --mode train.")
        cands = json.loads(Path(args.candidates).read_text(encoding="utf-8-sig"))
        print(json.dumps(select_train_finalist(cands, use_trajectory=use_traj), indent=2))
        return 0
    if not args.baseline or not args.finalist:
        raise ValueError("--baseline and --finalist are required for --mode holdout.")
    base = json.loads(Path(args.baseline).read_text(encoding="utf-8-sig"))
    fin = json.loads(Path(args.finalist).read_text(encoding="utf-8-sig"))
    decision = evaluate_holdout_gate(
        base,
        fin,
        use_trajectory=use_traj,
        allow_length_tiebreak=allow_len,
    )
    print(json.dumps(decision, indent=2))
    return 0 if decision["accepted"] else 1


def cmd_verify_transcript(args: argparse.Namespace) -> int:
    ok, count = verify_worker_transcript(Path(args.path))
    print(
        json.dumps(
            {"ok": ok, "read_file_count": count, "tool_event_count": count, "path": args.path},
            indent=2,
        )
    )
    return 0 if ok else 1


def cmd_diff(args: argparse.Namespace) -> int:
    p = Path(args.skill_path)
    audit_mod = load_audit_tools(Path(args.audit_tools)) if args.audit_tools else None
    before = p.read_bytes().decode("utf-8")
    after = replace_frontmatter_description(before, args.desc, audit_mod)
    print(unified_diff_text(before, after, p.name))
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    res = apply_description_and_lint(
        skill_path=Path(args.skill_path),
        slug=args.slug,
        new_desc=args.desc,
        out_dir=Path(args.out_dir),
        audit_tools_path=Path(args.audit_tools) if args.audit_tools else None,
        home=Path(args.home) if args.home else None,
        owners=args.owner,
        harnesses=getattr(args, "harness", "antigravity"),
        workspace=Path(args.workspace) if getattr(args, "workspace", None) else None,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="optimizer_tools.py",
        description="Deterministic helper CLI for skill-trigger-optimizer.",
    )
    parser.add_argument("--audit-tools", help="Explicit path to skill-plugin-audit/scripts/audit_tools.py")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare", help="Load host catalog, enforce OWNED gate, rank BM25 competitors.")
    p_prep.add_argument("--target", required=True, help="skill:<slug> or pair:<slugA>,<slugB>")
    p_prep.add_argument("--out-dir", required=True, help="Output directory for catalog.json and scaffold")
    p_prep.add_argument("--owner", action="append", default=[], help="Author name for owned local plugins (repeatable)")
    p_prep.add_argument("--inventory", help="Optional pre-generated inventory.json path")
    p_prep.add_argument("--include-disabled", action="store_true", help="Include disabled skills in routing catalog")
    p_prep.add_argument("--tdd-json", action="append", default=[], help="Optional tdd/<slug>.json to seed misrouted queries")
    p_prep.add_argument("--top-k", type=int, default=3, help="Number of BM25 competitors to return (default: 3)")
    p_prep.add_argument("--fast", action="store_true", help="Low-cost mode: smaller eval split (8/4 single, 10/6 pair), <=2 train rewrites, 1 holdout rep.")
    p_prep.add_argument("--home", help="Override home directory for inventory scan")
    p_prep.add_argument("--harness", default="antigravity", help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (default: antigravity)")
    p_prep.add_argument("--workspace", help="Optional workspace directory for project-local harness roots")
    p_prep.set_defaults(func=cmd_prepare)

    p_chk = sub.add_parser("check-candidate", help="Run hard structural gates + optional unslop advisory.")
    p_chk.add_argument("--name", required=True, help="Skill name")
    p_chk.add_argument("--desc", required=True, help="Candidate description string")
    p_chk.add_argument("--baseline-desc", default="", help="Optional baseline description for unslop check")
    p_chk.add_argument("--no-unslop", action="store_true", help="Disable built-in desc_hygiene advisory (flag name kept for backwards compatibility)")
    p_chk.set_defaults(func=cmd_check_candidate)

    p_rc = sub.add_parser("render-catalog", help="Render catalog for a (query_id, rep) pair.")
    p_rc.add_argument("--catalog", required=True, help="Path to catalog.json")
    p_rc.add_argument("--overrides", help="Optional JSON mapping slug/name -> candidate description")
    p_rc.add_argument("--query-id", required=True, help="Query ID for deterministic paired shuffle")
    p_rc.add_argument("--rep", type=int, required=True, help="1-indexed rep number (1=alpha, >=2=shuffled)")
    p_rc.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_rc.set_defaults(func=cmd_render_catalog)

    p_sc = sub.add_parser("score", help="Score routing results JSON against eval_set.json.")
    p_sc.add_argument("--eval-set", required=True, help="Path to eval_set.json")
    p_sc.add_argument("--results", required=True, help="Path to worker results JSON")
    p_sc.add_argument("--split", choices=["train", "test"], help="Filter queries by split")
    p_sc.add_argument("--overrides", help="Optional JSON mapping slug/name -> candidate description (computes total_desc_len)")
    p_sc.add_argument("--desc-len", type=int, help="Optional explicit total_desc_len override")
    p_sc.add_argument("--trajectory", dest="trajectory", action="store_true", default=None, help="Enable multi-step trajectory metrics")
    p_sc.add_argument("--no-trajectory", dest="trajectory", action="store_false", help="Disable multi-step trajectory metrics even when trajectory fields exist")
    p_sc.add_argument("--max-turns", type=int, default=None, help="Maximum turns considered for trajectory metrics (default: eval_set.max_turns or 3)")
    p_sc.add_argument("--acceptable-skills", default=None, help="Optional comma-separated neutral helper/router skills stripped before trajectory scoring")
    p_sc.add_argument("--out", help="Optional path to write score JSON")
    p_sc.set_defaults(func=cmd_score)

    p_vt = sub.add_parser("verify-transcript", help="Verify worker transcript.jsonl has 0 read_file tool calls.")
    p_vt.add_argument("--path", required=True, help="Path to worker transcript.jsonl")
    p_vt.set_defaults(func=cmd_verify_transcript)

    p_rb = sub.add_parser("rewriter-brief", help="Build a sanitized train-only brief for a fresh Rewriter subagent (no test queries, no paths).")
    p_rb.add_argument("--eval-set", required=True, help="Path to eval_set.json")
    p_rb.add_argument("--attempts", required=True, help="Path to train_attempts.json")
    p_rb.add_argument("--competitors", required=True, help="Path to competitors.json")
    p_rb.add_argument("--format", choices=["json", "text"], default="json")
    p_rb.set_defaults(func=cmd_rewriter_brief)

    p_sel = sub.add_parser("select", help="Select train finalist or evaluate held-out test gate.")
    p_sel.add_argument("--mode", choices=["train", "holdout"], required=True)
    p_sel.add_argument("--candidates", help="Train candidates JSON (for --mode train)")
    p_sel.add_argument("--baseline", help="Baseline holdout summary JSON (for --mode holdout)")
    p_sel.add_argument("--finalist", help="Finalist holdout summary JSON (for --mode holdout)")
    p_sel.add_argument("--trajectory", action="store_true", default=False, help="Use trajectory_reachability and step_mrr as tie-breakers after FP and accuracy gates")
    p_sel.add_argument("--allow-length-tiebreak", action="store_true", default=False, help="Accept a shorter candidate description on a full accuracy/FP tie in holdout mode")
    p_sel.set_defaults(func=cmd_select)

    p_diff = sub.add_parser("diff", help="Emit unified diff for a candidate description.")
    p_diff.add_argument("--skill-path", required=True, help="Absolute path to target SKILL.md")
    p_diff.add_argument("--desc", required=True, help="Winning candidate description")
    p_diff.set_defaults(func=cmd_diff)

    p_apply = sub.add_parser("apply", help="Atomically apply winning description and run audit_tools.py lint.")
    p_apply.add_argument("--skill-path", required=True, help="Absolute path to target SKILL.md")
    p_apply.add_argument("--slug", required=True, help="Target skill slug for post-edit lint")
    p_apply.add_argument("--desc", required=True, help="Winning candidate description")
    p_apply.add_argument("--out-dir", required=True, help="Directory to save post_lint_<slug>.json")
    p_apply.add_argument("--owner", action="append", default=[], help="Author name for owned local plugins (repeatable)")
    p_apply.add_argument("--home", help="Override home directory for post-edit lint")
    p_apply.add_argument("--harness", default="antigravity", help="CSV of harnesses (antigravity,claude-code,cursor,codex,gemini-cli) or 'all' (default: antigravity)")
    p_apply.add_argument("--workspace", help="Optional workspace directory for project-local harness roots")
    p_apply.set_defaults(func=cmd_apply)

    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
