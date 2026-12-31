---
name: skill-trigger-optimizer
description: >-
  Use when remediating skill trigger collisions, under-triggering, or
  over-triggering from REMEDIATION_PLAN.md or tuning an owned skill's YAML
  description against the full host catalog (not for read-only audits; use
  skill-plugin-audit instead).
---

# Skill Trigger Optimizer

## Overview
Remediation companion to `skill-plugin-audit`. Tunes an `OWNED` skill's (or pair's) YAML `description` against the full live host catalog using a blinded 60/40 train/test split, paired order shuffling, and a 1-shot held-out gate.

Read [references/eval-schema.md](references/eval-schema.md) before authoring `eval_set.json`, `overrides.json`, or dispatching workers.

## Guardrails
- **Owned Only**: Rejects `THIRD_PARTY_LOCAL`, `MARKETPLACE`, and `BUILTIN` skills; pass `--owner <name>` for owned local plugins. Never edit `REMEDIATION_PLAN.md`.
- **Two Pauses**: Get approval of `eval_set.json` before dispatching workers, and diff approval before `apply`.
- **Strict Blinding**: Never expose test queries or `<OPT_DIR>` paths to the Rewriter. Pick **1 finalist** on train only; use held-out test strictly as a 1-shot gate.
- **No Error Coercion**: Worker crash, invalid route, or `verify-transcript` failure (`read_file_count > 0`) scores `ERROR` (never `False`). Retry once; fail-fast on `>1` `ERROR` (`score` exits `2`).
- **Redirected Boundaries**: Narrow positive scope first; redirect negatives (`not for X; use <competitor> instead`).

## Workflow (`<OPT>` = `python -B <SKILL_DIR>/scripts/optimizer_tools.py`; `<OPT_DIR>` = `<ArtifactDir>/trigger-opt/<slug-or-pair>`)

1. **Prepare**:
   `<OPT> prepare --target <skill:slug|pair:a,b> --out-dir <OPT_DIR> [--fast] [--harness <csv|all>] [--workspace <dir>] [--owner <name>]`
   Outputs `catalog.json`, `competitors.json` (top-3 BM25), and `eval_set_scaffold.json`.
2. **Build & Approve Eval Set**:
   Write `<OPT_DIR>/eval_set.json` per [references/eval-schema.md](references/eval-schema.md) (`12/8` single, `15/9` pair; `--fast`: `8/4`, `10/6`). **Pause** for approval.
3. **Train Hill-Climbing (`iter 0` baseline + `<=4` rewrites [`<=2` `--fast`])**:
   - Build a sanitized train-only brief: `<OPT> rewriter-brief --eval-set <OPT_DIR>/eval_set.json --attempts <OPT_DIR>/train_attempts.json --competitors <OPT_DIR>/competitors.json`.
   - Dispatch a fresh read-only **Rewriter subagent** (`EnableWriteTools: false`, "Do NOT call any tools or read any files") given **only** the `rewriter-brief` output—never `<OPT_DIR>` paths or `eval_set.json`. Run `<OPT> verify-transcript` on its transcript; discard if `read_file_count > 0`.
   - Pre-check each candidate: `<OPT> check-candidate --name <name> --desc "<cand>" --baseline-desc "<base>"`.
   - Render via `render-catalog`, dispatch `<=12` fresh workers (`EnableWriteTools: false`), verify transcripts, and score (`score --split train`). On `100%` train, run `render-catalog --rep 2` and re-score before early-stopping.
   - Pick **1 finalist**: `<OPT> select --mode train --candidates <OPT_DIR>/train_candidates.json [--trajectory]`.
4. **Held-Out Gate (`3` reps/query [`1` `--fast`], baseline vs. finalist)**:
   - Render Rep `1` (alpha) and Reps `2–3` (paired shuffle), score both (`--split test`), and gate:
     `<OPT> select --mode holdout --baseline <base_test.json> --finalist <fin_test.json> [--trajectory] [--allow-length-tiebreak]`.
5. **Diff, Approve & Apply** *(per skill in `pair` mode)*:
   - Run `<OPT> diff`, show scorecard + `margin`, and **pause for approval**.
   - Run `<OPT> apply --skill-path <path> --slug <slug> --desc "<winner>" --out-dir <OPT_DIR>` (runs baseline + post lint; rolls back on FM warnings or new errors). Offer a `skill-plugin-audit` (`standard`) re-audit.
