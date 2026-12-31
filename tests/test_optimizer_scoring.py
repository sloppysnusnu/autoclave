"""Feature-grouped unit tests for skill-trigger-optimizer (batch scoring, trajectory metrics, transcripts, and selection gates)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

from _helpers import (
    OPT_SCRIPTS_DIR as SCRIPTS_DIR,
    PLUGIN_ROOT,
    catalog,
    desc_hygiene,
    optimizer_tools,
    run_optimizer_cli as _run_cli,
    scoring,
    yaml_rewrite,
)
import typing
from lib import yaml_frontmatter


class TestOptimizerScoring(unittest.TestCase):
    def test_verify_worker_transcript_flags_read_file(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "clean.jsonl"
            clean.write_text('{"role": "assistant", "content": "skill-a"}\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(clean), (True, 0))

            dirty = Path(td) / "dirty.jsonl"
            dirty.write_text('{"tool": "read_file", "args": {"Path": "SKILL.md"}}\n', encoding="utf-8")
            ok, cnt = optimizer_tools.verify_worker_transcript(dirty)
            self.assertFalse(ok)
            self.assertGreaterEqual(cnt, 1)

    def test_score_batch_never_coerces_error_to_negative_pass(self):
        import optimizer_tools

        queries = [
            {"id": "q1", "expected": "NONE", "should_trigger": False},
            {"id": "q2", "expected": "NONE", "should_trigger": False},
        ]
        results = [
            {"query_id": "q1", "rep": 1, "status": "ERROR", "routed_to": None},
            {"query_id": "q2", "rep": 1, "status": "ERROR", "routed_to": None},
        ]
        summary = optimizer_tools.score_batch("single", ["target"], queries, results)
        self.assertEqual(summary["error_count"], 2)
        self.assertEqual(summary["query_passed"], 0)
        self.assertTrue(summary["fail_fast"])

    def test_score_batch_pairwise_cross_steal_counts_as_fp_and_miss(self):
        import optimizer_tools

        queries = [
            {"id": "qa", "expected": "skill-a"},
            {"id": "qb", "expected": "skill-b"},
            {"id": "qn", "expected": "NONE"},
        ]
        results = [
            {"query_id": "qa", "rep": 1, "status": "OK", "routed_to": "skill-b"},  # cross-steal -> FP + miss
            {"query_id": "qb", "rep": 1, "status": "OK", "routed_to": "NONE"},     # FN only
            {"query_id": "qn", "rep": 1, "status": "OK", "routed_to": "skill-a"},  # external FP
        ]
        summary = optimizer_tools.score_batch("pair", ["skill-a", "skill-b"], queries, results)
        self.assertEqual(summary["query_passed"], 0)
        self.assertEqual(summary["fp_count"], 2)
        self.assertEqual(summary["fn_count"], 1)

    def test_select_train_finalist_prefers_zero_fp_then_passed_then_shorter(self):
        import optimizer_tools

        cands = [
            {"id": "c1", "train_fp_count": 1, "train_passed": 12, "total_desc_len": 100},
            {"id": "c2", "train_fp_count": 0, "train_passed": 11, "total_desc_len": 200},
            {"id": "c3", "train_fp_count": 0, "train_passed": 11, "total_desc_len": 150},
        ]
        winner = optimizer_tools.select_train_finalist(cands)
        self.assertEqual(winner["id"], "c3")

    def test_evaluate_holdout_gate_blocks_fp_regression_and_breaks_ties_by_continuous_then_length(self):
        import optimizer_tools

        base = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200}

        # FP regression blocked even with higher query_passed
        fp_reg = {"query_passed": 7, "fp_count": 1, "run_correct": 21, "run_fp_count": 1, "total_desc_len": 180}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fp_reg)["accepted"])

        # Tied binary pass, higher continuous run_correct -> accepted
        cont_better = {"query_passed": 6, "fp_count": 0, "run_correct": 20, "run_fp_count": 0, "total_desc_len": 220}
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, cont_better)["accepted"])

        # Full tie -> rejected by default; shorter wins only with allow_length_tiebreak=True
        shorter = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 150}
        res_def = optimizer_tools.evaluate_holdout_gate(base, shorter)
        self.assertFalse(res_def["accepted"])
        self.assertEqual(
            res_def["margin"],
            {"delta_query_passed": 0, "delta_run_correct": 0, "delta_fp": 0, "delta_run_fp": 0},
        )
        res_opt = optimizer_tools.evaluate_holdout_gate(base, shorter, allow_length_tiebreak=True)
        self.assertTrue(res_opt["accepted"])
        self.assertEqual(
            res_opt["margin"],
            {"delta_query_passed": 0, "delta_run_correct": 0, "delta_fp": 0, "delta_run_fp": 0},
        )

        longer = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 250}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, longer, allow_length_tiebreak=True)["accepted"])

    def test_cmd_score_and_cmd_select_holdout_end_to_end_with_total_desc_len(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            eval_path = root / "eval_set.json"
            eval_path.write_text(
                json.dumps(
                    {
                        "mode": "single",
                        "targets": [{"slug": "t", "name": "t", "baseline_description": "Use when old."}],
                        "queries": [
                            {"id": "q1", "split": "test", "expected": "t", "prompt": "p1"},
                            {"id": "q2", "split": "test", "expected": "NONE", "prompt": "p2"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            base_res = root / "base_res.json"
            base_res.write_text(
                json.dumps(
                    [
                        {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"},
                        {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE"},
                    ]
                ),
                encoding="utf-8",
            )
            fin_res = root / "fin_res.json"
            fin_res.write_text(
                json.dumps(
                    [
                        {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "t"},
                        {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE"},
                    ]
                ),
                encoding="utf-8",
            )
            ov_path = root / "ov.json"
            ov_path.write_text(json.dumps({"t": "Use when improved."}), encoding="utf-8")

            base_score = root / "base_score.json"
            fin_score = root / "fin_score.json"
            rc_b, _, _ = _run_cli(["score", "--eval-set", str(eval_path), "--results", str(base_res), "--split", "test", "--out", str(base_score)])
            self.assertEqual(rc_b, 0)
            rc_f, _, _ = _run_cli(["score", "--eval-set", str(eval_path), "--results", str(fin_res), "--split", "test", "--overrides", str(ov_path), "--out", str(fin_score)])
            self.assertEqual(rc_f, 0)
            self.assertEqual(json.loads(base_score.read_text(encoding="utf-8"))["total_desc_len"], len("Use when old."))
            self.assertEqual(json.loads(fin_score.read_text(encoding="utf-8"))["total_desc_len"], len("Use when improved."))
            rc_sel, out_sel, _ = _run_cli(["select", "--mode", "holdout", "--baseline", str(base_score), "--finalist", str(fin_score)])
            self.assertEqual(rc_sel, 0)
            self.assertTrue(json.loads(out_sel)["accepted"])
            # Missing required args for select should fail with exit 1 (ValueError), not TypeError
            rc_bad, _, err_bad = _run_cli(["select", "--mode", "train"])
            self.assertEqual(rc_bad, 1)
            self.assertIn("--candidates", err_bad)

    def test_verify_worker_transcript_ignores_prompt_text_and_cli_works(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            prompt_mentions = Path(td) / "prompt_only.jsonl"
            prompt_mentions.write_text(
                json.dumps({"role": "user", "content": 'Do not call "read_file" on SKILL.md'}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(optimizer_tools.verify_worker_transcript(prompt_mentions), (True, 0))
            rc_ok, out_ok, _ = _run_cli(["verify-transcript", "--path", str(prompt_mentions)])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(out_ok)["ok"])

            real_call = Path(td) / "real_call.jsonl"
            real_call.write_text(
                json.dumps({"role": "assistant", "tool_calls": [{"name": "read_file", "arguments": {}}]}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(optimizer_tools.verify_worker_transcript(real_call), (False, 1))
            rc_fail, out_fail, _ = _run_cli(["verify-transcript", "--path", str(real_call)])
            self.assertEqual(rc_fail, 1)
            self.assertFalse(json.loads(out_fail)["ok"])

    def test_evaluate_holdout_gate_blocks_baseline_errors(self):
        import optimizer_tools

        base = {"query_passed": 5, "fp_count": 0, "run_correct": 15, "run_fp_count": 0, "total_desc_len": 200, "error_count": 1}
        fin = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200, "error_count": 0}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_score_batch_missing_query_counts_as_error_and_partial_error_counts_fp(self):
        import optimizer_tools

        queries = [
            {"id": "q_missing", "expected": "NONE"},
            {"id": "q_partial_fp", "expected": "NONE"},
        ]
        results = [
            {"query_id": "q_partial_fp", "rep": 1, "status": "ERROR", "routed_to": None},
            {"query_id": "q_partial_fp", "rep": 2, "status": "OK", "routed_to": "target"},
            {"query_id": "q_partial_fp", "rep": 3, "status": "OK", "routed_to": "target"},
        ]
        summary = optimizer_tools.score_batch("single", ["target"], queries, results)
        self.assertEqual(summary["error_count"], 2)
        self.assertTrue(summary["fail_fast"])
        self.assertEqual(summary["fp_count"], 1)

    def test_score_batch_rejects_duplicates_unmatched_and_empty(self):
        import optimizer_tools

        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["t"], [], [])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", [], [{"id": "q1", "should_trigger": True}], [])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["t"],
                [{"id": "q1", "expected": "t"}, {"id": "q1", "expected": "NONE"}],
                [],
            )
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["t"],
                [{"id": "q1", "expected": "t"}],
                [{"query_id": "unknown", "rep": 1, "status": "OK", "routed_to": "t"}],
            )

    def test_select_train_finalist_accepts_score_batch_keys_directly(self):
        import optimizer_tools

        cands = [
            {"id": "c1", "fp_count": 0, "query_passed": 10, "total_desc_len": 120},
            {"id": "c2", "fp_count": 0, "query_passed": 11, "total_desc_len": 140},
        ]
        self.assertEqual(optimizer_tools.select_train_finalist(cands)["id"], "c2")

    def test_evaluate_holdout_gate_enforces_denominator_parity(self):
        import optimizer_tools

        base = {"query_passed": 6, "query_total": 8, "fp_count": 0, "run_correct": 18, "run_total": 24, "run_fp_count": 0, "total_desc_len": 200}
        fin = {"query_passed": 7, "query_total": 9, "fp_count": 0, "run_correct": 21, "run_total": 27, "run_fp_count": 0, "total_desc_len": 200}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_verify_worker_transcript_fails_on_corrupt_jsonl_and_nested_tool_use(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            corrupt = Path(td) / "corrupt.jsonl"
            corrupt.write_text("{not valid json\n", encoding="utf-8")
            self.assertFalse(optimizer_tools.verify_worker_transcript(corrupt)[0])

            nested = Path(td) / "nested.jsonl"
            nested.write_text(
                json.dumps({"role": "assistant", "content": [{"type": "tool_use", "name": "read_file"}]}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(optimizer_tools.verify_worker_transcript(nested), (False, 1))

    def test_select_train_finalist_penalizes_errors_and_gate_rejects_partial_or_zero_denominators(self):
        import optimizer_tools

        cands = [
            {"id": "err", "error_count": 1, "fp_count": 0, "query_passed": 12, "total_desc_len": 100},
            {"id": "ok", "error_count": 0, "fp_count": 1, "query_passed": 10, "total_desc_len": 200},
        ]
        self.assertEqual(optimizer_tools.select_train_finalist(cands)["id"], "ok")

        base = {"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200}
        fin = {"query_passed": 7, "fp_count": 0, "run_correct": 21, "run_fp_count": 0, "total_desc_len": 200}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate({**base, "query_total": 8}, fin)["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, {**fin, "run_total": 24})["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate({**base, "query_total": 0}, {**fin, "query_total": 0})["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate({**base, "run_total": 0}, {**fin, "run_total": 0})["accepted"])
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_round19_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript: rejects non-dict JSON, invalid UTF-8, any tool call, non-dict function
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            p.write_text('null\n[]\n123\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (False, 0))
            p.write_bytes(b'{"role": "assistant", "content": "\xff\xfe"}\n')
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (False, 0))
            p.write_text('{"tool_calls": [{"function": "read_file"}]}\n', encoding="utf-8")
            ok_fn, cnt_fn = optimizer_tools.verify_worker_transcript(p)
            self.assertFalse(ok_fn)
            self.assertEqual(cnt_fn, 1)
            p.write_text('{"type": "tool_use", "name": "default_api:read_file"}\n', encoding="utf-8")
            self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0])
            p.write_text('{"tool_calls": [{"name": "run_command"}]}\n', encoding="utf-8")
            self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0])

        # 2. score_batch: OK with null/missing routed_to counts as error (not NONE)
        summary = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "NONE"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": None}],
        )
        self.assertEqual(summary["error_count"], 1)
        self.assertEqual(summary["query_passed"], 0)

        # 3. strip_negative_clauses: dots in versions/filenames, curly apostrophe, nested parens
        stripped = optimizer_tools.strip_negative_clauses(
            "Use when editing Rust crates; not for Minecraft 1.12.2 Forge mods or audit_tools.py."
        )
        self.assertNotIn("12.2", stripped)
        self.assertNotIn("audit_tools", stripped)
        self.assertNotIn("profiling", optimizer_tools.strip_negative_clauses("Use for Rust (not for Python (3.12) profiling or flamegraphs)."))
        self.assertNotIn("legacy", optimizer_tools.strip_negative_clauses("Use for Rust; don\u2019t use for legacy code."))

        # 4. resolve_owned_targets: rejects pair:<slug>,<name> pointing to same skill
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "SKILL.md"
            sp.write_text("---\nname: my-name\ndescription: Use when testing.\n---\n", encoding="utf-8")
            cat = [{"slug": "my-slug", "name": "my-name", "description": "Use when testing.", "path": str(sp), "ownership": "OWNED", "enabled": True}]
            inv = {"skills": cat}
            with self.assertRaises(ValueError):
                optimizer_tools.resolve_owned_targets("pair:my-slug,my-name", inv, cat)

        # 5. replace_frontmatter_description: rejects empty desc and duplicate description keys
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: old\n---\n", "")
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: a\ndescription: b\n---\n", "Use when testing.")

        # 6. check_candidate_hard: rejects Unicode line separator U+2028
        errs = optimizer_tools.check_candidate_hard("demo", "Use when testing\u2028line break.")
        self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in errs))

    def test_round20_optimizer_regressions(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()

        # 1. HIGH: replace_frontmatter_description consumes column-0 multiline quoted desc & checks parse errors
        raw_mq = '---\nname: demo\ndescription: "Line one\nline two"\nextra: keep\n---\n# Body\n'
        updated_mq = optimizer_tools.replace_frontmatter_description(raw_mq, "Use when testing.", audit_mod)
        m_mq, _, errs_mq = audit_mod.parse_frontmatter_mapping(updated_mq)
        self.assertEqual(errs_mq, [])
        self.assertEqual(m_mq["description"], "Use when testing.")
        self.assertEqual(m_mq["extra"], "keep")

        # 2. HIGH: verify_worker_transcript catches nested message.content, Gemini functionCall, tool_result, role=tool, non-list tool_calls
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for payload in (
                {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "name": "read_file"}]}},
                {"candidates": [{"content": {"parts": [{"functionCall": {"name": "read_file", "args": {}}}]}}]},
                {"type": "function_call", "name": "read_file", "arguments": "{}"},
                {"type": "tool_result", "tool_use_id": "1", "content": "SKILL.md contents"},
                {"role": "tool", "content": "SKILL.md contents"},
                {"role": "assistant", "tool_calls": [{"id": "call_1"}]},
                {"role": "assistant", "tool_calls": {"name": "read_file"}},
            ):
                p.write_text(json.dumps(payload) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {payload}")

        # 4. MEDIUM: score_batch rejects duplicate (query_id, rep)
        dup_sum = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"},
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "demo"},
            ],
        )
        self.assertEqual(dup_sum["error_count"], 1)
        self.assertEqual(dup_sum["query_passed"], 0)

        # 5. MEDIUM: select_train_finalist raises when all errored and penalizes run_fp_count
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "e1", "error_count": 2, "fp_count": 0, "query_passed": 5, "total_desc_len": 100},
                {"id": "e2", "error_count": 1, "fp_count": 0, "query_passed": 5, "total_desc_len": 100},
            ])
        win = optimizer_tools.select_train_finalist([
            {"id": "steal", "error_count": 0, "fp_count": 0, "run_fp_count": 2, "query_passed": 5, "total_desc_len": 110},
            {"id": "clean", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "total_desc_len": 120},
        ])
        self.assertEqual(win["id"], "clean")

        # 6. MEDIUM: replace_frontmatter_description rejects embedded newlines
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: old\n---\n", "Use when A.\nInjected: yes", audit_mod)

        # 8. LOW: strip_negative_clauses handles ", not for" and leading "Not for"
        self.assertNotIn("profiling", optimizer_tools.strip_negative_clauses("Use when editing Rust crates, not for Python profiling."))
        s_lead = optimizer_tools.strip_negative_clauses("Not for Python profiling; use when editing Rust crates.")
        self.assertNotIn("profiling", s_lead)
        self.assertIn("Rust", s_lead)

        # 9. LOW: check_candidate_hard rejects multiline/injected name
        self.assertTrue(len(optimizer_tools.check_candidate_hard("foo\ninjected: bar", "Use when testing.")) >= 1)

    def test_round21_optimizer_regressions(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()

        # 1 & 3 & 5. verify_worker_transcript: new tool event shapes, null tool/tool_name no FP, \u2028 in JSON string
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"type": "tool_call", "name": "read_file", "args": {}},
                {"role": "assistant", "tool_call": {"name": "read_file", "args": {}}},
                {"role": "assistant", "function_calls": [{"name": "read_file"}]},
                {"role": "function", "name": "read_file", "content": "file contents"},
                {"type": "mcp_tool_use", "name": "read_file"},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")
            p.write_text('{"role": "assistant", "content": "skill-a", "tool": null, "tool_name": null}\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (True, 0))
            p.write_text('{"role": "assistant", "content": "skill-a\u2028"}\n', encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(p), (True, 0))

        # 2. replace_frontmatter_description preserves body when quoted desc contains column-0 ---
        raw_dash = '---\nname: demo\ndescription: "line1\n---\nline2"\nextra: keep\n---\n# Body\n'
        upd_dash = optimizer_tools.replace_frontmatter_description(raw_dash, "Use when testing.", audit_mod)
        m_d, _, e_d = audit_mod.parse_frontmatter_mapping(upd_dash)
        self.assertEqual(e_d, [])
        self.assertEqual(m_d["description"], "Use when testing.")
        self.assertEqual(m_d["extra"], "keep")
        self.assertTrue(upd_dash.endswith("---\n# Body\n"))

        # 4. score_batch rejects duplicate missing rep & unhashable rep
        s_dup = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [
                {"query_id": "q1", "status": "OK", "routed_to": "demo"},
                {"query_id": "q1", "status": "OK", "routed_to": "demo"},
            ],
        )
        self.assertEqual(s_dup["error_count"], 1)
        s_unh = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [{"query_id": "q1", "rep": [1], "status": "OK", "routed_to": "demo"}],
        )
        self.assertEqual(s_unh["error_count"], 1)

        # 6. check_candidate_hard rejects empty name and trailing newline in desc
        self.assertTrue(any(e["code"] == "NAME_EMPTY" for e in optimizer_tools.check_candidate_hard("", "Use when testing.")))
        self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in optimizer_tools.check_candidate_hard("demo", "Use when testing.\n")))

        # 8. strip_negative_clauses preserves positive clause inside mixed parenthetical
        s_mix = optimizer_tools.strip_negative_clauses("Use when editing code (use when foo; not for bar).")
        self.assertIn("foo", s_mix)
        self.assertNotIn("bar", s_mix)

    def test_round22_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript catches camelCase, dict tool, server_tool_use, toolUse, toolResult
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"role": "assistant", "toolCalls": [{"name": "read_file"}]},
                {"role": "assistant", "functionCalls": [{"name": "read_file"}]},
                {"role": "assistant", "tool": {"name": "read_file"}},
                {"role": "assistant", "content": [{"type": "server_tool_use", "name": "read_file"}]},
                {"role": "assistant", "toolUse": {"name": "read_file"}},
                {"role": "user", "toolResult": {"content": "secret"}},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 2. score_batch rejects typoed expected value
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["my-skill"],
                [{"id": "q1", "expected": "my-skil"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"}],
            )

        # 3 & 4. score_batch catches int/str rep duplicate and omitted status
        s_rep = optimizer_tools.score_batch(
            "single",
            ["my-skill"],
            [{"id": "q1", "expected": "my-skill"}],
            [
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "my-skill"},
                {"query_id": "q1", "rep": "1", "status": "OK", "routed_to": "NONE"},
            ],
        )
        self.assertEqual(s_rep["error_count"], 1)
        s_nost = optimizer_tools.score_batch(
            "single",
            ["my-skill"],
            [{"id": "q1", "expected": "my-skill"}],
            [{"query_id": "q1", "rep": 1, "routed_to": "my-skill"}],
        )
        self.assertEqual(s_nost["error_count"], 1)

    def test_round23_optimizer_regressions(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()

        # 1. replace_frontmatter_description ignores description: inside earlier multiline quoted or flow values
        raw1 = '---\nname: demo\nnotes: "first line\ndescription: fake\nlast line"\ndescription: real desc\n---\n# Body\n'
        upd1 = optimizer_tools.replace_frontmatter_description(raw1, "Use when testing.", audit_mod)
        m1, _, e1 = audit_mod.parse_frontmatter_mapping(upd1)
        self.assertEqual(e1, [])
        self.assertEqual(m1["description"], "Use when testing.")

        raw3 = "---\nname: demo\nmeta: {\ndescription: nested\n}\ndescription: real desc\n---\n# Body\n"
        upd3 = optimizer_tools.replace_frontmatter_description(raw3, "Use when testing.", audit_mod)
        m3, _, e3 = audit_mod.parse_frontmatter_mapping(upd3)
        self.assertEqual(e3, [])
        self.assertEqual(m3["description"], "Use when testing.")

        # 2. verify_worker_transcript catches OpenAI Responses API & event: tool_call shapes
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"type": "function_call_output", "call_id": "call_1", "output": "SKILL.md content"},
                {"type": "mcp_call", "name": "read_file", "arguments": "{}"},
                {"type": "mcp_tool_call", "name": "read_file", "arguments": "{}"},
                {"type": "server_tool_call", "name": "read_file"},
                {"type": "tool_invocation", "name": "read_file"},
                {"event": "tool_call", "name": "read_file"},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 3 & 4. LF frontmatter preserved with CRLF body; YAML special literals wrapped in block scalar
        raw_mix = "---\nname: demo\ndescription: old\n---\n# Body\r\nLine 2\r\n"
        upd_mix = optimizer_tools.replace_frontmatter_description(raw_mix, "Use when testing.", audit_mod)
        self.assertIn("description: Use when testing.\n---\n", upd_mix)
        self.assertTrue(optimizer_tools._format_yaml_description_lines("null", "\n")[0].startswith("description: >-"))

        # 5. score_batch collides rep="" with rep=None
        s_empty_rep = optimizer_tools.score_batch(
            "single",
            ["t"],
            [{"id": "q1", "expected": "t"}],
            [
                {"query_id": "q1", "rep": "", "status": "OK", "routed_to": "t"},
                {"query_id": "q1", "rep": None, "status": "OK", "routed_to": "t"},
            ],
        )
        self.assertEqual(s_empty_rep["error_count"], 1)

    def test_round24_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript catches camelCase event labels, toolName, kind, tool_output, tool_use_id
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"role": "assistant", "content": [{"type": "toolUse", "name": "read_file"}]},
                {"role": "assistant", "content": [{"type": "toolCall", "name": "read_file"}]},
                {"role": "user", "content": [{"type": "toolResult", "toolUseId": "1", "content": "ok"}]},
                {"role": "assistant", "content": [{"type": "functionCall", "name": "read_file"}]},
                {"role": "user", "content": [{"type": "functionResponse", "name": "read_file"}]},
                {"role": "assistant", "toolName": "read_file", "args": {}},
                {"kind": "tool_call", "name": "read_file"},
                {"type": "tool_output", "output": "SKILL.md"},
                {"tool_use_id": "toolu_123", "content": "SKILL.md"},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 2. rank_competitors_bm25 rejects negative top_k
        cat = [
            {"slug": "t", "name": "t", "description": "Use when python"},
            {"slug": "a", "name": "a", "description": "Use when python"},
        ]
        with self.assertRaises(ValueError):
            optimizer_tools.rank_competitors_bm25({"t"}, cat, top_k=-1)

        # 3. strip_negative_clauses preserves positive clause in negation-leading paren & strips 'use X instead'
        s1 = optimizer_tools.strip_negative_clauses("Use for Python (not for Java; also handles Go).")
        self.assertIn("Go", s1)
        self.assertNotIn("Java", s1)
        s2 = optimizer_tools.strip_negative_clauses("Use for Python, not for Rust; use rust-skill instead.")
        self.assertNotIn("rust", s2.lower())

    def test_round25_optimizer_regressions(self):
        import optimizer_tools

        # 1. verify_worker_transcript: exact tool/function labels, tool_request/response, container & scalar keys, list tool
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.jsonl"
            for bad in (
                {"type": "tool", "name": "read_file"},
                {"event": "function", "name": "read_file"},
                {"kind": "tool_request", "name": "read_file"},
                {"type": "tool_response", "content": "ok"},
                {"type": "function_result", "content": "ok"},
                {"type": "mcp_result", "content": "ok"},
                {"tool_results": [{"content": "ok"}]},
                {"tool_outputs": [{"content": "ok"}]},
                {"function_responses": [{"content": "ok"}]},
                {"tool_uses": [{"name": "read_file"}]},
                {"tool_output": "ok"},
                {"tool_response": "ok"},
                {"call_id": "call_123"},
                {"tool": ["read_file"]},
            ):
                p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
                self.assertFalse(optimizer_tools.verify_worker_transcript(p)[0], f"missed: {bad}")

        # 2. score_batch validates mode
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "Pair",
                ["a", "b"],
                [{"id": "q1", "expected": "a"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "b"}],
            )

        # 3. render_catalog_for_rep rejects unknown override keys
        with self.assertRaises(ValueError):
            optimizer_tools.render_catalog_for_rep(
                [{"slug": "demo", "name": "demo", "description": "Use when testing."}],
                {"demoo": "Typo override"},
                "q1",
                1,
            )

        # 4. select_train_finalist & evaluate_holdout_gate reject negative error_count and mismatched mode
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "c1", "error_count": -1, "fp_count": 0, "query_passed": 5, "total_desc_len": 50},
            ])
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "c1", "mode": "single", "error_count": 0, "fp_count": 0, "query_passed": 5, "total_desc_len": 50},
                {"id": "c2", "mode": "pair", "error_count": 0, "fp_count": 0, "query_passed": 5, "total_desc_len": 50},
            ])
        gate_neg = optimizer_tools.evaluate_holdout_gate(
            {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100},
            {"error_count": -1, "fp_count": 0, "run_fp_count": 0, "query_passed": 6, "run_correct": 18, "total_desc_len": 100},
        )
        self.assertFalse(gate_neg["accepted"])
        gate_mode = optimizer_tools.evaluate_holdout_gate(
            {"mode": "single", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100},
            {"mode": "pair", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 6, "run_correct": 18, "total_desc_len": 100},
        )
        self.assertFalse(gate_mode["accepted"])

        # 5. check_candidate_hard rejects NUL, BOM, and leading/trailing whitespace in name
        for bad_name in (" demo", "demo ", "\ufeffdemo", "de\x00mo"):
            errs = optimizer_tools.check_candidate_hard(bad_name, "Use when testing.")
            self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in errs), repr(bad_name))

        # 6. score_batch normalizes rep 1 vs "01" and requires bool should_trigger
        s_rep01 = optimizer_tools.score_batch(
            "single",
            ["demo"],
            [{"id": "q1", "expected": "demo"}],
            [
                {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "demo"},
                {"query_id": "q1", "rep": "01", "status": "OK", "routed_to": "demo"},
            ],
        )
        self.assertEqual(s_rep01["error_count"], 1)
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["demo"],
                [{"id": "q1", "should_trigger": "false"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "demo"}],
            )

    def test_single_turn_backwards_compatibility_and_no_trajectory_off_switch(self):
        import optimizer_tools

        queries = [
            {"id": "q1", "expected": "skill-a"},
            {"id": "q2", "expected": "NONE"},
        ]
        single_results = [
            {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a"},
            {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE"},
        ]
        s_single = optimizer_tools.score_batch("single", ["skill-a"], queries, single_results)
        self.assertNotIn("entrypoint_accuracy", s_single)
        self.assertNotIn("trajectory_reachability", s_single)
        self.assertNotIn("step_mrr", s_single)
        self.assertNotIn("skill_redundancy", s_single)

        # Explicit off switch suppresses trajectory metrics even when trajectory field is present
        traj_results = [
            {"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": ["skill-a"]},
            {"query_id": "q2", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": []},
        ]
        s_off = optimizer_tools.score_batch(
            "single", ["skill-a"], queries, traj_results, trajectory_enabled=False
        )
        self.assertNotIn("trajectory_reachability", s_off)
        self.assertEqual(s_off["query_passed"], 2)

    def test_trajectory_metrics_acceptable_skills_max_turns_mrr_and_none_redundancy(self):
        import optimizer_tools

        queries = [
            {"id": "q_turn1", "expected": "skill-a"},      # helper stripped -> hit at step 1 (MRR 1.0, red 0)
            {"id": "q_turn2", "expected": "skill-a"},      # hit at step 2 (MRR 0.5, red 1)
            {"id": "q_bound", "expected": "skill-a"},      # hit at turn 4 > max_turns=3 -> miss (MRR 0.0)
            {"id": "q_none_clean", "expected": "NONE"},    # helper stripped -> filtered [] (red 0)
            {"id": "q_none_noisy", "expected": "NONE"},    # 2 non-target skills -> filtered len 2 (red 2)
        ]
        results = [
            {"query_id": "q_turn1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": ["router-helper", "skill-a"]},
            {"query_id": "q_turn2", "rep": 1, "status": "OK", "routed_to": "other-x", "trajectory": ["other-x", "skill-a"]},
            {"query_id": "q_bound", "rep": 1, "status": "OK", "routed_to": "other-1", "trajectory": ["other-1", "other-2", "other-3", "skill-a"]},
            {"query_id": "q_none_clean", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": ["router-helper"]},
            {"query_id": "q_none_noisy", "rep": 1, "status": "OK", "routed_to": "other-1", "trajectory": ["other-1", "other-2"]},
        ]
        s = optimizer_tools.score_batch(
            "single",
            ["skill-a"],
            queries,
            results,
            max_turns=3,
            acceptable_skills=["router-helper"],
        )
        by_q = {pq["query_id"]: pq for pq in s["per_query"]}
        # q_turn1: acceptable skill stripped -> step 1 exact match
        self.assertEqual(by_q["q_turn1"]["entrypoint_accuracy"], 1.0)
        self.assertEqual(by_q["q_turn1"]["trajectory_reachability"], 1.0)
        self.assertEqual(by_q["q_turn1"]["step_mrr"], 1.0)
        self.assertEqual(by_q["q_turn1"]["skill_redundancy"], 0.0)
        # q_turn2: off-by-one check -> step_index=2 -> step_mrr=0.5, redundancy=1
        self.assertEqual(by_q["q_turn2"]["entrypoint_accuracy"], 0.0)
        self.assertEqual(by_q["q_turn2"]["trajectory_reachability"], 1.0)
        self.assertEqual(by_q["q_turn2"]["step_mrr"], 0.5)
        self.assertEqual(by_q["q_turn2"]["skill_redundancy"], 1.0)
        # q_bound: skill-a at turn 4 exceeds max_turns=3 -> miss
        self.assertEqual(by_q["q_bound"]["trajectory_reachability"], 0.0)
        self.assertEqual(by_q["q_bound"]["step_mrr"], 0.0)
        self.assertEqual(by_q["q_bound"]["skill_redundancy"], 2.0)
        # q_none_clean vs q_none_noisy: NONE redundancy = len(filtered_seq)
        self.assertIsNone(by_q["q_none_clean"]["step_mrr"])
        self.assertEqual(by_q["q_none_clean"]["skill_redundancy"], 0.0)
        self.assertEqual(by_q["q_none_noisy"]["skill_redundancy"], 2.0)
        self.assertEqual(by_q["q_none_noisy"]["trajectory_reachability"], 1.0)

        # Aggregate checks: step_mrr averaged over 3 positive runs = (1.0 + 0.5 + 0.0) / 3 = 0.5
        self.assertEqual(s["step_mrr"], 0.5)
        self.assertEqual(s["trajectory_reachability"], 0.8)  # 4/5
        self.assertEqual(s["entrypoint_accuracy"], 0.6)      # 3/5 (q_turn1 + 2 clean NONEs)
        self.assertEqual(s["skill_redundancy"], 1.0)         # (0 + 1 + 2 + 0 + 2) / 5

        # Increasing max_turns to 4 reaches q_bound at step 4 (step_mrr = 0.25)
        s4 = optimizer_tools.score_batch(
            "single", ["skill-a"], queries, results, max_turns=4, acceptable_skills=["router-helper"]
        )
        by_q4 = {pq["query_id"]: pq for pq in s4["per_query"]}
        self.assertEqual(by_q4["q_bound"]["trajectory_reachability"], 1.0)
        self.assertEqual(by_q4["q_bound"]["step_mrr"], 0.25)

        # Fail-fast on invalid max_turns and malformed trajectory
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["skill-a"], queries[:1], results[:1], max_turns=0)
        bad_traj = [{"query_id": "q_turn1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": "not-a-list"}]
        s_bad = optimizer_tools.score_batch("single", ["skill-a"], queries[:1], bad_traj)
        self.assertEqual(s_bad["error_count"], 1)

    def test_select_train_and_holdout_trajectory_tie_breakers_preserve_fp_gate(self):
        import optimizer_tools

        # Train: 0 FP beats higher reachability; on FP + passed tie, reachability then step_mrr beats shorter len
        cands = [
            {"id": "c_fp", "fp_count": 1, "run_fp_count": 1, "query_passed": 12, "trajectory_reachability": 1.0, "step_mrr": 1.0, "total_desc_len": 50},
            {"id": "c_low_reach", "fp_count": 0, "run_fp_count": 0, "query_passed": 10, "trajectory_reachability": 0.7, "step_mrr": 0.9, "total_desc_len": 80},
            {"id": "c_hi_reach_lo_mrr", "fp_count": 0, "run_fp_count": 0, "query_passed": 10, "trajectory_reachability": 0.9, "step_mrr": 0.6, "total_desc_len": 90},
            {"id": "c_hi_reach_hi_mrr", "fp_count": 0, "run_fp_count": 0, "query_passed": 10, "trajectory_reachability": 0.9, "step_mrr": 0.85, "total_desc_len": 120},
        ]
        # Without --trajectory: shorter description wins among 0-FP tied candidates
        self.assertEqual(optimizer_tools.select_train_finalist(cands, use_trajectory=False)["id"], "c_low_reach")
        # With --trajectory: 0-FP gate preserved, then higher reachability + higher step_mrr wins
        self.assertEqual(optimizer_tools.select_train_finalist(cands, use_trajectory=True)["id"], "c_hi_reach_hi_mrr")

        # Holdout: FP regression still blocked even when trajectory_reachability improves
        base = {
            "error_count": 0, "fp_count": 0, "run_fp_count": 0,
            "query_passed": 6, "query_total": 8, "run_correct": 18, "run_total": 24,
            "trajectory_reachability": 0.75, "step_mrr": 0.6, "total_desc_len": 100,
        }
        fp_reg = dict(base, fp_count=1, run_fp_count=1, trajectory_reachability=1.0, step_mrr=1.0)
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fp_reg, use_trajectory=True)["accepted"])

        # Holdout: tied accuracy -> higher trajectory_reachability wins when use_trajectory=True
        fin_reach = dict(base, trajectory_reachability=0.9, total_desc_len=120)
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, fin_reach, use_trajectory=False)["accepted"])
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin_reach, use_trajectory=True)["accepted"])

        # Holdout: tied accuracy & reachability -> higher step_mrr wins when use_trajectory=True
        fin_mrr = dict(base, step_mrr=0.85, total_desc_len=120)
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin_mrr, use_trajectory=True)["accepted"])

        # CLI smoke test for score --max-turns --acceptable-skills and select --trajectory
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ev = root / "eval.json"
            ev.write_text(json.dumps({
                "mode": "single",
                "max_turns": 3,
                "acceptable_skills": ["helper"],
                "targets": [{"slug": "s", "name": "s", "baseline_description": "Use when testing."}],
                "queries": [{"id": "q1", "split": "test", "expected": "s"}],
            }), encoding="utf-8")
            res = root / "res.json"
            res.write_text(json.dumps([
                {"query_id": "q1", "rep": 1, "status": "OK", "trajectory": ["helper", "s"]},
            ]), encoding="utf-8")
            out = root / "score.json"
            rc, _, _ = _run_cli(["score", "--eval-set", str(ev), "--results", str(res), "--split", "test", "--out", str(out)])
            self.assertEqual(rc, 0)
            scored = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(scored["entrypoint_accuracy"], 1.0)
            self.assertEqual(scored["step_mrr"], 1.0)

    def test_harden_r1_optimizer_regressions(self):
        import optimizer_tools

        # 1. _count_transcript_tool_events catches tool_invocations, tool_invocation, mcp_calls, mcp_results
        for payload in (
            {"tool_invocations": [{"name": "read_file"}]},
            {"tool_invocation": {"name": "read_file"}},
            {"mcp_calls": [{"name": "read_file"}]},
            {"mcp_results": [{"content": "ok"}]},
        ):
            self.assertGreater(optimizer_tools._count_transcript_tool_events(payload), 0, payload)

        # 2. select_train_finalist & evaluate_holdout_gate reject float error_count and negative fp_count
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "error_count": 0.5, "fp_count": 0, "query_passed": 12, "total_desc_len": 100},
                {"id": "b", "error_count": 0, "fp_count": 0, "query_passed": 10, "total_desc_len": 100},
            ])
        base = {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100}
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, dict(base, error_count=0.9, query_passed=7, run_correct=21))["accepted"])
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base, dict(base, fp_count=-1, query_passed=7, run_correct=21))["accepted"])

        # 3. score_batch rejects omitted expected with should_trigger=True in pair mode
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "pair",
                ["skill-a", "skill-b"],
                [{"id": "q1", "split": "train", "should_trigger": True}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a"}],
            )

    def test_harden_r2_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. evaluate_holdout_gate requires trajectory key parity when use_trajectory=True
        base_no_traj = {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": 5, "run_correct": 15, "total_desc_len": 100}
        fin_with_traj = dict(base_no_traj, trajectory_reachability=0.5, step_mrr=0.5, total_desc_len=150)
        self.assertFalse(optimizer_tools.evaluate_holdout_gate(base_no_traj, fin_with_traj, use_trajectory=True)["accepted"])

        # 2. desc_hygiene flags isolated Title Case slop words
        slop = desc_hygiene.lint_description("Use when building Robust, Seamless, Vibrant tools.")
        self.assertEqual(len(slop["slop_findings"]), 3)

        # 3. select_train_finalist & evaluate_holdout_gate reject bool in numeric count fields
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_passed": True, "total_desc_len": 50},
            ])
        self.assertFalse(
            optimizer_tools.evaluate_holdout_gate(
                dict(base_no_traj, query_total=True, run_total=True),
                dict(base_no_traj, query_total=1, run_total=1, total_desc_len=50),
            )["accepted"]
        )

        # 4. replace_frontmatter_description rejects trailing newline like check_candidate_hard
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description("---\nname: demo\ndescription: old\n---\n", "Use when testing.\n")

    def test_harden_r3_optimizer_regressions(self):
        import optimizer_tools

        # 1. select_train_finalist raises ValueError (not KeyError) when fp_count or query_passed is omitted
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([{"query_passed": 10, "total_desc_len": 100}])
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([{"fp_count": 0, "total_desc_len": 100}])

        # 2. render_catalog_for_rep rejects non-string override values
        with self.assertRaises(ValueError):
            optimizer_tools.render_catalog_for_rep(
                [{"slug": "s1", "name": "s1", "description": "Use when foo."}],
                {"s1": None},
                "q1",
                1,
            )

        # 3. select_train_finalist(..., use_trajectory=True) rejects missing trajectory metrics
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist(
                [{"id": "a", "fp_count": 0, "query_passed": 10, "total_desc_len": 100}],
                use_trajectory=True,
            )

        # 4. evaluate_holdout_gate credits strict run_fp_count reduction on tied accuracy
        base = {"mode": "pair", "query_total": 9, "run_total": 27, "error_count": 0, "fp_count": 1, "run_fp_count": 2, "query_passed": 6, "run_correct": 18, "total_desc_len": 200}
        fin = dict(base, run_fp_count=0)
        self.assertTrue(optimizer_tools.evaluate_holdout_gate(base, fin)["accepted"])

    def test_harden_r4_optimizer_regressions(self):
        import optimizer_tools

        # 1. replace_frontmatter_description rejects NUL byte
        with self.assertRaises(ValueError):
            optimizer_tools.replace_frontmatter_description(
                "---\nname: foo\ndescription: Use when old.\n---\nBody\n",
                "Use when testing\x00bad.",
            )

        # 2. score_batch handles Unicode superscript digit in rep without crashing
        res = optimizer_tools.score_batch(
            "single",
            ["foo"],
            [{"id": "q1", "expected": "foo"}],
            [{"query_id": "q1", "rep": "\u00b2", "status": "OK", "routed_to": "foo"}],
        )
        self.assertEqual(res["query_passed"], 1)

        # 3. cmd_score rejects negative --desc-len
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev = root / "eval.json"
            ev.write_text(json.dumps({
                "mode": "single",
                "targets": [{"slug": "s", "name": "s", "baseline_description": "Use when testing."}],
                "queries": [{"id": "q1", "split": "test", "expected": "s"}],
            }), encoding="utf-8")
            rf = root / "res.json"
            rf.write_text(json.dumps([{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "s"}]), encoding="utf-8")
            rc_neg, _, err_neg = _run_cli(["score", "--eval-set", str(ev), "--results", str(rf), "--desc-len", "-5"])
            self.assertEqual(rc_neg, 1)
            self.assertIn("--desc-len", err_neg)

    def test_harden_r5_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. score_batch with trajectory_enabled=False does NOT infer routed_to from trajectory
        res = optimizer_tools.score_batch(
            "single",
            ["a"],
            [{"id": "q1", "expected": "a"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": None, "trajectory": ["a"]}],
            trajectory_enabled=False,
        )
        self.assertEqual(res["error_count"], 1)
        self.assertEqual(res["query_passed"], 0)

        # 2. score_batch rejects non-list or non-dict results with ValueError
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["a"], [{"id": "q1", "expected": "a"}], [None])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["a"], [{"id": "q1", "expected": "a"}], {"query_id": "q1"})

        # 3. select_train_finalist rejects mixed tagged/untagged mode
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "mode": "single", "fp_count": 0, "query_passed": 10, "total_desc_len": 100},
                {"id": "b", "fp_count": 0, "query_passed": 11, "total_desc_len": 100},
            ])

        # 4. desc_hygiene flags Title Case slop before acronyms like APIs
        hy = desc_hygiene.check_description_hygiene("Use when building Seamless APIs.", "Use when building Seamless APIs.")
        self.assertGreater(hy["slop_score"], 0)

    def test_harden_r6_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. replace_frontmatter_description handles bare-CR (\r) line endings
        upd = optimizer_tools.replace_frontmatter_description(
            "---\rname: foo\rdescription: old\r---\r# Body\r",
            "Use when testing bare CR.",
        )
        self.assertIn("description: Use when testing bare CR.\r", upd)

        # 2. desc_hygiene flags Title Case slop after sentence-start words and acronyms
        self.assertGreater(desc_hygiene.lint_description("Use Seamless editing for YAML files.")["slop_score"], 0)
        self.assertGreater(desc_hygiene.lint_description("Use when editing JSON APIs Seamless mode.")["slop_score"], 0)

    def test_harden_r8_optimizer_regressions(self):
        import desc_hygiene
        import optimizer_tools

        # 1. _format_yaml_description_lines wraps leading ], }, , in block scalar
        for ch in ("]", "}", ","):
            lines = optimizer_tools._format_yaml_description_lines(f"{ch} Use when x", "\n")
            self.assertTrue(lines[0].startswith("description: >-"), ch)

        # 2. desc_hygiene detects -ing verb polarity flips
        hy = desc_hygiene.check_description_hygiene("Use when adding files.", "Use when removing files.")
        self.assertTrue(any(w["code"] == "OPPOSITE_WORD" for w in hy["check_warnings"]))

        # 3. strip_negative_clauses strips 'not for ...' inside unclosed paren
        stripped = optimizer_tools.strip_negative_clauses("Use when debugging Python (unclosed paren not for JS; use js-debug instead")
        self.assertNotIn("JS", stripped)

        # 4. _count_transcript_tool_events counts boolean tool: True
        self.assertGreater(optimizer_tools._count_transcript_tool_events({"tool": True}), 0)

    def test_harden_r9_optimizer_regressions(self):
        import optimizer_tools

        # 1. falsy non-dict overrides raises ValueError (not AttributeError)
        for bad_ov in ([], "", 0, False):
            with self.assertRaises(ValueError):
                optimizer_tools.render_catalog_for_rep(
                    [{"slug": "a", "name": "a", "description": "Use when A."}],
                    bad_ov,
                    "q1",
                    1,
                )

        # 2. score_batch rejects target skill in acceptable_skills & contradictory routed_to vs trajectory
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch(
                "single",
                ["a"],
                [{"id": "q1", "expected": "a"}],
                [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "a", "trajectory": ["a"]}],
                acceptable_skills=["a"],
            )
        s_contra = optimizer_tools.score_batch(
            "single",
            ["a"],
            [{"id": "q1", "expected": "NONE"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": ["a"]}],
        )
        self.assertEqual(s_contra["error_count"], 1)
        self.assertEqual(s_contra["query_passed"], 0)

        # 3. select_train_finalist rejects mismatched query_total
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([
                {"id": "a", "query_total": 12, "fp_count": 0, "query_passed": 10, "total_desc_len": 100},
                {"id": "b", "query_total": 10, "fp_count": 0, "query_passed": 10, "total_desc_len": 90},
            ])

    def test_score_batch_trajectory_consistency_competitor_and_pair_cross_steal(self):
        import optimizer_tools

        # Competitor route contradicting trajectory=[skill-a]
        s1 = optimizer_tools.score_batch(
            "single",
            ["skill-a"],
            [{"id": "q1", "expected": "NONE"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "competitor-x", "trajectory": ["skill-a"]}],
        )
        self.assertEqual(s1["error_count"], 1)

        # Pair mode cross-steal contradiction: routed_to=skill-a, trajectory=[skill-b]
        s2 = optimizer_tools.score_batch(
            "pair",
            ["skill-a", "skill-b"],
            [{"id": "q1", "expected": "skill-a"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": ["skill-b"]}],
        )
        self.assertEqual(s2["error_count"], 1)

    def test_cmd_score_validates_overrides_even_with_desc_len(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_eval = Path(tmp) / "eval.json"
            p_res = Path(tmp) / "res.json"
            p_ov = Path(tmp) / "ov.json"
            p_eval.write_text(
                json.dumps({"mode": "single", "targets": [{"slug": "a", "name": "a", "baseline_description": "d"}], "queries": [{"id": "q1", "expected": "a", "split": "train"}]}),
                encoding="utf-8",
            )
            p_res.write_text(json.dumps([{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "a"}]), encoding="utf-8")
            p_ov.write_text('["not-a-dict"]', encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "optimizer_tools.py"), "score", "--eval-set", str(p_eval), "--results", str(p_res), "--overrides", str(p_ov), "--desc-len", "10"],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("JSON object", proc.stderr)

    def test_score_batch_accepts_explicit_acceptable_skill_route_and_rejects_blank_expected(self):
        import optimizer_tools

        s = optimizer_tools.score_batch(
            "single",
            ["target-a"],
            [{"id": "q1", "should_trigger": False, "acceptable_skills": ["router"]}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "router", "trajectory": ["router", "other-x"]}],
        )
        self.assertEqual(s["error_count"], 0)
        self.assertEqual(s["query_passed"], 1)

        # Transparent acceptable_skill as routed_to while trajectory hits target-a is contradictory -> error
        s_contra = optimizer_tools.score_batch(
            "single",
            ["target-a"],
            [{"id": "q1", "should_trigger": False, "acceptable_skills": ["router"]}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "router", "trajectory": ["router", "target-a"]}],
        )
        self.assertEqual(s_contra["error_count"], 1)

        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["target-a"], [{"id": "q1", "expected": ""}], [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"}])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["target-a"], [{"id": "q1", "expected": "   "}], [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE"}])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["target-a"], [{"id": ["bad"], "should_trigger": True}], [])
        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["target-a"], [{"id": "   ", "should_trigger": True}], [])

    def test_select_train_finalist_validates_types_and_required_keys(self):
        import optimizer_tools

        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist(["bad"])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist({"a": 1})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            optimizer_tools.select_train_finalist([{"fp_count": 0, "query_passed": 1}])

    def test_int_call_id_and_non_dict_holdout_gate(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tr.jsonl"
            p.write_text('{"call_id": 123}\n', encoding="utf-8")
            ok, cnt = optimizer_tools.verify_worker_transcript(p)
            self.assertFalse(ok)
            self.assertGreaterEqual(cnt, 1)

        res = optimizer_tools.evaluate_holdout_gate("bad", {})  # type: ignore[arg-type]
        self.assertFalse(res["accepted"])

    def test_score_batch_validates_results_before_iterating(self):
        import optimizer_tools

        with self.assertRaises(ValueError):
            optimizer_tools.score_batch("single", ["s1"], [{"id": "q1", "should_trigger": True}], 123)  # type: ignore[arg-type]

    def test_score_batch_rejects_competitor_route_with_empty_or_different_trajectory(self):
        import optimizer_tools

        s1 = optimizer_tools.score_batch(
            "single",
            ["target"],
            [{"id": "q1", "should_trigger": True}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "other-competitor", "trajectory": []}],
        )
        self.assertEqual(s1["error_count"], 1)

    def test_wave9_trajectory_first_turn_and_use_when_neg_and_eg_facts(self):
        import desc_hygiene
        import optimizer_tools

        s_pair = optimizer_tools.score_batch(
            "pair",
            ["skill-a", "skill-b"],
            [{"id": "q1", "expected": "skill-a"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "skill-a", "trajectory": ["skill-b", "skill-a"]}],
        )
        self.assertEqual(s_pair["error_count"], 1)

        s_none = optimizer_tools.score_batch(
            "single",
            ["target"],
            [{"id": "q1", "should_trigger": False}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "NONE", "trajectory": ["competitor-a"]}],
        )
        self.assertEqual(s_none["error_count"], 1)

        errs = optimizer_tools.check_candidate_hard("my-skill", "Audits code. Do not use when formatting.")
        self.assertTrue(any(e["code"] == "MISSING_USE_WHEN" for e in errs))

        self.assertNotIn("e.g", desc_hygiene._extract_facts("Use when auditing (e.g., JSON)."))

    def test_acceptable_skill_after_other_skill_rejected(self):
        import optimizer_tools

        s = optimizer_tools.score_batch(
            "single",
            ["target"],
            [{"id": "q1", "expected": "NONE"}],
            [{"query_id": "q1", "rep": 1, "status": "OK", "routed_to": "helper", "trajectory": ["other", "helper"]}],
            acceptable_skills=["helper"],
        )
        self.assertEqual(s["error_count"], 1)

    def test_non_string_name_and_toolbar_event_label(self) -> None:
        import optimizer_tools

        errs = optimizer_tools.check_candidate_hard(None, "Use when auditing plugins.")
        self.assertTrue(any(e["code"] == "NAME_EMPTY" for e in errs))
        self.assertFalse(optimizer_tools._is_tool_event_label("toolbar"))
        self.assertFalse(optimizer_tools._is_tool_event_label("functional"))

    def test_rewriter_brief_strips_test_queries_and_paths_and_holdout_cli_tiebreak_margin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            eval_path = root / "eval_set.json"
            comp_path = root / "competitors.json"
            att_path = root / "train_attempts.json"

            eval_path.write_text(
                json.dumps({
                    "mode": "single",
                    "targets": [{
                        "slug": "my-skill",
                        "name": "my-skill",
                        "path": r"C:\secret\path\to\SKILL.md",
                        "baseline_description": "Use when doing alpha.",
                    }],
                    "queries": [
                        {"id": "q-tr-1", "split": "train", "expected": "my-skill", "prompt": "TRAIN_PROMPT_HIT"},
                        {"id": "q-tr-2", "split": "train", "expected": "NONE", "competitor": "comp-1", "prompt": "TRAIN_PROMPT_MISS"},
                        {"id": "q-te-1", "split": "test", "expected": "my-skill", "prompt": "TOP_SECRET_TEST_PROMPT"},
                        {"id": "q-te-2", "split": "test", "expected": "NONE", "competitor": "TEST_ONLY_COMP", "prompt": "TOP_SECRET_TEST_NEG"},
                    ],
                }),
                encoding="utf-8",
            )
            comp_path.write_text(
                json.dumps([
                    {"slug": "comp-1", "name": "comp-1", "description": "Comp 1", "score": 3.2, "path": r"C:\secret\c1\SKILL.md"},
                    {"slug": "comp-2", "name": "comp-2", "description": "Comp 2", "score": 2.1, "path": "/secret/c2/SKILL.md"},
                    {"slug": "comp-3", "name": "comp-3", "description": "Comp 3", "score": 1.5, "path": "/secret/c3/SKILL.md"},
                    {"slug": "comp-4", "name": "comp-4", "description": "Comp 4 dropped", "score": 0.9, "path": "/secret/c4/SKILL.md"},
                ]),
                encoding="utf-8",
            )
            att_path.write_text(
                json.dumps([
                    {
                        "id": "iter-0",
                        "query_passed": 1,
                        "fp_count": 1,
                        "fn_count": 0,
                        "results": [
                            {"query_id": "q-tr-1", "rep": 1, "status": "OK", "routed_to": "my-skill", "conversation_id": "cid-1"},
                            {"query_id": "q-tr-2", "rep": 1, "status": "OK", "routed_to": "my-skill", "conversation_id": "cid-2"},
                            {"query_id": "q-tr-2", "rep": 2, "status": "OK", "routed_to": "my-skill", "conversation_id": "cid-2b"},
                            {"query_id": "q-tr-1", "rep": 2, "status": "ERROR", "routed_to": None, "conversation_id": "cid-1e"},
                            {"query_id": "q-te-1", "rep": 1, "status": "OK", "routed_to": "NONE", "conversation_id": "cid-3"},
                        ],
                    }
                ]),
                encoding="utf-8",
            )

            rc, out, err = _run_cli([
                "rewriter-brief",
                "--eval-set", str(eval_path),
                "--attempts", str(att_path),
                "--competitors", str(comp_path),
            ])
            self.assertEqual(rc, 0, err)
            for forbidden in ("q-te-1", "q-te-2", "TOP_SECRET_TEST_PROMPT", "TOP_SECRET_TEST_NEG", "TEST_ONLY_COMP", r"C:\secret", "/secret/", "comp-4"):
                self.assertNotIn(forbidden, out)
            brief = json.loads(out)
            self.assertEqual(len(brief["top_competitors"]), 3)
            self.assertEqual([q["id"] for q in brief["train_queries"]], ["q-tr-1", "q-tr-2"])
            self.assertEqual(len(brief["attempts"][0]["misses"]), 2)
            self.assertEqual(brief["attempts"][0]["misses"][0]["query_id"], "q-tr-2")
            self.assertEqual(brief["attempts"][0]["misses"][0]["routed_to"], "my-skill")
            self.assertNotIn("status", brief["attempts"][0]["misses"][0])
            self.assertEqual(brief["attempts"][0]["misses"][1]["query_id"], "q-tr-1")
            self.assertEqual(brief["attempts"][0]["misses"][1]["status"], "ERROR")
            self.assertNotIn("path", brief["targets"][0])

            # Text format also excludes test queries & paths and surfaces status='ERROR'
            rc_txt, out_txt, err_txt = _run_cli([
                "rewriter-brief",
                "--eval-set", str(eval_path),
                "--attempts", str(att_path),
                "--competitors", str(comp_path),
                "--format", "text",
            ])
            self.assertEqual(rc_txt, 0, err_txt)
            self.assertIn("TRAIN_PROMPT_MISS", out_txt)
            self.assertIn("status='ERROR'", out_txt)
            self.assertNotIn("TOP_SECRET_TEST_PROMPT", out_txt)
            self.assertNotIn(r"C:\secret", out_txt)

            # Holdout CLI: default rejects tie even if shorter; --allow-length-tiebreak accepts; margin always emitted
            b_p = root / "base.json"
            f_p = root / "fin.json"
            b_p.write_text(json.dumps({"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 200}), encoding="utf-8")
            f_p.write_text(json.dumps({"query_passed": 6, "fp_count": 0, "run_correct": 18, "run_fp_count": 0, "total_desc_len": 150}), encoding="utf-8")
            rc_def, out_def, _ = _run_cli(["select", "--mode", "holdout", "--baseline", str(b_p), "--finalist", str(f_p)])
            self.assertEqual(rc_def, 1)
            d_def = json.loads(out_def)
            self.assertFalse(d_def["accepted"])
            self.assertEqual(d_def["margin"], {"delta_query_passed": 0, "delta_run_correct": 0, "delta_fp": 0, "delta_run_fp": 0})

            rc_lt, out_lt, _ = _run_cli(["select", "--mode", "holdout", "--baseline", str(b_p), "--finalist", str(f_p), "--allow-length-tiebreak"])
            self.assertEqual(rc_lt, 0)
            self.assertTrue(json.loads(out_lt)["accepted"])

            # FP regression still includes margin
            f_fp = {"query_passed": 7, "fp_count": 1, "run_correct": 21, "run_fp_count": 2, "total_desc_len": 150}
            res_fp = optimizer_tools.evaluate_holdout_gate(json.loads(b_p.read_text(encoding="utf-8")), f_fp)
            self.assertFalse(res_fp["accepted"])
            self.assertEqual(res_fp["margin"], {"delta_query_passed": 1, "delta_run_correct": 3, "delta_fp": 1, "delta_run_fp": 2})

    def test_verify_worker_transcript_ignores_benign_metadata_and_catches_nested_tool_calls(self) -> None:
        import optimizer_tools

        benign = {
            "type": "message",
            "role": "assistant",
            "content": "Here is a summary.",
            "metadata": {
                "tool": "not-a-call",
                "call_id": "abc-123",
                "tool_name": "docs_note",
            },
        }
        self.assertEqual(optimizer_tools._count_transcript_tool_events(benign), 0)

        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "benign_metadata.jsonl"
            clean.write_text(json.dumps(benign) + "\n", encoding="utf-8")
            self.assertEqual(optimizer_tools.verify_worker_transcript(clean), (True, 0))

            for nested in (
                {"message": {"tool_calls": [{"name": "read_file"}]}},
                {"type": "tool_use", "name": "read_file"},
            ):
                self.assertGreater(optimizer_tools._count_transcript_tool_events(nested), 0, nested)
                dirty = Path(td) / "nested_tool.jsonl"
                dirty.write_text(json.dumps(nested) + "\n", encoding="utf-8")
                ok, cnt = optimizer_tools.verify_worker_transcript(dirty)
                self.assertFalse(ok, nested)
                self.assertGreater(cnt, 0, nested)

    def test_harden_brief_none_route_and_may_or_may_not_opposite(self):
        eval_data = {
            "mode": "single",
            "targets": [{"slug": "s", "name": "s", "baseline_description": "Use when s."}],
            "queries": [{"id": "q1", "split": "train", "should_trigger": False, "prompt": "unrelated"}],
        }
        attempts_data = [{"id": "a1", "results": [{"query_id": "q1", "routed_to": None, "status": "OK"}]}]
        brief = optimizer_tools.build_rewriter_brief(eval_data, attempts_data, [])
        self.assertEqual(brief["attempts"][0]["misses"], [])

        attempts_blank = [{"id": "a2", "results": [{"query_id": "q1", "routed_to": "   ", "status": "OK"}]}]
        brief_blank = optimizer_tools.build_rewriter_brief(eval_data, attempts_blank, [])
        self.assertEqual(brief_blank["attempts"][0]["misses"], [])

        res = optimizer_tools.desc_hygiene.check_description_drift("It may or may not write files.", "It writes files.")
        self.assertEqual(res["check_warnings"], [])
        self.assertEqual(optimizer_tools.desc_hygiene._opposites_of("Do not may or may not allow X."), {1: {0}})


class TestHardenRound1Optimizer(unittest.TestCase):
    def test_score_batch_unhashable_query_id_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            scoring.score_batch(
                "single",
                ["a"],
                [{"id": "q1", "should_trigger": True}],
                [{"query_id": ["bad"], "rep": 1, "status": "OK", "routed_to": "a"}],
            )

    def test_evaluate_holdout_gate_bounds_numerators_against_denominators(self) -> None:
        base = {
            "mode": "single",
            "query_passed": 1,
            "query_total": 2,
            "run_correct": 1,
            "run_total": 2,
            "fp_count": 0,
            "run_fp_count": 0,
            "total_desc_len": 100,
        }
        res_qp = scoring.evaluate_holdout_gate(base, dict(base, query_passed=99))
        self.assertFalse(res_qp["accepted"])
        res_rc = scoring.evaluate_holdout_gate(base, dict(base, run_correct=99))
        self.assertFalse(res_rc["accepted"])

    def test_resolve_owned_targets_rejects_empty_skill_spec(self) -> None:
        cat = [{"slug": "", "name": "", "ownership": "OWNED", "path": "/tmp/SKILL.md"}]
        with self.assertRaises(ValueError):
            catalog.resolve_owned_targets("skill:", {"skills": cat}, cat)

    def test_yaml_rewrite_multiline_flow_collection_description(self) -> None:
        for fm in (
            '---\nname: foo\ndescription: {\n  a: 1,\n  b: 2\n}\ntags: bar\n---\nbody\n',
            '---\nname: foo\ndescription: [\n  "a",\n  "b"\n]\ntags: bar\n---\nbody\n',
            '---\nname: foo\ndescription:\n  [a,\nb]\n---\nbody\n',
        ):
            out = yaml_rewrite.replace_frontmatter_description(fm, "Updated desc.")
            parsed, _, errs = yaml_frontmatter.parse_frontmatter_mapping(out)
            self.assertEqual(errs, [])
            self.assertEqual(parsed.get("description"), "Updated desc.")

    def test_yaml_rewrite_yaml_escaped_description_key(self) -> None:
        for fm in (
            '---\n{name: foo, "\\x64escription": "old"}\n---\nbody\n',
            '---\nname: foo\n"\\x64escription": old\n---\nbody\n',
        ):
            out = yaml_rewrite.replace_frontmatter_description(fm, "Updated desc.")
            parsed, _, errs = yaml_frontmatter.parse_frontmatter_mapping(out)
            self.assertEqual(errs, [])
            self.assertEqual(parsed.get("description"), "Updated desc.")

    def test_apply_description_and_lint_rolls_back_on_non_dict_finding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            sdir = home / ".agents" / "skills" / "myskill"
            sdir.mkdir(parents=True)
            skill_md = sdir / "SKILL.md"
            orig = "---\nname: myskill\ndescription: Old description.\n---\n\nBody.\n"
            skill_md.write_text(orig, encoding="utf-8")
            out_dir = home / "out"
            call_count = {"n": 0}

            def fake_run(cmd, **kwargs):
                call_count["n"] += 1
                out_idx = cmd.index("--out") + 1
                out_file = Path(cmd[out_idx])
                if call_count["n"] == 1:
                    payload = {"error_count": 0, "warning_count": 0, "findings": []}
                else:
                    payload = {"error_count": 0, "warning_count": 0, "findings": ["not-a-dict"]}
                out_file.write_text(json.dumps(payload), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(yaml_rewrite.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(RuntimeError):
                    yaml_rewrite.apply_description_and_lint(
                        skill_path=skill_md,
                        slug="myskill",
                        new_desc="New description.",
                        out_dir=out_dir,
                        home=home,
                    )
            self.assertEqual(skill_md.read_text(encoding="utf-8"), orig)

class TestHardenRound2Optimizer(unittest.TestCase):
    def test_build_rewriter_brief_negative_routed_to_unrelated_not_miss(self) -> None:
        bundle = {
            "mode": "single",
            "targets": [{"slug": "my-skill", "name": "my-skill", "baseline_description": "Use for foo."}],
            "queries": [
                {"id": "q_neg", "split": "train", "prompt": "do unrelated bar", "expected": "NONE", "should_trigger": False}
            ],
        }
        attempts = [
            {
                "id": "a1",
                "results": [{"query_id": "q_neg", "routed_to": "unrelated-skill", "status": "OK"}],
            }
        ]
        brief = optimizer_tools.build_rewriter_brief(bundle, attempts, {"competitors": []})
        self.assertEqual(brief["attempts"][0]["misses"], [])

    def test_select_train_finalist_bounds_numerators(self) -> None:
        good = {
            "id": "good",
            "query_passed": 10,
            "query_total": 10,
            "fp_count": 0,
            "run_fp_count": 0,
            "run_total": 10,
            "total_desc_len": 50,
        }
        corrupt = dict(good, id="corrupt", query_passed=999)
        with self.assertRaises(ValueError):
            scoring.select_train_finalist([good, corrupt])
        corrupt_fp = dict(good, id="corrupt_fp", fp_count=11)
        with self.assertRaises(ValueError):
            scoring.select_train_finalist([good, corrupt_fp])

    def test_evaluate_holdout_gate_bounds_fp_counts(self) -> None:
        base = {
            "mode": "single",
            "query_passed": 10,
            "query_total": 10,
            "run_correct": 10,
            "run_total": 10,
            "fp_count": 99,
            "run_fp_count": 99,
            "total_desc_len": 100,
        }
        fin = dict(base, fp_count=0, run_fp_count=0)
        res = scoring.evaluate_holdout_gate(base, fin)
        self.assertFalse(res["accepted"])

    def test_yaml_rewrite_multiline_flow_colon_across_newline(self) -> None:
        fm1 = '---\nname: foo\ndescription: {"key"\n  :"value } fake close"\n}\ntags: bar\n---\nbody\n'
        out1 = yaml_rewrite.replace_frontmatter_description(fm1, "Use when updated.")
        m1, _, errs1 = yaml_frontmatter.parse_frontmatter_mapping(out1)
        self.assertEqual(errs1, [])
        self.assertEqual(m1.get("description"), "Use when updated.")

        fm2 = '---\nname: foo\nmeta: {"key"\n  :"value }\ndescription: fake\n"}\ndescription: real\n---\nbody\n'
        out2 = yaml_rewrite.replace_frontmatter_description(fm2, "Use when updated.")
        m2, _, errs2 = yaml_frontmatter.parse_frontmatter_mapping(out2)
        self.assertEqual(errs2, [])
        self.assertEqual(m2.get("description"), "Use when updated.")

class TestHardenRound3Optimizer(unittest.TestCase):
    def test_evaluate_holdout_gate_missing_numerator_no_key_error(self) -> None:
        d = {"error_count": 0, "fp_count": 0, "run_fp_count": 0, "query_total": 10, "run_total": 30, "total_desc_len": 100}
        res = scoring.evaluate_holdout_gate(d, d)
        self.assertFalse(res["accepted"])

    def test_mutual_exclusivity_sum_bounds(self) -> None:
        base = {
            "mode": "single",
            "fp_count": 5,
            "query_passed": 8,
            "query_total": 10,
            "run_fp_count": 15,
            "run_correct": 20,
            "run_total": 30,
            "total_desc_len": 100,
        }
        res = scoring.evaluate_holdout_gate(base, dict(base, query_passed=9))
        self.assertFalse(res["accepted"])
        with self.assertRaises(ValueError):
            scoring.select_train_finalist([dict(base, id="c1")])

    def test_optimizer_tools_get_type_hints_no_name_error(self) -> None:
        hints = typing.get_type_hints(optimizer_tools.build_rewriter_brief)
        self.assertIn("eval_data", hints)

    def test_desc_hygiene_double_neg_contractions_and_prefix_modals(self) -> None:
        self.assertEqual(desc_hygiene._modals_of("It won't be forbidden to run."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It mustn't be forbidden to run."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It cannot be prohibited."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It can't be prohibited."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It must not be forbidden to run."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It should not be forbidden."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It shouldn't be forbidden."), {"permitted"})

class TestHardenRound4DescHygiene(unittest.TestCase):
    def test_double_neg_hasnt_havent_hadnt_and_never_not_ever_and_idiom(self) -> None:
        self.assertEqual(desc_hygiene._modals_of("This tool hasn't been forbidden."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("This tool haven't been forbidden."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("This tool hadn't been forbidden."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("It hasn't ever been forbidden."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("This tool is never not ever allowed."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("This tool may or may not be forbidden."), set())
        self.assertEqual(desc_hygiene._modals_of("This tool may or may not be prohibited."), set())

class TestHardenRound5DescHygiene(unittest.TestCase):
    def test_mustnt_have_to_and_not_been_allowed_and_may_or_may_not_have_to(self) -> None:
        self.assertEqual(desc_hygiene._modals_of("You mustn't have to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("You mustn't need to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Not been allowed to run."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Never been allowed to run."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("You may or may not have to restart."), set())
        self.assertEqual(desc_hygiene._modals_of("You may or may not need to restart."), set())
        self.assertEqual(desc_hygiene._modals_of("Mustn't have been required to run."), {"discouraged"})

    def test_opposites_of_double_negation_parity(self) -> None:
        drift1 = desc_hygiene.check_description_drift("This is allowed.", "This is never not allowed.")
        self.assertFalse(any(w["code"] == "OPPOSITE_WORD" for w in drift1["check_warnings"]), drift1)
        drift2 = desc_hygiene.check_description_drift("This is not allowed.", "This is never not allowed.")
        self.assertTrue(any(w["code"] == "OPPOSITE_WORD" for w in drift2["check_warnings"]), drift2)

class TestHardenRound6Optimizer(unittest.TestCase):
    def test_strip_negative_clauses_multiline(self) -> None:
        out1 = catalog.strip_negative_clauses("Use for foo. Not for bar\nbaz qux.")
        self.assertIn("Use for foo", out1)
        self.assertNotIn("bar", out1)
        self.assertNotIn("baz", out1)
        out2 = catalog.strip_negative_clauses("Use for foo\nnot for bar\nbaz.")
        self.assertIn("Use for foo", out2)
        self.assertNotIn("bar", out2)
        self.assertNotIn("baz", out2)

    def test_desc_hygiene_have_been_and_ever_have_to(self) -> None:
        self.assertEqual(desc_hygiene._modals_of("must not have been forbidden to run"), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("should not ever have to wait"), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("don't ever have to wait"), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("never ever have to wait"), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("need not ever have to wait"), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("may or may not have been required to run"), set())
        self.assertEqual(desc_hygiene._modals_of("may or may not have been allowed to run"), set())
        self.assertEqual(desc_hygiene._modals_of("must not have been allowed to run"), {"forbidden"})


class TestRewriterBriefPerQueryRejection(unittest.TestCase):
    def test_build_rewriter_brief_rejects_raw_score_per_query_without_misses(self) -> None:
        eval_data = {
            "mode": "single",
            "targets": [{"slug": "demo", "name": "demo", "baseline_description": "Use when demo."}],
            "queries": [{"id": "q1", "split": "train", "expected": "demo", "prompt": "run demo"}],
        }
        raw_score_attempt = [{"id": "iter-0", "query_passed": 0, "per_query": [{"query_id": "q1", "passed": False}]}]
        with self.assertRaises(ValueError) as ctx:
            optimizer_tools.build_rewriter_brief(eval_data, raw_score_attempt, [])
        self.assertIn("per_query", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
