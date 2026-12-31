"""Unit tests for optional TDD token/turn efficiency metrics in adherence.py and verify.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from _helpers import (
    adherence,
    inventory,
    make_skill as _make_skill,
    run_audit_cli as _run_cli,
    verify,
)


def _write_jsonl(path: Path, records: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


class TestTranscriptEfficiency(unittest.TestCase):
    def test_native_total_tokens_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = _make_skill(tdir / "skills", "demo-skill", desc="Use when demoing.")
            skill_md = sdir / "SKILL.md"
            tr = _write_jsonl(
                tdir / "run.jsonl",
                [
                    {"role": "user", "content": "Run demo"},
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"name": "read_file", "arguments": {"Path": str(skill_md)}}
                        ],
                        "usage": {"total_tokens": 420},
                    },
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"name": "run_command", "arguments": {"CommandLine": "echo ok"}},
                            {"name": "run_command", "arguments": {"CommandLine": "echo done"}},
                        ],
                        "usage": {"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 30},
                    },
                ],
            )
            res = adherence.analyze_transcript_adherence(tr, skill_md, arm="green")
            eff = res["efficiency"]
            self.assertEqual(eff["turns"], 2)
            self.assertEqual(eff["tool_calls"], 3)
            self.assertEqual(eff["est_tokens"], 600)
            self.assertEqual(eff["token_source"], "native")

    def test_native_nested_message_usage_and_token_usage(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = _make_skill(tdir / "skills", "demo-skill", desc="Use when demoing.")
            skill_md = sdir / "SKILL.md"
            tr = _write_jsonl(
                tdir / "run.jsonl",
                [
                    {
                        "role": "assistant",
                        "message": {"usage": {"prompt_tokens": 200, "completion_tokens": 45}},
                        "tool_calls": [{"name": "read_file", "arguments": {"Path": str(skill_md)}}],
                    },
                    {
                        "role": "assistant",
                        "token_usage": {"total_tokens": 155},
                    },
                ],
            )
            res = adherence.analyze_transcript_adherence(tr, skill_md, arm="green")
            eff = res["efficiency"]
            self.assertEqual(eff["turns"], 2)
            self.assertEqual(eff["tool_calls"], 1)
            self.assertEqual(eff["est_tokens"], 400)
            self.assertEqual(eff["token_source"], "native")

    def test_estimated_token_fallback_and_ignores_bool_usage(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = _make_skill(tdir / "skills", "demo-skill", desc="Use when demoing.")
            skill_md = sdir / "SKILL.md"
            tr = _write_jsonl(
                tdir / "run.jsonl",
                [
                    {"role": "user", "content": "Hello world, please inspect carefully."},
                    {
                        "role": "assistant",
                        "content": "Done.",
                        "usage": {"total_tokens": True},
                        "tool_calls": [{"name": "read_file", "arguments": {"Path": str(skill_md)}}],
                    },
                ],
            )
            res = adherence.analyze_transcript_adherence(tr, skill_md, arm="green")
            eff = res["efficiency"]
            raw_text = tr.read_bytes().decode("utf-8-sig")
            self.assertEqual(eff["turns"], 1)
            self.assertEqual(eff["tool_calls"], 1)
            self.assertEqual(eff["token_source"], "estimated")
            self.assertEqual(eff["est_tokens"], inventory.estimate_tokens(raw_text))

    def test_minimal_transcript_zero_turns_zero_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = _make_skill(tdir / "skills", "demo-skill", desc="Use when demoing.")
            skill_md = sdir / "SKILL.md"
            tr = _write_jsonl(tdir / "minimal.jsonl", [{"role": "user", "content": "hi"}])
            res = adherence.analyze_transcript_adherence(tr, skill_md, arm="red")
            eff = res["efficiency"]
            self.assertEqual(eff["turns"], 0)
            self.assertEqual(eff["tool_calls"], 0)
            self.assertEqual(eff["token_source"], "estimated")
            self.assertGreater(eff["est_tokens"], 0)

    def test_cli_check_adherence_emits_efficiency(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = _make_skill(tdir / "skills", "demo-skill", desc="Use when demoing.")
            skill_md = sdir / "SKILL.md"
            tr = _write_jsonl(
                tdir / "cli.jsonl",
                [
                    {
                        "role": "assistant",
                        "tool_calls": [{"name": "read_file", "arguments": {"Path": str(skill_md)}}],
                        "usage": {"total_tokens": 123},
                    }
                ],
            )
            rc, out, err = _run_cli(
                ["check-adherence", "--transcript", str(tr), "--skill-path", str(skill_md), "--arm", "green"]
            )
            self.assertEqual(rc, 0, err or out)
            data = json.loads(out)
            self.assertEqual(
                data["efficiency"],
                {"turns": 1, "tool_calls": 1, "est_tokens": 123, "token_source": "native"},
            )


class TestComputeTddEfficiency(unittest.TestCase):
    def test_positive_delta_tokens(self):
        red = [
            {"turns": 2, "tool_calls": 1, "est_tokens": 500},
            {"turns": 2, "tool_calls": 1, "est_tokens": 600},
            {"turns": 3, "tool_calls": 2, "est_tokens": 700},
        ]
        green = [
            {"turns": 3, "tool_calls": 3, "est_tokens": 1000},
            {"turns": 4, "tool_calls": 3, "est_tokens": 1100},
            {"turns": 4, "tool_calls": 4, "est_tokens": 1200},
        ]
        out = adherence.compute_tdd_efficiency(red, green, red_pass_rate=0.0, green_pass_rate=1.0)
        self.assertEqual(out["red"], {"turns": 2, "tool_calls": 1, "est_tokens": 600})
        self.assertEqual(out["green"], {"turns": 4, "tool_calls": 3, "est_tokens": 1100})
        self.assertEqual(out["delta_turns"], 2)
        self.assertEqual(out["delta_tool_calls"], 2)
        self.assertEqual(out["delta_est_tokens"], 500)
        self.assertEqual(out["pass_gain_per_1k_tokens"], 2.0)

    def test_zero_delta_tokens_no_division_by_zero(self):
        red = [{"turns": 2, "tool_calls": 1, "est_tokens": 500}]
        green = [{"turns": 2, "tool_calls": 1, "est_tokens": 500}]
        out = adherence.compute_tdd_efficiency(red, green, red_pass_rate=0.0, green_pass_rate=1.0)
        self.assertEqual(out["delta_est_tokens"], 0)
        self.assertIsNone(out["pass_gain_per_1k_tokens"])

    def test_negative_delta_tokens_returns_none_roi(self):
        red = [{"turns": 5, "tool_calls": 4, "est_tokens": 1500}]
        green = [{"turns": 3, "tool_calls": 2, "est_tokens": 900}]
        out = adherence.compute_tdd_efficiency(red, green, red_pass_rate=0.33, green_pass_rate=1.0)
        self.assertEqual(out["delta_est_tokens"], -600)
        self.assertIsNone(out["pass_gain_per_1k_tokens"])

    def test_unwraps_full_adherence_dicts_and_even_medians(self):
        red = [
            {"efficiency": {"turns": 2, "tool_calls": 0, "est_tokens": 100}},
            {"efficiency": {"turns": 4, "tool_calls": 2, "est_tokens": 200}},
        ]
        green = [
            {"efficiency": {"turns": 3, "tool_calls": 2, "est_tokens": 300}},
            {"efficiency": {"turns": 3, "tool_calls": 4, "est_tokens": 500}},
        ]
        out = adherence.compute_tdd_efficiency(red, green, red_pass_rate=0.0, green_pass_rate=0.5)
        self.assertEqual(out["red"], {"turns": 3, "tool_calls": 1, "est_tokens": 150})
        self.assertEqual(out["green"], {"turns": 3, "tool_calls": 3, "est_tokens": 400})
        self.assertEqual(out["delta_est_tokens"], 250)
        self.assertEqual(out["pass_gain_per_1k_tokens"], 2.0)

    def test_rejects_empty_and_invalid_inputs(self):
        with self.assertRaises(ValueError):
            adherence.compute_tdd_efficiency([], [{"turns": 1, "tool_calls": 0, "est_tokens": 10}], 0.0, 1.0)
        with self.assertRaises(ValueError):
            adherence.compute_tdd_efficiency([{"turns": 1, "tool_calls": 0, "est_tokens": 10}], [], 0.0, 1.0)
        with self.assertRaises(ValueError):
            adherence.compute_tdd_efficiency(
                [{"turns": -1, "tool_calls": 0, "est_tokens": 10}],
                [{"turns": 1, "tool_calls": 0, "est_tokens": 10}],
                0.0,
                1.0,
            )
        with self.assertRaises(ValueError):
            adherence.compute_tdd_efficiency(
                [{"turns": True, "tool_calls": 0, "est_tokens": 10}],
                [{"turns": 1, "tool_calls": 0, "est_tokens": 10}],
                0.0,
                1.0,
            )


class TestVerifyEfficiencyBlock(unittest.TestCase):
    def _seed_standard_audit(self, tmp: str, slug: str = "demo-skill", efficiency: object = "__OMIT__") -> Path:
        home = Path(tmp) / "home"
        audit_dir = Path(tmp) / "audit"
        _make_skill(home / ".agents" / "skills", slug, desc="Use when demoing.")
        (audit_dir / "raw").mkdir(parents=True)
        tdd_dir = audit_dir / "tdd"
        tr_dir = tdd_dir / slug
        tr_dir.mkdir(parents=True)

        inv_path = audit_dir / "raw" / "inventory.json"
        bud_path = audit_dir / "raw" / "catalog_budget.json"
        lint_path = audit_dir / "raw" / "lint.json"
        pre_path = audit_dir / "raw" / "pre_hashes.json"
        post_path = audit_dir / "raw" / "post_hashes.json"

        self.assertEqual(_run_cli(["inventory", "--home", str(home), "--out", str(inv_path), "--budget-out", str(bud_path)])[0], 0)
        self.assertEqual(_run_cli(["lint", "--inventory", str(inv_path), "--out", str(lint_path)])[0], 0)
        self.assertEqual(_run_cli(["snapshot", "--home", str(home), "--out", str(pre_path)])[0], 0)
        self.assertEqual(_run_cli(["snapshot", "--home", str(home), "--out", str(post_path)])[0], 0)

        cids = [f"cid{i}" for i in range(1, 11)]
        for cid in cids:
            _write_jsonl(tr_dir / f"{cid}.jsonl", [{"role": "assistant", "content": "ok"}])

        tdd_doc: dict = {
            "slug": slug,
            "skill_type": "TECHNIQUE",
            "exec_mode": "pure_text",
            "has_high_or_critical_finding": False,
            "has_medium_or_low_finding": False,
            "assertions": ["a1", "a2", "a3"],
            "trigger_eval": {"tp": 2, "fp": 0, "misrouted": [], "conversation_ids": cids[:4]},
            "red": {"reps": 3, "passed": 0, "attribution": "none", "contaminated_count": 0, "conversation_ids": cids[4:7]},
            "green": {"reps": 3, "passed": 3, "references_used": False, "scripts_used": False, "loopholes": [], "conversation_ids": cids[7:10]},
            "verdict": "PASS_STRONG",
            "pristine": True,
            "disposition": "KEEP",
        }
        if efficiency != "__OMIT__":
            tdd_doc["efficiency"] = efficiency
        (tdd_dir / f"{slug}.json").write_text(json.dumps(tdd_doc), encoding="utf-8")

        cp_dir = audit_dir / "checkpoints"
        cp_dir.mkdir(parents=True, exist_ok=True)
        (cp_dir / "lead.json").write_text(
            json.dumps(
                {
                    "lead": "lead",
                    "status": "DONE",
                    "skills_completed": [slug],
                    "findings_count": {
                        "CRITICAL": 0,
                        "HIGH": 0,
                        "MEDIUM": 0,
                        "LOW": 0,
                        "BLOAT-SIMPLIFY": 0,
                    },
                }
            ),
            encoding="utf-8",
        )
        return audit_dir

    def test_verify_accepts_missing_efficiency_backwards_compat(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit_dir = self._seed_standard_audit(tmp, efficiency="__OMIT__")
            rc, out, _ = _run_cli(["verify", "--audit-dir", str(audit_dir), "--depth", "standard", "--no-adherence"])
            self.assertEqual(rc, 0, out)

    def test_verify_accepts_valid_efficiency_and_does_not_block_pristine(self):
        with tempfile.TemporaryDirectory() as tmp:
            eff = {
                "red": {"turns": 2, "tool_calls": 1, "est_tokens": 800},
                "green": {"turns": 4, "tool_calls": 3, "est_tokens": 1300},
                "delta_turns": 2,
                "delta_tool_calls": 2,
                "delta_est_tokens": 500,
                "pass_gain_per_1k_tokens": 2.0,
            }
            audit_dir = self._seed_standard_audit(tmp, efficiency=eff)
            rc, out, _ = _run_cli(["verify", "--audit-dir", str(audit_dir), "--depth", "standard", "--no-adherence"])
            self.assertEqual(rc, 0, out)

        with tempfile.TemporaryDirectory() as tmp:
            eff_null = {
                "red": {"turns": 3, "tool_calls": 2, "est_tokens": 1000},
                "green": {"turns": 2, "tool_calls": 1, "est_tokens": 700},
                "delta_turns": -1,
                "delta_tool_calls": -1,
                "delta_est_tokens": -300,
                "pass_gain_per_1k_tokens": None,
            }
            audit_dir = self._seed_standard_audit(tmp, efficiency=eff_null)
            rc, out, _ = _run_cli(["verify", "--audit-dir", str(audit_dir), "--depth", "standard", "--no-adherence"])
            self.assertEqual(rc, 0, out)

    def test_verify_rejects_malformed_efficiency_types(self):
        bad_cases = [
            "not-an-object",
            {"red": "bad-arm"},
            {"red": {"turns": -1, "tool_calls": 0, "est_tokens": 10}},
            {"green": {"turns": 1, "tool_calls": True, "est_tokens": 10}},
            {"green": {"turns": 1, "tool_calls": 0, "est_tokens": 10.5}},
            {"delta_turns": "two"},
            {"delta_est_tokens": False},
            {"pass_gain_per_1k_tokens": "high"},
            {"token_source": "guessed"},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                errs = verify._validate_efficiency_block("demo-skill", {"efficiency": bad})
                self.assertTrue(errs, f"Expected validation error for {bad!r}")

        errs_nan = verify._validate_efficiency_block("demo-skill", {"efficiency": {"pass_gain_per_1k_tokens": float("nan")}})
        self.assertTrue(errs_nan)
        errs_inf = verify._validate_efficiency_block("demo-skill", {"efficiency": {"delta_est_tokens": float("inf")}})
        self.assertTrue(errs_inf)


if __name__ == "__main__":
    unittest.main()
