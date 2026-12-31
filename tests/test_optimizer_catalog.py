"""Feature-grouped unit tests for skill-trigger-optimizer (catalog loading, BM25, negative stripping, and desc_hygiene)."""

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
import argparse


class TestOptimizerCatalog(unittest.TestCase):
    def test_load_audit_tools_missing_fails_fast(self):
        import optimizer_tools

        with self.assertRaises(FileNotFoundError):
            optimizer_tools.load_audit_tools(Path(r"C:\nonexistent\audit_tools.py"))

    def test_resolve_owned_targets_refuses_non_owned(self):
        import optimizer_tools

        inv = {
            "skills": [
                {
                    "slug": "third-party-skill",
                    "name": "third-party-skill",
                    "ownership": "THIRD_PARTY_LOCAL",
                    "enabled": True,
                    "path": "/tmp/third-party-skill/SKILL.md",
                }
            ]
        }
        catalog = [
            {
                "slug": "third-party-skill",
                "name": "third-party-skill",
                "description": "Use when testing.",
                "ownership": "THIRD_PARTY_LOCAL",
                "enabled": True,
                "path": "/tmp/third-party-skill/SKILL.md",
            }
        ]
        with self.assertRaises(ValueError) as ctx:
            optimizer_tools.resolve_owned_targets("skill:third-party-skill", inv, catalog)
        self.assertIn("--owner", str(ctx.exception))

    def test_resolve_owned_targets_pairwise_accepts_two_owned_and_refuses_mixed(self):
        import optimizer_tools

        inv = {
            "skills": [
                {"slug": "a", "name": "a", "ownership": "OWNED", "enabled": True, "path": "/a"},
                {"slug": "b", "name": "b", "ownership": "OWNED", "enabled": True, "path": "/b"},
                {"slug": "c", "name": "c", "ownership": "BUILTIN", "enabled": True, "path": "/c"},
            ]
        }
        catalog = [
            {"slug": "a", "name": "a", "description": "Use when a.", "ownership": "OWNED", "enabled": True, "path": "/a"},
            {"slug": "b", "name": "b", "description": "Use when b.", "ownership": "OWNED", "enabled": True, "path": "/b"},
            {"slug": "c", "name": "c", "description": "Use when c.", "ownership": "BUILTIN", "enabled": True, "path": "/c"},
        ]
        mode, targets = optimizer_tools.resolve_owned_targets("pair:a,b", inv, catalog)
        self.assertEqual(mode, "pair")
        self.assertEqual([t["slug"] for t in targets], ["a", "b"])

        with self.assertRaises(ValueError):
            optimizer_tools.resolve_owned_targets("pair:a,c", inv, catalog)

    def test_load_catalog_excludes_disabled_by_default_and_sorts_alpha(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for slug, name, desc in [
                ("z-skill", "Zeta", "Use when testing zeta."),
                ("a-skill", "alpha", "Use when testing alpha."),
                ("d-skill", "Disabled", "Use when disabled."),
            ]:
                p = root / slug / "SKILL.md"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"---\nname: {name}\ndescription: {desc}\n---\n# Body\n", encoding="utf-8")

            inv_path = root / "inventory.json"
            inv_path.write_text(
                json.dumps(
                    {
                        "skills": [
                            {"slug": "z-skill", "name": "Zeta", "ownership": "OWNED", "enabled": True, "path": str(root / "z-skill" / "SKILL.md")},
                            {"slug": "a-skill", "name": "alpha", "ownership": "OWNED", "enabled": True, "path": str(root / "a-skill" / "SKILL.md")},
                            {"slug": "d-skill", "name": "Disabled", "ownership": "OWNED", "enabled": False, "path": str(root / "d-skill" / "SKILL.md")},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            _, cat_default = optimizer_tools.load_catalog(root, [], include_disabled=False, inventory_path=inv_path)
            self.assertEqual([c["name"] for c in cat_default], ["alpha", "Zeta"])

            _, cat_all = optimizer_tools.load_catalog(root, [], include_disabled=True, inventory_path=inv_path)
            self.assertEqual([c["name"] for c in cat_all], ["alpha", "Disabled", "Zeta"])

    def test_bm25_strips_negative_clauses_and_downweights_boilerplate(self):
        import optimizer_tools

        catalog = [
            {
                "slug": "target",
                "name": "target",
                "description": "Use when profiling Python CPU flamegraphs and memory leaks (not for Java profiling).",
            },
            {
                "slug": "true-comp",
                "name": "true-comp",
                "description": "Use when benchmarking Python memory leaks and slow functions.",
            },
            {
                "slug": "neg-only",
                "name": "neg-only",
                "description": "Use when editing Rust crates (not for Python CPU flamegraphs or memory leaks).",
            },
            {
                "slug": "unrelated",
                "name": "unrelated",
                "description": "Use when creating PowerShell scripts for Windows.",
            },
        ]
        ranked = optimizer_tools.rank_competitors_bm25({"target"}, catalog, top_k=3)
        self.assertEqual(ranked[0]["slug"], "true-comp")
        self.assertGreater(ranked[0]["score"], ranked[1]["score"])
        # neg-only should have 0 overlap on stripped Python/flamegraphs/memory tokens
        neg_entry = next(r for r in ranked if r["slug"] == "neg-only")
        self.assertLess(neg_entry["score"], ranked[0]["score"])

    def test_extract_tdd_misrouted_handles_strings_and_dicts(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tdd.json"
            p.write_text(
                json.dumps(
                    {
                        "trigger_eval": {
                            "misrouted": [
                                "plain prompt A",
                                {"prompt": "dict prompt B", "expected": "foo"},
                                {"query": "dict query C"},
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            res = optimizer_tools.extract_tdd_misrouted(p)
            self.assertEqual(res, ["plain prompt A", "dict prompt B", "dict query C"])

    def test_run_unslop_advisory_disabled_and_missing(self):
        import optimizer_tools

        res_off = optimizer_tools.run_unslop_advisory("Use when A.", "Use when B.", disabled=True)
        self.assertTrue(res_off["skipped"])

        # Built-in portable engine runs even if an external unslop_path does not exist
        res_portable = optimizer_tools.run_unslop_advisory(
            "Use when A.",
            "Use when B.",
            unslop_path=Path(r"C:\nonexistent\unslop.mjs"),
        )
        self.assertFalse(res_portable["skipped"])
        self.assertEqual(res_portable["engine"], "portable-python")

    def test_run_unslop_advisory_portable_slop_and_drift(self):
        import optimizer_tools

        base = "Use when auditing Python 3.15 scripts for memory leaks."
        # Padded + drops 3.15 + adds extra words
        cand = (
            "Use when seamlessly leveraging a comprehensive robust workflow for auditing "
            "Python scripts, flamegraphs, and memory leaks across your entire codebase."
        )
        res = optimizer_tools.run_unslop_advisory(base, cand)
        self.assertFalse(res["skipped"])
        self.assertIn("slop_findings", res)
        self.assertIn("check_warnings", res)
        self.assertTrue(len(res["slop_findings"]) >= 1)
        self.assertTrue(any(w.get("code") == "DROPPED_FACT" for w in res["check_warnings"]))

    def test_render_catalog_paired_shuffle_determinism(self):
        import optimizer_tools

        catalog = [
            {"slug": f"s{i}", "name": f"Skill-{i:02d}", "description": f"Use when {i}."}
            for i in range(10)
        ]
        rep1 = optimizer_tools.render_catalog_for_rep(catalog, {"s0": "Use when override."}, "q1", 1)
        self.assertEqual([c["name"] for c in rep1], sorted(c["name"] for c in catalog))
        self.assertEqual(rep1[0]["description"], "Use when override.")

        rep2_a = optimizer_tools.render_catalog_for_rep(catalog, {}, "q1", 2)
        rep2_b = optimizer_tools.render_catalog_for_rep(catalog, {"s0": "Use when override."}, "q1", 2)
        self.assertEqual([c["slug"] for c in rep2_a], [c["slug"] for c in rep2_b])
        self.assertNotEqual([c["slug"] for c in rep2_a], [c["slug"] for c in rep1])

    def test_slop_tiers_and_proper_noun_guard(self):
        import desc_hygiene

        # Padded AI slop -> flagged with strong + medium + plain-word hints
        res = desc_hygiene.lint_description(
            "Use when seamlessly leveraging a comprehensive robust pipeline to streamline workflows."
        )
        words = {f["text"] for f in res["slop_findings"]}
        self.assertIn("seamlessly", words)
        self.assertIn("leveraging", words)
        self.assertIn("comprehensive", words)
        self.assertIn("robust", words)
        self.assertGreater(res["slop_score"], 0)

        # Clean technical description -> 0 slop
        clean = desc_hygiene.lint_description(
            "Use when auditing Minecraft 1.12.2 CraftTweaker .zs scripts (not for 1.21 Fabric mods)."
        )
        self.assertEqual(clean["slop_findings"], [])
        self.assertEqual(clean["slop_score"], 0.0)

        # Mid-sentence proper noun ("Pivotal Tracker") should not trigger 'pivotal'
        proper = desc_hygiene.lint_description(
            "Use when syncing tickets from Pivotal Tracker boards to local markdown."
        )
        self.assertEqual(proper["slop_findings"], [])

    def test_fact_preservation_and_opposite_modal_drift(self):
        import desc_hygiene

        base = "Use when auditing external MCP servers in Python 3.15 using audit_tools.py (must not edit files)."
        cand = "Use when auditing internal servers in Python (may edit files)."
        chk = desc_hygiene.check_description_drift(base, cand)
        codes = {w["code"] for w in chk["check_warnings"]}
        self.assertIn("DROPPED_FACT", codes)
        self.assertIn("OPPOSITE_WORD", codes)
        self.assertIn("MODAL_CHANGED", codes)
        dropped_tokens = set().union(*(set(w.get("tokens", [])) for w in chk["check_warnings"] if w["code"] == "DROPPED_FACT"))
        self.assertIn("3.15", dropped_tokens)
        self.assertIn("MCP", dropped_tokens)
        self.assertIn("audit_tools.py", dropped_tokens)

    def test_optimizer_tools_uses_portable_hygiene_with_zero_node_dependency(self):
        import optimizer_tools

        res = optimizer_tools.run_unslop_advisory(
            "Use when auditing Python 3.15 scripts.",
            "Use when seamlessly leveraging a comprehensive robust workflow for Python scripts.",
        )
        self.assertFalse(res["skipped"])
        self.assertEqual(res.get("engine"), "portable-python")
        self.assertTrue(len(res["slop_findings"]) >= 2)
        self.assertTrue(any(w["code"] == "DROPPED_FACT" for w in res["check_warnings"]))

        res_off = optimizer_tools.run_unslop_advisory("Use when A.", "Use when B.", disabled=True)
        self.assertTrue(res_off["skipped"])

    def test_contraction_negators_straight_and_curly(self):
        import desc_hygiene

        baseline = "Do not write files."
        for candidate in ("Don't write files.", "Don\u2019t write files."):
            with self.subTest(candidate=candidate):
                warnings = desc_hygiene.check_description_drift(baseline, candidate)["check_warnings"]
                self.assertEqual([w for w in warnings if w["code"] == "OPPOSITE_WORD"], [])

    def test_modal_negation_and_dropped_modal_drift(self):
        import desc_hygiene

        self.assertEqual(desc_hygiene._modals_of("Not required to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Not allowed to edit files."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Not permitted to write."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Does not touch disk."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Doesn't touch disk."), {"discouraged"})

        dropped_all = desc_hygiene.check_description_drift("Must not edit files.", "Edits files.")["check_warnings"]
        self.assertTrue(any(w["code"] == "MODAL_CHANGED" and w["was"] == ["forbidden"] and w["now"] == [] for w in dropped_all))

        dropped_partial = desc_hygiene.check_description_drift("Must read and must not write.", "Must read.")["check_warnings"]
        self.assertTrue(any(w["code"] == "MODAL_CHANGED" and w["was"] == ["forbidden"] and w["now"] == ["required"] for w in dropped_partial))

    def test_extract_facts_tokens(self):
        import desc_hygiene

        facts = desc_hygiene._extract_facts("Use UTF-8, PS5.1, main.c, 1.12.2, 3.15, --strict, and audit_tools.py.")
        for expected in ("UTF-8", "PS5.1", "main.c", "1.12.2", "3.15", "--strict", "audit_tools.py"):
            self.assertIn(expected, facts)
        for noise in ("UTF", "8", "PS5", ".15"):
            self.assertNotIn(noise, facts)

    def test_proper_noun_guard_all_caps_and_delimiters(self):
        import desc_hygiene

        flagged = desc_hygiene.lint_description("Use when building a SEAMLESS pipeline.")
        self.assertEqual([f["text"] for f in flagged["slop_findings"]], ["seamless"])
        self.assertEqual(desc_hygiene.lint_description("Use when syncing AWS Pivotal Tracker boards.")["slop_findings"], [])
        self.assertEqual(desc_hygiene.lint_description("Use when building (Pivotal Tracker) sync.")["slop_findings"], [])

    def test_plain_swap_inflections(self):
        import desc_hygiene

        res = desc_hygiene.lint_description("Pipeline leveraged caches while utilising workers.")
        suggests = {f["text"]: f.get("suggest") for f in res["slop_findings"]}
        self.assertEqual(suggests.get("leveraged"), "used")
        self.assertEqual(suggests.get("utilising"), "using")

    def test_prepare_harness_all_loads_combined_catalog(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            out_dir = root / "opt_out"
            agy_skill = home / ".agents" / "skills" / "agy-opt" / "SKILL.md"
            agy_skill.parent.mkdir(parents=True, exist_ok=True)
            agy_skill.write_text(
                "---\nname: agy-opt\ndescription: Use when optimizing Antigravity skills.\n---\nBody\n",
                encoding="utf-8",
            )
            cc_skill = home / ".claude" / "skills" / "cc-comp" / "SKILL.md"
            cc_skill.parent.mkdir(parents=True, exist_ok=True)
            cc_skill.write_text(
                "---\nname: cc-comp\ndescription: Use when optimizing Claude Code skills.\n---\nBody\n",
                encoding="utf-8",
            )
            ws_skill = ws / ".cursor" / "skills" / "ws-cur" / "SKILL.md"
            ws_skill.parent.mkdir(parents=True, exist_ok=True)
            ws_skill.write_text(
                "---\nname: ws-cur\ndescription: Use when optimizing Cursor workspace skills.\n---\nBody\n",
                encoding="utf-8",
            )

            # Default harness (antigravity) sees only agy-opt
            out_default = root / "opt_default"
            rc_def, _, _ = _run_cli(
                [
                    "prepare",
                    "--target", "skill:agy-opt",
                    "--home", str(home),
                    "--workspace", str(ws),
                    "--out-dir", str(out_default),
                ]
            )
            self.assertEqual(rc_def, 0)
            cat_def = json.loads((out_default / "catalog.json").read_text(encoding="utf-8"))
            self.assertEqual([c["slug"] for c in cat_def], ["agy-opt"])

            # --harness all sees combined multi-harness catalog
            rc_all, _, _ = _run_cli(
                [
                    "prepare",
                    "--target", "skill:agy-opt",
                    "--home", str(home),
                    "--workspace", str(ws),
                    "--harness", "all",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc_all, 0)
            cat_all = json.loads((out_dir / "catalog.json").read_text(encoding="utf-8"))
            by_slug = {c["slug"]: c for c in cat_all}
            self.assertEqual(set(by_slug.keys()), {"agy-opt", "cc-comp", "ws-cur"})
            self.assertEqual(by_slug["agy-opt"]["harness"], "antigravity")
            self.assertEqual(by_slug["cc-comp"]["harness"], "claude-code")
            self.assertEqual(by_slug["ws-cur"]["harness"], "cursor")

            # Unknown harness fails fast
            rc_bad, _, err_bad = _run_cli(
                [
                    "prepare",
                    "--target", "skill:agy-opt",
                    "--home", str(home),
                    "--harness", "invalid-harness",
                    "--out-dir", str(root / "opt_bad"),
                ]
            )
            self.assertNotEqual(rc_bad, 0)
            self.assertIn("invalid-harness", err_bad)

    def test_strip_negative_clauses_preserves_positive_before_instead_and_parenthesized_instead(self):
        import optimizer_tools

        res1 = optimizer_tools.strip_negative_clauses("Use when auditing skills, use skill-b instead for builds.")
        self.assertIn("auditing", res1.lower())
        self.assertNotIn("skill-b", res1.lower())

        res2 = optimizer_tools.strip_negative_clauses("my-skill Use when editing recipes (for alloys, use smeltery instead).")
        self.assertIn("editing recipes", res2.lower())
        self.assertNotIn("smeltery", res2.lower())
        self.assertEqual(res2.count("("), res2.count(")"))

    def test_desc_hygiene_negated_obligation_not_required(self):
        import desc_hygiene

        self.assertNotIn("required", desc_hygiene._modals_of("You do not have to configure TLS."))
        self.assertNotIn("required", desc_hygiene._modals_of("Users don't need to install Node."))
        self.assertNotIn("required", desc_hygiene._modals_of("Never need to rebuild."))

    def test_desc_hygiene_long_dotfiles_and_added_modals(self) -> None:
        import desc_hygiene

        facts = desc_hygiene._extract_facts("Use for .gitignore and .markdown files.")
        self.assertIn(".gitignore", facts)
        self.assertIn(".markdown", facts)

        drift = desc_hygiene.check_description_drift("Use when editing files.", "Use when you must edit files.")
        self.assertTrue(any(w["code"] == "MODAL_CHANGED" for w in drift["check_warnings"]))

    def test_strip_negative_clauses_unpunctuated_not_for(self) -> None:
        import optimizer_tools

        self.assertNotIn("Java", optimizer_tools.strip_negative_clauses("Use when auditing code (e.g. Python) not for Java."))
        self.assertNotIn("deployment", optimizer_tools.strip_negative_clauses("Use when auditing code not for deployment."))
        self.assertNotIn("bar", optimizer_tools.strip_negative_clauses("Use when auditing (nested (parens) not for bar) plugins."))

    def test_desc_hygiene_v2_and_plus_versions(self) -> None:
        import desc_hygiene

        self.assertTrue(any(w["code"] == "DROPPED_FACT" for w in desc_hygiene.check_description_drift("Requires v2+.", "Requires v3.")["check_warnings"]))
        self.assertTrue(any(w["code"] == "DROPPED_FACT" for w in desc_hygiene.check_description_drift("Supports Python 3.12+.", "Supports Python 3.12.")["check_warnings"]))


    def test_load_audit_tools_cache_hit_and_invalidation(self):
        import os

        with tempfile.TemporaryDirectory() as td:
            mod_path = Path(td) / "fake_audit.py"
            mod_path.write_text("VALUE = 1\n", encoding="utf-8")
            m1 = catalog.load_audit_tools(mod_path)
            m2 = catalog.load_audit_tools(mod_path)
            self.assertIs(m1, m2)
            self.assertEqual(m1.VALUE, 1)

            # Same size, bumped mtime_ns -> cache miss & reload
            st1 = mod_path.stat()
            mod_path.write_text("VALUE = 2\n", encoding="utf-8")
            os.utime(mod_path, ns=(st1.st_atime_ns, st1.st_mtime_ns + 1_000_000))
            m3 = catalog.load_audit_tools(mod_path)
            self.assertIsNot(m3, m1)
            self.assertEqual(m3.VALUE, 2)

            # Different size, same mtime_ns -> cache miss & reload
            st3 = mod_path.stat()
            mod_path.write_text("VALUE = 123\n", encoding="utf-8")
            os.utime(mod_path, ns=(st3.st_atime_ns, st3.st_mtime_ns))
            m4 = catalog.load_audit_tools(mod_path)
            self.assertIsNot(m4, m3)
            self.assertEqual(m4.VALUE, 123)

    def test_wave1_version_period_stripping_and_ambiguous_slug_error(self):
        import desc_hygiene

        self.assertIn("3.12", desc_hygiene._extract_facts("Requires Python 3.12."))
        self.assertNotIn("3.12.", desc_hygiene._extract_facts("Requires Python 3.12."))
        self.assertIn("v2.0.1", desc_hygiene._extract_facts("Use v2.0.1."))
        self.assertEqual(
            desc_hygiene.check_description_drift("Requires Python 3.12.", "Requires Python 3.12 in CI.")["check_warnings"],
            [],
        )

        dup_cat = [
            {"slug": "shared", "name": "shared", "harness": "antigravity", "path": r"C:\h1\shared\SKILL.md", "ownership": "OWNED"},
            {"slug": "shared", "name": "shared", "harness": "claude-code", "path": r"C:\h2\shared\SKILL.md", "ownership": "THIRD_PARTY_LOCAL"},
        ]
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            catalog.resolve_owned_targets("skill:shared", {"skills": []}, dup_cat)

    def test_wave2_desc_hygiene_modals_percentages_and_permitted(self):
        import desc_hygiene

        self.assertEqual(desc_hygiene._modals_of("Auth is not required."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Writes are not allowed."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Deletes are not permitted."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Users must not have to restart."), {"discouraged"})
        self.assertTrue(
            len(desc_hygiene.check_description_drift("Deletes are not permitted.", "Deletes are permitted.")["check_warnings"]) >= 1
        )
        self.assertIn("99.9%", desc_hygiene._extract_facts("99.9%"))
        self.assertTrue(
            any(
                w["code"] == "DROPPED_FACT"
                for w in desc_hygiene.check_description_drift("Guarantees 99.9% uptime.", "Guarantees 99.9 uptime.")["check_warnings"]
            )
        )

    def test_wave3_contractions_must_never_and_avoid_using(self):
        import desc_hygiene
        import optimizer_tools

        self.assertEqual(desc_hygiene._modals_of("Isn't allowed to edit files."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Aren't permitted to write."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Isn't required to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Aren't required to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Must never edit files."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Should never edit files."), {"discouraged"})
        self.assertNotIn("Python", optimizer_tools.strip_negative_clauses("Use when editing Rust (avoid using for Python"))

    def test_wave4_neg_tail_avoid_skip_and_never_have_to(self):
        import desc_hygiene
        import optimizer_tools

        for raw, bad in (
            ("Use when editing Rust; avoid using for Python.", "Python"),
            ("Use when editing Rust, skip for Java.", "Java"),
            ("Use when editing Rust (avoid using for Python).", "Python"),
            ("Use when editing Rust (skip for Java).", "Java"),
        ):
            self.assertNotIn(bad, optimizer_tools.strip_negative_clauses(raw), raw)

        for sent in (
            "You must never have to restart.",
            "You must never need to restart.",
            "You shall never have to restart.",
            "You should never have to restart.",
            "You should never need to restart.",
        ):
            self.assertEqual(desc_hygiene._modals_of(sent), {"discouraged"}, sent)

    def test_harden_r1_modals_brief_and_strip_neg_version_dot(self):
        import catalog
        import desc_hygiene
        import optimizer_tools

        # 1. Modal negation combinations
        self.assertEqual(desc_hygiene._modals_of("It is never allowed to write."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Writes were never permitted."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Cannot be allowed to write."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Users may never have to restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("It is never required to restart."), {"discouraged"})

        # 2. Unhashable routed_to/status and case-insensitive expected match in build_rewriter_brief
        brief = optimizer_tools.build_rewriter_brief(
            {
                "mode": "single",
                "targets": [{"slug": "MySkill", "name": "MySkill", "baseline_description": "Use when testing."}],
                "queries": [{"id": "q1", "split": "train", "expected": "MySkill", "prompt": "p"}],
            },
            [
                {
                    "id": "att1",
                    "misses": [
                        {"query_id": "q1", "routed_to": ["a", "b"], "status": "OK"},
                        {"query_id": "q1", "routed_to": ["a", "b"], "status": "OK"},
                        {"query_id": "q1", "routed_to": "myskill", "status": "OK"},
                    ],
                }
            ],
            [],
        )
        self.assertEqual(len(brief["attempts"][0]["misses"]), 1)

        # 3. Unclosed-paren negative clause does not truncate at version dot
        cleaned = catalog.strip_negative_clauses("Use when editing Python (not for Python 3.12 profiling")
        self.assertNotIn("profiling", cleaned)
        self.assertNotIn("3.12", cleaned)

    def test_harden_r2_negated_modal_chains_and_should_trigger_false(self):
        import desc_hygiene
        import optimizer_tools

        for sent, expected in (
            ("Users are not going to be allowed to edit.", {"forbidden"}),
            ("Users won't be allowed to edit.", {"forbidden"}),
            ("Users will not be allowed to edit.", {"forbidden"}),
            ("Users have never been allowed to edit.", {"forbidden"}),
            ("Users will never be allowed to edit.", {"forbidden"}),
            ("Users may never be allowed to edit.", {"forbidden"}),
            ("Users might never be allowed to edit.", {"forbidden"}),
            ("Users should not be allowed to edit.", {"discouraged"}),
            ("Users must not be allowed to edit.", {"forbidden"}),
            ("Users may not be allowed to edit.", {"forbidden"}),
            ("Users cannot be required to edit.", {"discouraged"}),
            ("Users won't be required to edit.", {"discouraged"}),
            ("Users will not be required to edit.", {"discouraged"}),
            ("Users must not be required to edit.", {"discouraged"}),
            ("Users have never been required to edit.", {"discouraged"}),
        ):
            self.assertEqual(desc_hygiene._modals_of(sent), expected, sent)

        brief = optimizer_tools.build_rewriter_brief(
            {
                "mode": "single",
                "targets": [{"slug": "a", "name": "a", "baseline_description": "Use when a."}],
                "queries": [{"id": "q1", "split": "train", "should_trigger": False, "prompt": "unrelated"}],
            },
            [{"id": "att1", "misses": [{"query_id": "q1", "routed_to": "NONE", "status": "ok"}]}],
            [],
        )
        self.assertEqual(brief["attempts"][0]["misses"], [])

    def test_harden_r3_modal_polarity_single_true_and_strip_clauses(self):
        import catalog
        import desc_hygiene
        import optimizer_tools

        # 1. Modal polarity, idioms, double negation, explicit prohibitions
        for sent, expected in (
            ("Users must not be required to log in.", {"discouraged"}),
            ("This cannot be required to run.", {"discouraged"}),
            ("This may not be required to deploy.", {"discouraged"}),
            ("It is no longer allowed to write files.", {"forbidden"}),
            ("It is no longer required to pass --flag.", {"discouraged"}),
            ("It has not been allowed to run.", {"forbidden"}),
            ("It has not been required to run.", {"discouraged"}),
            ("It might not be allowed to run.", {"forbidden"}),
            ("It will not ever be allowed to run.", {"forbidden"}),
            ("It won't ever be allowed to run.", {"forbidden"}),
            ("It cannot ever be allowed to run.", {"forbidden"}),
            ("It must not ever be allowed to run.", {"forbidden"}),
            ("Do not be allowed to run.", {"discouraged"}),
            ("Don't be allowed to run.", {"discouraged"}),
            ("It may or may not be allowed to run.", set()),
            ("It is never not allowed to run.", {"permitted"}),
            ("Users are forbidden to delete backups.", {"forbidden"}),
            ("It is prohibited to write here.", {"forbidden"}),
            ("It cannot help but fail.", set()),
        ):
            self.assertEqual(desc_hygiene._modals_of(sent), expected, sent)

        # 2. Single-mode should_trigger: true & stripped routed_to
        brief = optimizer_tools.build_rewriter_brief(
            {
                "mode": "single",
                "targets": [{"slug": "my-skill", "name": "my-skill", "baseline_description": "Use when testing."}],
                "queries": [
                    {"id": "q1", "split": "train", "should_trigger": True, "prompt": "run my skill"},
                    {"id": "q2", "split": "train", "expected": "NONE", "prompt": "nope"},
                ],
            },
            [
                {
                    "id": "att1",
                    "misses": [
                        {"query_id": "q1", "routed_to": "my-skill", "status": "OK"},
                        {"query_id": "q2", "routed_to": " NONE ", "status": "OK"},
                    ],
                }
            ],
            [],
        )
        self.assertEqual(brief["attempts"][0]["misses"], [])

        # 3. Unclosed-paren em-dash / -- bounds, dotted `use ... instead`, nested `(not for ...)`
        self.assertIn("keeps v2.0", catalog.strip_negative_clauses("Use when auditing (not for v1.0—keeps v2.0"))
        self.assertIn("still keep c", catalog.strip_negative_clauses("Use when auditing (a, not for b--still keep c"))
        self.assertNotIn("v2.0", catalog.strip_negative_clauses("Use when auditing. Use v2.0 instead."))
        self.assertNotIn("foo.py", catalog.strip_negative_clauses("Use when auditing (use foo.py instead)."))
        self.assertNotIn("bar", catalog.strip_negative_clauses("Use when auditing (foo (not for bar))."))

    def test_harden_r4_ever_modals_instead_dd_and_nested_paren(self):
        import catalog
        import desc_hygiene

        for sent, expected in (
            ("Users are not ever allowed to run this.", {"forbidden"}),
            ("Users are no longer ever allowed to run this.", {"forbidden"}),
            ("Users are not ever permitted to run this.", {"forbidden"}),
            ("Users aren't ever allowed to run this.", {"forbidden"}),
            ("Users have not ever been allowed to run this.", {"forbidden"}),
            ("This is not ever permitted.", {"forbidden"}),
            ("Users must not ever need to run this.", {"discouraged"}),
            ("Users must not ever have to run this.", {"discouraged"}),
            ("Users shall not ever need to run this.", {"discouraged"}),
            ("Users will not ever need to run this.", {"discouraged"}),
            ("Users may not ever have to run this.", {"discouraged"}),
            ("Users must never ever need to run this.", {"discouraged"}),
            ("Users may or may not ever be allowed to run this.", set()),
        ):
            self.assertEqual(desc_hygiene._modals_of(sent), expected, sent)

        self.assertIn("keep this -- end", catalog.strip_negative_clauses("Audits code, use bar instead -- keep this -- end"))
        self.assertIn("keep this", catalog.strip_negative_clauses("Audits code, use bar instead -- keep this."))
        nested_out = catalog.strip_negative_clauses("Audits code (foo (not for PRs) baz) for Python.")
        self.assertIn("baz", nested_out)
        self.assertNotIn("PRs", nested_out)

    def test_harden_r5_instead_dd_contractions_and_recursion_cap(self):
        import catalog
        import desc_hygiene

        self.assertEqual(catalog.strip_negative_clauses("Use when foo -- use bar instead"), "Use when foo")
        self.assertIsInstance(catalog.strip_negative_clauses("(" * 1000 + "not for a" + ")" * 1000), str)

        for sent, expected in (
            ("hasn't been allowed", {"forbidden"}),
            ("haven't been permitted", {"forbidden"}),
            ("hadn't been allowed", {"forbidden"}),
            ("hasn't ever been allowed", {"forbidden"}),
            ("hasn't been required", {"discouraged"}),
            ("haven't been required", {"discouraged"}),
            ("hadn't been required", {"discouraged"}),
            ("should never be required", {"discouraged"}),
            ("never going to be allowed", {"forbidden"}),
        ):
            self.assertEqual(desc_hygiene._modals_of(sent), expected, sent)

    def test_harden_r6_modals_opposites_and_instead_paren(self):
        import catalog
        import desc_hygiene

        self.assertEqual(desc_hygiene._modals_of("Never be allowed to write."), {"forbidden"})
        self.assertEqual(desc_hygiene._modals_of("Users need not restart."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Users needn't restart."), {"discouraged"})
        self.assertEqual(
            catalog.strip_negative_clauses("Use when editing Rust, use py-skill instead (for Python)."),
            "Use when editing Rust (for Python).",
        )
        drift = desc_hygiene.check_description_drift("Audits without modifying files.", "Audits and modifies files.")
        self.assertTrue(any(w["code"] == "OPPOSITE_WORD" for w in drift["check_warnings"]), drift)
        drift2 = desc_hygiene.check_description_drift("Do not write files.", "Writes files.")
        self.assertTrue(any(w["code"] == "OPPOSITE_WORD" for w in drift2["check_warnings"]), drift2)

        # R2 modal & opposite-pair coverage
        self.assertEqual(desc_hygiene._modals_of("Users need not be allowed to edit."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Users needn't be permitted to edit."), {"discouraged"})
        self.assertEqual(desc_hygiene._modals_of("Is not prohibited from writing."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("Is not forbidden to write."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("Will never not be allowed."), {"permitted"})
        self.assertEqual(desc_hygiene._modals_of("Is never not be allowed."), {"permitted"})
        for b, c in (
            ("Permits edits.", "Forbids edits."),
            ("Allows edits.", "Denies edits."),
            ("Approves PRs.", "Rejects PRs."),
            ("Accepts PRs.", "Refuses PRs."),
        ):
            d = desc_hygiene.check_description_drift(b, c)
            self.assertTrue(any(w["code"] == "OPPOSITE_WORD" for w in d["check_warnings"]), (b, c, d))

class TestRegressions(unittest.TestCase):
    """Regression tests for fixes found during hardening passes."""

    def test_load_catalog_does_not_swallow_internal_type_error(self) -> None:
        def fake_scan(home, owners, harnesses=("antigravity",), workspace=None):
            raise TypeError("internal boom")

        with mock.patch.object(catalog._lib_inventory, "scan_inventory", side_effect=fake_scan) as m_scan:
            with self.assertRaisesRegex(TypeError, "internal boom"):
                catalog.load_catalog(home=Path("."), owners=[])
            self.assertEqual(m_scan.call_count, 1)

    def test_cmd_prepare_expands_tilde_home(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            args = argparse.Namespace(
                home="~/custom-home",
                workspace=None,
                owner=[],
                include_disabled=False,
                inventory=None,
                audit_tools=None,
                harness="antigravity",
                target="skill:demo",
                top_k=5,
                tdd_json=[],
                out=str(Path(td) / "out.json"),
                holdout_ratio=0.0,
                seed=1,
            )
            seen: dict[str, Path] = {}

            def fake_load_catalog(**kwargs):
                seen["home"] = kwargs["home"]
                raise RuntimeError("stop")

            with mock.patch.object(optimizer_tools, "load_catalog", side_effect=fake_load_catalog):
                with self.assertRaisesRegex(RuntimeError, "stop"):
                    optimizer_tools.cmd_prepare(args)
            self.assertEqual(seen["home"], Path("~/custom-home").expanduser())

    def test_optimizer_bm25_deduplicates_multi_harness_competitors(self) -> None:
        cat = [
            {"slug": "a", "name": "Alpha", "description": "Use when building python widgets."},
            {"slug": "b", "name": "Beta", "description": "Use when building python widgets in harness 1."},
            {"slug": "b", "name": "Beta", "description": "Use when building python widgets in harness 2."},
        ]
        comps = catalog.rank_competitors_bm25({"a"}, cat, top_k=3)
        self.assertEqual(len(comps), 1)
        self.assertEqual(comps[0]["slug"], "b")

    def test_optimizer_strip_negative_clauses_handles_abbreviations(self) -> None:
        cleaned = catalog.strip_negative_clauses("Use when checking code, not for e.g. docs. Handles Python.")
        self.assertNotIn("docs", cleaned.lower())
        self.assertIn("handles python", cleaned.lower())

    def test_optimizer_pair_rejects_identical_frontmatter_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "a1" / "SKILL.md"
            p2 = Path(td) / "a2" / "SKILL.md"
            p1.parent.mkdir()
            p2.parent.mkdir()
            p1.write_text("---\nname: Shared\ndescription: x\n---\n", encoding="utf-8")
            p2.write_text("---\nname: Shared\ndescription: y\n---\n", encoding="utf-8")
            cat = [
                {"slug": "alpha-1", "name": "Shared", "path": str(p1), "ownership": "OWNED", "enabled": True},
                {"slug": "alpha-2", "name": "Shared", "path": str(p2), "ownership": "OWNED", "enabled": True},
            ]
            with self.assertRaises(ValueError):
                catalog.resolve_owned_targets("pair:alpha-1,alpha-2", {"skills": cat}, cat)

    def test_rank_competitors_bm25_scopes_target_by_harness(self) -> None:
        cat = [
            {"slug": "my-skill", "name": "My Skill", "description": "Use when building React apps.", "harness": "antigravity"},
            {"slug": "my-skill", "name": "My Skill Copy", "description": "Use when cooking pasta recipes.", "harness": "claude-code"},
            {"slug": "vue-skill", "name": "Vue Skill", "description": "Use when building Vue web apps.", "harness": "antigravity"},
            {"slug": "food-skill", "name": "Food Skill", "description": "Use when cooking Italian pasta.", "harness": "antigravity"},
        ]
        ranked = catalog.rank_competitors_bm25({"my-skill"}, cat, top_k=2, target_harness="antigravity")
        self.assertEqual(ranked[0]["slug"], "vue-skill", ranked)

    def test_rank_competitors_bm25_excludes_duplicate_slug_self(self) -> None:
        cat = [
            {"slug": "alpha", "name": "alpha", "description": "Audits YAML skills and plugins", "harness": "antigravity"},
            {"slug": "alpha", "name": "alpha", "description": "Audits YAML skills and plugins", "harness": "claude-code"},
            {"slug": "beta", "name": "beta", "description": "Builds plugins and skills", "harness": "antigravity"},
        ]
        self.assertEqual([c["slug"] for c in catalog.rank_competitors_bm25({"alpha"}, cat, top_k=3)], ["beta"])
        self.assertEqual([c["slug"] for c in catalog.rank_competitors_bm25({"alpha"}, cat, top_k=3, target_harness="antigravity")], ["beta"])


if __name__ == "__main__":
    unittest.main()
