"""Feature-grouped unit tests for skill-trigger-optimizer (candidate validation, YAML rewriting, diff, and atomic apply)."""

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


class TestOptimizerYaml(unittest.TestCase):
    def test_check_candidate_hard_length_boundaries(self):
        import optimizer_tools

        d500 = "Use when " + ("a" * 491)
        self.assertEqual(len(d500), 500)
        self.assertEqual(optimizer_tools.check_candidate_hard("my-skill", d500), [])

        d501 = d500 + "b"
        errs = optimizer_tools.check_candidate_hard("my-skill", d501)
        self.assertTrue(any(e["code"] == "DESC_TOO_LONG" for e in errs))

        # Combined boundary: len(name) + 2 + len(desc) > 1024
        long_name = "n" * 522
        self.assertEqual(len(long_name) + 2 + len(d500), 1024)
        self.assertEqual(optimizer_tools.check_candidate_hard(long_name, d500), [])
        errs2 = optimizer_tools.check_candidate_hard(long_name + "x", d500)
        self.assertTrue(any(e["code"] == "COMBINED_TOO_LONG" for e in errs2))

    def test_check_candidate_hard_use_when_and_workflow_leakage(self):
        import optimizer_tools

        errs = optimizer_tools.check_candidate_hard("s", "A helpful tool for things.")
        self.assertTrue(any(e["code"] == "MISSING_USE_WHEN" for e in errs))

        errs_wf = optimizer_tools.check_candidate_hard(
            "s",
            "Use when debugging builds. First runs lint, then compiles, finally deploys.",
        )
        self.assertTrue(any(e["code"] == "WORKFLOW_LEAKAGE" for e in errs_wf))

    def test_replace_frontmatter_inline_quoted_and_block_scalars(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()
        new_desc = "Use when auditing YAML blocks: handles #tags and \"quotes\" cleanly."
        samples = [
            "---\nname: demo\ndescription: Old inline desc.\nextra: keep-me\n---\n# Body\nLine 2\n",
            '---\r\nname: demo\r\ndescription: "Old quoted: desc"\r\nextra: keep-me\r\n---\r\n# Body\r\nLine 2\r\n',
            "---\nname: demo\ndescription: >-\n  Old multiline\n  block scalar.\n\nextra: keep-me\n---\n# Body\nLine 2\n",
            "---\nname: demo\ndescription: |\n  Old pipe\n  block scalar.\nextra: keep-me\n---\n# Body\nLine 2\n",
        ]
        for raw in samples:
            updated = optimizer_tools.replace_frontmatter_description(raw, new_desc, audit_mod)
            is_crlf = "\r\n" in raw
            if is_crlf:
                self.assertIn("\r\n", updated)
                self.assertNotIn("\n", updated.replace("\r\n", ""))
            self.assertIn("extra: keep-me", updated)
            self.assertIn("# Body", updated)
            self.assertIn("Line 2", updated)
            parsed_name, parsed_desc, _ = audit_mod.parse_frontmatter(updated)
            self.assertEqual(parsed_name, "demo")
            self.assertEqual(parsed_desc, new_desc)

    def test_replace_frontmatter_round_trip_with_colons_and_hashes(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()
        raw = "---\nname: demo\ndescription: Use when old.\n---\n# Title\n"
        tricky = 'Use when fixing config: foo #bar and "baz" (not for Rust; use rust-skill instead).'
        updated = optimizer_tools.replace_frontmatter_description(raw, tricky, audit_mod)
        _, parsed_desc, _ = audit_mod.parse_frontmatter(updated)
        self.assertEqual(parsed_desc, tricky)

    def test_apply_description_and_lint_atomic_and_checks_fm_warnings(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_dir = root / ".agents" / "skills" / "demo-skill"
            skill_dir.mkdir(parents=True, exist_ok=True)
            skill_md = skill_dir / "SKILL.md"
            skill_md.write_text(
                "---\nname: demo-skill\ndescription: Use when testing old description.\n---\n\n# Demo\nShort body.\n",
                encoding="utf-8",
            )
            out_dir = root / "opt_out"
            out_dir.mkdir(parents=True, exist_ok=True)
            new_desc = "Use when testing optimized description (not for other tasks)."
            res = optimizer_tools.apply_description_and_lint(
                skill_path=skill_md,
                slug="demo-skill",
                new_desc=new_desc,
                out_dir=out_dir,
                home=root,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["lint_error_count"], 0)
            self.assertEqual(res["fm_warnings"], [])
            self.assertIn(new_desc, skill_md.read_text(encoding="utf-8"))

    def test_apply_preserves_lf_and_crlf_line_endings_on_disk(self):
        import optimizer_tools

        for label, eol in [("lf", b"\n"), ("crlf", b"\r\n")]:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                skill_md = root / ".agents" / "skills" / f"demo-{label}" / "SKILL.md"
                skill_md.parent.mkdir(parents=True, exist_ok=True)
                content = (
                    b"---" + eol
                    + f"name: demo-{label}".encode() + eol
                    + b"description: Use when old." + eol
                    + b"---" + eol
                    + b"# Body" + eol
                )
                skill_md.write_bytes(content)
                res = optimizer_tools.apply_description_and_lint(
                    skill_path=skill_md,
                    slug=f"demo-{label}",
                    new_desc="Use when testing preserved line endings cleanly.",
                    out_dir=root / "out",
                    home=root,
                )
                self.assertTrue(res["ok"])
                raw_after = skill_md.read_bytes()
                self.assertNotIn(b"\r\r\n", raw_after)
                if eol == b"\n":
                    self.assertNotIn(b"\r\n", raw_after)
                else:
                    self.assertIn(b"\r\n", raw_after)
                    self.assertNotIn(b"\n", raw_after.replace(b"\r\n", b""))

    def test_apply_rolls_back_on_lint_failure_and_ignores_stale_lint_file(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_md = root / ".agents" / "skills" / "demo" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            orig = "---\nname: demo\ndescription: Use when original.\n---\n# Body\n"
            skill_md.write_bytes(orig.encode("utf-8"))
            out_dir = root / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            # Plant a stale PASS lint file
            stale = out_dir / "post_lint_demo.json"
            stale.write_text(json.dumps({"error_count": 0, "warning_count": 0, "findings": []}), encoding="utf-8")

            # Apply a >500-char description so real lint emits FM_DESC_TOO_LONG -> must roll back!
            long_desc = "Use when " + ("x" * 510)
            res = optimizer_tools.apply_description_and_lint(
                skill_path=skill_md,
                slug="demo",
                new_desc=long_desc,
                out_dir=out_dir,
                home=root,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertEqual(skill_md.read_text(encoding="utf-8"), orig)

    def test_apply_sanitizes_slug_filename(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_md = root / ".agents" / "skills" / "demo" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            skill_md.write_text("---\nname: demo\ndescription: Use when old.\n---\n# Body\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                optimizer_tools.apply_description_and_lint(
                    skill_path=skill_md,
                    slug="../escape",
                    new_desc="Use when new.",
                    out_dir=root / "out",
                    home=root,
                )

    def test_bom_prefixed_skill_md_and_trailing_colon_and_null_trigger_eval(self):
        import optimizer_tools

        audit_mod = optimizer_tools.load_audit_tools()
        bom_raw = "\ufeff---\nname: demo\ndescription: Use when old.\n---\n# Body\n"
        updated = optimizer_tools.replace_frontmatter_description(bom_raw, "Use when testing trailing colon:", audit_mod)
        _, parsed_desc, _ = audit_mod.parse_frontmatter(updated.lstrip("\ufeff"))
        self.assertEqual(parsed_desc, "Use when testing trailing colon:")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "null_tdd.json"
            p.write_text(json.dumps({"trigger_eval": None}), encoding="utf-8")
            self.assertEqual(optimizer_tools.extract_tdd_misrouted(p), [])

    def test_apply_rolls_back_on_corrupt_lint_json(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill_path = root / "SKILL.md"
            original_bytes = b"---\nname: demo\ndescription: Old desc\n---\n\nBody\n"
            skill_path.write_bytes(original_bytes)
            out_dir = root / "out"
            pre_out = out_dir / "pre_lint_demo.json"
            post_out = out_dir / "post_lint_demo.json"
            calls: list[list[str]] = []

            def fake_run(*args, **kwargs):
                calls.append(list(args[0]))
                if len(calls) == 1:
                    pre_out.write_text(json.dumps({"error_count": 0, "warning_count": 0, "findings": []}), encoding="utf-8")
                    return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")
                post_out.write_text("{not valid json", encoding="utf-8")
                return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")

            import yaml_rewrite

            fake_inv = mock.Mock()
            fake_inv.parse_harnesses.return_value = ("antigravity",)
            fake_inv.scan_inventory.return_value = ({"skills": []}, [])
            fake_inv.resolve_target.return_value = {"skills": [{"path": str(skill_path), "ownership": "OWNED"}]}
            with (
                mock.patch.object(yaml_rewrite, "_lib_inventory", fake_inv),
                mock.patch.object(
                    yaml_rewrite,
                    "replace_frontmatter_description",
                    return_value="---\nname: demo\ndescription: New desc\n---\n\nBody\n",
                ),
                mock.patch.object(yaml_rewrite.subprocess, "run", side_effect=fake_run),
            ):
                with self.assertRaisesRegex(RuntimeError, "rolled back"):
                    optimizer_tools.apply_description_and_lint(
                        skill_path=skill_path,
                        slug="demo",
                        new_desc="New desc",
                        out_dir=out_dir,
                    )
            self.assertEqual(len(calls), 2)
            self.assertIn(str(pre_out), calls[0])
            self.assertIn(str(post_out), calls[1])
            for call_argv in calls:
                self.assertIn("--skip-external-syntax", call_argv)
                self.assertIn("--skip-security-deep", call_argv)
                self.assertIn("--skip-mcp-deep", call_argv)
            self.assertEqual(skill_path.read_bytes(), original_bytes)

            # Corrupt baseline lint fails without overwriting SKILL.md
            def fake_run_bad_pre(*args, **kwargs):
                pre_out.write_text("{corrupt", encoding="utf-8")
                return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")

            with (
                mock.patch.object(yaml_rewrite, "_lib_inventory", fake_inv),
                mock.patch.object(
                    yaml_rewrite,
                    "replace_frontmatter_description",
                    return_value="---\nname: demo\ndescription: New desc\n---\n\nBody\n",
                ),
                mock.patch.object(yaml_rewrite.subprocess, "run", side_effect=fake_run_bad_pre),
            ):
                with self.assertRaisesRegex(RuntimeError, "not modified"):
                    optimizer_tools.apply_description_and_lint(
                        skill_path=skill_path,
                        slug="demo",
                        new_desc="New desc",
                        out_dir=out_dir,
                    )
            self.assertEqual(skill_path.read_bytes(), original_bytes)

    def test_replace_frontmatter_description_preserves_trailing_blank_lines(self):
        import optimizer_tools

        raw = (
            "---\n"
            "name: demo-skill\n"
            "description: >-\n"
            "  First paragraph.\n"
            "\n"
            "  Second paragraph.\n"
            "\n"
            "license: MIT\n"
            "\n"
            "---\n"
            "# Body\n"
        )
        updated = optimizer_tools.replace_frontmatter_description(raw, "Updated description.")
        self.assertEqual(
            updated,
            "---\n"
            "name: demo-skill\n"
            "description: Updated description.\n"
            "\n"
            "license: MIT\n"
            "\n"
            "---\n"
            "# Body\n",
        )

    def test_render_catalog_rejects_rep_lt_1_and_check_candidate_bom(self):
        import optimizer_tools

        cat = [{"slug": "a", "name": "a", "description": "d"}]
        with self.assertRaises(ValueError):
            optimizer_tools.render_catalog_for_rep(cat, {}, "q1", 0)
        with self.assertRaises(ValueError):
            optimizer_tools.render_catalog_for_rep(cat, {}, "q1", -1)

        errs = optimizer_tools.check_candidate_hard("my-skill", "\ufeffUse when doing X.")
        self.assertTrue(any(e["code"] == "INVALID_YAML_SCALAR" for e in errs))

    def test_cp1252_stdout_render_catalog_and_diff(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            p_cat = Path(tmp) / "cat.json"
            p_cat.write_text(json.dumps([{"slug": "a", "name": "a", "description": "Use when A \u2192 B."}]), encoding="utf-8")
            env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "optimizer_tools.py"), "render-catalog", "--catalog", str(p_cat), "--query-id", "q1", "--rep", "1", "--format", "markdown"],
                capture_output=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_optimizer_decoupled_from_audit_tools_by_default(self):
        import catalog
        import optimizer_tools
        import yaml_rewrite

        with (
            mock.patch.object(catalog, "load_audit_tools", side_effect=AssertionError("should not load audit_tools")),
            mock.patch.object(yaml_rewrite, "load_audit_tools", side_effect=AssertionError("should not load audit_tools")),
        ):
            errs = optimizer_tools.check_candidate_hard("demo-skill", "Use when testing decoupled lib imports.")
            self.assertEqual(errs, [])
            updated = optimizer_tools.replace_frontmatter_description(
                "---\nname: demo-skill\ndescription: Old.\n---\n\nBody.\n",
                "Use when testing decoupled lib imports.",
            )
            self.assertIn("Use when testing decoupled lib imports.", updated)
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                sdir = home / ".agents" / "skills" / "demo-skill"
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "SKILL.md").write_text(updated, encoding="utf-8")
                inv, cat = optimizer_tools.load_catalog(home=home, owners=[])
                self.assertEqual(len(inv["skills"]), 1)
                self.assertEqual(len(cat), 1)
                self.assertEqual(cat[0]["slug"], "demo-skill")

    def test_apply_allows_preexisting_unrelated_error_across_line_shift_and_rolls_back_new_error(self):
        import optimizer_tools

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            skill_md = root / ".agents" / "skills" / "demo-pre" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            orig = "---\nname: demo-pre\ndescription: Use when old.\n---\n\nSee [missing](references/nope.md)\n"
            skill_md.write_text(orig, encoding="utf-8")
            out_dir = root / "out"
            # Long valid description forces >- folding, shifting body line numbers!
            new_desc = (
                "Use when testing scoped rollback with a pre-existing broken relative link "
                "inside the SKILL.md body after description folding shifts body line numbers."
            )
            res = optimizer_tools.apply_description_and_lint(
                skill_path=skill_md,
                slug="demo-pre",
                new_desc=new_desc,
                out_dir=out_dir,
                home=root,
            )
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["rolled_back"])
            self.assertEqual(res["lint_error_count"], 1)
            self.assertEqual(res["new_error_count"], 0)
            self.assertTrue(Path(res["pre_lint_out"]).is_file())
            self.assertIn("folded" in new_desc or "scoped rollback", skill_md.read_text(encoding="utf-8"))

            # A newly introduced duplicate ERROR in post lint must roll back
            import yaml_rewrite

            pre_out = out_dir / "pre_lint_demo-pre.json"
            post_out = out_dir / "post_lint_demo-pre.json"
            before_bytes = skill_md.read_bytes()
            err_item = {"severity": "ERROR", "code": "BROKEN_REL_LINK", "path": str(skill_md), "message": "Broken relative link: references/nope.md", "line": 6}
            step = {"n": 0}

            def fake_run_dup(*args, **kwargs):
                step["n"] += 1
                if step["n"] == 1:
                    pre_out.write_text(json.dumps({"error_count": 1, "warning_count": 0, "findings": [err_item]}), encoding="utf-8")
                else:
                    post_out.write_text(json.dumps({"error_count": 2, "warning_count": 0, "findings": [err_item, err_item]}), encoding="utf-8")
                return subprocess.CompletedProcess(args[0], 1, stdout="", stderr="")

            with mock.patch.object(yaml_rewrite.subprocess, "run", side_effect=fake_run_dup):
                res_dup = optimizer_tools.apply_description_and_lint(
                    skill_path=skill_md,
                    slug="demo-pre",
                    new_desc="Use when adding duplicate error.",
                    out_dir=out_dir,
                    home=root,
                )
            self.assertFalse(res_dup["ok"])
            self.assertTrue(res_dup["rolled_back"])
            self.assertEqual(res_dup["new_error_count"], 1)
            self.assertEqual(skill_md.read_bytes(), before_bytes)

    def test_replace_frontmatter_description_flow_mapping_single_and_multiline(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        # Single-line flow mapping
        raw_single = '---\n{name: flow-skill, description: Old desc, meta: {k: v}}\n---\n# Body\n'
        new_d = 'Use when testing flow: "quoted", commas, and {braces}.'
        upd_single = optimizer_tools.replace_frontmatter_description(raw_single, new_d)
        parsed_s, _, errs_s = yf.parse_frontmatter_mapping(upd_single)
        self.assertEqual(errs_s, [])
        self.assertEqual(parsed_s["name"], "flow-skill")
        self.assertEqual(parsed_s["description"], new_d)
        self.assertIn("meta: {k: v}", upd_single)

        # Multi-line flow mapping with quoted key, trailing comma, and comment
        raw_multi = (
            "---\n"
            "{\n"
            "  name: flow-multi, # inline comment\n"
            "  \"description\": 'Old: desc, with, commas',\n"
            "  license: MIT,\n"
            "}\n"
            "---\n"
            "# Body\n"
        )
        upd_multi = optimizer_tools.replace_frontmatter_description(raw_multi, new_d)
        parsed_m, _, errs_m = yf.parse_frontmatter_mapping(upd_multi)
        self.assertEqual(errs_m, [])
        self.assertEqual(parsed_m["name"], "flow-multi")
        self.assertEqual(parsed_m["description"], new_d)
        self.assertEqual(parsed_m["license"], "MIT")
        self.assertIn("# inline comment", upd_multi)

        # Multi-line flow mapping where last entry has inline comment and no trailing comma
        raw_last_comment = (
            "---\n"
            "{\n"
            "  name: flow-last,\n"
            "  description: Old desc # keep this comment\n"
            "}\n"
            "---\n"
            "# Body\n"
        )
        upd_lc = optimizer_tools.replace_frontmatter_description(raw_last_comment, "Use when keeping comments # literal.")
        self.assertIn("# keep this comment", upd_lc)
        parsed_lc, _, errs_lc = yf.parse_frontmatter_mapping(upd_lc)
        self.assertEqual(errs_lc, [])
        self.assertEqual(parsed_lc["description"], "Use when keeping comments # literal.")

        # Missing & duplicate description keys fail fast
        with self.assertRaisesRegex(ValueError, "No top-level"):
            optimizer_tools.replace_frontmatter_description("---\n{name: only}\n---\n", "Use when X.")
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            optimizer_tools.replace_frontmatter_description("---\n{name: x, description: a, description: b}\n---\n", "Use when X.")

    def test_wave1_yaml_rewrite_nextline_quotes_flow_apostrophe_and_bom(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        # 1. Preceding next-line multiline quoted value containing 'description:'
        raw_prev = '---\nname: demo\nnotes:\n  "first line\ndescription: fake\n  last line"\ndescription: real desc\n---\n# Body\n'
        upd_prev = optimizer_tools.replace_frontmatter_description(raw_prev, "Use when testing.")
        parsed_prev, _, errs_prev = yf.parse_frontmatter_mapping(upd_prev)
        self.assertEqual(errs_prev, [])
        self.assertEqual(parsed_prev["description"], "Use when testing.")
        self.assertIn("description: fake", parsed_prev["notes"])

        # 2. Apostrophe inside plain scalar in flow mapping
        raw_ap = "---\n{name: demo, notes: it's fine, description: old desc}\n---\n# Body\n"
        upd_ap = optimizer_tools.replace_frontmatter_description(raw_ap, "Use when testing.")
        parsed_ap, _, errs_ap = yf.parse_frontmatter_mapping(upd_ap)
        self.assertEqual(errs_ap, [])
        self.assertEqual(parsed_ap["description"], "Use when testing.")
        self.assertEqual(parsed_ap["notes"], "it's fine")

        # 3. Next-line quoted description wrapping to column 0
        raw_nl = '---\nname: demo\ndescription:\n  "line1\nline2"\nextra: keep\n---\n# Body\n'
        upd_nl = optimizer_tools.replace_frontmatter_description(raw_nl, "Use when testing.")
        parsed_nl, _, errs_nl = yf.parse_frontmatter_mapping(upd_nl)
        self.assertEqual(errs_nl, [])
        self.assertEqual(parsed_nl["description"], "Use when testing.")
        self.assertEqual(parsed_nl["extra"], "keep")

        # 4. Embedded BOM rejected in replace_frontmatter_description
        with self.assertRaisesRegex(ValueError, "BOM"):
            optimizer_tools.replace_frontmatter_description(
                "---\nname: demo\ndescription: old desc\n---\n# Body\n",
                "\ufeffUse when testing.",
            )

    def test_wave2_yaml_rewrite_nested_multiline_quotes_and_flows(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        cases = [
            '---\nname: demo\nmeta:\n  nested: "line1\ndescription: fake\n  line2"\ndescription: real\n---\n# Body\n',
            '---\nname: demo\nitems:\n  - "line1\ndescription: fake\n  line2"\ndescription: real\n---\n# Body\n',
            '---\nname: demo\nmeta:\n  nested: {\ndescription: fake\n  }\ndescription: real\n---\n# Body\n',
            '---\nname: demo\nmeta:\n  nested:\n    "line1\ndescription: fake\n    line2"\ndescription: real\n---\n# Body\n',
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                upd = optimizer_tools.replace_frontmatter_description(raw, "Use when testing.")
                parsed, _, errs = yf.parse_frontmatter_mapping(upd)
                self.assertEqual(errs, [])
                self.assertEqual(parsed["description"], "Use when testing.")

    def test_wave3_bare_dash_multiline_and_flow_leading_comment(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        raw_dash = '---\nname: demo\nitems:\n  -\n    "line1\ndescription: fake\n    line2"\ndescription: real\n---\n# Body\n'
        upd_dash = optimizer_tools.replace_frontmatter_description(raw_dash, "Use when testing.")
        parsed_d, _, errs_d = yf.parse_frontmatter_mapping(upd_dash)
        self.assertEqual(errs_d, [])
        self.assertEqual(parsed_d["description"], "Use when testing.")

        raw_fc = '---\n{\n  name: demo,\n  description: # comment\n    "old"\n}\n---\n# Body\n'
        upd_fc = optimizer_tools.replace_frontmatter_description(raw_fc, "Use when testing.")
        self.assertIn("# comment", upd_fc)
        parsed_fc, _, errs_fc = yf.parse_frontmatter_mapping(upd_fc)
        self.assertEqual(errs_fc, [])
        self.assertEqual(parsed_fc["description"], "Use when testing.")

    def test_wave4_leading_comment_before_flow_and_dash_comment_multiline(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        raw_flc = "---\n# leading comment\n{name: demo, description: old}\n---\n# Body\n"
        upd_flc = optimizer_tools.replace_frontmatter_description(raw_flc, "Use when testing.")
        parsed_flc, _, errs_flc = yf.parse_frontmatter_mapping(upd_flc)
        self.assertEqual(errs_flc, [])
        self.assertEqual(parsed_flc["description"], "Use when testing.")

        raw_dc = '---\nname: demo\nitems:\n  - # comment\n    "line1\ndescription: fake\n    line2"\ndescription: real\n---\n# Body\n'
        upd_dc = optimizer_tools.replace_frontmatter_description(raw_dc, "Use when testing.")
        parsed_dc, _, errs_dc = yf.parse_frontmatter_mapping(upd_dc)
        self.assertEqual(errs_dc, [])
        self.assertEqual(parsed_dc["description"], "Use when testing.")

    def test_harden_r1_sub_block_indent_and_non_str_desc(self):
        import optimizer_tools
        import yaml_rewrite
        from lib import yaml_frontmatter as yf

        raw = (
            '---\nname: demo\nnotes:\n  a: >-\n    line1\n  b: "line2\n'
            'description: fake\n    line3"\ndescription: real\n---\n# Body\n'
        )
        upd = optimizer_tools.replace_frontmatter_description(raw, "Use when testing.")
        parsed, _, errs = yf.parse_frontmatter_mapping(upd)
        self.assertEqual(errs, [])
        self.assertEqual(parsed["description"], "Use when testing.")

        errs_none = yaml_rewrite.check_candidate_hard("demo", None)  # type: ignore[arg-type]
        self.assertTrue(any(e["code"] == "DESC_EMPTY" for e in errs_none), errs_none)

    def test_harden_r2_nested_and_toplevel_sequences(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        raw_nested = '---\nname: test-skill\nextra:\n- - "hello\ndescription: fake"\ndescription: real description\n---\nbody\n'
        upd = optimizer_tools.replace_frontmatter_description(raw_nested, "Use when testing.")
        parsed, _, errs = yf.parse_frontmatter_mapping(upd)
        self.assertEqual(errs, [], raw_nested)
        self.assertEqual(parsed["description"], "Use when testing.", raw_nested)

        # Top-level sequence followed by mapping key is invalid YAML mapping frontmatter,
        # so rewriter must not misread `description: fake"` as a duplicate top-level key
        raw_top = '---\n- "hello\ndescription: fake"\ndescription: real description\n---\nbody\n'
        with self.assertRaises(ValueError) as ctx:
            optimizer_tools.replace_frontmatter_description(raw_top, "Use when testing.")
        self.assertNotIn("Duplicate top-level 'description:' key", str(ctx.exception))

    def test_harden_r4_bare_sequence_block_scalars(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        for raw in (
            '---\nname: test-skill\nitems:\n  - |\n    key: "unclosed\ndescription: Use when testing old.\n---\nbody\n',
            '---\nname: test-skill\nitems:\n  - |\n   key: "unclosed\ndescription: Use when testing old.\n---\nbody\n',
            '---\nname: test-skill\nitems:\n  - - |\n      key: "unclosed\ndescription: Use when testing old.\n---\nbody\n',
            '---\nname: test-skill\nitems:\n  - - |\n     key: "unclosed\ndescription: Use when testing old.\n---\nbody\n',
        ):
            upd = optimizer_tools.replace_frontmatter_description(raw, "Use when testing new.")
            parsed, _, errs = yf.parse_frontmatter_mapping(upd)
            self.assertEqual(errs, [], raw)
            self.assertEqual(parsed["description"], "Use when testing new.", raw)

    def test_harden_r6_flow_mapping_quoted_key_tight_colon(self):
        import optimizer_tools
        from lib import yaml_frontmatter as yf

        for raw in (
            '---\n{"name":"demo","description":"old desc"}\n---\n# Body\n',
            "---\n{'name':'demo','description':'old desc'}\n---\n# Body\n",
            '---\n{name: demo, "description":"old desc"}\n---\n# Body\n',
        ):
            upd = optimizer_tools.replace_frontmatter_description(raw, "Use when testing.")
            parsed, _, errs = yf.parse_frontmatter_mapping(upd)
            self.assertEqual(errs, [], raw)
            self.assertEqual(parsed["description"], "Use when testing.", raw)

        with self.assertRaises(ValueError) as ctx:
            optimizer_tools.replace_frontmatter_description(
                '---\n{"name":"demo","description":"a","description":"b"}\n---\n# Body\n',
                "Use when testing.",
            )
        self.assertIn("Duplicate top-level 'description:' key", str(ctx.exception))

    def test_harden_flow_mapping_empty_description_space(self):
        from lib import yaml_frontmatter as yf

        raw = "---\n{name: s, description:, other: 1}\n---\nbody\n"
        upd = optimizer_tools.replace_frontmatter_description(raw, "Use when testing.")
        parsed, _, errs = yf.parse_frontmatter_mapping(upd)
        self.assertEqual(errs, [])
        self.assertEqual(parsed["description"], "Use when testing.")

        raw_hash = '---\n{"description":#tag, "name": "foo"}\n---\nbody\n'
        upd_hash = optimizer_tools.replace_frontmatter_description(raw_hash, "Use when testing.")
        parsed_hash, _, errs_hash = yf.parse_frontmatter_mapping(upd_hash)
        self.assertEqual(errs_hash, [])
        self.assertEqual(parsed_hash["description"], "Use when testing.")

    def test_unquote_yaml_key_malformed_double_quoted_raises(self):
        import yaml_rewrite

        with self.assertRaises(ValueError):
            yaml_rewrite._unquote_yaml_key('"bad\\qescape"')

class TestRegressions(unittest.TestCase):
    """Regression tests for fixes found during hardening passes."""

    def test_optimizer_rewriter_brief_rejects_dup_train_id_and_non_list_misses(self) -> None:
        eval_dup = {
            "mode": "single",
            "targets": [{"slug": "s1", "name": "S1"}],
            "queries": [
                {"id": "q1", "split": "train", "prompt": "p1", "expected": "S1"},
                {"id": "q1", "split": "train", "prompt": "p2", "expected": "NONE"},
            ],
        }
        with self.assertRaises(ValueError):
            optimizer_tools.build_rewriter_brief(eval_dup, [], [])

        eval_ok = {
            "mode": "single",
            "targets": [{"slug": "s1", "name": "S1"}],
            "queries": [{"id": "q1", "split": "train", "prompt": "p1", "expected": "S1"}],
        }
        with self.assertRaises(ValueError):
            optimizer_tools.build_rewriter_brief(eval_ok, [{"id": "a1", "misses": "NOT_A_LIST"}], [])

    def test_yaml_rewrite_unquote_key_rejects_lone_surrogate(self) -> None:
        with self.assertRaises(ValueError):
            yaml_rewrite._unquote_yaml_key('"\\uD800"')

    def test_yaml_rewrite_next_line_block_scalar_and_tab_col0_seq(self) -> None:
        doc_key = (
            "---\n"
            "name: my-skill\n"
            "other:\n"
            "  |\n"
            '  key: "unclosed quote\n'
            "description: old desc\n"
            "---\n"
        )
        out_key = yaml_rewrite.replace_frontmatter_description(doc_key, "Use when testing edge cases.")
        self.assertIn("description: Use when testing edge cases.", out_key)

        doc_dash = (
            "---\n"
            "name: my-skill\n"
            "items:\n"
            "  -\n"
            "    |\n"
            '    key: "unclosed quote\n'
            "description: old desc\n"
            "---\n"
        )
        out_dash = yaml_rewrite.replace_frontmatter_description(doc_dash, "Use when testing edge cases.")
        self.assertIn("description: Use when testing edge cases.", out_dash)

        doc_tab = (
            "---\n"
            "name: my-skill\n"
            "description:\n"
            "-\titem1\n"
            "extra: 1\n"
            "---\n"
        )
        out_tab = yaml_rewrite.replace_frontmatter_description(doc_tab, "Use when testing edge cases.")
        self.assertIn("description: Use when testing edge cases.", out_tab)
        self.assertNotIn("-\titem1", out_tab)

        # Malformed col-0 sequence after mapping key must not inherit stale sub_pending_indent.
        doc_stale = (
            "---\n"
            "name: test-skill\n"
            "other:\n"
            "    subkey:\n"
            "# separator\n"
            "mid: 1\n"
            "- a:\n"
            "  |\n"
            '    k: "unclosed\n'
            "description: real desc\n"
            "---\n"
            "body\n"
        )
        # Round-trip parser rightly rejects top-level sequence, so verify error is NOT "No top-level 'description:'".
        with self.assertRaisesRegex(ValueError, "YAML round-trip verification failed"):
            yaml_rewrite.replace_frontmatter_description(doc_stale, "New description. Use when testing.")

    def test_yaml_rewrite_nested_dash_col0_comment_and_quoted_nested_key(self) -> None:
        doc_nested_dash = (
            "---\n"
            "name: test\n"
            "notes:\n"
            "  - -\n"
            "      |\n"
            "        hello\n"
            '    - "quote spanning\n'
            "description: not a real key\n"
            '      end quote"\n'
            "description: real desc\n"
            "---\n"
            "body\n"
        )
        out_nd = yaml_rewrite.replace_frontmatter_description(doc_nested_dash, "Use when testing nested sequences.")
        self.assertIn("description: Use when testing nested sequences.", out_nd)
        self.assertIn("description: not a real key", out_nd)

        doc_plain_cmt = (
            "---\n"
            "name: test\n"
            "description: line one\n"
            "# comment at col 0\n"
            "  line two\n"
            "other: 1\n"
            "---\n"
            "body\n"
        )
        out_pc = yaml_rewrite.replace_frontmatter_description(doc_plain_cmt, "Use when testing.")
        self.assertIn("description: Use when testing.", out_pc)
        self.assertNotIn("line two", out_pc)

        doc_blk_cmt = (
            "---\n"
            "name: test\n"
            "description:\n"
            "# comment at col 0\n"
            "  |\n"
            "    old desc\n"
            "other: 1\n"
            "---\n"
            "body\n"
        )
        out_bc = yaml_rewrite.replace_frontmatter_description(doc_blk_cmt, "Use when testing.")
        self.assertIn("description: Use when testing.", out_bc)
        self.assertNotIn("old desc", out_bc)

        doc_qkey = (
            "---\n"
            "name: test\n"
            "description:\n"
            '  "foo": bar\n'
            "  baz: qux\n"
            "other: 1\n"
            "---\n"
            "body\n"
        )
        out_qk = yaml_rewrite.replace_frontmatter_description(doc_qkey, "Use when testing.")
        self.assertIn("description: Use when testing.", out_qk)
        self.assertNotIn("baz: qux", out_qk)


if __name__ == "__main__":
    unittest.main()
