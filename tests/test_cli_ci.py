"""Unit tests for standalone CLI packaging, --fail-on thresholds, and GitHub Action CI."""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

from _helpers import (
    PLUGIN_ROOT,
    make_skill,
    run_audit_cli,
)
import sarif  # noqa: E402
from lib import cli as lib_cli


def _make_warning_home(tmp: Path) -> Path:
    """Create a home fixture that triggers a WARNING (SKILL_BODY_OVER_500_WORDS) and 0 ERRORs."""
    home = tmp / "home_warn"
    long_body = " ".join(["word"] * 520) + "\n"
    make_skill(home / ".agents" / "skills", "warn-skill", desc="Use when testing warnings.", body=long_body)
    return home


def _make_error_home(tmp: Path) -> Path:
    """Create a home fixture that triggers an ERROR (FM_NAME_MISMATCH)."""
    home = tmp / "home_err"
    make_skill(home / ".agents" / "skills", "err-skill", name="wrong-name", desc="Use when testing errors.")
    return home


class TestFailOnThresholds(unittest.TestCase):
    def test_fail_on_error_default_and_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            warn_home = _make_warning_home(tmp)
            err_home = _make_error_home(tmp)

            # Warning-only fixture passes under default and --fail-on error
            for extra in ([], ["--fail-on", "error"]):
                rc, out, err = run_audit_cli(["lint", "--home", str(warn_home), "--skip-external-syntax", *extra])
                self.assertEqual(rc, 0, msg=err)
                report = json.loads(out)
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(report["error_count"], 0)
                self.assertGreater(report["warning_count"], 0)

            # Error fixture fails under default and --fail-on error
            for extra in ([], ["--fail-on", "error"]):
                rc, out, err = run_audit_cli(["lint", "--home", str(err_home), "--skip-external-syntax", *extra])
                self.assertEqual(rc, 1, msg=err)
                report = json.loads(out)
                self.assertEqual(report["status"], "FAIL")
                self.assertGreater(report["error_count"], 0)

    def test_fail_on_warning_and_strict_backwards_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            warn_home = _make_warning_home(tmp)

            for extra in (["--fail-on", "warning"], ["--strict"]):
                rc, out, err = run_audit_cli(["lint", "--home", str(warn_home), "--skip-external-syntax", *extra])
                self.assertEqual(rc, 1, msg=err)
                report = json.loads(out)
                self.assertEqual(report["status"], "FAIL")
                self.assertGreater(report["warning_count"], 0)

    def test_fail_on_none_exits_zero_and_writes_out_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            err_home = _make_error_home(tmp)
            out_json = tmp / "report.json"
            sarif_out = tmp / "report.sarif"

            rc, _, err = run_audit_cli(
                [
                    "lint",
                    "--home",
                    str(err_home),
                    "--skip-external-syntax",
                    "--fail-on",
                    "none",
                    "--out",
                    str(out_json),
                    "--sarif-out",
                    str(sarif_out),
                ]
            )
            self.assertEqual(rc, 0, msg=err)
            self.assertTrue(out_json.is_file())
            self.assertTrue(sarif_out.is_file())

            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "PASS")
            self.assertGreater(report["error_count"], 0)

            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertGreater(len(sarif_doc["runs"][0]["results"]), 0)

    def test_strict_and_fail_on_conflict_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            warn_home = _make_warning_home(tmp)
            for val in ("error", "warning", "none"):
                rc, _, err = run_audit_cli(
                    ["lint", "--home", str(warn_home), "--strict", "--fail-on", val]
                )
                self.assertEqual(rc, 2)
                self.assertIn("ERROR:", err)
                self.assertIn("--strict", err)


class TestLintTextFormat(unittest.TestCase):
    def test_format_text_clean_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            make_skill(home / ".agents" / "skills", "clean-skill", desc="Use when testing clean text output.")

            rc, out, err = run_audit_cli(
                ["lint", "--home", str(home), "--skip-external-syntax", "--format", "text"]
            )
            self.assertEqual(rc, 0, msg=err)
            lines = [ln for ln in out.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1, msg=out)
            self.assertEqual(lines[0], "PASS: 1 skills, 0 plugins, 0 errors, 0 warnings")

    def test_format_text_error_with_line_and_warning_without_line(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            # Trigger an ERROR with a line number (INLINE_SECRET) and a WARNING without a line number
            long_body = (
                " ".join(["word"] * 520)
                + "\n"
                + "token = 'ghp_"
                + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'\n"
            )
            skill_dir = make_skill(
                home / ".agents" / "skills",
                "mixed-skill",
                desc="Use when testing mixed text findings.",
                body=long_body,
            )
            skill_md = skill_dir / "SKILL.md"

            rc, out, err = run_audit_cli(
                ["lint", "--home", str(home), "--skip-external-syntax", "--format", "text"]
            )
            self.assertEqual(rc, 1, msg=err)
            self.assertNotIn('{\n  "status":', out)
            self.assertRegex(out, r"ERROR\s+INLINE_SECRET\s+" + re.escape(str(skill_md)) + r":\d+\s+")
            self.assertRegex(out, r"WARNING\s+SKILL_BODY_OVER_500_WORDS\s+" + re.escape(str(skill_md)) + r"  ")
            self.assertTrue(out.strip().endswith("FAIL: 1 skills, 0 plugins, 1 errors, 1 warnings"), msg=out)

    def test_format_text_with_out_and_stdout_keeps_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            err_home = _make_error_home(tmp)
            out_json = tmp / "lint.json"

            rc, out, err = run_audit_cli(
                [
                    "lint",
                    "--home",
                    str(err_home),
                    "--skip-external-syntax",
                    "--format",
                    "text",
                    "--out",
                    str(out_json),
                    "--stdout",
                ]
            )
            self.assertEqual(rc, 1, msg=err)
            self.assertIn("FM_NAME_MISMATCH", out)
            self.assertIn("FAIL: 1 skills, 0 plugins, 1 errors, 0 warnings", out)
            # --out must still be valid JSON
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["error_count"], 1)

    def test_format_text_skipped_syntax_note(self) -> None:
        import lint as lint_mod

        rendered = lint_mod._format_lint_text(
            {
                "status": "PASS",
                "skills_checked": 1,
                "plugins_checked": 0,
                "error_count": 0,
                "warning_count": 0,
                "skipped_syntax_checks": [{"path": "/tmp/a.sh", "ext": ".sh", "runtime": "bash/sh", "reason": "missing"}],
                "findings": [],
            }
        )
        self.assertIn("Skipped external syntax checks: 1", rendered)
        self.assertTrue(rendered.endswith("PASS: 1 skills, 0 plugins, 0 errors, 0 warnings"))

    def test_format_invalid_choice_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            make_skill(home / ".agents" / "skills", "clean-skill", desc="Use when testing invalid format.")
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as cm:
                    lib_cli.main(["lint", "--home", str(home), "--skip-external-syntax", "--format", "yaml"])
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("invalid choice", err.getvalue())

    def test_format_text_edge_cases_and_sarif_fail_on_none(self) -> None:
        import argparse
        import lint as lint_mod

        rendered = lint_mod._format_lint_text(
            {
                "status": None,
                "skills_checked": None,
                "plugins_checked": 0,
                "error_count": None,
                "warning_count": 0,
                "findings": [
                    "not-a-dict",
                    {"severity": None, "code": None, "path": None, "line": True, "message": "line1\nline2\r\nline3"},
                    {"severity": "WARNING", "code": "W1", "path": "/a/b.md", "line": 0, "message": "zero line"},
                    {"severity": "ERROR", "code": "E1", "path": "/a/c.md", "line": -3, "message": "neg line"},
                    {"severity": "WARNING", "code": "W2", "path": "   ", "line": 10, "message": "   \n  "},
                    {"severity": "ERROR", "code": "E2", "path": "/a/d.md", "line": 4, "message": ""},
                ],
                "skipped_syntax_checks": "not-a-list",
            }
        )
        out_lines = rendered.splitlines()
        self.assertEqual(len(out_lines), 6, msg=rendered)
        self.assertEqual(out_lines[0], "INFO    UNKNOWN  line1 line2 line3")
        self.assertEqual(out_lines[1], "WARNING W1  /a/b.md  zero line")
        self.assertEqual(out_lines[2], "ERROR   E1  /a/c.md  neg line")
        self.assertEqual(out_lines[3], "WARNING W2")
        self.assertEqual(out_lines[4], "ERROR   E2  /a/d.md:4")
        self.assertEqual(out_lines[5], "UNKNOWN: 0 skills, 0 plugins, 0 errors, 0 warnings")

        # Direct cmd_lint with empty/None format fails fast with exit 2
        for bad_fmt in ("", None):
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = lint_mod.cmd_lint(argparse.Namespace(format=bad_fmt))
            self.assertEqual(rc, 2)
            self.assertIn("invalid --format", err_buf.getvalue())

        # Direct cmd_lint with format="text" on strict cp1252 stdout does not raise UnicodeEncodeError
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            make_skill(home / ".agents" / "skills", "uni-\u2603-skill", name="wrong-\u65e5\u672c\u8a9e", desc="Use when testing cp1252.")
            raw_buf = io.BytesIO()
            cp_stream = io.TextIOWrapper(raw_buf, encoding="cp1252", errors="strict")
            ns = argparse.Namespace(
                inventory=None,
                target=None,
                out=None,
                stdout=False,
                format="text",
                sarif_out=None,
                fail_on="error",
                strict=False,
                include_disabled=False,
                skip_external_syntax=True,
                skip_security_deep=False,
                skip_mcp_deep=False,
                exclude_tests=False,
                pins=None,
                home=str(home),
                harness="antigravity",
                workspace=None,
            )
            with redirect_stdout(cp_stream):
                rc = lint_mod.cmd_lint(ns)
                cp_stream.flush()
            self.assertEqual(rc, 1)
            cp_text = raw_buf.getvalue().decode("cp1252")
            self.assertIn("FM_NAME_MISMATCH", cp_text)
            self.assertIn("FAIL: 1 skills, 0 plugins, 1 errors, 0 warnings", cp_text)

        # --format text + --out WITHOUT --stdout writes valid JSON and prints summary line
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            err_home = _make_error_home(tmp)
            out_json = tmp / "lint_no_stdout.json"
            rc, out, err = run_audit_cli(
                [
                    "lint",
                    "--home",
                    str(err_home),
                    "--skip-external-syntax",
                    "--format",
                    "text",
                    "--out",
                    str(out_json),
                ]
            )
            self.assertEqual(rc, 1, msg=err)
            self.assertIn("Lint report written:", out)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "FAIL")

        # --format text + --sarif-out + --fail-on none exits 0 and writes valid SARIF
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            err_home = _make_error_home(tmp)
            sarif_out = tmp / "out.sarif"
            rc, out, err = run_audit_cli(
                [
                    "lint",
                    "--home",
                    str(err_home),
                    "--skip-external-syntax",
                    "--format",
                    "text",
                    "--fail-on",
                    "none",
                    "--sarif-out",
                    str(sarif_out),
                ]
            )
            self.assertEqual(rc, 0, msg=err)
            self.assertIn("FM_NAME_MISMATCH", out)
            self.assertIn("PASS: 1 skills, 0 plugins, 1 errors, 0 warnings", out)
            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")


class TestStandaloneCliEntrypoint(unittest.TestCase):
    def test_lib_cli_help(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                lib_cli.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("lint", out.getvalue())

    def test_lib_cli_optimize_help(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                lib_cli.optimize_main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("prepare", out.getvalue())

    def test_lib_cli_lint_sarif_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            make_skill(home / ".agents" / "skills", "clean-skill", desc="Use when testing clean CLI.")
            sarif_path = tmp / "cli.sarif"

            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = lib_cli.main(
                    [
                        "lint",
                        "--home",
                        str(home),
                        "--skip-external-syntax",
                        "--sarif-out",
                        str(sarif_path),
                    ]
                )
            self.assertEqual(rc, 0, msg=err.getvalue())
            self.assertTrue(sarif_path.is_file())
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")


class TestPyprojectPackaging(unittest.TestCase):
    def test_pyproject_toml_metadata_and_resources(self) -> None:
        pyproject_path = PLUGIN_ROOT / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file(), "pyproject.toml must exist at repo root")
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

        self.assertEqual(data["build-system"]["build-backend"], "setuptools.build_meta")
        self.assertIn("setuptools>=77", data["build-system"]["requires"])
        project = data["project"]
        self.assertEqual(project["name"], "autoclave")
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["scripts"]["autoclave"], "autoclave.lib.cli:main")
        self.assertEqual(project["scripts"]["autoclave-optimize"], "autoclave.lib.cli:optimize_main")

        st = data["tool"]["setuptools"]
        self.assertIn("autoclave.lib", st["packages"])
        self.assertIn("autoclave.skills", st["packages"])
        self.assertEqual(st["package-dir"]["autoclave.lib"], "lib")
        self.assertEqual(st["package-dir"]["autoclave.skills"], "skills")
        pkg_data = st["package-data"]["autoclave.skills"]
        self.assertTrue(any("scripts/*.py" in pat for pat in pkg_data), pkg_data)
        self.assertTrue(any("scripts/*.mjs" in pat for pat in pkg_data), pkg_data)
        self.assertTrue(any("py_ast/*.py" in pat for pat in pkg_data), pkg_data)
        self.assertTrue(any("skill-trigger-optimizer/scripts/*.py" in pat for pat in pkg_data), pkg_data)
        self.assertTrue(any("skill-plugin-audit/SKILL.md" in pat for pat in pkg_data), pkg_data)
        self.assertTrue(any("skill-trigger-optimizer/SKILL.md" in pat for pat in pkg_data), pkg_data)
        self.assertTrue(any("references/*.md" in pat for pat in pkg_data), pkg_data)
        self.assertEqual(data["project"]["license-files"], ["LICENSE"])
        self.assertNotIn("data-files", st)

        manifest_path = PLUGIN_ROOT / "MANIFEST.in"
        self.assertTrue(manifest_path.is_file(), "MANIFEST.in must exist so sdist includes test fixtures")
        manifest_text = manifest_path.read_text(encoding="utf-8")
        self.assertIn("recursive-include tests *.py", manifest_text)
        self.assertIn("action.yml", manifest_text)
        self.assertIn("plugin.json", manifest_text)


class TestCompositeGitHubAction(unittest.TestCase):
    def test_action_yml_structure_and_injection_safety(self) -> None:
        action_path = PLUGIN_ROOT / "action.yml"
        self.assertTrue(action_path.is_file(), "action.yml must exist at repo root")
        text = action_path.read_text(encoding="utf-8")

        for req_input in (
            "workspace:",
            "harness:",
            "pins:",
            "fail-on:",
            "sarif-out:",
            "upload-sarif:",
            "skip-external-syntax:",
        ):
            self.assertIn(req_input, text, f"Missing input {req_input} in action.yml")

        self.assertRegex(text, r'using:\s*"?composite"?')
        self.assertRegex(text, r"shell:\s*bash")
        self.assertIn("env:", text)
        self.assertRegex(text, r"github/codeql-action/upload-sarif@[0-9a-f]{40}\b")
        self.assertIn("!cancelled()", text)
        self.assertIn("command -v python3 || command -v python", text)
        self.assertIn('"$PY" -B', text)

        # Ensure no raw ${{ inputs.* }} interpolation inside any `run: |` block
        lines = text.splitlines()
        in_run_block = False
        run_indent = 0
        for line_no, line in enumerate(lines, start=1):
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                else:
                    self.assertNotIn(
                        "${{ inputs.",
                        line,
                        f"Raw ${{{{ inputs.* }}}} interpolation found inside run: block at line {line_no}",
                    )
            if re.match(r"^\s*run:\s*\|", line):
                in_run_block = True
                run_indent = indent

    def test_sarif_version_falls_back_to_importlib_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_sarif_file = Path(td) / "a" / "b" / "c" / "sarif.py"
            with mock.patch.object(sarif, "__file__", str(fake_sarif_file)):
                with mock.patch("importlib.metadata.version", return_value="9.8.7"):
                    self.assertEqual(sarif._read_autoclave_version(), "9.8.7")
                with mock.patch("importlib.metadata.version", side_effect=RuntimeError("not installed")):
                    self.assertEqual(sarif._read_autoclave_version(), "0.0.0")


if __name__ == "__main__":
    unittest.main()
