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
