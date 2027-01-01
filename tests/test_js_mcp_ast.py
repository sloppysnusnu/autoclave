#!/usr/bin/env python3
"""Unit tests for the optional zero-dependency JS/TS MCP AST pass (js_mcp_ast.mjs)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = _REPO_ROOT / "skills" / "skill-plugin-audit" / "scripts"
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import lint_mcp  # noqa: E402


@unittest.skipUnless(shutil.which("node"), "node is required for JS/TS AST tests")
class TestJsMcpAstAnalysis(unittest.TestCase):
    def test_aliased_child_process_require_exec(self) -> None:
        code = (
            'const { exec: run } = require("child_process");\n'
            "export function handle(cmd) {\n"
            "  return run(cmd);\n"
            "}\n"
        )
        hits = lint_mcp._find_mcp_js_ast_issues(code, ".js")
        exec_hits = [h for h in hits if h[1] == "MCP_SHELL_EXEC_FROM_ARGS"]
        self.assertEqual(len(exec_hits), 1)
        self.assertEqual(exec_hits[0][0], "ERROR")
        self.assertEqual(exec_hits[0][3], 3)

    def test_aliased_esm_spawn_shell_true_vs_safe(self) -> None:
        unsafe = (
            'import { spawn as sp } from "node:child_process";\n'
            'sp("echo", ["hi"], { shell: true });\n'
        )
        hits_unsafe = lint_mcp._find_mcp_js_ast_issues(unsafe, ".mjs")
        self.assertTrue(any(h[1] == "MCP_SHELL_EXEC_FROM_ARGS" for h in hits_unsafe))

        safe = (
            'import { spawn as sp } from "node:child_process";\n'
            'sp("ls", ["-la"]);\n'
        )
        hits_safe = lint_mcp._find_mcp_js_ast_issues(safe, ".mjs")
        self.assertEqual(hits_safe, [])

    def test_eval_new_function_and_vm_run(self) -> None:
        code = (
            'import vm from "node:vm";\n'
            "eval(userInput);\n"
            'const fn = new Function("a", "return a + 1");\n'
            "vm.runInNewContext(payload);\n"
        )
        hits = lint_mcp._find_mcp_js_ast_issues(code, ".mjs")
        lines = sorted(h[3] for h in hits if h[1] == "MCP_SHELL_EXEC_FROM_ARGS")
        self.assertEqual(lines, [2, 3, 4])

    def test_template_interpolation_sink(self) -> None:
        code = (
            'const { exec } = require("child_process");\n'
            "const out = `result: ${exec(cmd)}`;\n"
        )
        hits = lint_mcp._find_mcp_js_ast_issues(code, ".cjs")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][1], "MCP_SHELL_EXEC_FROM_ARGS")
        self.assertEqual(hits[0][3], 2)

    def test_indirect_wildcard_host_variable(self) -> None:
        code = (
            'import http from "node:http";\n'
            'const HOST = "0.0.0.0";\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
            "const server = http.createServer((req, res) => {\n"
            "  if (!req.headers.origin) return res.end();\n"
            '  res.end("ok");\n'
            "});\n"
            "server.listen(3000, HOST);\n"
        )
        hits = lint_mcp._find_mcp_code_wildcard_and_origin_issues(code, ".mjs")
        err_hits = [h for h in hits if h[0] == "ERROR"]
        warn_hits = [h for h in hits if h[0] == "WARNING"]
        self.assertEqual(len(err_hits), 1)
        self.assertEqual(err_hits[0][2], 7)
        self.assertEqual(warn_hits, [])

    def test_typescript_wildcard_host_and_empty_string_listen(self) -> None:
        code_ts = (
            'import http from "node:http";\n'
            'const HOST: string = "::";\n'
            "const server = http.createServer((req, res) => {\n"
            '  if (!req.headers["origin"]) return;\n'
            '  res.end("ok");\n'
            "});\n"
            "server.listen({ port: 3000, host: HOST });\n"
        )
        hits_ts = lint_mcp._find_mcp_code_wildcard_and_origin_issues(code_ts, ".ts")
        self.assertEqual([h[0] for h in hits_ts], ["ERROR"])
        self.assertEqual(hits_ts[0][2], 7)

        code_empty = (
            'const server = require("http").createServer((req, res) => {\n'
            "  if (!req.headers.host) return;\n"
            '  res.end("ok");\n'
            "});\n"
            'server.listen(3000, "");\n'
        )
        hits_empty = lint_mcp._find_mcp_code_wildcard_and_origin_issues(code_empty, ".js")
        self.assertEqual([h[0] for h in hits_empty], ["ERROR"])
        self.assertEqual(hits_empty[0][2], 5)

    def test_loopback_with_origin_guard_is_clean(self) -> None:
        code = (
            'import http from "node:http";\n'
            'const HOST = "127.0.0.1";\n'
            "const server = http.createServer((req, res) => {\n"
            '  if (req.headers.get("origin") !== "http://127.0.0.1") return;\n'
            '  res.end("ok");\n'
            "});\n"
            "server.listen(3000, HOST);\n"
        )
        self.assertEqual(lint_mcp._find_mcp_code_wildcard_and_origin_issues(code, ".mts"), [])

    def test_commented_out_origin_guard_still_flags(self) -> None:
        code = (
            'import http from "node:http";\n'
            "const server = http.createServer((req, res) => {\n"
            "  // if (!req.headers.origin) return res.end();\n"
            "  /* req.headers['host'] validation disabled */\n"
            '  res.end("ok");\n'
            "});\n"
            'server.listen(3000, "127.0.0.1");\n'
        )
        hits = lint_mcp._find_mcp_code_wildcard_and_origin_issues(code, ".mjs")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], "WARNING")
        self.assertIn("Origin/Host", hits[0][1])

    def test_commented_out_and_string_stdin_teardown_still_flag(self) -> None:
        code = (
            'import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\n'
            'import http from "node:http";\n'
            "const transport = new StdioServerTransport();\n"
            "const server = http.createServer();\n"
            'server.listen(3000, "127.0.0.1");\n'
            "// process.stdin.on('close', () => server.close());\n"
            "/* process.stdin.once('end', () => server.close()); */\n"
            'const note = "process.stdin.on(\'close\', () => {})";\n'
        )
        hits = lint_mcp._find_mcp_stdio_no_clean_shutdown(code, ".mjs")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], "WARNING")

    def test_real_stdin_teardown_clears_warning(self) -> None:
        code = (
            'import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\n'
            'import http from "node:http";\n'
            "const transport = new StdioServerTransport();\n"
            "const server = http.createServer();\n"
            'server.listen(3000, "127.0.0.1");\n'
            'process.stdin.on("close", () => server.close());\n'
        )
        self.assertEqual(lint_mcp._find_mcp_stdio_no_clean_shutdown(code, ".mjs"), [])

    def test_commented_out_and_string_sinks_do_not_false_positive(self) -> None:
        code = (
            '// const { exec } = require("child_process");\n'
            "// exec('ls');\n"
            '/* server.listen(3000, "0.0.0.0"); */\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
            'const doc = "server.listen(3000, \'0.0.0.0\') and exec(cmd)";\n'
            "const re = /http:\\/\\/0\\.0\\.0\\.0/;\n"
            'console.log(doc, re);\n'
        )
        self.assertEqual(lint_mcp._find_mcp_js_ast_issues(code, ".js"), [])
        self.assertEqual(lint_mcp._find_mcp_code_wildcard_and_origin_issues(code, ".js"), [])
        self.assertEqual(lint_mcp._find_mcp_stdio_no_clean_shutdown(code, ".js"), [])


class TestJsMcpAstFallbackAndDedupe(unittest.TestCase):
    def test_skip_external_syntax_skips_node_and_falls_back(self) -> None:
        code = (
            'const http = require("http");\n'
            'http.createServer().listen(3000, "0.0.0.0");\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        )
        with mock.patch("lint_mcp.subprocess.run") as run_mock:
            hits = lint_mcp._find_mcp_code_wildcard_and_origin_issues(
                code, ".js", skip_external_syntax=True
            )
            run_mock.assert_not_called()
        self.assertTrue(any(h[0] == "ERROR" for h in hits))

    def test_missing_node_falls_back_cleanly(self) -> None:
        code = (
            'const { StdioServerTransport } = require("@modelcontextprotocol/sdk");\n'
            'const http = require("http");\n'
            "http.createServer().listen(3000);\n"
        )
        with mock.patch("lint_mcp.shutil.which", return_value=None):
            self.assertIsNone(lint_mcp._run_js_mcp_ast(code, ".js"))
            hits = lint_mcp._find_mcp_stdio_no_clean_shutdown(code, ".js")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], "WARNING")

    def test_timeout_falls_back_cleanly(self) -> None:
        code = (
            'const http = require("http");\n'
            'http.createServer().listen(3000, "0.0.0.0");\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        )
        with mock.patch(
            "lint_mcp.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["node"], timeout=5.0),
        ):
            self.assertIsNone(lint_mcp._run_js_mcp_ast(code, ".js"))
            hits = lint_mcp._find_mcp_code_wildcard_and_origin_issues(code, ".js")
        self.assertTrue(any(h[0] == "ERROR" for h in hits))

    def test_dedupe_helpers(self) -> None:
        merged = lint_mcp._dedupe_mcp_ast_and_regex(
            [("ERROR", "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN", "ast msg", 5)],
            [
                ("WARNING", "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN", "regex msg", 5),
                ("WARNING", "MCP_STDIO_NO_CLEAN_SHUTDOWN", "stdio msg", 9),
            ],
        )
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0][2], "ast msg")
        self.assertEqual(merged[1][1], "MCP_STDIO_NO_CLEAN_SHUTDOWN")

        code_hits = lint_mcp._dedupe_mcp_code_hits(
            [
                ("WARNING", "bind warn", 7),
                ("ERROR", "bind err", 7),
            ]
        )
        self.assertEqual(code_hits, [("ERROR", "bind err", 7)])

    def test_wildcard_ipv6_variants_detected(self) -> None:
        for host in ("0::0", "0:0:0:0:0:ffff:0.0.0.0", "0000:0000:0000:0000:0000:0000:0000:0000"):
            code = f'server.listen(3000, "{host}");\n'
            hits = lint_mcp._run_js_mcp_ast(code, ".ts")
            self.assertIsNotNone(hits)
            self.assertTrue(
                any(c == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN" and s == "ERROR" for s, c, _, _ in hits),
                f"Missed IPv6 wildcard {host!r}: {hits}",
            )

    def test_import_type_does_not_leak_runtime_bindings(self) -> None:
        code1 = (
            'import type { allowedOrigins } from "./types";\n'
            'import express from "express";\n'
            "express();\n"
        )
        hits1 = lint_mcp._run_js_mcp_ast(code1, ".ts")
        self.assertIsNotNone(hits1)
        self.assertTrue(
            any(c == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN" for _, c, _, _ in hits1),
            f"Type-only import suppressed DNS-rebinding warning: {hits1}",
        )
        code2 = (
            'import type { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\n'
            'import http from "node:http";\n'
            "http.createServer();\n"
        )
        hits2 = lint_mcp._run_js_mcp_ast(code2, ".ts")
        self.assertIsNotNone(hits2)
        self.assertFalse(
            any(c == "MCP_STDIO_NO_CLEAN_SHUTDOWN" for _, c, _, _ in hits2),
            f"Type-only import falsely triggered stdio shutdown warning: {hits2}",
        )

    def test_unclosed_delimiters_scale_linearly(self) -> None:
        import time
        for name, snippet in (
            ("listen", "a.listen(" * 4000),
            ("origin", "allowedOrigins=[" * 4000),
            ("import", "import{" * 4000),
        ):
            t0 = time.perf_counter()
            hits = lint_mcp._run_js_mcp_ast(snippet, ".js")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.assertIsNotNone(hits, name)
            self.assertLess(dt_ms, 500.0, f"{name} took {dt_ms:.1f}ms")

    def test_import_type_asi_without_semicolon_preserves_subsequent_statements(self) -> None:
        code = (
            'import type { Foo } from "./types"\n'
            'import { exec } from "node:child_process"\n'
            'exec("id");\n'
        )
        hits = lint_mcp._run_js_mcp_ast(code, ".ts")
        self.assertIsNotNone(hits)
        self.assertTrue(
            any(c == "MCP_SHELL_EXEC_FROM_ARGS" for _, c, _, _ in hits),
            f"ASI import type blinded Pass 1: {hits}",
        )

    def test_object_arg_shorthand_shell_true_detected(self) -> None:
        code = (
            'import { spawn } from "node:child_process";\n'
            "const shell = true;\n"
            'spawn("sh", ["-c", "id"], { shell });\n'
        )
        hits = lint_mcp._run_js_mcp_ast(code, ".js")
        self.assertIsNotNone(hits)
        self.assertTrue(
            any(c == "MCP_SHELL_EXEC_FROM_ARGS" for _, c, _, _ in hits),
            f"Shorthand {{ shell }} missed: {hits}",
        )

    def test_invalid_ipv4_before_double_colon_rejected(self) -> None:
        hits = lint_mcp._run_js_mcp_ast('const host = "0.0.0.0::";\n', ".js")
        self.assertIsNotNone(hits)
        self.assertEqual(hits, [])

    def test_import_type_comma_and_non_shorthand_props(self) -> None:
        code_comma = 'import type, { exec } from "child_process";\nexec("whoami");\n'
        hits_comma = lint_mcp._run_js_mcp_ast(code_comma, ".ts")
        self.assertIsNotNone(hits_comma)
        self.assertTrue(any(c == "MCP_SHELL_EXEC_FROM_ARGS" for _, c, _, _ in hits_comma), hits_comma)

        code_shell_val = 'import { spawn } from "child_process";\nconst shell = true;\nspawn("ls", [], { foo: shell });\n'
        self.assertEqual(lint_mcp._run_js_mcp_ast(code_shell_val, ".ts"), [])

        code_host_val = 'const host = "0.0.0.0";\nserver.listen({ foo: host });\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        host_hits = lint_mcp._run_js_mcp_ast(code_host_val, ".ts")
        self.assertIsNotNone(host_hits)
        self.assertFalse(any(line == 2 for _, _, _, line in host_hits), host_hits)

    def test_ternary_expressions_do_not_false_positive_colon_props(self) -> None:
        c1 = 'import { spawn } from "node:child_process";\nconst c = false;\nspawn("ls", [], { cwd: c ? shell : true });\n'
        self.assertEqual(lint_mcp._run_js_mcp_ast(c1, ".ts"), [])
        c2 = 'const host = "127.0.0.1";\nserver.listen({ path: cond ? host : "0.0.0.0" });\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        self.assertEqual(lint_mcp._run_js_mcp_ast(c2, ".ts"), [])

    def test_nested_bracket_paren_depth_and_quoted_host_and_ts_annotation(self) -> None:
        c_arr = 'import { spawn } from "child_process";\nconst shell = true;\nspawn("ls", { args: ["a", shell, "b"] });\n'
        self.assertEqual(lint_mcp._run_js_mcp_ast(c_arr, ".js"), [])
        c_call = 'import { spawn } from "child_process";\nconst shell = true;\nspawn("ls", { args: fn(a, shell, b) });\n'
        self.assertEqual(lint_mcp._run_js_mcp_ast(c_call, ".js"), [])
        c_str = 'const opts = { "host": "0.0.0.0" };\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        hits_str = lint_mcp._run_js_mcp_ast(c_str, ".js")
        self.assertTrue(hits_str and any(c == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN" for _, c, _, _ in hits_str), hits_str)
        c_ts = 'const host: string = "0.0.0.0";\n'  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        hits_ts = lint_mcp._run_js_mcp_ast(c_ts, ".ts")
        self.assertTrue(hits_ts and any(c == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN" for _, c, _, _ in hits_ts), hits_ts)

    def test_shell_path_dynamic_import_opt_chain_asi_and_dns_var(self) -> None:
        cases = [
            ('import { execFile } from "node:child_process"; execFile("ls", [a], { shell: "/bin/sh" });', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('const { exec } = await import("node:child_process"); exec(cmd);', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('require("child_process")?.exec(cmd);', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('import * as vm from "node:vm"; vm?.runInNewContext(code);', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('eval?.(cmd);', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('global.eval(cmd);', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('const { exec } = require("child_process")\nconst run = exec\nrun(cmd)\n', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('import { spawn } from "node:child_process";\nconst s = true;\nconst t = s;\nspawn("ls", [], { shell: t });\n', "MCP_SHELL_EXEC_FROM_ARGS"),
            ('import express from "express";\nconst off = false;\nconst app = express();\napp.use({ enableDnsRebindingProtection: off });\n', "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN"),
        ]
        for code, expected_code in cases:
            hits = lint_mcp._run_js_mcp_ast(code, ".js")
            self.assertTrue(any(c == expected_code for _, c, _, _ in hits), f"{code!r} -> {hits!r}")

    def test_ts_uninitialized_annotations_scale_linearly(self) -> None:
        import time
        src = "let x: string\n" * 10000
        t0 = time.perf_counter()
        self.assertEqual(lint_mcp._run_js_mcp_ast(src, ".ts"), [])
        self.assertLess((time.perf_counter() - t0) * 1000.0, 1000.0)

    def test_optional_call_inline_import_require_vm_shell_var_and_indirect_eval(self) -> None:
        for code in (
            '(await import("child_process")).exec("id");',
            '(await import("vm")).runInNewContext("1");',
            'const exec = (await import("child_process")).exec; exec("id");',
            'require("vm").runInNewContext("1");',
            'require("vm")?.runInNewContext("1");',
            'import { exec } from "child_process"; exec?.("id");',
            'import cp from "child_process"; cp.exec?.("id");',
            'require("child_process").exec?.("id");',
            'import vm from "vm"; vm.runInNewContext?.("1");',
            'server.listen?.(3000, "0.0.0.0");',
            'import { spawn } from "child_process"; const sh = "/bin/sh"; spawn("ls", [], { shell: sh });',
            'import { spawn } from "child_process"; const shell = "/bin/sh"; spawn("ls", [], { shell });',
            '(0, eval)("1");',
        ):
            self.assertTrue(lint_mcp._run_js_mcp_ast(code, ".js"), code)
        self.assertEqual(
            lint_mcp._run_js_mcp_ast('const safe = false\nconst flag = safe\n  ? false\n  : true\nnew StreamableHTTPServerTransport({ enableDnsRebindingProtection: flag })', ".js"),
            [],
        )
        self.assertEqual(
            lint_mcp._run_js_mcp_ast('const h = "0.0.0.0"\nconst host = h\n  && "127.0.0.1"\nserver.listen(3000, host)', ".js"),
            [],
        )

    def test_pass1_optional_chaining_parity(self) -> None:
        # server?.listen?.(3000) must be detected for stdio clean-shutdown check.
        fn_case = (
            'import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\n'
            "const transport = new StdioServerTransport();\n"
            "server?.listen?.(3000);\n"
        )
        hits_fn = lint_mcp._run_js_mcp_ast(fn_case, ".js")
        self.assertTrue(any(c == "MCP_STDIO_NO_CLEAN_SHUTDOWN" for _, c, _, _ in hits_fn), hits_fn)

        # process?.stdin?.on("end", ...) counts as teardown.
        ok_stdin = (
            'import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";\n'
            "const transport = new StdioServerTransport();\n"
            'process?.stdin?.on?.("end", () => {});\n'
            "server.listen(3000);\n"
        )
        self.assertEqual(lint_mcp._run_js_mcp_ast(ok_stdin, ".js"), [])

        # req.headers?.origin / req.headers?.get("origin") count as origin guards.
        for guard in ('req.headers?.origin', 'req.headers?.get("origin")', 'req.headers?.["host"]'):
            code = f'import http from "node:http";\nconst s = http.createServer((req, res) => {{ if (!{guard}) return; }});\ns.listen(3000, "127.0.0.1");\n'
            self.assertEqual(lint_mcp._run_js_mcp_ast(code, ".js"), [], guard)

    def test_js_mcp_ast_adversarial_linear_scaling(self) -> None:
        import time
        n = 4000
        cases = [
            "foo(" + "((eval)())," * n + "1)",
            "(" * n + "x" + ")" * n,
            "const a = {\n" * n,
            "allowedOrigins = [" * n + "]" * n,
        ]
        for idx, src in enumerate(cases):
            t0 = time.perf_counter()
            res = lint_mcp._run_js_mcp_ast(src, ".js")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertIsNotNone(res, f"case {idx} timed out or failed")
            self.assertLess(elapsed_ms, 1000.0, f"case {idx} took {elapsed_ms:.1f}ms")

    def test_indirect_eval_enclosing_paren_semantics(self) -> None:
        for code in (
            "if (foo()) (0, eval)(userInput);",
            "(a(), eval)(userInput);",
            "(0, (a(), eval))(userInput);",
        ):
            hits = lint_mcp._run_js_mcp_ast(code, ".mjs")
            self.assertTrue(any(c == "MCP_SHELL_EXEC_FROM_ARGS" for _, c, _, _ in hits), f"{code} -> {hits}")
        # Passing eval as an uncalled argument must NOT false-positive.
        self.assertEqual(lint_mcp._run_js_mcp_ast("foo(eval)(userInput);", ".mjs"), [])

    def test_tokenize_unclosed_regex_scales_linearly(self) -> None:
        import time
        src = "( /[" * 8000
        t0 = time.perf_counter()
        res = lint_mcp._run_js_mcp_ast(src, ".js")
        self.assertIsNotNone(res)
        self.assertLess((time.perf_counter() - t0) * 1000.0, 1000.0)

    def test_neon_dos_and_same_line_origin_bind_dedupe(self) -> None:
        import time
        dos_cases = (
            'const s = "' + r'\u{' * 200000 + 'z}";\n',
            'import { spawn } from "child_process";\n' + 'spawn(1,' * 8000 + '0' + ')' * 8000 + ';\n',
            's.listen(' * 8000 + '0' + ')' * 8000 + ';\n',
            'const a = ' * 8000 + '1;\n',
            'const a: ' * 8000 + 'number;\n',
        )
        for idx, src in enumerate(dos_cases):
            t0 = time.perf_counter()
            res = lint_mcp._run_js_mcp_ast(src, ".ts" if idx == 4 else ".js")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertIsNotNone(res, f"case {idx} timed out")
            self.assertLess(elapsed_ms, 1500.0, f"case {idx} took {elapsed_ms:.1f}ms")

        # Same-line wildcard bind ERROR + missing Origin/Host WARNING must both be emitted.
        both = lint_mcp._run_js_mcp_ast('http.createServer((req, res) => res.end()).listen(3000, "0.0.0.0");', ".js")  # autoclave: ignore=MCP_WILDCARD_BIND_OR_MISSING_ORIGIN
        sevs = {sev for sev, code, _, _ in both if code == "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN"}
        self.assertEqual(sevs, {"ERROR", "WARNING"}, both)

        # TS `as const` must NOT terminate comma-separated declarators.
        as_const_exec = lint_mcp._run_js_mcp_ast(
            'const mode = "prod" as const, { exec } = require("child_process");\nexec(cmd);\n', ".ts"
        )
        self.assertTrue(any(c == "MCP_SHELL_EXEC_FROM_ARGS" for _, c, _, _ in as_const_exec), as_const_exec)

        # Unmatched `<` in TS annotations and deeply nested eval ancestor chains must stay fast.
        for label, src, ext in (
            ("ts_angle", " ".join(["const a: <" for _ in range(12000)]), ".ts"),
            ("eval_chain", "(" * 6000 + ",".join(["(eval)(x)" for _ in range(6000)]) + ")" * 6000, ".js"),
        ):
            t0 = time.perf_counter()
            res = lint_mcp._run_js_mcp_ast(src, ext)
            self.assertIsNotNone(res, label)
            self.assertLess((time.perf_counter() - t0) * 1000.0, 2000.0, label)


if __name__ == "__main__":
    unittest.main()
