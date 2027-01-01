#!/usr/bin/env python3
"""Parity, boundary, off-switch, and missing-DLL fallback tests for lib.native_prefilter."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PLUGIN_ROOT / "skills" / "skill-plugin-audit" / "scripts"
for _p in (str(PLUGIN_ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit_tools  # noqa: E402
import lint  # noqa: E402
import lint_security  # noqa: E402
from lib import native_prefilter as npf  # noqa: E402
from lib.constants import INVISIBLE_CHARS_RE  # noqa: E402


def _all_invisible_codepoints() -> list[int]:
    """Enumerate every codepoint matched by INVISIBLE_CHARS_RE plus ZWJ (U+200D)."""
    cps = [
        0x00, 0x1B, 0x9B, 0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x180E,
        0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2028, 0x2029,
        *range(0x202A, 0x202F),
        *range(0x2060, 0x206A),
        0x2800, 0x3164,
        *range(0xFE00, 0xFE0F),
        0xFEFF, 0xFFA0,
        *range(0xE0000, 0xE0080),
        *range(0xE0100, 0xE01F0),
    ]
    for cp in cps:
        ch = chr(cp)
        if cp != 0x200D:
            assert INVISIBLE_CHARS_RE.search(ch), f"U+{cp:04X} not in INVISIBLE_CHARS_RE"
    return cps


def _dynamic_secret_payloads() -> list[tuple[str, str]]:
    """Build realistic (label, token) pairs dynamically so self-lint never sees raw literals."""
    a24 = "A1b2C3d4E5f6G7h8I9j0K1l2"
    a36 = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    jwt_seg = "e" + "yJ" + "hbGciOiJIUzI1NiJ9"
    return [
        ("sk-", "s" + "k-" + a24),
        ("ghp_", "gh" + "p_" + a36),
        ("gho_", "gh" + "o_" + a36),
        ("ghu_", "gh" + "u_" + a36),
        ("ghs_", "gh" + "s_" + a36),
        ("ghr_", "gh" + "r_" + a36),
        ("github_pat_", "github_" + "pat_" + a24),
        ("xox", "xo" + "xb-" + "1234567890-abcdef"),
        ("k_live_", "s" + "k_" + "live_" + a24),
        ("AIza", "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"),
        ("GOCSPX-", "GOC" + "SPX-" + a24),
        ("AKIA", "AK" + "IA" + "IOSFODNN7EXAMPLE1"),
        ("ASIA", "AS" + "IA" + "IOSFODNN7EXAMPLE1"),
        ("ABIA", "AB" + "IA" + "IOSFODNN7EXAMPLE1"),
        ("ACCA", "AC" + "CA" + "IOSFODNN7EXAMPLE1"),
        ("A3T", "A3" + "T0" + "IOSFODNN7EXAMPLE1"),
        ("eyJ", f"{jwt_seg}.{jwt_seg}.{jwt_seg}"),
    ]


def _lint_single_file(path: Path, *, no_native: bool = False) -> list[dict]:
    findings: list[dict] = []
    lint._lint_file(
        path,
        findings,
        set(),
        skip_external_syntax=True,
        no_native=no_native,
    )
    return findings


@unittest.skipUnless(npf.is_native_available(), "native prefilter DLL not built")
class TestNativePrefilterParity(unittest.TestCase):
    def test_shadow_copy_does_not_lock_installed_dll(self) -> None:
        self.assertTrue(npf.is_native_available())
        self.assertIsNotNone(npf._LOADED_DLL_PATH)
        self.assertNotEqual(npf._LOADED_DLL_PATH.resolve(), npf._default_native_path().resolve())

    def test_every_invisible_codepoint_detected_on_avx2_and_swar(self) -> None:
        offsets = (0, 61, 62, 63, 64, 65, 66)
        for cp in _all_invisible_codepoints():
            encoded = chr(cp).encode("utf-8")
            for off in offsets:
                buf = (b"a" * off) + encoded
                for backend in ("avx2", "swar", "auto"):
                    flags = npf.scan_file_flags(buf, min_bytes=0, backend=backend)
                    self.assertIsNotNone(flags)
                    self.assertTrue(
                        flags & npf.FLAG_INVISIBLE_CANDIDATE,
                        f"Missing FLAG_INVISIBLE_CANDIDATE for U+{cp:04X} at offset {off} ({backend})",
                    )

    def test_normal_utf8_does_not_trigger_invisible_flag(self) -> None:
        prose = ("Hello \u2014 \u201cworld\u201d \u00e9 \u4e2d\u6587 \U0001f600\n" * 300).encode("utf-8")
        self.assertGreaterEqual(len(prose), npf.MIN_NATIVE_BYTES)
        for backend in ("avx2", "swar", "auto"):
            self.assertEqual(npf.scan_file_flags(prose, backend=backend), 0)

    def test_all_17_secret_prefixes_pem_and_url_cred_across_boundaries(self) -> None:
        offsets = (0, 61, 62, 63, 64, 65, 66)
        for label, tok in _dynamic_secret_payloads():
            tok_b = tok.encode("ascii")
            for off in offsets:
                for tail in (b"", b" trailing"):
                    buf = (b" " * off) + tok_b + tail
                    for backend in ("avx2", "swar", "auto"):
                        flags = npf.scan_file_flags(buf, min_bytes=0, backend=backend)
                        self.assertIsNotNone(flags)
                        self.assertTrue(
                            flags & npf.FLAG_SECRET_PREFIX,
                            f"Missing FLAG_SECRET_PREFIX for {label} at offset {off} ({backend})",
                        )

        pem = ("-----BEGIN RSA " + "PRIVATE " + "KEY-----").encode("ascii")
        url_cred = ("https" + "://alice:s3cr3tP4ss@remote.invalid/api").encode("ascii")
        for off in offsets:
            for backend in ("avx2", "swar", "auto"):
                f_pem = npf.scan_file_flags((b"x" * off) + pem, min_bytes=0, backend=backend)
                self.assertTrue(f_pem & npf.FLAG_PEM_ANCHOR)
                f_url = npf.scan_file_flags((b"x" * off) + url_cred, min_bytes=0, backend=backend)
                self.assertTrue(f_url & npf.FLAG_URL_CRED_ANCHOR)

    def test_after_embedded_nul_and_buffer_size_tiers(self) -> None:
        secret = ("gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8").encode("ascii")
        # After embedded NUL (verifies ctypes.c_char_p does NOT truncate at \x00)
        buf_nul = (b"x" * 100) + b"\x00" + (b"y" * 5000) + secret
        for backend in ("avx2", "swar", "auto"):
            flags = npf.scan_file_flags(buf_nul, backend=backend)
            self.assertEqual(
                flags & (npf.FLAG_INVISIBLE_CANDIDATE | npf.FLAG_SECRET_PREFIX),
                npf.FLAG_INVISIBLE_CANDIDATE | npf.FLAG_SECRET_PREFIX,
            )

        # <= 4 KB returns None by default threshold; > 256 KB runs native and finds EOF secret
        small_buf = (b"a" * 2048) + secret
        self.assertIsNone(npf.scan_file_flags(small_buf))
        large_buf = (b"a" * (260 * 1024)) + secret
        for backend in ("avx2", "swar", "auto"):
            flags = npf.scan_file_flags(large_buf, backend=backend)
            self.assertTrue(flags & npf.FLAG_SECRET_PREFIX)

    def test_end_to_end_lint_file_parity_avx2_swar_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            pad = "normal line of text\n" * 250  # > 4096 bytes
            cases = {
                "clean.md": pad,
                "invis_zwsp.md": pad + "x" + chr(0x200B) + "y\n",
                "invis_esc.md": pad + "x" + chr(0x1B) + "[31mred\n",
                "pem.txt": pad + "-----BEGIN " + "PRIVATE " + "KEY-----\n",
                "urlcred.txt": pad + "https" + "://bob:p4ssw0rd99@corp.invalid/db\n",
            }
            for idx, (label, tok) in enumerate(_dynamic_secret_payloads()):
                cases[f"sec_{idx}_{label.strip('_-')}.txt"] = pad + f"val = {tok}\n"

            for fname, content in cases.items():
                fp = td_path / fname
                fp.write_text(content, encoding="utf-8")
                oracle = _lint_single_file(fp, no_native=True)
                for backend in ("avx2", "swar"):
                    with mock.patch.dict(os.environ, {"AUTOCLAVE_NATIVE_BACKEND": backend}):
                        got = _lint_single_file(fp, no_native=False)
                    self.assertEqual(got, oracle, f"Parity mismatch on {fname} ({backend})")


class TestNativeOffSwitchAndFallback(unittest.TestCase):
    def test_env_off_switch_and_missing_dll_fallback(self) -> None:
        buf = b"a" * 5000
        with mock.patch.dict(os.environ, {"AUTOCLAVE_NO_NATIVE": "1"}):
            self.assertTrue(npf.is_native_disabled())
            self.assertIsNone(npf.scan_file_flags(buf))

        npf.reset_loader_cache()
        try:
            with mock.patch.object(npf, "_default_native_path", return_value=Path("/nonexistent/autoclave_prefilter.dll")):
                self.assertFalse(npf.is_native_available())
                self.assertIsNone(npf.scan_file_flags(buf))
        finally:
            npf.reset_loader_cache()

    def test_cli_no_native_on_lint_and_pin_only(self) -> None:
        parser = audit_tools.build_parser()
        args_lint = parser.parse_args(["lint", "--no-native"])
        self.assertTrue(args_lint.no_native)

        args_pin = parser.parse_args(["pin", "--out", "pins.json", "--no-native"])
        self.assertTrue(args_pin.no_native)

        # inventory must NOT accept --no-native
        with self.assertRaises(SystemExit):
            parser.parse_args(["inventory", "--out", "inv.json", "--no-native"])

    def test_cmd_lint_no_native_does_not_mutate_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            skill_dir = home / ".gemini" / "antigravity" / "skills" / "demo"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text(
                "---\nname: demo\ndescription: Use when testing.\n---\n" + ("hello\n" * 1000),
                encoding="utf-8",
            )
            before = os.environ.get("AUTOCLAVE_NO_NATIVE")
            parser = audit_tools.build_parser()
            args = parser.parse_args(
                ["lint", "--home", str(home), "--no-native", "--skip-external-syntax", "--fail-on", "none"]
            )
            with mock.patch.object(npf, "_load_scan_fn", side_effect=AssertionError("native loader must not be called")):
                rc = lint.cmd_lint(args)
            self.assertEqual(rc, 0)
            self.assertEqual(os.environ.get("AUTOCLAVE_NO_NATIVE"), before)

    def test_resolve_backend_code_rejects_unknown_value(self) -> None:
        with self.assertRaises(ValueError):
            npf._resolve_backend_code("bogus")
        with mock.patch.dict(os.environ, {"AUTOCLAVE_NATIVE_BACKEND": "invalid_backend"}):
            with self.assertRaises(ValueError):
                npf._resolve_backend_code()
        self.assertEqual(npf._resolve_backend_code("auto"), npf.BACKEND_AUTO)
        self.assertEqual(npf._resolve_backend_code(""), npf.BACKEND_AUTO)
        self.assertEqual(npf._resolve_backend_code("swar"), npf.BACKEND_SWAR)
        self.assertEqual(npf._resolve_backend_code("avx2"), npf.BACKEND_AVX2)
        # scan_file_flags validates backend even on short buffer / disabled early returns.
        with self.assertRaises(ValueError):
            npf.scan_file_flags(b"short", backend="bogus")
        with mock.patch.dict(os.environ, {"AUTOCLAVE_NO_NATIVE": "1"}):
            with self.assertRaises(ValueError):
                npf.scan_file_flags(b"short", backend="bogus")

    def test_shadow_copy_verifies_hash_and_repairs_corrupt_cache(self) -> None:
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "fake.dll"
            payload = b"REAL_NATIVE_PAYLOAD_BYTES" * 16
            src.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()[:16]
            with mock.patch.object(npf.tempfile, "gettempdir", return_value=str(td_path / "tmp")):
                shadow = npf._shadow_copy_library(src)
                self.assertEqual(shadow.read_bytes(), payload)
                self.assertIn(digest, shadow.name)
                # Corrupt cached shadow copy; next call must detect hash mismatch and repair it.
                shadow.write_bytes(b"CORRUPTED_STALE_BYTES")
                repaired = npf._shadow_copy_library(src)
                self.assertEqual(repaired, shadow)
                self.assertEqual(repaired.read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
