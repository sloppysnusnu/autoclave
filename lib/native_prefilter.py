#!/usr/bin/env python3
"""Optional zero-dependency Rust SIMD/SWAR whole-file prefilter (ctypes.CDLL, Path A).

Returns strictly conservative bitflags over BOM-stripped raw file bytes so Python regex
scanners can skip clean files with zero false negatives. Falls back silently to pure
Python when the native shared library is absent or disabled via `--no-native` /
`AUTOCLAVE_NO_NATIVE=1`.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

FLAG_INVISIBLE_CANDIDATE = 1 << 0
FLAG_PEM_ANCHOR = 1 << 1
FLAG_URL_CRED_ANCHOR = 1 << 2
FLAG_SECRET_PREFIX = 1 << 3
ALL_FLAGS = (
    FLAG_INVISIBLE_CANDIDATE
    | FLAG_PEM_ANCHOR
    | FLAG_URL_CRED_ANCHOR
    | FLAG_SECRET_PREFIX
)

BACKEND_AUTO = 0
BACKEND_SWAR = 1
BACKEND_AVX2 = 2

MIN_NATIVE_BYTES = 4096

_LIB_NAME_BY_PLATFORM = {
    "win32": "autoclave_prefilter.dll",
    "darwin": "libautoclave_prefilter.dylib",
}
_DEFAULT_LIB_NAME = "libautoclave_prefilter.so"

_LOAD_ATTEMPTED = False
_SCAN_FN: Any = None
_LOADED_DLL_PATH: Path | None = None


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def is_native_disabled(*, no_native: bool = False) -> bool:
    return bool(no_native) or _env_truthy("AUTOCLAVE_NO_NATIVE")


def _resolve_backend_code(backend: str | None = None) -> int:
    raw = (
        backend
        if backend is not None
        else os.environ.get("AUTOCLAVE_NATIVE_BACKEND", "auto")
    )
    low = raw.strip().lower()
    if low in ("", "auto"):
        return BACKEND_AUTO
    if low == "swar":
        return BACKEND_SWAR
    if low == "avx2":
        return BACKEND_AVX2
    raise ValueError(f"Unknown native prefilter backend {raw!r}; expected 'auto', 'swar', or 'avx2'")


def _default_native_path() -> Path:
    lib_name = _LIB_NAME_BY_PLATFORM.get(sys.platform, _DEFAULT_LIB_NAME)
    return Path(__file__).resolve().parent / "_native" / lib_name


def _is_link_or_reparse(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS junction/reparse point."""
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if reparse_flag:
            try:
                st = os.lstat(path)
                if getattr(st, "st_file_attributes", 0) & reparse_flag:
                    return True
            except FileNotFoundError:
                return False
    except OSError:
        return True
    return False


def _verify_shadow_file(path: Path, expected_sha256: str) -> bool:
    """Return True iff `path` is a regular non-symlink/non-junction file matching `expected_sha256`."""
    try:
        if _is_link_or_reparse(path) or not path.is_file():
            return False
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        return actual == expected_sha256
    except OSError:
        return False


def _private_shadow_dir() -> Path:
    """Return a user-scoped shadow directory outside shared world-writable symlink/junction targets."""
    base = Path(tempfile.gettempdir())
    if hasattr(os, "getuid"):
        uid = os.getuid()
        candidate = base / f"autoclave_native_{uid}"
        try:
            if _is_link_or_reparse(candidate):
                return Path(tempfile.mkdtemp(prefix="autoclave_native_"))
            candidate.mkdir(mode=0o700, parents=True, exist_ok=True)
            st = candidate.lstat()
            if st.st_uid != uid or (st.st_mode & 0o077) != 0:
                return Path(tempfile.mkdtemp(prefix="autoclave_native_"))
            return candidate
        except OSError:
            return Path(tempfile.mkdtemp(prefix="autoclave_native_"))
    candidate = base / "autoclave_native"
    try:
        if _is_link_or_reparse(candidate):
            return Path(tempfile.mkdtemp(prefix="autoclave_native_"))
        candidate.mkdir(parents=True, exist_ok=True)
        return candidate
    except OSError:
        return Path(tempfile.mkdtemp(prefix="autoclave_native_"))


def _shadow_copy_library(src: Path) -> Path:
    """Copy the shared library to a content-hashed temp path before LoadLibrary/CDLL.

    Leaves `lib/_native/<dll>` unlocked on Windows so `build.ps1` can overwrite it in place.
    """
    data = src.read_bytes()
    full_digest = hashlib.sha256(data).hexdigest()
    digest = full_digest[:16]
    shadow_dir = _private_shadow_dir()
    shadow_path = shadow_dir / f"{src.stem}_{digest}{src.suffix}"
    if shadow_path.exists() or shadow_path.is_symlink():
        if _verify_shadow_file(shadow_path, full_digest):
            return shadow_path
        try:
            shadow_path.unlink()
        except OSError:
            pass
    fd, tmp_name = tempfile.mkstemp(prefix=f".{shadow_path.name}.", suffix=".tmp", dir=str(shadow_dir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        try:
            os.replace(tmp_name, shadow_path)
        except OSError:
            # Another concurrent process may have raced and already placed the identical file.
            if not _verify_shadow_file(shadow_path, full_digest):
                raise
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return shadow_path


def _load_scan_fn(lib_path: Path | None = None) -> Any:
    global _LOAD_ATTEMPTED, _SCAN_FN, _LOADED_DLL_PATH
    if lib_path is None and _LOAD_ATTEMPTED:
        return _SCAN_FN

    target = lib_path if lib_path is not None else _default_native_path()
    if lib_path is None:
        _LOAD_ATTEMPTED = True
    if not target.is_file():
        return None
    try:
        load_target = _shadow_copy_library(target)
        cdll = ctypes.CDLL(str(load_target))
        fn = cdll.autoclave_scan_flags
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
    except (OSError, AttributeError):
        return None

    if lib_path is None:
        _SCAN_FN = fn
        _LOADED_DLL_PATH = load_target
    return fn


def reset_loader_cache() -> None:
    """Reset the module-level loader cache (intended for unit tests)."""
    global _LOAD_ATTEMPTED, _SCAN_FN, _LOADED_DLL_PATH
    _LOAD_ATTEMPTED = False
    _SCAN_FN = None
    _LOADED_DLL_PATH = None


def is_native_available(*, no_native: bool = False) -> bool:
    if is_native_disabled(no_native=no_native):
        return False
    return _load_scan_fn() is not None


def scan_file_flags(
    data: bytes,
    *,
    no_native: bool = False,
    min_bytes: int = MIN_NATIVE_BYTES,
    backend: str | None = None,
) -> int | None:
    """Scan BOM-stripped raw file bytes and return conservative bitflags, or None to use pure Python."""
    env = os.environ
    if backend is None:
        raw_be = env.get("AUTOCLAVE_NATIVE_BACKEND")
        backend_code = BACKEND_AUTO if (raw_be is None or raw_be == "" or raw_be == "auto") else _resolve_backend_code(raw_be)
    else:
        backend_code = _resolve_backend_code(backend)
    if no_native:
        return None
    raw_no = env.get("AUTOCLAVE_NO_NATIVE")
    if raw_no and _env_truthy("AUTOCLAVE_NO_NATIVE"):
        return None
    n = len(data)
    if n < min_bytes:
        return None
    fn = _SCAN_FN if _LOAD_ATTEMPTED else _load_scan_fn()
    if fn is None:
        return None
    return int(fn(data, n, backend_code))


__all__ = [
    "ALL_FLAGS",
    "BACKEND_AUTO",
    "BACKEND_AVX2",
    "BACKEND_SWAR",
    "FLAG_INVISIBLE_CANDIDATE",
    "FLAG_PEM_ANCHOR",
    "FLAG_SECRET_PREFIX",
    "FLAG_URL_CRED_ANCHOR",
    "MIN_NATIVE_BYTES",
    "is_native_available",
    "is_native_disabled",
    "reset_loader_cache",
    "scan_file_flags",
]
