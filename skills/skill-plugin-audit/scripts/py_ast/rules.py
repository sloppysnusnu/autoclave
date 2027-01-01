#!/usr/bin/env python3
"""Rule tables and constants for the Python AST static sink analyzer."""

from __future__ import annotations

import ast
import sys
from typing import Any

sys.dont_write_bytecode = True


_DANGER_MODS = frozenset(
    {
        "os",
        "subprocess",
        "builtins",
        "yaml",
        "pickle",
        "cpickle",
        "_pickle",
        "marshal",
        "shelve",
        "importlib",
        "asyncio",
        "ssl",
    }
)
_OS_EXEC_SPAWN_FUNCS = (
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
)
_PY_UNSAFE_DESER_MODS = frozenset({"pickle", "cpickle", "_pickle", "marshal"})
_PY_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader"})
_PY_HTTP_CALL_HINTS = frozenset(
    {"requests", "httpx", "urllib", "session", "client", "get", "post", "put", "delete", "patch", "head", "request"}
)
_BUILTIN_SINK_NAMES = frozenset({"eval", "exec", "getattr", "setattr", "__import__"})
_SHADOWABLE_BUILTINS = _BUILTIN_SINK_NAMES | frozenset({"globals", "vars", "locals", "dict"})
_KNOWN_MOD_NAMES = frozenset(
    {
        "os", "subprocess", "builtins", "__builtins__", "yaml",
        "pickle", "cpickle", "cPickle", "_pickle", "marshal", "shelve",
        "importlib", "asyncio", "ssl",
    }
)
_DANGER_ATTRS = frozenset(
    {
        "system",
        "popen",
        "eval",
        "exec",
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "load",
        "loads",
        "load_all",
        "unsafe_load",
        "unsafe_load_all",
        "open",
        "Unpickler",
        "__import__",
        "import_module",
        "getattr",
        "setattr",
        "create_subprocess_shell",
        "_create_unverified_context",
        "CERT_NONE",
    } | frozenset(_OS_EXEC_SPAWN_FUNCS)
)
_STAR_EXPORTS: dict[str, tuple[str, ...]] = {
    "os": ("system", "popen") + _OS_EXEC_SPAWN_FUNCS,
    "subprocess": ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"),
    "asyncio": ("create_subprocess_shell",),
    "ssl": ("_create_unverified_context", "CERT_NONE"),
    "yaml": ("load", "load_all", "unsafe_load", "unsafe_load_all"),
    "pickle": ("load", "loads", "Unpickler"),
    "_pickle": ("load", "loads", "Unpickler"),
    "cPickle": ("load", "loads", "Unpickler"),
    "marshal": ("load", "loads"),
    "shelve": ("open",),
    "builtins": ("eval", "exec", "getattr", "setattr"),
    "importlib": ("import_module", "__import__"),
}
_SUBPROCESS_SHELL_POSITIONAL_FUNCS = frozenset({"Popen", "call", "check_call", "check_output", "run"})
_TRY_STAR_CLS = getattr(ast, "TryStar", None)
_MATCH_CLS = getattr(ast, "Match", None)
_MAX_AST_DEPTH = 64
_Binding = tuple[tuple[Any, ...] | None, tuple[ast.AST, ...] | None, tuple[str, str] | None, str | None]
