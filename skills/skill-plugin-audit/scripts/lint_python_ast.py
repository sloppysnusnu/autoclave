#!/usr/bin/env python3
"""Backwards-compatible facade for the modular Python AST sink analyzer (`py_ast/`)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from py_ast import (  # noqa: E402,F401
    _BUILTIN_SINK_NAMES,
    _DANGER_ATTRS,
    _DANGER_MODS,
    _KNOWN_MOD_NAMES,
    _MATCH_CLS,
    _OS_EXEC_SPAWN_FUNCS,
    _PY_HTTP_CALL_HINTS,
    _PY_SAFE_YAML_LOADERS,
    _PY_UNSAFE_DESER_MODS,
    _STAR_EXPORTS,
    _SUBPROCESS_SHELL_POSITIONAL_FUNCS,
    _TRY_STAR_CLS,
    _BoundSym,
    _PythonSinkAnalyzer,
    _ScopeState,
    _apply_dict_method_mutation,
    _apply_name_binding,
    _assign_single,
    _check_call_sinks,
    _check_ssl_attr_assign,
    _collect_comp_walrus_targets,
    _collect_dict_key_values,
    _collect_scope_imports,
    _compute_name_binding,
    _eval_bool_const,
    _eval_str_exprs,
    _extract_call_kw_values,
    _find_python_ast_sinks,
    _is_falsy_verify,
    _is_globals_call,
    _is_ssl_cert_none,
    _is_sys_modules_attr,
    _is_truthy_const,
    _is_vars_call,
    _iter_scope_stmts,
    _iter_target_names,
    _loader_is_safe,
    _merge_branch_states,
    _pick_attr_name,
    _pick_danger_mod_root,
    _resolve_call_target,
    _resolve_dict_callable_sym,
    _resolve_dict_container_mod,
    _resolve_dict_get_target,
    _resolve_dict_mod_name,
    _resolve_dyn_import_mod,
    _resolve_getattr_target,
    _shadow_names,
    _snapshot_dict_expr,
    _snapshot_dict_value_node,
    _unwrap_globals_sym,
)

__all__ = ["_find_python_ast_sinks"]
