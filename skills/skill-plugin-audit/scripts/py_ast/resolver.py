#!/usr/bin/env python3
"""Unified recursive expression resolver for Python AST analysis."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass

sys.dont_write_bytecode = True

from .rules import (
    _BUILTIN_SINK_NAMES,
    _DANGER_ATTRS,
    _DANGER_MODS,
    _KNOWN_MOD_NAMES,
    _PY_SAFE_YAML_LOADERS,
)
from .state import (
    _BoundSym,
    _ScopeState,
    _eval_str_exprs,
    _pick_attr_name,
    _pick_danger_mod_root,
)

_MAX_RESOLVE_DEPTH = 12
_DYN_IMPORT_SYMS = frozenset(
    {
        ("builtins", "__import__"),
        ("importlib", "import_module"),
        ("importlib", "__import__"),
    }
)
_DICT_GET_METHODS = frozenset({"get", "setdefault", "pop"})
_CONTAINER_TAGS = frozenset({"__globals__", "__sys_modules__"})


@dataclass(frozen=True, slots=True)
class _ExprResult:
    """Structured result of resolving an AST expression."""

    sym: tuple[str, str] | None = None
    mod: str = ""
    container: str = ""
    bare: str | None = None
    ambig_mod: bool = False

    def is_nonempty(self) -> bool:
        return bool(self.sym or self.mod or self.container or self.bare)

    def is_resolved(self) -> bool:
        return bool(
            self.bare
            or self.mod
            or self.container
            or (self.sym is not None and self.sym[0] != "__globals__")
        )


def _norm_mod(name: str) -> str:
    return "builtins" if name == "__builtins__" else name


def _strip_bare(res: _ExprResult) -> _ExprResult:
    if res.bare is None:
        return res
    return _ExprResult(sym=res.sym or ("builtins", res.bare), mod=res.mod, container=res.container)


def _is_priority_result(res: _ExprResult) -> bool:
    if res.bare is not None:
        return True
    if res.sym is not None and res.sym[0] != "__globals__":
        if res.sym[1] in _DANGER_ATTRS or res.sym in (("sys", "modules"), ("asyncio", "subprocess")):
            return True
    if res.mod and res.mod.lower() in _DANGER_MODS:
        return True
    if res.container in _CONTAINER_TAGS or (res.container and res.container.lower() in _DANGER_MODS):
        return True
    return False


def _is_safe_yaml_loader_result(res: _ExprResult) -> bool:
    return (
        not res.ambig_mod
        and res.sym is not None
        and res.sym[0] == "yaml"
        and res.sym[1] in _PY_SAFE_YAML_LOADERS
    )


def _pick_best_result(results: list[_ExprResult]) -> _ExprResult:
    best = _ExprResult()
    any_ambig = False
    for r in results:
        if r.ambig_mod:
            any_ambig = True
        if _is_priority_result(r):
            if r.mod == "yaml" and (
                any_ambig or any(x.mod != "yaml" or x.ambig_mod for x in results)
            ):
                return _ExprResult(
                    sym=r.sym,
                    mod=r.mod,
                    container=r.container,
                    bare=r.bare,
                    ambig_mod=True,
                )
            return r
        if not best.is_nonempty() and r.is_nonempty():
            best = r
        elif best.sym is not None and best.sym[0] == "__globals__" and r.is_resolved():
            best = r
    # Safe YAML loaders use must-safe (intersection) semantics: only keep if EVERY branch is safe.
    if (
        best.sym is not None
        and best.sym[0] == "yaml"
        and best.sym[1] in _PY_SAFE_YAML_LOADERS
        and not all(_is_safe_yaml_loader_result(r) for r in results)
    ):
        return _ExprResult(ambig_mod=any_ambig)
    if best.mod == "yaml" and any(r.mod != "yaml" or r.ambig_mod for r in results):
        return _ExprResult(
            sym=best.sym,
            mod=best.mod,
            container=best.container,
            bare=best.bare,
            ambig_mod=True,
        )
    if any_ambig and not best.ambig_mod:
        return _ExprResult(
            sym=best.sym,
            mod=best.mod,
            container=best.container,
            bare=best.bare,
            ambig_mod=True,
        )
    return best


def _promote_sym(sym: tuple[str, str]) -> _ExprResult:
    mod, attr = _norm_mod(sym[0]), sym[1]
    if (mod, attr) == ("sys", "modules"):
        return _ExprResult(sym=("sys", "modules"), container="__sys_modules__")
    if (mod, attr) == ("asyncio", "subprocess"):
        return _ExprResult(sym=("asyncio", "subprocess"), mod="asyncio")
    if attr == "__dict__":
        return _ExprResult(container=mod)
    return _ExprResult(sym=(mod, attr))


def _resolve_globals_key(state: _ScopeState, key: str) -> _ExprResult:
    if key == "__builtins__":
        return _ExprResult(mod="builtins", container="builtins")
    sym: tuple[str, str] | None = None
    mod = ""
    container = ""
    if key in state.syms:
        s = state.syms[key]
        if s[0] != "__globals__":
            promoted = _promote_sym(s)
            sym, mod, container = promoted.sym, promoted.mod, promoted.container
    elif key in _BUILTIN_SINK_NAMES and key not in state.shadowed:
        sym = ("builtins", key)
    elif key in ("globals", "vars", "locals") and key not in state.shadowed:
        sym = ("builtins", key)
    if key in state.mods:
        m = _norm_mod(state.mods[key])
        if m in _CONTAINER_TAGS:
            container = m
        else:
            mod = m
            container = m
    elif not mod and key in _KNOWN_MOD_NAMES and key not in state.shadowed:
        mod = _norm_mod(key)
        if mod == "builtins":
            container = "builtins"
    if sym or mod or container:
        return _ExprResult(sym=sym, mod=mod, container=container)
    return _ExprResult(sym=("__globals__", key))


def _resolve_sys_modules_key(state: _ScopeState, key_expr: ast.AST) -> _ExprResult:
    sm_keys = _eval_str_exprs(state, key_expr)
    best_mod = ""
    for sk in sm_keys:
        cand = ""
        if sk in state.sys_modules:
            cand = _norm_mod(state.sys_modules[sk])
        elif sk in state.mods:
            cand = _norm_mod(state.mods[sk])
        if cand:
            if cand.lower() in _DANGER_MODS:
                best_mod = cand
                break
            if not best_mod:
                best_mod = cand
    mod_v = best_mod if (best_mod and best_mod.lower() in _DANGER_MODS) else (_norm_mod(_pick_danger_mod_root(sm_keys)) or best_mod)
    if not mod_v:
        return _ExprResult()
    return _ExprResult(mod=mod_v, container="builtins" if mod_v == "builtins" else "")


def _resolve_implicit_mod(state: _ScopeState, node: ast.AST, res: _ExprResult) -> str:
    if res.mod:
        return res.mod
    raw = node
    while isinstance(raw, ast.NamedExpr):
        raw = raw.value
    if isinstance(raw, ast.Name) and raw.id not in state.shadowed:
        return _norm_mod(raw.id)
    return ""


def _collect_dict_key_values(
    state: _ScopeState,
    expr: ast.AST,
    target_key: str,
    _depth: int = 0,
    _seen_vars: frozenset[str] = frozenset(),
    _visited_nodes: set[int] | None = None,
    _budget: list[int] | None = None,
) -> list[ast.AST]:
    if _depth > _MAX_RESOLVE_DEPTH:
        return []
    if _visited_nodes is None:
        _visited_nodes = set()
    if _budget is None:
        _budget = [256]
    if _budget[0] <= 0:
        return []
    _budget[0] -= 1
    while isinstance(expr, ast.NamedExpr):
        expr = expr.value
    nid = id(expr)
    if nid in _visited_nodes:
        return []
    _visited_nodes.add(nid)
    if isinstance(expr, ast.Name) and expr.id in state.dicts:
        if expr.id in _seen_vars:
            return []
        next_seen = _seen_vars | {expr.id}
        vals_from_var: list[ast.AST] = []
        for d_node in state.dicts[expr.id]:
            vals_from_var.extend(
                _collect_dict_key_values(state, d_node, target_key, _depth + 1, next_seen, _visited_nodes, _budget)
            )
        return vals_from_var
    vals: list[ast.AST] = []
    if isinstance(expr, ast.Dict):
        for dk, dv in zip(expr.keys, expr.values):
            if dk is None:
                vals.extend(
                    _collect_dict_key_values(state, dv, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget)
                )
            elif target_key in _eval_str_exprs(state, dk):
                vals.append(dv)
    elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        vals.extend(_collect_dict_key_values(state, expr.left, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
        vals.extend(_collect_dict_key_values(state, expr.right, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
    elif (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.value, (ast.List, ast.Tuple))
        and isinstance(expr.slice, ast.Constant)
        and isinstance(expr.slice.value, int)
        and not isinstance(expr.slice.value, bool)
    ):
        idx = expr.slice.value
        if -len(expr.value.elts) <= idx < len(expr.value.elts):
            vals.extend(
                _collect_dict_key_values(state, expr.value.elts[idx], target_key, _depth + 1, _seen_vars, _visited_nodes, _budget)
            )
    elif isinstance(expr, ast.BoolOp):
        for bv in expr.values:
            vals.extend(_collect_dict_key_values(state, bv, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
    elif isinstance(expr, ast.IfExp):
        vals.extend(_collect_dict_key_values(state, expr.body, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
        vals.extend(_collect_dict_key_values(state, expr.orelse, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "copy" and not expr.args:
        vals.extend(_collect_dict_key_values(state, expr.func.value, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
    elif (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "dict"
        and expr.func.id not in state.shadowed
    ):
        if expr.args:
            a0 = expr.args[0]
            while isinstance(a0, ast.NamedExpr):
                a0 = a0.value
            if isinstance(a0, ast.Call) and isinstance(a0.func, ast.Attribute) and a0.func.attr == "items" and not a0.args:
                vals.extend(_collect_dict_key_values(state, a0.func.value, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
            elif isinstance(a0, (ast.List, ast.Tuple)):
                for elt in a0.elts:
                    if (
                        isinstance(elt, (ast.List, ast.Tuple))
                        and len(elt.elts) == 2
                        and target_key in _eval_str_exprs(state, elt.elts[0])
                    ):
                        vals.append(elt.elts[1])
            else:
                vals.extend(_collect_dict_key_values(state, a0, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
        for kw in expr.keywords:
            if kw.arg == target_key:
                vals.append(kw.value)
            elif kw.arg is None:
                vals.extend(_collect_dict_key_values(state, kw.value, target_key, _depth + 1, _seen_vars, _visited_nodes, _budget))
    return vals


def _resolve_dict_lookup(
    state: _ScopeState,
    dict_node: ast.AST,
    key: str,
    _depth: int = 0,
    _budget: list[int] | None = None,
    _memo: dict[tuple[int, int], _ExprResult] | None = None,
) -> _ExprResult:
    if _depth > _MAX_RESOLVE_DEPTH:
        return _ExprResult()
    if _budget is None:
        _budget = [512]
    if _budget[0] <= 0:
        return _ExprResult()
    if isinstance(dict_node, ast.Name) and dict_node.id not in state.dicts:
        return _ExprResult()
    if not isinstance(dict_node, (ast.Name, ast.Dict, ast.BinOp, ast.Subscript, ast.BoolOp, ast.IfExp, ast.Call)):
        return _ExprResult()
    cands: list[_ExprResult] = []
    for val in _collect_dict_key_values(state, dict_node, key, _depth + 1, _budget=_budget):
        if _budget[0] <= 0:
            break
        cands.append(_strip_bare(_resolve_expr(state, val, _depth + 1, _budget=_budget, _memo=_memo)))
    return _pick_best_result(cands)


_EMPTY_EXPR_RESULT = _ExprResult()
_RESOLVABLE_NODE_TYPES = frozenset((_BoundSym, ast.Name, ast.Attribute, ast.Subscript, ast.IfExp, ast.BoolOp, ast.Call))


def _resolve_expr(
    state: _ScopeState,
    node: ast.AST,
    _depth: int = 0,
    _budget: list[int] | None = None,
    _memo: dict[tuple[int, int], _ExprResult] | None = None,
) -> _ExprResult:
    """Unified depth- and budget-bounded recursive expression resolver."""
    while type(node) is ast.NamedExpr:
        node = node.value
    if type(node) not in _RESOLVABLE_NODE_TYPES:
        return _EMPTY_EXPR_RESULT
    if _depth > _MAX_RESOLVE_DEPTH:
        return _EMPTY_EXPR_RESULT
    if _budget is None:
        _budget = [512]
    if _memo is None:
        _memo = {}
    if _budget[0] <= 0:
        return _EMPTY_EXPR_RESULT
    mkey = (id(node), _depth)
    if mkey in _memo:
        return _memo[mkey]
    _budget[0] -= 1
    res = _resolve_expr_inner(state, node, _depth, _budget, _memo)
    _memo[mkey] = res
    return res


def _resolve_expr_inner(
    state: _ScopeState,
    node: ast.AST,
    _depth: int,
    _budget: list[int],
    _memo: dict[tuple[int, int], _ExprResult],
) -> _ExprResult:
    if isinstance(node, _BoundSym):
        if node.sym[0] == "__mod__":
            m = _norm_mod(node.sym[1])
            if m in _CONTAINER_TAGS:
                return _ExprResult(container=m)
            return _ExprResult(mod=m, container="builtins" if m == "builtins" else "")
        if node.sym[0] == "__globals__":
            return _resolve_globals_key(state, node.sym[1])
        return _promote_sym(node.sym)

    if isinstance(node, ast.Name):
        name = node.id
        sym: tuple[str, str] | None = None
        mod = ""
        container = ""
        bare: str | None = None
        if name in ("eval", "exec") and name not in state.shadowed:
            bare = name
            sym = ("builtins", name)
        elif name in state.syms:
            s = state.syms[name]
            if s[0] == "__globals__":
                g_res = _resolve_globals_key(state, s[1])
                sym, mod, container = g_res.sym, g_res.mod, g_res.container
            else:
                p_res = _promote_sym(s)
                sym, mod, container = p_res.sym, p_res.mod, p_res.container
        elif name in _BUILTIN_SINK_NAMES and name not in state.shadowed:
            sym = ("builtins", name)
        elif name in ("globals", "vars", "locals") and name not in state.shadowed:
            sym = ("builtins", name)
        if name in state.mods:
            m = _norm_mod(state.mods[name])
            if m in _CONTAINER_TAGS:
                container = m
            else:
                mod = m
                container = m
        elif not mod and name in _KNOWN_MOD_NAMES and name not in state.shadowed:
            mod = _norm_mod(name)
            if mod == "builtins":
                container = "builtins"
        return _ExprResult(
            sym=sym,
            mod=mod,
            container=container,
            bare=bare,
            ambig_mod=(name in state.ambiguous_mods),
        )

    if isinstance(node, ast.Attribute):
        if node.attr == "__globals__":
            return _ExprResult(container="__globals__")
        if node.attr == "__builtins__":
            return _ExprResult(mod="builtins", container="builtins")
        recv = _resolve_expr(state, node.value, _depth + 1, _budget, _memo)
        recv_mod = _resolve_implicit_mod(state, node.value, recv)
        if not recv_mod:
            return _ExprResult()
        if node.attr == "__dict__":
            return _ExprResult(container=recv_mod, ambig_mod=recv.ambig_mod)
        if (
            recv_mod == "yaml"
            and node.attr in _PY_SAFE_YAML_LOADERS
            and (
                recv.ambig_mod
                or (isinstance(node.value, ast.Name) and node.value.id in state.ambiguous_mods)
            )
        ):
            return _ExprResult()
        return _promote_sym((recv_mod, node.attr))

    if isinstance(node, ast.Subscript):
        if isinstance(node.value, (ast.List, ast.Tuple)):
            return _pick_best_result([_resolve_expr(state, e, _depth + 1, _budget, _memo) for e in node.value.elts])
        base = _resolve_expr(state, node.value, _depth + 1, _budget, _memo)
        if base.container == "__sys_modules__":
            return _resolve_sys_modules_key(state, node.slice)
        sub_keys = _eval_str_exprs(state, node.slice)
        if not sub_keys:
            return _ExprResult()
        if base.container == "__globals__":
            return _pick_best_result([_resolve_globals_key(state, sk) for sk in sub_keys])
        if base.container:
            return _pick_best_result([_promote_sym((base.container, sk)) for sk in sub_keys])
        return _pick_best_result([_resolve_dict_lookup(state, node.value, sk, _depth + 1, _budget, _memo) for sk in sub_keys])

    if isinstance(node, ast.IfExp):
        return _pick_best_result(
            [
                _resolve_expr(state, node.body, _depth + 1, _budget, _memo),
                _resolve_expr(state, node.orelse, _depth + 1, _budget, _memo),
            ]
        )

    if isinstance(node, ast.BoolOp):
        return _pick_best_result([_resolve_expr(state, v, _depth + 1, _budget, _memo) for v in node.values])

    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "copy"
            and not node.args
            and not node.keywords
        ):
            recv = _resolve_expr(state, node.func.value, _depth + 1, _budget, _memo)
            return _ExprResult(mod=recv.mod, container=recv.container) if recv.container else _ExprResult()

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in _DICT_GET_METHODS
            and node.args
        ):
            recv = _resolve_expr(state, node.func.value, _depth + 1, _budget, _memo)
            primary = _ExprResult()
            if recv.container == "__sys_modules__":
                primary = _resolve_sys_modules_key(state, node.args[0])
            else:
                keys = _eval_str_exprs(state, node.args[0])
                if keys:
                    if recv.container == "__globals__":
                        primary = _pick_best_result([_resolve_globals_key(state, k) for k in keys])
                    elif recv.container:
                        primary = _pick_best_result([_promote_sym((recv.container, k)) for k in keys])
                    else:
                        primary = _pick_best_result([_resolve_dict_lookup(state, node.func.value, k, _depth + 1, _budget, _memo) for k in keys])
            if len(node.args) >= 2 and not _is_priority_result(primary):
                default_res = _strip_bare(_resolve_expr(state, node.args[1], _depth + 1, _budget, _memo))
                return _pick_best_result([primary, default_res])
            return primary

        fn_res = _resolve_expr(state, node.func, _depth + 1, _budget, _memo)
        fn_sym = fn_res.sym

        if fn_sym == ("builtins", "globals") and not node.args:
            return _ExprResult(container="__globals__")

        if fn_sym in (("builtins", "vars"), ("builtins", "locals")) and len(node.args) in (0, 1):
            if not node.args:
                return _ExprResult(container="__globals__")
            arg_res = _resolve_expr(state, node.args[0], _depth + 1, _budget, _memo)
            m = _resolve_implicit_mod(state, node.args[0], arg_res)
            return _ExprResult(container=m) if m else _ExprResult()

        if fn_sym in _DYN_IMPORT_SYMS:
            mod_name = ""
            if node.args:
                mod_name = _norm_mod(_pick_danger_mod_root(_eval_str_exprs(state, node.args[0])))
            if not mod_name:
                kw_strs: list[str] = []
                for nv in _extract_call_kw_values(state, node, "name"):
                    kw_strs.extend(_eval_str_exprs(state, nv))
                mod_name = _norm_mod(_pick_danger_mod_root(kw_strs))
            if mod_name:
                return _ExprResult(mod=mod_name, container="builtins" if mod_name == "builtins" else "")
            return _ExprResult()

        if fn_sym == ("builtins", "getattr") and len(node.args) >= 2:
            primary = _ExprResult()
            attr_names = _eval_str_exprs(state, node.args[1])
            if attr_names:
                cands: list[_ExprResult] = []
                if "__globals__" in attr_names:
                    cands.append(_ExprResult(container="__globals__"))
                if "__builtins__" in attr_names:
                    cands.append(_ExprResult(mod="builtins", container="builtins"))
                obj_res = _resolve_expr(state, node.args[0], _depth + 1, _budget, _memo)
                mod_name = _resolve_implicit_mod(state, node.args[0], obj_res)
                if mod_name:
                    recv_ambig = mod_name == "yaml" and (
                        obj_res.ambig_mod
                        or (isinstance(node.args[0], ast.Name) and node.args[0].id in state.ambiguous_mods)
                    )
                    cands.extend(
                        _ExprResult(container=mod_name, ambig_mod=obj_res.ambig_mod)
                        if an == "__dict__"
                        else _promote_sym((mod_name, an))
                        for an in attr_names
                        if an not in ("__globals__", "__builtins__")
                        and not (recv_ambig and an in _PY_SAFE_YAML_LOADERS)
                    )
                if cands:
                    primary = _pick_best_result(cands)
            if len(node.args) >= 3 and not _is_priority_result(primary):
                default_res = _strip_bare(_resolve_expr(state, node.args[2], _depth + 1, _budget, _memo))
                return _pick_best_result([primary, default_res])
            return primary

    return _ExprResult()


def _is_globals_call(node: ast.AST, state: _ScopeState | None = None) -> bool:
    if not (isinstance(node, ast.Call) and not node.args):
        return False
    st = state if state is not None else _ScopeState()
    return _resolve_expr(st, node.func).sym == ("builtins", "globals")


def _is_vars_call(node: ast.AST, state: _ScopeState | None = None) -> bool:
    if not isinstance(node, ast.Call):
        return False
    st = state if state is not None else _ScopeState()
    return _resolve_expr(st, node.func).sym in (("builtins", "vars"), ("builtins", "locals"))


def _is_sys_modules_attr(state: _ScopeState, node: ast.AST, _depth: int = 0) -> bool:
    return _resolve_expr(state, node, _depth).container == "__sys_modules__"


def _extract_call_kw_values(state: _ScopeState, call_node: ast.Call, target_key: str) -> list[ast.AST]:
    vals: list[ast.AST] = []
    for kw in call_node.keywords:
        if kw.arg == target_key:
            vals.append(kw.value)
        elif kw.arg is None:
            vals.extend(_collect_dict_key_values(state, kw.value, target_key))
    return vals


def _resolve_dict_mod_name(state: _ScopeState, dict_node: ast.AST, key: str, _depth: int = 0) -> str:
    """Resolve `d[key]` when `d` is a tracked or inline dict storing a module object."""
    res = _resolve_dict_lookup(state, dict_node, key, _depth)
    return res.mod or res.container


def _resolve_dyn_import_mod(state: _ScopeState, call_node: ast.Call, _depth: int = 0) -> str:
    if not isinstance(call_node, ast.Call):
        return ""
    return _resolve_expr(state, call_node, _depth).mod


def _resolve_getattr_target(state: _ScopeState, call_node: ast.Call, _depth: int = 0) -> tuple[str, str] | None:
    if not (isinstance(call_node, ast.Call) and len(call_node.args) >= 2):
        return None
    if _resolve_expr(state, call_node.func, _depth + 1).sym != ("builtins", "getattr"):
        return None
    res = _resolve_expr(state, call_node, _depth)
    return res.sym if res.sym is not None and res.sym[0] != "__globals__" else None


def _resolve_dict_container_mod(state: _ScopeState, target_d: ast.AST, _depth: int = 0) -> str:
    return _resolve_expr(state, target_d, _depth).container


def _resolve_dict_get_target(state: _ScopeState, call_node: ast.Call, _depth: int = 0) -> tuple[str, str] | None:
    if not (
        isinstance(call_node, ast.Call)
        and isinstance(call_node.func, ast.Attribute)
        and call_node.func.attr in _DICT_GET_METHODS
        and call_node.args
    ):
        return None
    get_attr = _pick_attr_name(state, call_node.args[0])
    if not get_attr:
        return None
    m_cont = _resolve_dict_container_mod(state, call_node.func.value, _depth + 1)
    return (m_cont, get_attr) if m_cont and m_cont != "__sys_modules__" else None


def _unwrap_globals_sym(state: _ScopeState, key: str) -> tuple[str, str, str | None] | None:
    if key in ("eval", "exec", "__import__") and key not in state.shadowed:
        return "builtins", key, None
    if key in state.syms:
        mod, attr = state.syms[key]
        return mod, attr, None
    return None


def _resolve_dict_callable_sym(
    state: _ScopeState, dict_node: ast.AST, key: str, _depth: int = 0
) -> tuple[str, str] | None:
    """Resolve `d[key]` or `d.get(key)` when `d` is a tracked or inline dict storing function/method references."""
    res = _resolve_dict_lookup(state, dict_node, key, _depth)
    return res.sym if res.sym is not None and res.sym[0] != "__globals__" else None
