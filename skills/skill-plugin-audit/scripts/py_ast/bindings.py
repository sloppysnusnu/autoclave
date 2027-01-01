#!/usr/bin/env python3
"""Name binding, dict mutation tracking, and call-target resolution for Python AST analysis."""

from __future__ import annotations

import ast
import sys
from typing import Any

sys.dont_write_bytecode = True

from .rules import (
    _DANGER_MODS,
    _KNOWN_MOD_NAMES,
    _SHADOWABLE_BUILTINS,
    _Binding,
)
from .state import (
    _BoundSym,
    _ScopeState,
    _eval_bool_const,
    _eval_str_exprs,
    _iter_target_names,
    _merge_branch_states,
)
from .resolver import (
    _MAX_RESOLVE_DEPTH,
    _resolve_dict_container_mod,
    _resolve_expr,
)

_CONTAINER_MUTATION_TAGS = frozenset({"__globals__", "__sys_modules__"})


def _append_dicts_bounded(existing: tuple[ast.AST, ...], extra: list[ast.AST] | tuple[ast.AST, ...]) -> tuple[ast.AST, ...]:
    merged: list[ast.AST] = list(existing)
    seen_ids = {id(n) for n in merged}
    for dn in extra:
        if id(dn) not in seen_ids:
            seen_ids.add(id(dn))
            merged.append(dn)
    return tuple(merged[-64:])


def _is_dict_producing_call(state: _ScopeState, node: ast.Call) -> bool:
    fn = node.func
    if type(fn) is ast.Name and fn.id == "dict" and fn.id not in state.shadowed:
        return True
    if (
        type(fn) is ast.Attribute
        and fn.attr == "copy"
        and not node.args
        and not node.keywords
    ):
        return True
    return False


def _snapshot_dict_value_node(state: _ScopeState, val_node: ast.AST, _depth: int = 0) -> ast.AST:
    """Snapshot a Name/Attribute/Call/Subscript RHS so later rebinding cannot erase tracked dict entries."""
    if _depth > 8:
        return val_node
    v = val_node
    while isinstance(v, ast.NamedExpr):
        v = v.value
    if isinstance(v, ast.IfExp):
        return ast.IfExp(
            test=v.test,
            body=_snapshot_dict_value_node(state, v.body, _depth + 1),
            orelse=_snapshot_dict_value_node(state, v.orelse, _depth + 1),
        )
    if isinstance(v, ast.BoolOp):
        return ast.BoolOp(
            op=v.op,
            values=[_snapshot_dict_value_node(state, x, _depth + 1) for x in v.values],
        )
    if isinstance(v, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)):
        res = _resolve_expr(state, v)
        if res.bare:
            return _BoundSym(("builtins", res.bare))
        if res.sym is not None and res.sym[0] != "__globals__":
            return _BoundSym(res.sym)
        if res.mod:
            if res.ambig_mod and res.mod == "yaml":
                return val_node
            return _BoundSym(("__mod__", res.mod))
        if res.container:
            if res.ambig_mod and res.container == "yaml":
                return val_node
            return _BoundSym(("__mod__", res.container))
    if isinstance(v, ast.Name) and v.id in state.consts:
        c_vals = state.consts[v.id]
        if len(c_vals) == 1:
            return ast.Constant(value=c_vals[0])
        if c_vals:
            return ast.BoolOp(op=ast.Or(), values=[ast.Constant(value=cv) for cv in c_vals])
    return val_node


def _snapshot_dict_expr(state: _ScopeState, node: ast.AST, _depth: int = 0) -> ast.AST:
    """Snapshot RHS symbols/modules inside dict literals, `|` merges, `dict(...)`, and dict-yielding expressions."""
    if _depth > 8:
        return node
    while isinstance(node, ast.NamedExpr):
        node = node.value
    if isinstance(node, ast.Name) and node.id in state.dicts:
        dicts = state.dicts[node.id]
        if len(dicts) == 1:
            return dicts[0]
        return ast.Dict(keys=[None for _ in dicts], values=list(dicts))
    if isinstance(node, ast.Dict):
        ks_out: list[ast.expr | None] = []
        vs_out: list[ast.expr] = []
        for k, v in zip(node.keys, node.values):
            if k is None:
                ks_out.append(None)
                vs_out.append(_snapshot_dict_expr(state, v, _depth + 1))
                continue
            sv = _snapshot_dict_value_node(state, v)
            k_cands = _eval_str_exprs(state, k)
            if k_cands:
                for kc in k_cands:
                    ks_out.append(ast.Constant(value=kc))
                    vs_out.append(sv)
            else:
                ks_out.append(k)
                vs_out.append(sv)
        return ast.Dict(keys=ks_out, values=vs_out)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return ast.BinOp(
            left=_snapshot_dict_expr(state, node.left, _depth + 1),
            op=ast.BitOr(),
            right=_snapshot_dict_expr(state, node.right, _depth + 1),
        )
    if isinstance(node, ast.IfExp):
        return ast.IfExp(
            test=node.test,
            body=_snapshot_dict_expr(state, node.body, _depth + 1),
            orelse=_snapshot_dict_expr(state, node.orelse, _depth + 1),
        )
    if isinstance(node, ast.BoolOp):
        return ast.BoolOp(
            op=node.op,
            values=[_snapshot_dict_expr(state, v, _depth + 1) for v in node.values],
        )
    if isinstance(node, ast.Subscript) and isinstance(node.value, (ast.List, ast.Tuple)):
        elts = [_snapshot_dict_expr(state, e, _depth + 1) for e in node.value.elts]
        seq = (
            ast.List(elts=elts, ctx=ast.Load())
            if isinstance(node.value, ast.List)
            else ast.Tuple(elts=elts, ctx=ast.Load())
        )
        return ast.Subscript(value=seq, slice=node.slice, ctx=ast.Load())
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("copy", "items")
        and not node.args
        and not node.keywords
    ):
        if isinstance(node.func.value, ast.Name) and node.func.value.id in state.dicts:
            dicts = state.dicts[node.func.value.id]
            return dicts[0] if len(dicts) == 1 else ast.Dict(keys=[None for _ in dicts], values=list(dicts))
        return _snapshot_dict_expr(state, node.func.value, _depth + 1)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "dict"
        and node.func.id not in state.shadowed
    ):
        ks_out: list[ast.expr | None] = []
        vs_out: list[ast.expr] = []
        for a in node.args:
            while isinstance(a, ast.NamedExpr):
                a = a.value
            if isinstance(a, (ast.List, ast.Tuple)):
                for elt in a.elts:
                    if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                        sv = _snapshot_dict_value_node(state, elt.elts[1])
                        for kc in _eval_str_exprs(state, elt.elts[0]):
                            ks_out.append(ast.Constant(value=kc))
                            vs_out.append(sv)
            else:
                ks_out.append(None)
                vs_out.append(_snapshot_dict_expr(state, a, _depth + 1))
        for kw in node.keywords:
            if kw.arg is not None:
                ks_out.append(ast.Constant(value=kw.arg))
                vs_out.append(_snapshot_dict_value_node(state, kw.value))
            else:
                ks_out.append(None)
                vs_out.append(_snapshot_dict_expr(state, kw.value, _depth + 1))
        return ast.Dict(keys=ks_out, values=vs_out)
    return node


def _compute_name_binding(
    state: _ScopeState,
    tgt_id: str,
    val_node: ast.AST,
    *,
    resolved: Any | None = None,
) -> _Binding:
    while isinstance(val_node, ast.NamedExpr):
        val_node = val_node.value
    prev_dicts = state.dicts.get(tgt_id)
    new_const: tuple[Any, ...] | None = None
    new_dict: tuple[ast.AST, ...] | None = None

    res = resolved if resolved is not None else _resolve_expr(state, val_node)
    new_sym: tuple[str, str] | None = res.sym
    new_mod: str | None = res.mod or res.container or None

    if isinstance(val_node, ast.Constant):
        new_const = (val_node.value,)
    elif isinstance(val_node, (ast.BinOp, ast.JoinedStr)) and (
        isinstance(val_node, ast.JoinedStr) or isinstance(val_node.op, ast.Add)
    ):
        folded_list = _eval_str_exprs(state, val_node)
        if folded_list:
            new_const = tuple(folded_list[:16])
    elif isinstance(val_node, ast.IfExp):
        s_vals = _eval_str_exprs(state, val_node)
        b_vals = _eval_bool_const(state, val_node)
        comb: list[Any] = list(s_vals)
        for bv in b_vals:
            if bv not in comb:
                comb.append(bv)
        if comb:
            new_const = tuple(comb[:16])
    elif isinstance(val_node, (ast.BoolOp, ast.UnaryOp)) or (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        b_vals = _eval_bool_const(state, val_node)
        s_vals = _eval_str_exprs(state, val_node) if isinstance(val_node, ast.BoolOp) else []
        comb_bu: list[Any] = list(s_vals)
        for bv in b_vals:
            if bv not in comb_bu:
                comb_bu.append(bv)
        if comb_bu:
            new_const = tuple(comb_bu[:16])
    elif isinstance(val_node, ast.Name):
        if val_node.id in state.consts:
            new_const = state.consts[val_node.id][-16:]
        if val_node.id in state.dicts:
            new_dict = state.dicts[val_node.id][-64:]

    is_dict_copy = (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Attribute)
        and val_node.func.attr == "copy"
        and not val_node.args
        and not val_node.keywords
        and isinstance(val_node.func.value, ast.Name)
        and val_node.func.value.id in state.dicts
    )
    if is_dict_copy:
        new_dict = state.dicts[val_node.func.value.id][-64:]
    elif new_dict is None and (
        isinstance(val_node, ast.DictComp)
        or (
            isinstance(val_node, (ast.Dict, ast.BinOp, ast.IfExp, ast.BoolOp))
            and (not isinstance(val_node, ast.BinOp) or isinstance(val_node.op, ast.BitOr))
        )
        or (
            isinstance(val_node, ast.Subscript)
            and isinstance(val_node.value, (ast.List, ast.Tuple))
            and isinstance(val_node.slice, ast.Constant)
            and isinstance(val_node.slice.value, int)
            and not isinstance(val_node.slice.value, bool)
        )
        or (isinstance(val_node, ast.Call) and new_sym is None and new_mod is None and _is_dict_producing_call(state, val_node))
    ):
        refs_self = bool(prev_dicts) and any(
            isinstance(n, ast.Name) and n.id == tgt_id for n in ast.walk(val_node)
        )
        if isinstance(val_node, ast.DictComp):
            comp_keys: list[ast.expr | None] = []
            comp_vals: list[ast.expr] = []
            gen = val_node.generators[0] if len(val_node.generators) == 1 else None
            if (
                gen is not None
                and not gen.ifs
                and isinstance(gen.target, ast.Name)
                and isinstance(val_node.key, ast.Name)
                and val_node.key.id == gen.target.id
                and isinstance(gen.iter, (ast.List, ast.Tuple, ast.Set))
                and not any(isinstance(n, ast.Name) and n.id == gen.target.id for n in ast.walk(val_node.value))
            ):
                snap_v = _snapshot_dict_value_node(state, val_node.value)
                for elt in gen.iter.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        comp_keys.append(ast.Constant(value=elt.value))
                        comp_vals.append(snap_v)
            snap_node = ast.Dict(keys=comp_keys, values=comp_vals) if comp_keys else _snapshot_dict_expr(state, val_node)
        else:
            snap_node = _snapshot_dict_expr(state, val_node)
        new_dict = _append_dicts_bounded(prev_dicts, (snap_node,)) if (refs_self and prev_dicts) else (snap_node,)

    return new_const, new_dict, new_sym, new_mod


def _apply_name_binding(
    state: _ScopeState,
    tgt_id: str,
    binding: _Binding,
    *,
    ambig_mod: bool = False,
) -> None:
    new_const, new_dict, new_sym, new_mod = binding
    state.consts.pop(tgt_id, None)
    state.dicts.pop(tgt_id, None)
    state.syms.pop(tgt_id, None)
    state.mods.pop(tgt_id, None)
    state.ambiguous_mods.discard(tgt_id)
    if ambig_mod and new_mod == "yaml":
        state.ambiguous_mods.add(tgt_id)
    if new_const is not None:
        state.consts[tgt_id] = new_const[-16:]
    if new_dict is not None:
        state.dicts[tgt_id] = new_dict[-64:]
    if new_sym is not None:
        state.syms[tgt_id] = new_sym
        if tgt_id in _SHADOWABLE_BUILTINS:
            if new_sym == ("builtins", tgt_id):
                state.shadowed.discard(tgt_id)
            else:
                state.shadowed.add(tgt_id)
    elif tgt_id in _SHADOWABLE_BUILTINS:
        state.shadowed.add(tgt_id)
    if new_mod is not None:
        state.mods[tgt_id] = new_mod
        if tgt_id in _KNOWN_MOD_NAMES:
            state.shadowed.discard(tgt_id)
    elif tgt_id in _KNOWN_MOD_NAMES:
        state.shadowed.add(tgt_id)


def _bind_global_key(
    state: _ScopeState,
    kc: str,
    rhs_sym: tuple[str, str] | None,
    rhs_mod: str | None,
    *,
    is_sys_modules: bool = False,
) -> None:
    if is_sys_modules:
        if rhs_mod is not None:
            state.sys_modules[kc] = rhs_mod
            # Mirror into state.mods only when introducing a dangerous module alias
            # not already bound in local scope (avoids clobbering `os`/`yaml` or local vars
            # while keeping `sys.modules.update([("x", os)]); x.system(...)` working).
            if (
                rhs_mod.lower() in _DANGER_MODS
                and kc not in state.mods
                and kc not in state.syms
                and kc not in state.consts
                and kc not in state.dicts
                and kc not in state.shadowed
            ):
                state.mods[kc] = rhs_mod
        else:
            state.sys_modules.pop(kc, None)
        return
    state.consts.pop(kc, None)
    state.dicts.pop(kc, None)
    if rhs_sym is not None:
        state.syms[kc] = rhs_sym
        if kc in _SHADOWABLE_BUILTINS:
            if rhs_sym == ("builtins", kc):
                state.shadowed.discard(kc)
            else:
                state.shadowed.add(kc)
    else:
        state.syms.pop(kc, None)
        if kc in _SHADOWABLE_BUILTINS:
            state.shadowed.add(kc)
    if rhs_mod is not None:
        state.mods[kc] = rhs_mod
        if kc in _KNOWN_MOD_NAMES:
            state.shadowed.discard(kc)
    else:
        state.mods.pop(kc, None)
        if kc in _KNOWN_MOD_NAMES:
            if rhs_sym is not None:
                state.shadowed.add(kc)
            else:
                state.ambiguous_mods.add(kc)


def _assign_single(
    state: _ScopeState,
    tgt: ast.AST,
    val_node: ast.AST,
    *,
    rhs_state: _ScopeState | None = None,
    _depth: int = 0,
) -> None:
    if _depth > 32:
        return
    val_state = rhs_state if rhs_state is not None else state
    while isinstance(val_node, ast.NamedExpr):
        val_node = val_node.value
    if (
        isinstance(tgt, (ast.Tuple, ast.List))
        and isinstance(val_node, (ast.Tuple, ast.List))
        and len(tgt.elts) == len(val_node.elts)
        and not any(isinstance(e, ast.Starred) for e in tgt.elts)
        and not any(isinstance(e, ast.Starred) for e in val_node.elts)
    ):
        unpack_rhs_state = rhs_state if rhs_state is not None else state.copy()
        for st, sv in zip(tgt.elts, val_node.elts):
            _assign_single(state, st, sv, rhs_state=unpack_rhs_state, _depth=_depth + 1)
        return
    if isinstance(tgt, (ast.Tuple, ast.List)):
        for nm in _iter_target_names(tgt):
            _apply_name_binding(state, nm, (None, None, None, None))
        return
    if isinstance(tgt, ast.Name):
        res = _resolve_expr(val_state, val_node)
        _apply_name_binding(
            state,
            tgt.id,
            _compute_name_binding(val_state, tgt.id, val_node, resolved=res),
            ambig_mod=res.ambig_mod,
        )
    elif isinstance(tgt, ast.Subscript):
        if (container_tag := _resolve_dict_container_mod(state, tgt.value)) in _CONTAINER_MUTATION_TAGS:
            k_cands = _eval_str_exprs(state, tgt.slice)
            if k_cands:
                _, _, rhs_sym, rhs_mod = _compute_name_binding(val_state, k_cands[0], val_node)
                for kc in k_cands:
                    _bind_global_key(state, kc, rhs_sym, rhs_mod, is_sys_modules=(container_tag == "__sys_modules__"))
        elif isinstance(tgt.value, ast.Name):
            k_cands = _eval_str_exprs(state, tgt.slice)
            if k_cands:
                snap_val = _snapshot_dict_value_node(val_state, val_node)
                entry = ast.Dict(keys=[ast.Constant(value=kc) for kc in k_cands], values=[snap_val for _ in k_cands])
                existing = state.dicts.get(tgt.value.id)
                state.dicts[tgt.value.id] = _append_dicts_bounded(existing, (entry,)) if existing is not None else (entry,)


def _apply_dict_method_mutation(state: _ScopeState, node: ast.Call, fn: ast.AST) -> None:
    if type(fn) is not ast.Attribute or fn.attr not in ("update", "setdefault"):
        return
    container_tag = _resolve_dict_container_mod(state, fn.value)
    if container_tag in _CONTAINER_MUTATION_TAGS:
        is_sys_mod = container_tag == "__sys_modules__"
        if fn.attr == "update":
            def _bind_glob_sm(tgt_st: _ScopeState, kc_s: str, vn_s: ast.AST) -> None:
                _, _, r_sym, r_mod = _compute_name_binding(tgt_st, kc_s, vn_s)
                _bind_global_key(tgt_st, kc_s, r_sym, r_mod, is_sys_modules=is_sys_mod)

            _budget_glob = [256]

            def _apply_dict_expr_to_glob_sm(
                tgt_st: _ScopeState,
                expr: ast.AST,
                _seen_d: frozenset[str] = frozenset(),
                _visited: frozenset[int] = frozenset(),
                _depth: int = 0,
            ) -> None:
                if _depth > _MAX_RESOLVE_DEPTH or _budget_glob[0] <= 0:
                    return
                nid = id(expr)
                if nid in _visited:
                    return
                next_vis = _visited | {nid}
                _budget_glob[0] -= 1
                if isinstance(expr, ast.Dict):
                    for k_n, v_n in zip(expr.keys, expr.values):
                        if k_n is not None:
                            for kc in _eval_str_exprs(tgt_st, k_n):
                                _bind_glob_sm(tgt_st, kc, v_n)
                        else:
                            _apply_dict_expr_to_glob_sm(tgt_st, v_n, _seen_d, next_vis, _depth + 1)
                elif isinstance(expr, ast.Name) and expr.id in tgt_st.dicts and expr.id not in _seen_d:
                    next_seen = _seen_d | {expr.id}
                    for d_n in tgt_st.dicts[expr.id]:
                        _apply_dict_expr_to_glob_sm(tgt_st, d_n, next_seen, next_vis, _depth + 1)
                elif isinstance(expr, (ast.List, ast.Tuple)):
                    for elt in expr.elts:
                        if isinstance(elt, (ast.List, ast.Tuple)) and len(elt.elts) == 2:
                            for kc in _eval_str_exprs(tgt_st, elt.elts[0]):
                                _bind_glob_sm(tgt_st, kc, elt.elts[1])
                elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
                    _apply_dict_expr_to_glob_sm(tgt_st, expr.left, _seen_d, next_vis, _depth + 1)
                    _apply_dict_expr_to_glob_sm(tgt_st, expr.right, _seen_d, next_vis, _depth + 1)
                elif isinstance(expr, ast.NamedExpr):
                    _apply_dict_expr_to_glob_sm(tgt_st, expr.value, _seen_d, next_vis, _depth + 1)
                elif isinstance(expr, ast.Call):
                    c_fn = expr.func
                    if (
                        (isinstance(c_fn, ast.Name) and c_fn.id == "dict" and c_fn.id not in tgt_st.shadowed)
                        or _resolve_expr(tgt_st, c_fn).sym == ("builtins", "dict")
                    ):
                        if expr.args:
                            _apply_dict_expr_to_glob_sm(tgt_st, expr.args[0], _seen_d, next_vis, _depth + 1)
                        for kw in expr.keywords:
                            if kw.arg is not None:
                                _bind_glob_sm(tgt_st, kw.arg, kw.value)
                            else:
                                _apply_dict_expr_to_glob_sm(tgt_st, kw.value, _seen_d, next_vis, _depth + 1)
                    elif isinstance(c_fn, ast.Attribute) and c_fn.attr in ("copy", "items") and not expr.args and not expr.keywords:
                        _apply_dict_expr_to_glob_sm(tgt_st, c_fn.value, _seen_d, next_vis, _depth + 1)
                elif isinstance(expr, (ast.IfExp, ast.BoolOp)) or (
                    isinstance(expr, ast.Subscript) and isinstance(expr.value, (ast.List, ast.Tuple))
                ):
                    if isinstance(expr, ast.IfExp):
                        alts = [expr.body, expr.orelse]
                    elif isinstance(expr, ast.BoolOp):
                        alts = list(expr.values)
                    else:
                        alts = list(expr.value.elts)
                    if alts:
                        pre_shadow = set(tgt_st.shadowed)
                        b_states: list[_ScopeState] = []
                        for alt in alts:
                            if _budget_glob[0] <= 0:
                                break
                            bs = tgt_st.copy()
                            _apply_dict_expr_to_glob_sm(bs, alt, _seen_d, next_vis, _depth + 1)
                            b_states.append(bs)
                        if b_states:
                            if len(b_states) < len(alts):
                                b_states.append(tgt_st.copy())
                            _merge_branch_states(tgt_st, pre_shadow, b_states)

            if node.args:
                _apply_dict_expr_to_glob_sm(state, node.args[0])
            for kw in node.keywords:
                if kw.arg:
                    _bind_glob_sm(state, kw.arg, kw.value)
                elif kw.arg is None:
                    _apply_dict_expr_to_glob_sm(state, kw.value)
        elif fn.attr == "setdefault" and len(node.args) >= 2:
            for kc in _eval_str_exprs(state, node.args[0]):
                if is_sys_mod:
                    if kc in state.sys_modules:
                        continue
                elif (
                    kc in state.mods
                    or kc in state.syms
                    or kc in state.consts
                    or kc in state.dicts
                    or kc in state.shadowed
                ):
                    continue
                _, _, r_sym, r_mod = _compute_name_binding(state, kc, node.args[1])
                if r_mod is not None:
                    if is_sys_mod:
                        state.sys_modules[kc] = r_mod
                        if (
                            r_mod.lower() in _DANGER_MODS
                            and kc not in state.mods
                            and kc not in state.syms
                            and kc not in state.consts
                            and kc not in state.dicts
                            and kc not in state.shadowed
                        ):
                            state.mods[kc] = r_mod
                    else:
                        state.mods[kc] = r_mod
                        if kc in _KNOWN_MOD_NAMES:
                            state.shadowed.discard(kc)
                if r_sym is not None and not is_sys_mod:
                    state.syms[kc] = r_sym
                    if kc in _SHADOWABLE_BUILTINS:
                        if r_sym == ("builtins", kc):
                            state.shadowed.discard(kc)
                        else:
                            state.shadowed.add(kc)
        return
    if type(fn.value) is not ast.Name:
        return
    if fn.attr == "update":
        extra_dicts: list[ast.AST] = []
        if node.args:
            a0 = node.args[0]
            while isinstance(a0, ast.NamedExpr):
                a0 = a0.value
            if isinstance(a0, ast.Dict):
                extra_dicts.append(_snapshot_dict_expr(state, a0))
            elif isinstance(a0, ast.Name) and a0.id in state.dicts:
                extra_dicts.extend(state.dicts[a0.id])
            elif isinstance(a0, (ast.Call, ast.Name, ast.IfExp, ast.BoolOp, ast.Subscript)) or (
                isinstance(a0, ast.BinOp) and isinstance(a0.op, ast.BitOr)
            ):
                extra_dicts.append(_snapshot_dict_expr(state, a0))
            elif isinstance(a0, (ast.List, ast.Tuple)):
                ks: list[ast.expr | None] = []
                vs: list[ast.expr] = []
                for elt in a0.elts:
                    if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                        snap_v = _snapshot_dict_value_node(state, elt.elts[1])
                        for kc in _eval_str_exprs(state, elt.elts[0]):
                            ks.append(ast.Constant(value=kc))
                            vs.append(snap_v)
                if ks:
                    extra_dicts.append(ast.Dict(keys=ks, values=vs))
        if node.keywords:
            ks_kw: list[ast.expr | None] = []
            vs_kw: list[ast.expr] = []
            for kw in node.keywords:
                if kw.arg is not None:
                    ks_kw.append(ast.Constant(value=kw.arg))
                    vs_kw.append(_snapshot_dict_value_node(state, kw.value))
                else:
                    ks_kw.append(None)
                    vs_kw.append(_snapshot_dict_expr(state, kw.value))
            extra_dicts.append(ast.Dict(keys=ks_kw, values=vs_kw))
        if extra_dicts:
            existing = state.dicts.get(fn.value.id)
            state.dicts[fn.value.id] = _append_dicts_bounded(existing if existing is not None else (), extra_dicts)
    elif fn.attr == "setdefault" and len(node.args) >= 2:
        sd_ks = _eval_str_exprs(state, node.args[0])
        if sd_ks:
            snap_val = _snapshot_dict_value_node(state, node.args[1])
            entry = ast.Dict(keys=[ast.Constant(value=kc) for kc in sd_ks], values=[snap_val for _ in sd_ks])
            existing = state.dicts.get(fn.value.id)
            state.dicts[fn.value.id] = _append_dicts_bounded(existing, (entry,)) if existing is not None else (entry,)


def _resolve_call_target(state: _ScopeState, fn: ast.AST, _depth: int = 0) -> tuple[str, str, str | None]:
    """Return `(resolved_mod, resolved_attr, bare_sink_name)` for a call's callee node."""
    res = _resolve_expr(state, fn, _depth)
    if res.bare is not None:
        return "", "", res.bare
    if res.sym is not None and res.sym[0] != "__globals__":
        return res.sym[0], res.sym[1], None
    raw = fn
    while isinstance(raw, ast.NamedExpr):
        raw = raw.value
    if isinstance(raw, ast.Attribute):
        return "", raw.attr, None
    return "", "", None
