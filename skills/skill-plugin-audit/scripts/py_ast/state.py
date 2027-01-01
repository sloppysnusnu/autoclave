#!/usr/bin/env python3
"""Scope state, branch merging, and constant evaluators for Python AST analysis."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from typing import Any, Iterator

sys.dont_write_bytecode = True

from .rules import (
    _DANGER_ATTRS,
    _DANGER_MODS,
    _KNOWN_MOD_NAMES,
    _PY_SAFE_YAML_LOADERS,
    _SHADOWABLE_BUILTINS,
    _STAR_EXPORTS,
)


def _is_danger_mod_or_container(mod: str) -> bool:
    ml = mod.lower()
    return ml in _DANGER_MODS or ml in ("__globals__", "__sys_modules__")


def _is_danger_sym(sym: tuple[str, str]) -> bool:
    return sym[0].lower() in _DANGER_MODS and sym[1] in _DANGER_ATTRS


@dataclass(slots=True)
class _ScopeState:
    mods: dict[str, str] = field(default_factory=dict)
    sys_modules: dict[str, str] = field(default_factory=dict)
    syms: dict[str, tuple[str, str]] = field(default_factory=dict)
    consts: dict[str, list[Any]] = field(default_factory=dict)
    dicts: dict[str, list[ast.AST]] = field(default_factory=dict)
    shadowed: set[str] = field(default_factory=set)
    ambiguous_mods: set[str] = field(default_factory=set)

    def copy(self) -> "_ScopeState":
        return _ScopeState(
            mods=self.mods.copy() if self.mods else {},
            sys_modules=self.sys_modules.copy() if self.sys_modules else {},
            syms=self.syms.copy() if self.syms else {},
            consts={k: v.copy() for k, v in self.consts.items()} if self.consts else {},
            dicts={k: v.copy() for k, v in self.dicts.items()} if self.dicts else {},
            shadowed=self.shadowed.copy() if self.shadowed else set(),
            ambiguous_mods=self.ambiguous_mods.copy() if self.ambiguous_mods else set(),
        )

    def restore(self, snap: "_ScopeState") -> None:
        self.mods.clear()
        if snap.mods:
            self.mods.update(snap.mods)
        self.sys_modules.clear()
        if snap.sys_modules:
            self.sys_modules.update(snap.sys_modules)
        self.syms.clear()
        if snap.syms:
            self.syms.update(snap.syms)
        self.consts.clear()
        if snap.consts:
            self.consts.update({k: v.copy() for k, v in snap.consts.items()})
        self.dicts.clear()
        if snap.dicts:
            self.dicts.update({k: v.copy() for k, v in snap.dicts.items()})
        self.shadowed.clear()
        if snap.shadowed:
            self.shadowed.update(snap.shadowed)
        self.ambiguous_mods.clear()
        if snap.ambiguous_mods:
            self.ambiguous_mods.update(snap.ambiguous_mods)

    def merge_deferred_from(self, final_state: "_ScopeState") -> "_ScopeState":
        if self == final_state:
            return self.copy()
        merged = self.copy()
        # Intentionally preserves `self.shadowed` so later reassignments (e.g. `eval = print`)
        # do not silence earlier bare `eval()`/`exec()` calls in nested functions, while
        # preventing deferred enclosing bindings from leaking past shadowed names/params.
        # Track yaml module aliases whose binding differs between def-time and final_state
        # BEFORE overwriting merged.mods, so _loader_is_safe treats may-alias as unsafe.
        for k in set(self.mods) | set(final_state.mods):
            if k in merged.shadowed:
                continue
            def_is_yaml = self.mods.get(k) == "yaml"
            fin_is_yaml = final_state.mods.get(k) == "yaml"
            if def_is_yaml != fin_is_yaml:
                merged.ambiguous_mods.add(k)
        for k, m in final_state.mods.items():
            if k in merged.shadowed:
                continue
            if k not in merged.mods or (
                _is_danger_mod_or_container(m)
                and not _is_danger_mod_or_container(merged.mods[k])
            ):
                merged.mods[k] = m
        merged.ambiguous_mods.update(k for k in final_state.ambiguous_mods if k not in merged.shadowed)
        for k, sym in final_state.syms.items():
            if k in merged.shadowed:
                continue
            is_safe_y = sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
            # Never promote a safe YAML loader from final_state if k was unbound at def-time
            if is_safe_y and k not in self.syms:
                continue
            if k not in merged.syms or (
                sym[0].lower() in _DANGER_MODS
                and not is_safe_y
                and not _is_danger_sym(merged.syms[k])
            ):
                merged.syms[k] = sym
        # Mirror _merge_branch_states: drop a safe YAML loader captured at def-time
        # if the enclosing scope later drops or rebinds it to a non-safe symbol.
        for k in list(merged.syms.keys()):
            if k in merged.shadowed:
                continue
            sym = merged.syms[k]
            if sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS:
                fin_sym = final_state.syms.get(k)
                if fin_sym is None or fin_sym[0] != "yaml" or fin_sym[1] not in _PY_SAFE_YAML_LOADERS:
                    del merged.syms[k]
        for k, vals in final_state.consts.items():
            if k in merged.shadowed:
                continue
            dst_c = merged.consts.setdefault(k, [])
            seen_c = {(type(x), x) for x in dst_c}
            for v in vals:
                sig = (type(v), v)
                if sig not in seen_c:
                    seen_c.add(sig)
                    dst_c.append(v)
            if len(dst_c) > 16:
                merged.consts[k] = dst_c[-16:]
        for k, nodes in final_state.dicts.items():
            if k in merged.shadowed:
                continue
            dst_d = merged.dicts.setdefault(k, [])
            seen_d = {id(n) for n in dst_d}
            for dn in nodes:
                if id(dn) not in seen_d:
                    seen_d.add(id(dn))
                    dst_d.append(dn)
            if len(dst_d) > 64:
                merged.dicts[k] = dst_d[-64:]
        for k, m in final_state.sys_modules.items():
            if k not in merged.sys_modules or m.lower() in _DANGER_MODS:
                merged.sys_modules[k] = m
        return merged


class _BoundSym(ast.AST):
    """Synthetic AST leaf holding a snapshotted `(module, attr)` symbol binding."""

    _fields = ()

    def __init__(self, sym: tuple[str, str]) -> None:
        super().__init__()
        self.sym = sym


def _merge_branch_states(
    target: _ScopeState,
    pre_shadowed: set[str],
    branch_states: list[_ScopeState],
) -> None:
    if not branch_states:
        return
    first = branch_states[0]
    if len(branch_states) == 1 or all(bs is first or bs == first for bs in branch_states[1:]):
        if target is not first:
            target.restore(first)
        keep_yaml_shadow = "yaml" not in target.mods and (
            "yaml" in target.shadowed or target.mods.get("yaml") not in (None, "yaml")
        )
        if target.shadowed != pre_shadowed:
            target.shadowed.clear()
            target.shadowed.update(pre_shadowed)
        if keep_yaml_shadow:
            target.shadowed.add("yaml")
        return
    out_c: dict[str, list[Any]] = {}
    out_c_seen: dict[str, set[tuple[type, Any]]] = {}
    out_d: dict[str, list[ast.AST]] = {}
    out_d_seen: dict[str, set[int]] = {}
    out_s: dict[str, tuple[str, str]] = {}
    out_m: dict[str, str] = {}
    out_sm: dict[str, str] = {}
    for b_state in branch_states:
        for k, vals in b_state.consts.items():
            seen = out_c_seen.setdefault(k, set())
            lst = out_c.setdefault(k, [])
            for v in vals:
                sig = (type(v), v)
                if sig not in seen:
                    seen.add(sig)
                    lst.append(v)
            if len(lst) > 16:
                out_c[k] = lst[-16:]
        for k, nodes in b_state.dicts.items():
            seen_d = out_d_seen.setdefault(k, set())
            lst_d = out_d.setdefault(k, [])
            for dn in nodes:
                if id(dn) not in seen_d:
                    seen_d.add(id(dn))
                    lst_d.append(dn)
            if len(lst_d) > 64:
                out_d[k] = lst_d[-64:]
        for k, sym in b_state.syms.items():
            is_safe_y = sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
            if k not in out_s:
                out_s[k] = sym
            elif out_s[k][0] == "yaml" and out_s[k][1] in _PY_SAFE_YAML_LOADERS and not is_safe_y:
                out_s[k] = sym
            elif sym[0].lower() in _DANGER_MODS and not is_safe_y and not _is_danger_sym(out_s[k]):
                out_s[k] = sym
        for k, mod in b_state.mods.items():
            if k not in out_m or (
                _is_danger_mod_or_container(mod)
                and not _is_danger_mod_or_container(out_m[k])
            ):
                out_m[k] = mod
        for k, mod in b_state.sys_modules.items():
            if k not in out_sm or mod.lower() in _DANGER_MODS:
                out_sm[k] = mod
    # Only retain a safe YAML loader if EVERY branch binds it to a safe YAML loader
    for k in list(out_s.keys()):
        sym = out_s[k]
        if sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS:
            if not all(
                (bs.syms.get(k) is not None and bs.syms[k][0] == "yaml" and bs.syms[k][1] in _PY_SAFE_YAML_LOADERS)
                for bs in branch_states
            ):
                del out_s[k]
    out_ambig: set[str] = set()
    for bs in branch_states:
        out_ambig.update(bs.ambiguous_mods)
    for k, mod in out_m.items():
        if mod == "yaml" and not all(bs.mods.get(k) == "yaml" for bs in branch_states):
            out_ambig.add(k)
    target.consts.clear()
    target.consts.update(out_c)
    target.dicts.clear()
    target.dicts.update(out_d)
    target.syms.clear()
    target.syms.update(out_s)
    target.mods.clear()
    target.mods.update(out_m)
    target.sys_modules.clear()
    target.sys_modules.update(out_sm)
    target.ambiguous_mods.clear()
    target.ambiguous_mods.update(out_ambig)
    out_shadowed = set(pre_shadowed)
    if "yaml" not in out_m and all(
        "yaml" in bs.shadowed or (bs.mods.get("yaml") not in (None, "yaml"))
        for bs in branch_states
    ):
        out_shadowed.add("yaml")
    target.shadowed.clear()
    target.shadowed.update(out_shadowed)


def _iter_scope_stmts(stmts: list[ast.AST]) -> Iterator[ast.AST]:
    """Yield statements in a scope without descending into nested defs/classes (iterative)."""
    stack: list[ast.AST] = list(reversed(stmts))
    while stack:
        st = stack.pop()
        yield st
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        children: list[ast.AST] = []
        for field_name in ("body", "orelse", "finalbody"):
            sub = getattr(st, field_name, None)
            if isinstance(sub, list):
                children.extend(sub)
        handlers = getattr(st, "handlers", None)
        if isinstance(handlers, list):
            for h in handlers:
                children.extend(h.body)
        cases = getattr(st, "cases", None)
        if isinstance(cases, list):
            for c in cases:
                children.extend(c.body)
        if children:
            stack.extend(reversed(children))


def _apply_import_stmt(
    st: ast.AST,
    state: _ScopeState,
    *,
    sequential: bool = False,
    conditional: bool = False,
) -> None:
    if isinstance(st, ast.Import):
        for alias in st.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            mod_root = alias.name.split(".", 1)[0]
            if sequential:
                state.consts.pop(local, None)
                state.dicts.pop(local, None)
                state.syms.pop(local, None)
                state.shadowed.discard(local)
                state.ambiguous_mods.discard(local)
                state.mods[local] = state.sys_modules.get(mod_root, mod_root)
                state.sys_modules.setdefault(mod_root, mod_root)
                continue
            if (conditional or local in state.shadowed) and mod_root.lower() == "yaml":
                state.ambiguous_mods.add(local)
            if local in state.mods and (
                (state.mods[local].lower() == "yaml") != (mod_root.lower() == "yaml")
            ):
                state.ambiguous_mods.add(local)
            if (
                local not in state.mods
                or state.mods[local].lower() not in _DANGER_MODS
                or mod_root.lower() in _DANGER_MODS
            ):
                state.mods[local] = mod_root
    elif isinstance(st, ast.ImportFrom) and st.level == 0 and st.module:
        root_mod = st.module.split(".", 1)[0]
        eff_mod = state.sys_modules.get(root_mod, root_mod) if sequential else root_mod
        if sequential:
            state.sys_modules.setdefault(root_mod, root_mod)
        for alias in st.names:
            if alias.name == "*":
                for exp in _STAR_EXPORTS.get(eff_mod, ()):
                    if sequential:
                        state.consts.pop(exp, None)
                        state.dicts.pop(exp, None)
                        state.mods.pop(exp, None)
                        state.shadowed.discard(exp)
                        state.syms[exp] = (eff_mod, exp)
                        continue
                    if (
                        exp not in state.syms
                        or state.syms[exp][0].lower() not in _DANGER_MODS
                        or root_mod.lower() in _DANGER_MODS
                    ):
                        state.syms[exp] = (root_mod, exp)
            else:
                local = alias.asname or alias.name
                if sequential:
                    state.consts.pop(local, None)
                    state.dicts.pop(local, None)
                    state.mods.pop(local, None)
                    state.ambiguous_mods.discard(local)
                    if local in _KNOWN_MOD_NAMES:
                        state.shadowed.add(local)
                    elif local in _SHADOWABLE_BUILTINS:
                        if (eff_mod, alias.name) == ("builtins", local):
                            state.shadowed.discard(local)
                        else:
                            state.shadowed.add(local)
                    else:
                        state.shadowed.discard(local)
                    state.syms[local] = (eff_mod, alias.name)
                    continue
                if conditional and local.lower() == "yaml":
                    state.ambiguous_mods.add(local)
                is_safe_yaml_loader = (
                    root_mod.lower() == "yaml" and alias.name in _PY_SAFE_YAML_LOADERS
                )
                if is_safe_yaml_loader and (conditional or local in state.shadowed):
                    continue
                existing_is_safe_yaml = (
                    local in state.syms
                    and state.syms[local][0].lower() == "yaml"
                    and state.syms[local][1] in _PY_SAFE_YAML_LOADERS
                )
                if local not in state.syms or (
                    not is_safe_yaml_loader
                    and (
                        existing_is_safe_yaml
                        or (
                            not _is_danger_sym(state.syms[local])
                            and (
                                state.syms[local][0].lower() not in _DANGER_MODS
                                or root_mod.lower() in _DANGER_MODS
                            )
                        )
                    )
                ):
                    state.syms[local] = (root_mod, alias.name)


def _collect_scope_imports(body_nodes: list[ast.AST], state: _ScopeState) -> None:
    top_ids = {id(n) for n in body_nodes}
    for st in _iter_scope_stmts(body_nodes):
        _apply_import_stmt(st, state, sequential=False, conditional=(id(st) not in top_ids))


def _eval_bool_const(state: _ScopeState, val_node: ast.AST, _depth: int = 0) -> set[bool]:
    if _depth > 8:
        return set()
    if isinstance(val_node, ast.Constant):
        return {bool(val_node.value)}
    if isinstance(val_node, ast.Name) and val_node.id in state.consts:
        return {bool(v) for v in state.consts[val_node.id]}
    if isinstance(val_node, ast.NamedExpr):
        return _eval_bool_const(state, val_node.value, _depth + 1)
    if isinstance(val_node, ast.UnaryOp) and isinstance(val_node.op, ast.Not):
        return {not b for b in _eval_bool_const(state, val_node.operand, _depth + 1)}
    if isinstance(val_node, ast.BoolOp):
        sets = [_eval_bool_const(state, v, _depth + 1) for v in val_node.values]
        if not sets or any(not s for s in sets):
            if isinstance(val_node.op, ast.Or) and any(s == {True} for s in sets):
                return {True}
            if isinstance(val_node.op, ast.And) and any(s == {False} for s in sets):
                return {False}
            return set()
        if isinstance(val_node.op, ast.Or):
            out_b: set[bool] = set()
            if any(True in s for s in sets):
                out_b.add(True)
            if all(False in s for s in sets):
                out_b.add(False)
            return out_b
        if isinstance(val_node.op, ast.And):
            out_b = set()
            if all(True in s for s in sets):
                out_b.add(True)
            if any(False in s for s in sets):
                out_b.add(False)
            return out_b
    if isinstance(val_node, ast.IfExp):
        return _eval_bool_const(state, val_node.body, _depth + 1) | _eval_bool_const(state, val_node.orelse, _depth + 1)
    if (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        return _eval_bool_const(state, val_node.args[0], _depth + 1)
    return set()


def _is_truthy_const(state: _ScopeState, val_node: ast.AST) -> bool:
    return True in _eval_bool_const(state, val_node)


def _is_falsy_verify(state: _ScopeState, val_node: ast.AST, _depth: int = 0) -> bool:
    if _depth > 16:
        return False
    if isinstance(val_node, ast.Constant):
        return isinstance(val_node.value, (bool, int, float)) and not val_node.value
    if isinstance(val_node, ast.Name) and val_node.id in state.consts:
        return any(isinstance(v, (bool, int, float)) and not v for v in state.consts[val_node.id])
    if isinstance(val_node, ast.NamedExpr):
        return _is_falsy_verify(state, val_node.value, _depth + 1)
    if isinstance(val_node, ast.UnaryOp) and isinstance(val_node.op, ast.Not):
        return _is_truthy_const(state, val_node.operand)
    if isinstance(val_node, ast.BoolOp):
        if isinstance(val_node.op, ast.And):
            return any(_is_falsy_verify(state, v, _depth + 1) for v in val_node.values)
        if isinstance(val_node.op, ast.Or):
            if any(_eval_bool_const(state, v) == {True} for v in val_node.values):
                return False
            return any(_is_falsy_verify(state, v, _depth + 1) for v in val_node.values)
    if isinstance(val_node, ast.IfExp):
        return _is_falsy_verify(state, val_node.body, _depth + 1) or _is_falsy_verify(state, val_node.orelse, _depth + 1)
    if (
        isinstance(val_node, ast.Call)
        and isinstance(val_node.func, ast.Name)
        and val_node.func.id == "bool"
        and len(val_node.args) == 1
    ):
        return _is_falsy_verify(state, val_node.args[0], _depth + 1) or (False in _eval_bool_const(state, val_node.args[0]))
    return False


def _is_ssl_cert_none(state: _ScopeState, val_node: ast.AST, _depth: int = 0) -> bool:
    if _depth > 16:
        return False
    if isinstance(val_node, ast.NamedExpr):
        return _is_ssl_cert_none(state, val_node.value, _depth + 1)
    if isinstance(val_node, ast.Attribute) and isinstance(val_node.value, ast.Name):
        name = val_node.value.id
        if name in state.mods:
            if state.mods[name] == "ssl" and val_node.attr == "CERT_NONE":
                return True
        elif name not in state.shadowed and name == "ssl" and val_node.attr == "CERT_NONE":
            return True
    if isinstance(val_node, ast.Name) and state.syms.get(val_node.id) == ("ssl", "CERT_NONE"):
        return True
    from .resolver import _resolve_expr
    res = _resolve_expr(state, val_node)
    return res.sym == ("ssl", "CERT_NONE")


def _loader_is_safe(state: _ScopeState, lv: ast.AST) -> bool:
    while isinstance(lv, ast.NamedExpr):
        lv = lv.value
    if isinstance(lv, _BoundSym):
        return lv.sym[0] == "yaml" and lv.sym[1] in _PY_SAFE_YAML_LOADERS
    if isinstance(lv, ast.Attribute):
        if isinstance(lv.value, ast.Name):
            name = lv.value.id
            if name in state.ambiguous_mods:
                return False
            if name in state.mods:
                return state.mods[name] == "yaml" and lv.attr in _PY_SAFE_YAML_LOADERS
            if name in state.shadowed:
                return False
            return name == "yaml" and lv.attr in _PY_SAFE_YAML_LOADERS
        return False
    if isinstance(lv, ast.Name):
        sym = state.syms.get(lv.id)
        return sym is not None and sym[0] == "yaml" and sym[1] in _PY_SAFE_YAML_LOADERS
    return False


_MAX_CONST_STR_LEN = 256


def _eval_str_exprs(state: _ScopeState, expr: ast.AST, _depth: int = 0) -> list[str]:
    if _depth > 8:
        return []
    if isinstance(expr, ast.BoolOp):
        out_bo: list[str] = []
        for v in expr.values:
            for sv in _eval_str_exprs(state, v, _depth + 1):
                if sv not in out_bo:
                    out_bo.append(sv)
        return out_bo[:16]
    if isinstance(expr, ast.IfExp):
        out_if: list[str] = []
        for branch in (expr.body, expr.orelse):
            for sv in _eval_str_exprs(state, branch, _depth + 1):
                if sv not in out_if:
                    out_if.append(sv)
                    if len(out_if) >= 16:
                        return out_if
        return out_if
    if isinstance(expr, ast.NamedExpr):
        return _eval_str_exprs(state, expr.value, _depth + 1)
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [expr.value] if len(expr.value) <= _MAX_CONST_STR_LEN else []
    if isinstance(expr, ast.Name) and expr.id in state.consts:
        out_s: list[str] = []
        for v in state.consts[expr.id]:
            if isinstance(v, str) and len(v) <= _MAX_CONST_STR_LEN and v not in out_s:
                out_s.append(v)
        return out_s[:16]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        ls = _eval_str_exprs(state, expr.left, _depth + 1)
        rs = _eval_str_exprs(state, expr.right, _depth + 1)
        if ls and rs:
            out_c: list[str] = []
            for l_s in ls:
                for r_s in rs:
                    if len(l_s) + len(r_s) > _MAX_CONST_STR_LEN:
                        continue
                    comb = l_s + r_s
                    if comb not in out_c:
                        out_c.append(comb)
                        if len(out_c) >= 16:
                            return out_c
            return out_c
    if isinstance(expr, ast.JoinedStr):
        acc = [""]
        for v in expr.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                acc = [p + v.value for p in acc if len(p) + len(v.value) <= _MAX_CONST_STR_LEN]
                if not acc:
                    return []
            elif isinstance(v, ast.FormattedValue) and v.conversion in (-1, ord("s")) and (
                v.format_spec is None
                or (
                    isinstance(v.format_spec, ast.JoinedStr)
                    and len(v.format_spec.values) == 1
                    and isinstance(v.format_spec.values[0], ast.Constant)
                    and v.format_spec.values[0].value == "s"
                )
            ):
                subs = _eval_str_exprs(state, v.value, _depth + 1)
                if not subs:
                    return []
                next_acc: list[str] = []
                for p in acc:
                    for sub in subs:
                        if len(p) + len(sub) > _MAX_CONST_STR_LEN:
                            continue
                        comb = p + sub
                        if comb not in next_acc:
                            next_acc.append(comb)
                            if len(next_acc) >= 16:
                                break
                    if len(next_acc) >= 16:
                        break
                acc = next_acc
                if not acc:
                    return []
            else:
                return []
        return acc
    return []


def _pick_attr_name(state: _ScopeState, expr: ast.AST) -> str | None:
    cands = _eval_str_exprs(state, expr)
    for c in cands:
        if c in _DANGER_ATTRS:
            return c
    return cands[0] if cands else None


def _pick_danger_mod_root(cands: list[str]) -> str:
    for s in cands:
        root = s.split(".", 1)[0]
        if root.lower() in _DANGER_MODS:
            return root
    return cands[0].split(".", 1)[0] if cands else ""


def _shadow_names(state: _ScopeState, names: list[str]) -> None:
    """Clear enclosing bindings and mark `names` as shadowed in `state`."""
    for name in names:
        state.consts.pop(name, None)
        state.dicts.pop(name, None)
        state.syms.pop(name, None)
        state.mods.pop(name, None)
        state.shadowed.add(name)


def _iter_target_names(node: ast.AST, _depth: int = 0) -> list[str]:
    """Collect bound variable names from an assignment/comprehension target AST."""
    if _depth > 32:
        return []
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: list[str] = []
        for elt in node.elts:
            out.extend(_iter_target_names(elt, _depth + 1))
        return out
    if isinstance(node, ast.Starred):
        return _iter_target_names(node.value, _depth + 1)
    return []


def _collect_comp_walrus_targets(node: ast.AST) -> set[str]:
    """Collect PEP 572 NamedExpr target names that leak out of a comprehension scope."""
    out: set[str] = set()
    stack = list(ast.iter_child_nodes(node))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(cur, ast.NamedExpr) and isinstance(cur.target, ast.Name):
            out.add(cur.target.id)
        stack.extend(ast.iter_child_nodes(cur))
    return out

