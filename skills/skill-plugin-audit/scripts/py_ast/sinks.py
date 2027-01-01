#!/usr/bin/env python3
"""Python AST sink visitor and entrypoint for skill-plugin-audit."""

from __future__ import annotations

import ast
import sys

sys.dont_write_bytecode = True

from .rules import (
    _KNOWN_MOD_NAMES,
    _MATCH_CLS,
    _MAX_AST_DEPTH,
    _OS_EXEC_SPAWN_FUNCS,
    _PY_HTTP_CALL_HINTS,
    _PY_UNSAFE_DESER_MODS,
    _SHADOWABLE_BUILTINS,
    _SUBPROCESS_SHELL_POSITIONAL_FUNCS,
    _TRY_STAR_CLS,
    _Binding,
)
from .state import (
    _ScopeState,
    _apply_import_stmt,
    _collect_comp_walrus_targets,
    _collect_scope_imports,
    _eval_bool_const,
    _eval_str_exprs,
    _is_falsy_verify,
    _is_ssl_cert_none,
    _is_truthy_const,
    _iter_target_names,
    _loader_is_safe,
    _merge_branch_states,
    _shadow_names,
)
from .resolver import _extract_call_kw_values, _resolve_expr
from .bindings import (
    _append_dicts_bounded,
    _apply_dict_method_mutation,
    _apply_name_binding,
    _assign_single,
    _compute_name_binding,
    _resolve_call_target,
    _snapshot_dict_expr,
    _snapshot_dict_value_node,
)


def _collect_match_pattern_names(pat: ast.AST, _depth: int = 0) -> set[str]:
    if _depth > 32:
        return set()
    names: set[str] = set()
    if hasattr(ast, "MatchAs") and isinstance(pat, ast.MatchAs):
        if isinstance(pat.name, str) and pat.name:
            names.add(pat.name)
        if pat.pattern is not None:
            names.update(_collect_match_pattern_names(pat.pattern, _depth + 1))
    elif hasattr(ast, "MatchStar") and isinstance(pat, ast.MatchStar):
        if isinstance(pat.name, str) and pat.name:
            names.add(pat.name)
    elif hasattr(ast, "MatchMapping") and isinstance(pat, ast.MatchMapping):
        if isinstance(pat.rest, str) and pat.rest:
            names.add(pat.rest)
        for p in pat.patterns:
            names.update(_collect_match_pattern_names(p, _depth + 1))
    elif hasattr(ast, "MatchSequence") and isinstance(pat, ast.MatchSequence):
        for p in pat.patterns:
            names.update(_collect_match_pattern_names(p, _depth + 1))
    elif hasattr(ast, "MatchClass") and isinstance(pat, ast.MatchClass):
        for p in pat.patterns:
            names.update(_collect_match_pattern_names(p, _depth + 1))
        for p in pat.kwd_patterns:
            names.update(_collect_match_pattern_names(p, _depth + 1))
    elif hasattr(ast, "MatchOr") and isinstance(pat, ast.MatchOr):
        for p in pat.patterns:
            names.update(_collect_match_pattern_names(p, _depth + 1))
    return names


def _check_ssl_attr_name_val(
    state: _ScopeState,
    attr_name: str,
    val_node: ast.AST,
    lineno: int,
    sinks: list[str],
) -> None:
    if attr_name == "verify_mode" and _is_ssl_cert_none(state, val_node):
        sinks.append(f"line {lineno}: ssl.CERT_NONE disables TLS verification (verify_mode)")
    elif attr_name == "check_hostname" and _is_falsy_verify(state, val_node):
        sinks.append(f"line {lineno}: TLS hostname verification disabled (check_hostname=False)")
    elif attr_name == "_create_default_https_context":
        if _resolve_expr(state, val_node).sym == ("ssl", "_create_unverified_context"):
            sinks.append(f"line {lineno}: ssl._create_default_https_context = ssl._create_unverified_context disables TLS verification")


def _check_ssl_attr_assign(
    state: _ScopeState,
    tgt: ast.AST,
    val_node: ast.AST,
    lineno: int,
    sinks: list[str],
    _depth: int = 0,
) -> None:
    if _depth > 32:
        return
    while isinstance(val_node, ast.NamedExpr):
        val_node = val_node.value
    if (
        isinstance(tgt, (ast.Tuple, ast.List))
        and isinstance(val_node, (ast.Tuple, ast.List))
        and len(tgt.elts) == len(val_node.elts)
        and not any(isinstance(e, ast.Starred) for e in tgt.elts)
        and not any(isinstance(e, ast.Starred) for e in val_node.elts)
    ):
        for st, sv in zip(tgt.elts, val_node.elts):
            _check_ssl_attr_assign(state, st, sv, lineno, sinks, _depth + 1)
        return
    if isinstance(tgt, ast.Attribute):
        _check_ssl_attr_name_val(state, tgt.attr, val_node, lineno, sinks)


def _check_call_sinks(
    state: _ScopeState,
    node: ast.Call,
    resolved_mod: str,
    resolved_attr: str,
    lineno: int,
    sinks: list[str],
) -> None:
    if resolved_mod == "builtins" and resolved_attr in ("eval", "exec"):
        sinks.append(f"line {lineno}: builtins.{resolved_attr}()")
    elif resolved_mod == "builtins" and resolved_attr == "setattr" and len(node.args) >= 3:
        for attr_name in _eval_str_exprs(state, node.args[1]):
            _check_ssl_attr_name_val(state, attr_name, node.args[2], lineno, sinks)
    elif resolved_mod == "os" and (resolved_attr in ("system", "popen") or resolved_attr in _OS_EXEC_SPAWN_FUNCS):
        sinks.append(f"line {lineno}: os.{resolved_attr}()")
    elif resolved_mod == "asyncio" and resolved_attr == "create_subprocess_shell":
        sinks.append(f"line {lineno}: asyncio.create_subprocess_shell() invokes shell")
    elif resolved_mod == "ssl" and resolved_attr == "_create_unverified_context":
        sinks.append(f"line {lineno}: ssl._create_unverified_context() disables TLS verification")
    elif resolved_mod == "subprocess":
        if resolved_attr in ("getoutput", "getstatusoutput"):
            sinks.append(f"line {lineno}: subprocess.{resolved_attr}() invokes shell")
        else:
            flagged_shell = False
            for sv in _extract_call_kw_values(state, node, "shell"):
                if _is_truthy_const(state, sv):
                    sinks.append(f"line {lineno}: subprocess.{resolved_attr}(shell=True)")
                    flagged_shell = True
                    break
            if (
                not flagged_shell
                and resolved_attr in _SUBPROCESS_SHELL_POSITIONAL_FUNCS
                and len(node.args) > 8
                and _is_truthy_const(state, node.args[8])
            ):
                sinks.append(f"line {lineno}: subprocess.{resolved_attr}(shell=True positional)")
    elif resolved_mod.lower() in _PY_UNSAFE_DESER_MODS and resolved_attr in ("load", "loads", "Unpickler"):
        sinks.append(f"line {lineno}: {resolved_mod}.{resolved_attr}() unsafe deserialization")
    elif resolved_mod == "shelve" and resolved_attr == "open":
        sinks.append(f"line {lineno}: shelve.open() unsafe deserialization")
    elif resolved_mod == "yaml" and resolved_attr in ("unsafe_load", "unsafe_load_all"):
        sinks.append(f"line {lineno}: yaml.{resolved_attr}() unsafe deserialization")
    elif resolved_mod == "yaml" and resolved_attr in ("load", "load_all"):
        loaders = _extract_call_kw_values(state, node, "Loader")
        if len(node.args) >= 2:
            loaders.append(node.args[1])
        if not loaders or not all(_loader_is_safe(state, lv) for lv in loaders):
            sinks.append(f"line {lineno}: yaml.{resolved_attr}() without SafeLoader")

    call_hint = (resolved_mod or "").lower() in _PY_HTTP_CALL_HINTS or (resolved_attr or "").lower() in _PY_HTTP_CALL_HINTS
    if call_hint:
        for vv in _extract_call_kw_values(state, node, "verify"):
            if _is_falsy_verify(state, vv):
                sinks.append(f"line {lineno}: TLS verification disabled (verify=False)")
                break


_SINK_CHECK_MODS = frozenset({"builtins", "os", "asyncio", "ssl", "subprocess", "shelve", "yaml"})

_LEAF_NODE_TYPES: frozenset[type[ast.AST]] = frozenset(
    {
        ast.Name,
        ast.Constant,
        ast.Load,
        ast.Store,
        ast.Del,
        ast.Pass,
        ast.Break,
        ast.Continue,
        ast.alias,
        ast.Global,
        ast.Nonlocal,
        ast.Add,
        ast.Sub,
        ast.Mult,
        ast.Div,
        ast.FloorDiv,
        ast.Mod,
        ast.Pow,
        ast.LShift,
        ast.RShift,
        ast.BitOr,
        ast.BitXor,
        ast.BitAnd,
        ast.MatMult,
        ast.And,
        ast.Or,
        ast.Not,
        ast.Invert,
        ast.UAdd,
        ast.USub,
        ast.Eq,
        ast.NotEq,
        ast.Lt,
        ast.LtE,
        ast.Gt,
        ast.GtE,
        ast.Is,
        ast.IsNot,
        ast.In,
        ast.NotIn,
    }
)


def _is_potential_sink_call(resolved_mod: str, resolved_attr: str) -> bool:
    if not resolved_mod and not resolved_attr:
        return False
    mod_l = resolved_mod.lower()
    if resolved_mod in _SINK_CHECK_MODS or mod_l in _PY_UNSAFE_DESER_MODS:
        return True
    return mod_l in _PY_HTTP_CALL_HINTS or resolved_attr.lower() in _PY_HTTP_CALL_HINTS


def _call_args_have_named_expr(node: ast.Call, *, check_nested_calls: bool = False) -> bool:
    """Return True if call args/keywords contain a NamedExpr (`:=`) (or nested Call when dict mutations matter)."""
    stack: list[ast.AST] = []
    for a in node.args:
        if not isinstance(a, (ast.Constant, ast.Name)):
            stack.append(a)
    for kw in node.keywords:
        v = kw.value
        if not isinstance(v, (ast.Constant, ast.Name)):
            stack.append(v)
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.NamedExpr):
            return True
        if check_nested_calls and isinstance(cur, ast.Call):
            return True
        if isinstance(cur, ast.Lambda):
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return False


class _PythonSinkAnalyzer:
    def __init__(self) -> None:
        self.sinks: list[str] = []
        self._depth = 0

    def visit_scope(self, body_nodes: list[ast.AST], state: _ScopeState) -> None:
        if self._depth >= _MAX_AST_DEPTH:
            return
        self._depth += 1
        try:
            local = state.copy()
            _collect_scope_imports(body_nodes, local)
            deferred_fns: list[tuple[list[ast.AST], _ScopeState]] = []
            for st in body_nodes:
                self._scan_node(st, local, deferred_fns)
            for fn_body, def_state in deferred_fns:
                self.visit_scope(fn_body, def_state.merge_deferred_from(local))
        finally:
            self._depth -= 1

    def _run_branches(
        self,
        branches: list[list[ast.AST]],
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        if not any(branches):
            return
        pre = state.copy()
        branch_states: list[_ScopeState] = []
        dirty = False
        for b_stmts in branches:
            if not b_stmts:
                branch_states.append(pre)
                continue
            if dirty:
                state.restore(pre)
            for b_st in b_stmts:
                self._scan_node(b_st, state, deferred_fns)
            if state == pre:
                branch_states.append(pre)
                dirty = False
            else:
                branch_states.append(state.copy())
                dirty = True
        _merge_branch_states(state, pre.shadowed, branch_states)

    def _scan_func_def(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        # Decorators, default args, and annotations execute in the enclosing scope
        for dec in node.decorator_list:
            self._scan_node(dec, state, deferred_fns)
        for d in node.args.defaults:
            self._scan_node(d, state, deferred_fns)
        for kd in node.args.kw_defaults:
            if kd is not None:
                self._scan_node(kd, state, deferred_fns)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg.annotation is not None:
                self._scan_node(arg.annotation, state, deferred_fns)
        if node.args.vararg and node.args.vararg.annotation is not None:
            self._scan_node(node.args.vararg.annotation, state, deferred_fns)
        if node.args.kwarg and node.args.kwarg.annotation is not None:
            self._scan_node(node.args.kwarg.annotation, state, deferred_fns)
        for tp in getattr(node, "type_params", ()) or ():
            self._scan_node(tp, state, deferred_fns)
        if node.returns is not None:
            self._scan_node(node.returns, state, deferred_fns)
        state.consts.pop(node.name, None)
        state.dicts.pop(node.name, None)
        state.syms.pop(node.name, None)
        state.mods.pop(node.name, None)
        state.ambiguous_mods.discard(node.name)
        if node.name in _SHADOWABLE_BUILTINS or node.name in _KNOWN_MOD_NAMES:
            state.shadowed.add(node.name)
        fn_state = state.copy()
        param_names = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
        if node.args.vararg:
            param_names.append(node.args.vararg.arg)
        if node.args.kwarg:
            param_names.append(node.args.kwarg.arg)
        _shadow_names(fn_state, param_names)
        deferred_fns.append((node.body, fn_state))

    def _scan_class_def(
        self,
        node: ast.ClassDef,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        for dec in node.decorator_list:
            self._scan_node(dec, state, deferred_fns)
        for base in node.bases:
            self._scan_node(base, state, deferred_fns)
        for tp in getattr(node, "type_params", ()) or ():
            self._scan_node(tp, state, deferred_fns)
        for kw in node.keywords:
            self._scan_node(kw.value, state, deferred_fns)
        state.consts.pop(node.name, None)
        state.dicts.pop(node.name, None)
        state.syms.pop(node.name, None)
        state.mods.pop(node.name, None)
        state.ambiguous_mods.discard(node.name)
        if node.name in _SHADOWABLE_BUILTINS or node.name in _KNOWN_MOD_NAMES:
            state.shadowed.add(node.name)
        self.visit_scope(node.body, state)

    def _scan_aug_assign(self, node: ast.AugAssign, state: _ScopeState) -> None:
        if not isinstance(node.target, ast.Name):
            return
        tid = node.target.id
        rhs_val = node.value
        while isinstance(rhs_val, ast.NamedExpr):
            rhs_val = rhs_val.value
        if (
            isinstance(node.op, ast.BitOr)
            and (
                tid in state.dicts
                or type(rhs_val) is ast.Dict
                or (type(rhs_val) is ast.Name and rhs_val.id in state.dicts)
            )
            and (
                isinstance(rhs_val, (ast.Dict, ast.Call, ast.Name, ast.IfExp, ast.BoolOp, ast.Subscript))
                or (isinstance(rhs_val, ast.BinOp) and isinstance(rhs_val.op, ast.BitOr))
            )
        ):
            existing_d = state.dicts.get(tid)
            snap_rhs = _snapshot_dict_expr(state, rhs_val)
            state.dicts[tid] = _append_dicts_bounded(existing_d, (snap_rhs,)) if existing_d is not None else (snap_rhs,)
        elif isinstance(node.op, ast.BitOr) and tid in state.dicts and isinstance(rhs_val, (ast.List, ast.Tuple)):
            ks: list[ast.expr | None] = []
            vs: list[ast.expr] = []
            for elt in rhs_val.elts:
                if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                    snap_v = _snapshot_dict_value_node(state, elt.elts[1])
                    for kc in _eval_str_exprs(state, elt.elts[0]):
                        ks.append(ast.Constant(value=kc))
                        vs.append(snap_v)
            if ks:
                state.dicts[tid] = _append_dicts_bounded(state.dicts[tid], (ast.Dict(keys=ks, values=vs),))
        elif isinstance(node.op, ast.Add) and tid in state.consts:
            rhs_list = _eval_str_exprs(state, node.value)
            if rhs_list:
                combined_s: list[str] = []
                for v in state.consts[tid]:
                    if isinstance(v, str):
                        for r in rhs_list:
                            if len(v) + len(r) > 256:
                                continue
                            c_val = v + r
                            if c_val not in combined_s:
                                combined_s.append(c_val)
                                if len(combined_s) >= 16:
                                    break
                    if len(combined_s) >= 16:
                        break
                if combined_s:
                    state.consts[tid] = tuple(combined_s)
                else:
                    state.consts.pop(tid, None)
            else:
                state.consts.pop(tid, None)
        elif isinstance(node.op, ast.BitOr) and tid in state.consts:
            rhs_b = _eval_bool_const(state, node.value)
            if rhs_b:
                dedup_b: list[bool] = []
                for v in state.consts[tid]:
                    for b in rhs_b:
                        bv = bool(v) or b
                        if bv not in dedup_b:
                            dedup_b.append(bv)
                state.consts[tid] = tuple(dedup_b[:16])
            else:
                state.consts.pop(tid, None)
        else:
            state.consts.pop(tid, None)
            state.dicts.pop(tid, None)
            state.syms.pop(tid, None)
            state.mods.pop(tid, None)
            state.ambiguous_mods.discard(tid)
            if tid in _SHADOWABLE_BUILTINS or tid in _KNOWN_MOD_NAMES:
                state.shadowed.add(tid)

    def _scan_node(
        self,
        node: ast.AST,
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        cls = type(node)
        if cls in _LEAF_NODE_TYPES:
            return
        if self._depth >= _MAX_AST_DEPTH:
            return
        self._depth += 1
        try:
            self._scan_node_inner(node, cls, state, deferred_fns)
        finally:
            self._depth -= 1

    def _scan_node_inner(
        self,
        node: ast.AST,
        cls: type[ast.AST],
        state: _ScopeState,
        deferred_fns: list[tuple[list[ast.AST], _ScopeState]],
    ) -> None:
        # Fast-path common expression/statement containers without isinstance chains or ast.iter_child_nodes.
        if cls is ast.Expr:
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.Attribute:
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.Subscript:
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.slice, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.Return:
            val = node.value  # type: ignore[attr-defined]
            if val is not None:
                self._scan_node(val, state, deferred_fns)
            return
        if cls is ast.Compare:
            self._scan_node(node.left, state, deferred_fns)  # type: ignore[attr-defined]
            for comp in node.comparators:  # type: ignore[attr-defined]
                self._scan_node(comp, state, deferred_fns)
            return
        if cls is ast.BinOp:
            self._scan_node(node.left, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.right, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.BoolOp:
            for val in node.values:  # type: ignore[attr-defined]
                self._scan_node(val, state, deferred_fns)
            return
        if cls is ast.UnaryOp:
            self._scan_node(node.operand, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.List or cls is ast.Tuple or cls is ast.Set:
            for elt in node.elts:  # type: ignore[attr-defined]
                self._scan_node(elt, state, deferred_fns)
            return
        if cls is ast.Dict:
            for k in node.keys:  # type: ignore[attr-defined]
                if k is not None:
                    self._scan_node(k, state, deferred_fns)
            for v in node.values:  # type: ignore[attr-defined]
                self._scan_node(v, state, deferred_fns)
            return
        if cls is ast.IfExp:
            self._scan_node(node.test, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.body, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.orelse, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.JoinedStr:
            for v in node.values:  # type: ignore[attr-defined]
                self._scan_node(v, state, deferred_fns)
            return
        if cls is ast.FormattedValue:
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            fmt = node.format_spec  # type: ignore[attr-defined]
            if fmt is not None:
                self._scan_node(fmt, state, deferred_fns)
            return
        if cls is ast.Starred or cls is ast.Await or cls is ast.YieldFrom:
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            return
        if cls is ast.Yield:
            val = node.value  # type: ignore[attr-defined]
            if val is not None:
                self._scan_node(val, state, deferred_fns)
            return
        if cls is ast.Slice:
            lower = node.lower  # type: ignore[attr-defined]
            if lower is not None:
                self._scan_node(lower, state, deferred_fns)
            upper = node.upper  # type: ignore[attr-defined]
            if upper is not None:
                self._scan_node(upper, state, deferred_fns)
            step = node.step  # type: ignore[attr-defined]
            if step is not None:
                self._scan_node(step, state, deferred_fns)
            return
        if cls is ast.Raise:
            exc = node.exc  # type: ignore[attr-defined]
            if exc is not None:
                self._scan_node(exc, state, deferred_fns)
            cause = node.cause  # type: ignore[attr-defined]
            if cause is not None:
                self._scan_node(cause, state, deferred_fns)
            return
        if cls is ast.Assert:
            self._scan_node(node.test, state, deferred_fns)  # type: ignore[attr-defined]
            msg = node.msg  # type: ignore[attr-defined]
            if msg is not None:
                self._scan_node(msg, state, deferred_fns)
            return
        if cls is ast.Call:
            fn = node.func  # type: ignore[attr-defined]
            while type(fn) is ast.NamedExpr:
                fn = fn.value
            lineno = getattr(node, "lineno", 0)
            self._scan_node(node.func, state, deferred_fns)  # type: ignore[attr-defined]
            resolved_mod, resolved_attr, bare_sink = _resolve_call_target(state, fn)
            check_sinks = _is_potential_sink_call(resolved_mod, resolved_attr)
            pre_arg_state: _ScopeState | None = None
            if check_sinks and (node.args or node.keywords) and _call_args_have_named_expr(  # type: ignore[attr-defined]
                node, check_nested_calls=True  # type: ignore[arg-type]
            ):
                pre_arg_state = state.copy()
            for arg in node.args:  # type: ignore[attr-defined]
                self._scan_node(arg, state, deferred_fns)
            for kw in node.keywords:  # type: ignore[attr-defined]
                self._scan_node(kw.value, state, deferred_fns)
            if bare_sink is not None:
                self.sinks.append(f"line {lineno}: bare {bare_sink}()")
            if check_sinks:
                if pre_arg_state is not None:
                    sinks_before = len(self.sinks)
                    _check_call_sinks(pre_arg_state, node, resolved_mod, resolved_attr, lineno, self.sinks)  # type: ignore[arg-type]
                    if len(self.sinks) == sinks_before:
                        _check_call_sinks(state, node, resolved_mod, resolved_attr, lineno, self.sinks)  # type: ignore[arg-type]
                else:
                    _check_call_sinks(state, node, resolved_mod, resolved_attr, lineno, self.sinks)  # type: ignore[arg-type]
            _apply_dict_method_mutation(state, node, fn)  # type: ignore[arg-type]
            return
        if cls is ast.Assign:
            # Python evaluates RHS before target expressions (e.g. `d[f("id")] = (f := os.system)`).
            val = node.value  # type: ignore[attr-defined]
            targets = node.targets  # type: ignore[attr-defined]
            self._scan_node(val, state, deferred_fns)
            for tgt in targets:
                self._scan_node(tgt, state, deferred_fns)
            lineno = getattr(node, "lineno", 0)
            if len(targets) > 1:
                pre_state = state.copy()
                pending: list[tuple[ast.AST, _Binding | None, bool]] = []
                res_rhs = None
                for tgt in targets:
                    _check_ssl_attr_assign(pre_state, tgt, val, lineno, self.sinks)
                    if type(tgt) is ast.Name:
                        if res_rhs is None:
                            res_rhs = _resolve_expr(pre_state, val)
                        pending.append((tgt, _compute_name_binding(pre_state, tgt.id, val, resolved=res_rhs), res_rhs.ambig_mod))
                    else:
                        pending.append((tgt, None, False))
                for tgt, bnd, is_ambig_rhs in pending:
                    if type(tgt) is ast.Name and bnd is not None:
                        _apply_name_binding(state, tgt.id, bnd, ambig_mod=is_ambig_rhs)
                    else:
                        _assign_single(state, tgt, val, rhs_state=pre_state)
            else:
                for tgt in targets:
                    _check_ssl_attr_assign(state, tgt, val, lineno, self.sinks)
                    _assign_single(state, tgt, val)
            return
        if cls is ast.AugAssign:
            self._scan_node(node.target, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_aug_assign(node, state)  # type: ignore[arg-type]
            return
        if cls is ast.AnnAssign:
            self._scan_node(node.target, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.annotation, state, deferred_fns)  # type: ignore[attr-defined]
            val = node.value  # type: ignore[attr-defined]
            if val is not None:
                self._scan_node(val, state, deferred_fns)
                _check_ssl_attr_assign(state, node.target, val, getattr(node, "lineno", 0), self.sinks)  # type: ignore[attr-defined]
                _assign_single(state, node.target, val)  # type: ignore[attr-defined]
            return
        if cls is ast.NamedExpr:
            self._scan_node(node.target, state, deferred_fns)  # type: ignore[attr-defined]
            self._scan_node(node.value, state, deferred_fns)  # type: ignore[attr-defined]
            _assign_single(state, node.target, node.value)  # type: ignore[attr-defined]
            return
        if cls is ast.If:
            self._scan_node(node.test, state, deferred_fns)  # type: ignore[attr-defined]
            self._run_branches([node.body, node.orelse], state, deferred_fns)  # type: ignore[attr-defined]
            return

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._scan_func_def(node, state, deferred_fns)
            return
        if isinstance(node, ast.ClassDef):
            self._scan_class_def(node, state, deferred_fns)
            return
        if isinstance(node, ast.Lambda):
            for d in node.args.defaults:
                self._scan_node(d, state, deferred_fns)
            for kd in node.args.kw_defaults:
                if kd is not None:
                    self._scan_node(kd, state, deferred_fns)
            lam_state = state.copy()
            param_names = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
            if node.args.vararg:
                param_names.append(node.args.vararg.arg)
            if node.args.kwarg:
                param_names.append(node.args.kwarg.arg)
            _shadow_names(lam_state, param_names)
            deferred_fns.append(([node.body], lam_state))
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # PEP 572 / Python scoping: outermost generator iter executes in enclosing `state`
            # BEFORE creating the comprehension's inner scope.
            if node.generators:
                self._scan_node(node.generators[0].iter, state, deferred_fns)
            comp_state = state.copy()
            target_names: list[str] = []
            for gi, gen in enumerate(node.generators):
                if gi > 0:
                    self._scan_node(gen.iter, comp_state, deferred_fns)
                self._scan_node(gen.target, comp_state, deferred_fns)
                target_names.extend(_iter_target_names(gen.target))
                _shadow_names(comp_state, target_names)
                for if_expr in gen.ifs:
                    self._scan_node(if_expr, comp_state, deferred_fns)
            if isinstance(node, ast.DictComp):
                self._scan_node(node.key, comp_state, deferred_fns)
                self._scan_node(node.value, comp_state, deferred_fns)
            else:
                self._scan_node(node.elt, comp_state, deferred_fns)
            # Propagate walrus bindings from inner comprehension expressions (excluding gen[0].iter,
            # which already wrote directly into `state`).
            inner_walrus_targets: list[str] = []
            seen_wt: set[str] = set()
            inner_roots: list[ast.AST] = []
            for gi, gen in enumerate(node.generators):
                if gi > 0:
                    inner_roots.append(gen.iter)
                inner_roots.extend(gen.ifs)
            if isinstance(node, ast.DictComp):
                inner_roots.extend((node.key, node.value))
            else:
                inner_roots.append(node.elt)
            for root_n in inner_roots:
                if isinstance(root_n, ast.NamedExpr) and isinstance(root_n.target, ast.Name):
                    wt0 = root_n.target.id
                    if wt0 not in seen_wt:
                        seen_wt.add(wt0)
                        inner_walrus_targets.append(wt0)
                for wt in _collect_comp_walrus_targets(root_n):
                    if wt not in seen_wt:
                        seen_wt.add(wt)
                        inner_walrus_targets.append(wt)
            if inner_walrus_targets:
                pre_comp_state = state.copy()
                for wt in inner_walrus_targets:
                    _apply_name_binding(
                        comp_state,
                        wt,
                        (
                            comp_state.consts[wt] if wt in comp_state.consts else None,
                            comp_state.dicts[wt] if wt in comp_state.dicts else None,
                            comp_state.syms.get(wt),
                            comp_state.mods.get(wt),
                        ),
                    )
                merged_comp = pre_comp_state.copy()
                _merge_branch_states(merged_comp, pre_comp_state.shadowed, [pre_comp_state, comp_state])
                for wt in inner_walrus_targets:
                    state.shadowed.discard(wt)
                    if wt in merged_comp.shadowed:
                        state.shadowed.add(wt)
                    state.consts.pop(wt, None)
                    if wt in merged_comp.consts:
                        state.consts[wt] = merged_comp.consts[wt]
                    state.dicts.pop(wt, None)
                    if wt in merged_comp.dicts:
                        state.dicts[wt] = merged_comp.dicts[wt]
                    if wt in merged_comp.syms:
                        state.syms[wt] = merged_comp.syms[wt]
                    else:
                        state.syms.pop(wt, None)
                    if wt in merged_comp.mods:
                        state.mods[wt] = merged_comp.mods[wt]
                    else:
                        state.mods.pop(wt, None)
                    state.ambiguous_mods.discard(wt)
                    if wt in merged_comp.ambiguous_mods:
                        state.ambiguous_mods.add(wt)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self._scan_node(node.iter, state, deferred_fns)
            self._scan_node(node.target, state, deferred_fns)
            pre_for = state.copy()
            body_state = state
            for_targets = _iter_target_names(node.target)
            if for_targets:
                _shadow_names(body_state, for_targets)
            for st in node.body:
                self._scan_node(st, body_state, deferred_fns)
            if node.orelse:
                body_snap = body_state.copy()
                orelse_state = pre_for.copy()
                _merge_branch_states(orelse_state, pre_for.shadowed, [pre_for, body_snap])
                for st in node.orelse:
                    self._scan_node(st, orelse_state, deferred_fns)
                _merge_branch_states(state, pre_for.shadowed, [body_snap, orelse_state, pre_for])
            else:
                _merge_branch_states(state, pre_for.shadowed, [body_state, pre_for])
            return
        if isinstance(node, ast.While):
            self._scan_node(node.test, state, deferred_fns)
            pre_while = state.copy()
            body_state = state
            for st in node.body:
                self._scan_node(st, body_state, deferred_fns)
            if node.orelse:
                body_snap = body_state.copy()
                orelse_state = pre_while.copy()
                _merge_branch_states(orelse_state, pre_while.shadowed, [pre_while, body_snap])
                for st in node.orelse:
                    self._scan_node(st, orelse_state, deferred_fns)
                _merge_branch_states(state, pre_while.shadowed, [body_snap, orelse_state, pre_while])
            else:
                _merge_branch_states(state, pre_while.shadowed, [body_state, pre_while])
            return
        if isinstance(node, ast.Try) or (_TRY_STAR_CLS is not None and isinstance(node, _TRY_STAR_CLS)):
            pre_try = state.copy()
            try_state = state
            for st in node.body:
                self._scan_node(st, try_state, deferred_fns)
            try_snap = try_state.copy() if (node.orelse or node.handlers) else try_state
            # In Python, `else:` executes sequentially only after `try:` completes without exception
            if node.orelse:
                try_else_state = try_snap.copy()
                for st in node.orelse:
                    self._scan_node(st, try_else_state, deferred_fns)
            else:
                try_else_state = try_snap
            branches_try: list[_ScopeState] = [try_else_state]
            # An exception can occur at any point inside `try:`, so handlers (and their type exprs)
            # may see pre-try OR try-body bindings.
            for h in node.handlers:
                h_state = pre_try.copy()
                if try_snap != pre_try:
                    _merge_branch_states(h_state, pre_try.shadowed, [pre_try, try_snap])
                if h.type is not None:
                    self._scan_node(h.type, h_state, deferred_fns)
                if isinstance(h.name, str) and h.name:
                    _shadow_names(h_state, [h.name])
                for st in h.body:
                    self._scan_node(st, h_state, deferred_fns)
                branches_try.append(h_state)
            _merge_branch_states(state, pre_try.shadowed, branches_try)
            if node.finalbody:
                if state != pre_try:
                    _merge_branch_states(state, pre_try.shadowed, [pre_try, state.copy()])
                for f_st in node.finalbody:
                    self._scan_node(f_st, state, deferred_fns)
            return
        if _MATCH_CLS is not None and isinstance(node, _MATCH_CLS):
            self._scan_node(node.subject, state, deferred_fns)
            match_pre = state.copy()
            branches_match: list[_ScopeState] = []
            has_wildcard = False
            for c in node.cases:
                case_state = match_pre.copy()
                cap_names = _collect_match_pattern_names(c.pattern)
                if cap_names:
                    _shadow_names(case_state, cap_names)
                if c.guard is not None:
                    self._scan_node(c.guard, case_state, deferred_fns)
                if isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.guard is None:
                    has_wildcard = True
                for b_st in c.body:
                    self._scan_node(b_st, case_state, deferred_fns)
                branches_match.append(case_state)
            if not has_wildcard:
                branches_match.append(match_pre.copy())
            _merge_branch_states(state, match_pre.shadowed, branches_match)
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _apply_import_stmt(node, state, sequential=True)
            return
        if isinstance(node, ast.Delete):
            for tgt in node.targets:
                self._scan_node(tgt, state, deferred_fns)
                for nm in _iter_target_names(tgt):
                    state.consts.pop(nm, None)
                    state.dicts.pop(nm, None)
                    state.syms.pop(nm, None)
                    state.mods.pop(nm, None)
                    state.shadowed.discard(nm)
                    state.ambiguous_mods.discard(nm)
            return
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._scan_node(item.context_expr, state, deferred_fns)
                if item.optional_vars is not None:
                    self._scan_node(item.optional_vars, state, deferred_fns)
                    _shadow_names(state, _iter_target_names(item.optional_vars))
            for b_st in node.body:
                self._scan_node(b_st, state, deferred_fns)
            return

        for child in ast.iter_child_nodes(node):
            self._scan_node(child, state, deferred_fns)


def _find_python_ast_sinks(tree: ast.AST) -> list[str]:
    analyzer = _PythonSinkAnalyzer()
    top_body = getattr(tree, "body", [])
    if isinstance(top_body, list):
        analyzer.visit_scope(top_body, _ScopeState())
    return analyzer.sinks

