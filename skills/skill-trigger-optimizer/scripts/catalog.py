#!/usr/bin/env python3
"""Catalog loading, OWNED target resolution, BM25 competitor ranking, and deterministic catalog rendering."""

from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import math
import random
import re
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from lib import inventory as _lib_inventory, yaml_frontmatter as _lib_yaml_frontmatter  # noqa: E402

DEFAULT_AUDIT_TOOLS = Path(__file__).resolve().parents[2] / "skill-plugin-audit" / "scripts" / "audit_tools.py"

_NEG_PHRASE_RE = re.compile(
    r"\b(?:not\s+for|do\s+not\s+use|don['\u2019]t\s+use|never\s+use|avoid\s+using|skip\s+for)\b",
    re.IGNORECASE,
)
_NEG_TAIL_RE = re.compile(
    r"(?:(?:^|,|;|—|--|(?<=\()|\.(?=\s|$))\s*|(?<=\s))(?:not\s+for|do\s+not\s+use|don['\u2019]t\s+use|never\s+use|avoid\s+using|skip\s+for)\b.*?(?=;|—|--|(?<!\be\.g)(?<!\bi\.e)(?<!\bvs)(?<!\betc)\.\s|\.$|$)",
    re.IGNORECASE | re.DOTALL,
)
_INSTEAD_TAIL_RE = re.compile(
    r"(?:^|,|;|—|--|(?<=\()|\.(?=\s|$))\s*use\s+(?:[^\s,;—.()-]|-(?!-)|\.(?!\s|$))+(?:\s+(?:[^\s,;—.()-]|-(?!-)|\.(?!\s|$))+){0,4}\s+instead\b(?!\s+of\b)(?:[^;—.()-]|-(?!-)|\.(?!\s|$))*(?=;|—|--|\.\s|\.$|\(|\)|$)",
    re.IGNORECASE,
)
_LINE_BREAK_CHARS = ("\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_USE_WHEN_RE = re.compile(r"\buse\s+when\b", re.IGNORECASE)
_WORKFLOW_LEAK_RE = re.compile(
    r"\bfirst\b[^.]{1,80}\bthen\b|\bstep\s+1\b|\bphase\s+0\b|\bphase\s+1\b|\bfinally\s+(?:runs|writes|deploys|outputs)\b",
    re.IGNORECASE,
)

_AUDIT_TOOLS_CACHE: dict[tuple[str, int, int], ModuleType] = {}


def load_audit_tools(audit_tools_path: Path | None = None) -> ModuleType:
    """Dynamically import skill-plugin-audit's audit_tools.py without writing bytecode.

    `lib/*` is the primary shared import path; this loader exists specifically to
    support explicit `--audit-tools <path>` runtime overrides.
    """
    sys.dont_write_bytecode = True
    target = Path(audit_tools_path) if audit_tools_path is not None else DEFAULT_AUDIT_TOOLS
    if not target.is_file():
        raise FileNotFoundError(
            f"Required dependency audit_tools.py not found at {target}. "
            "Install skill-plugin-audit or pass --audit-tools <path>."
        )
    resolved = target.resolve()
    st = resolved.stat()
    cache_key = (str(resolved), st.st_mtime_ns, st.st_size)
    cached = _AUDIT_TOOLS_CACHE.get(cache_key)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location("_audit_tools_runtime", str(resolved))
    if spec is None or spec.loader is None:
        raise ImportError(f"Failed to load module spec for {target}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _AUDIT_TOOLS_CACHE[cache_key] = mod
    return mod


def load_catalog(
    home: Path,
    owners: list[str],
    include_disabled: bool = False,
    inventory_path: Path | None = None,
    audit_tools_path: Path | None = None,
    harnesses: str | tuple[str, ...] | list[str] = ("antigravity",),
    workspace: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Load host inventory and extract frontmatter descriptions, sorted alphabetically."""
    audit_mod = load_audit_tools(audit_tools_path) if audit_tools_path is not None else None
    inv_mod = audit_mod if audit_mod is not None else _lib_inventory
    fm_mod = audit_mod if audit_mod is not None else _lib_yaml_frontmatter
    if inventory_path is not None:
        inv = json.loads(Path(inventory_path).read_text(encoding="utf-8-sig"))
    else:
        parsed_harnesses = inv_mod.parse_harnesses(harnesses) if hasattr(inv_mod, "parse_harnesses") else ("antigravity",)
        sig_params = inspect.signature(inv_mod.scan_inventory).parameters
        accepts_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
        scan_kwargs: dict[str, Any] = {}
        if accepts_varkw or "harnesses" in sig_params:
            scan_kwargs["harnesses"] = parsed_harnesses
        if accepts_varkw or "workspace" in sig_params:
            scan_kwargs["workspace"] = workspace
        inv, _ = inv_mod.scan_inventory(home, owners, **scan_kwargs)

    catalog: list[dict[str, Any]] = []
    for sk in inv.get("skills", []):
        enabled = bool(sk.get("enabled", True))
        if not include_disabled and not enabled:
            continue
        sk_path = Path(sk["path"])
        raw = ""
        fm_name = sk.get("name", "")
        fm_desc = ""
        if sk_path.is_file():
            raw = sk_path.read_text(encoding="utf-8-sig", errors="replace")
            parsed_name, parsed_desc, _ = fm_mod.parse_frontmatter(raw)
            if parsed_name:
                fm_name = parsed_name
            fm_desc = parsed_desc
        catalog.append(
            {
                "slug": sk.get("slug", ""),
                "name": fm_name or sk.get("slug", ""),
                "description": fm_desc,
                "path": str(sk_path),
                "ownership": sk.get("ownership", "UNKNOWN"),
                "enabled": enabled,
                "plugin": sk.get("plugin"),
                "harness": sk.get("harness", "antigravity"),
            }
        )
    catalog.sort(key=lambda item: (item["name"].lower(), item["slug"].lower()))
    return inv, catalog


def _find_skill_entry(spec: str, catalog: list[dict[str, Any]]) -> dict[str, Any] | None:
    key = spec.strip()
    exact = [item for item in catalog if item["slug"] == key or item["name"] == key]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        locs = ", ".join(f"{it.get('harness', '?')}:{it.get('path', '?')}" for it in exact)
        raise ValueError(f"Ambiguous skill target '{key}': matches multiple entries ({locs}). Narrow with --harness.")
    lowered = key.lower()
    ci = [item for item in catalog if item["slug"].lower() == lowered or item["name"].lower() == lowered]
    if len(ci) == 1:
        return ci[0]
    if len(ci) > 1:
        locs = ", ".join(f"{it.get('harness', '?')}:{it.get('path', '?')}" for it in ci)
        raise ValueError(f"Ambiguous skill target '{key}': matches multiple entries ({locs}). Narrow with --harness.")
    return None


def resolve_owned_targets(
    target_spec: str,
    inv: dict[str, Any],
    catalog: list[dict[str, Any]],
) -> tuple[str, list[dict[str, Any]]]:
    """Resolve skill:<slug> or pair:<slugA>,<slugB> and enforce ownership == OWNED."""
    raw = target_spec.strip()
    if raw.startswith("skill:"):
        mode = "single"
        specs = [raw[len("skill:") :].strip()]
        if not specs[0]:
            raise ValueError(f"Invalid skill target '{target_spec}': expected skill:<slug>.")
    elif raw.startswith("pair:"):
        mode = "pair"
        specs = [s.strip() for s in raw[len("pair:") :].split(",") if s.strip()]
        if len(specs) != 2 or specs[0].lower() == specs[1].lower():
            raise ValueError(f"Invalid pair target '{target_spec}': expected pair:<slugA>,<slugB> with two distinct skills.")
    else:
        raise ValueError(f"Invalid target '{target_spec}': expected skill:<slug> or pair:<slugA>,<slugB>.")

    all_inv_by_key = {}
    for sk in inv.get("skills", []):
        slug_v = sk.get("slug", "")
        name_v = sk.get("name", "")
        if slug_v:
            all_inv_by_key[slug_v] = sk
            all_inv_by_key.setdefault(slug_v.lower(), sk)
        if name_v:
            all_inv_by_key[name_v] = sk
            all_inv_by_key.setdefault(name_v.lower(), sk)

    resolved: list[dict[str, Any]] = []
    for sp in specs:
        entry = _find_skill_entry(sp, catalog)
        if entry is None:
            inv_match = all_inv_by_key.get(sp) or all_inv_by_key.get(sp.lower())
            if inv_match and not inv_match.get("enabled", True):
                raise ValueError(
                    f"Target skill '{sp}' is disabled and excluded by default. Pass --include-disabled to optimize it."
                )
            raise ValueError(f"Target skill '{sp}' not found in host catalog.")
        ownership = entry.get("ownership", "UNKNOWN")
        if ownership != "OWNED":
            hint = ""
            if ownership == "THIRD_PARTY_LOCAL":
                hint = " If this is your own local plugin with an 'author' field in plugin.json, pass --owner <your-name>."
            raise ValueError(
                f"Refusing to optimize non-OWNED skill '{entry['slug']}' (ownership={ownership}).{hint}"
            )
        resolved.append(entry)
    if mode == "pair" and (
        resolved[0]["slug"].lower() == resolved[1]["slug"].lower()
        or Path(resolved[0]["path"]).resolve() == Path(resolved[1]["path"]).resolve()
    ):
        raise ValueError(
            f"Invalid pair target '{target_spec}': both entries resolve to the same skill '{resolved[0]['slug']}'."
        )
    if mode == "pair":
        n0 = (resolved[0].get("name") or resolved[0]["slug"]).strip().lower()
        n1 = (resolved[1].get("name") or resolved[1]["slug"]).strip().lower()
        if n0 == n1:
            raise ValueError(
                f"Invalid pair target '{target_spec}': both skills share identical name {resolved[0].get('name')!r}; "
                "pair disambiguation requires distinct frontmatter names."
            )
    return mode, resolved


def strip_negative_clauses(text: str, _depth: int = 0) -> str:
    """Remove negative exclusion clauses ('not for...', 'do not use...') before BM25 indexing."""
    if not _NEG_PHRASE_RE.search(text) and not _INSTEAD_TAIL_RE.search(text):
        return re.sub(r"\s+", " ", text).strip()
    if _depth > 8:
        return re.sub(r"\s+", " ", _INSTEAD_TAIL_RE.sub(" ", _NEG_TAIL_RE.sub(" ", text))).strip()
    # Single-pass O(n) paren matching so unmatched '(' never triggers O(n^2) rescans
    # or truncates valid inner ')' groups.
    match_close: dict[int, int] = {}
    p_stack: list[int] = []
    for idx_p, ch_p in enumerate(text):
        if ch_p == "(":
            p_stack.append(idx_p)
        elif ch_p == ")" and p_stack:
            match_close[p_stack.pop()] = idx_p

    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "(" and i in match_close:
            j = match_close[i] + 1
            if _NEG_PHRASE_RE.search(text[i:j]) or _INSTEAD_TAIL_RE.search(text[i + 1 : j - 1]):
                inner = text[i + 1 : j - 1]
                # Recursively strip nested paren groups before outer tail regexes so inner `)` doesn't eat siblings
                if "(" in inner:
                    inner = strip_negative_clauses(inner, _depth + 1)
                kept = _NEG_TAIL_RE.sub(" ", inner)
                kept = _INSTEAD_TAIL_RE.sub(" ", kept).strip(" ;,.-—")
                out.append(f" ({kept}) " if kept else " ")
            else:
                out.append(text[i:j])
            i = j
            continue
        out.append(text[i])
        i += 1
    cleaned = "".join(out)
    cleaned = _NEG_TAIL_RE.sub(" ", cleaned)
    cleaned = _INSTEAD_TAIL_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(strip_negative_clauses(text).lower())


def rank_competitors_bm25(
    target_slugs: set[str],
    catalog: list[dict[str, Any]],
    top_k: int = 3,
    k1: float = 1.2,
    b: float = 0.75,
    target_harness: str | None = None,
    target_keys: set[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Rank top-K catalog competitors using BM25 with Lucene IDF on negative-stripped descriptions."""
    if top_k < 0:
        raise ValueError(f"top_k must be non-negative (got {top_k}).")
    if top_k == 0:
        return []
    docs: list[tuple[dict[str, Any], list[str]]] = []
    seen_comp_keys: set[tuple[str, str]] = set()
    query_tokens: list[str] = []
    target_slugs_l = {str(s).strip().lower() for s in target_slugs}
    target_harness_l = target_harness.strip().lower() if isinstance(target_harness, str) and target_harness.strip() else None
    target_keys_l = (
        {(str(s).strip().lower(), str(h).strip().lower()) for s, h in target_keys}
        if target_keys is not None
        else None
    )
    seen_target_slugs: set[str] = set()
    for item in catalog:
        toks = _tokenize(f"{item.get('name', '')} {item.get('description', '')}")
        slug = item["slug"]
        slug_l = str(slug).strip().lower()
        item_harness = str(item.get("harness", "")).strip().lower()
        if slug_l in target_slugs_l:
            if target_keys_l is not None:
                is_target = (slug_l, item_harness) in target_keys_l
            else:
                is_target = (
                    (target_harness_l is None and slug_l not in seen_target_slugs)
                    or (target_harness_l is not None and item_harness == target_harness_l)
                )
            if is_target:
                seen_target_slugs.add(slug_l)
                query_tokens.extend(toks)
            continue
        comp_key = (slug_l, str(item.get("name", "")).strip().lower())
        if comp_key in seen_comp_keys:
            continue
        seen_comp_keys.add(comp_key)
        docs.append((item, toks))

    if not docs or not query_tokens:
        return []

    n_docs = len(docs)
    avgdl = sum(len(t) for _, t in docs) / n_docs if n_docs else 1.0
    if avgdl <= 0:
        avgdl = 1.0

    df: Counter[str] = Counter()
    for _, toks in docs:
        for tok in set(toks):
            df[tok] += 1

    unique_q = list(dict.fromkeys(query_tokens))
    scored: list[dict[str, Any]] = []
    for item, toks in docs:
        tf = Counter(toks)
        dl = len(toks)
        score = 0.0
        for q in unique_q:
            f = tf.get(q, 0)
            if f == 0:
                continue
            n_q = df.get(q, 0)
            idf = math.log(1.0 + (n_docs - n_q + 0.5) / (n_q + 0.5))
            denom = f + k1 * (1.0 - b + b * (dl / avgdl))
            score += idf * (f * (k1 + 1.0)) / denom
        scored.append(
            {
                "slug": item["slug"],
                "name": item["name"],
                "description": item.get("description", ""),
                "score": round(score, 6),
            }
        )

    scored.sort(key=lambda r: (-r["score"], r["name"].lower()))
    return scored[:top_k]


def extract_tdd_misrouted(tdd_path: Path) -> list[str]:
    """Defensively extract misrouted prompts from skill-plugin-audit tdd/<slug>.json."""
    data = json.loads(Path(tdd_path).read_text(encoding="utf-8-sig"))
    te = data.get("trigger_eval")
    raw_list = te.get("misrouted", []) if isinstance(te, dict) else []
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    for item in raw_list:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
        elif isinstance(item, dict):
            for key in ("prompt", "query", "text", "input"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    out.append(val.strip())
                    break
    return out


def render_catalog_for_rep(
    catalog: list[dict[str, Any]],
    overrides: dict[str, str],
    query_id: str,
    rep_index: int,
) -> list[dict[str, Any]]:
    """Render catalog for a given rep: rep 1 alphabetical; rep >= 2 paired deterministic shuffle."""
    if not isinstance(rep_index, int) or isinstance(rep_index, bool) or rep_index < 1:
        raise ValueError(f"rep_index must be a positive integer >= 1 (got {rep_index!r}).")
    if overrides is not None:
        if not isinstance(overrides, dict):
            raise ValueError("overrides must be a JSON object mapping slug/name to description string.")
        for ok, ov in overrides.items():
            if not isinstance(ov, str):
                raise ValueError(f"Override value for {ok!r} must be a string (got {type(ov).__name__}).")
        if overrides:
            known_keys = {entry["slug"] for entry in catalog} | {entry["name"] for entry in catalog}
            unknown = sorted(k for k in overrides if k not in known_keys)
            if unknown:
                raise ValueError(f"Unknown override key(s) not found in catalog: {unknown}")
    else:
        overrides = {}
    items: list[dict[str, Any]] = []
    for entry in catalog:
        slug = entry["slug"]
        name = entry["name"]
        desc = overrides.get(slug, overrides.get(name, entry.get("description", "")))
        items.append({"slug": slug, "name": name, "description": desc})
    items.sort(key=lambda c: (c["name"].lower(), c["slug"].lower()))
    if rep_index >= 2 and len(items) > 1:
        digest = hashlib.sha256(f"{query_id}:{rep_index}".encode("utf-8")).digest()
        seed = int.from_bytes(digest[:8], "big")
        rng = random.Random(seed)
        rng.shuffle(items)
    return items
