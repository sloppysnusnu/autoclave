#!/usr/bin/env python3
"""Lightweight, zero-dependency portable hygiene checker for YAML skill descriptions.

Distilled from unslop-text's core signal for short technical descriptions:
1. Tiered AI slop vocabulary, sales hype, and filler patterns (with proper-noun guard).
2. Concrete fact preservation (versions, numbers, identifiers/paths/flags, acronyms).
3. Modal strength & opposite-word drift (with 2-word negation reach).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

sys.dont_write_bytecode = True

_STRONG_SLOP: list[re.Pattern[str]] = [
    re.compile(rf"\b{p}\b", re.IGNORECASE)
    for p in (
        r"delv(?:e|es|ed|ing)(?=\s+(?:into|deeper|deep|further|in)\b)",
        r"tapestr(?:y|ies)",
        r"testament",
        r"pivotal",
        r"intricac(?:y|ies)",
        r"intricate(?:ly)?",
        r"meticulous(?:ly)?",
        r"multifaceted",
        r"showcas(?:e|es|ed|ing)",
        r"vibrant",
        r"bustling",
        r"nestled",
        r"groundbreaking",
        r"renowned",
        r"seamless(?:ly)?",
        r"plethora",
        r"myriad",
        r"beacon",
        r"cornerstone",
        r"paramount",
        r"game[- ]chang(?:er|ers|ing)",
        r"unleash(?:es|ed|ing)?(?=\s+(?:the|your|its|their|our|a|an|new|full|power|potential)\b)",
        r"supercharg(?:e|es|ed|ing)",
        r"revolutioni[sz](?:e|es|ed|ing)",
        r"empower(?:s|ed|ing|ment)?",
        r"treasure\s+trove",
        r"ever[- ](?:evolving|changing|shifting)",
    )
]

_MEDIUM_SLOP: list[re.Pattern[str]] = [
    re.compile(rf"\b{p}\b", re.IGNORECASE)
    for p in (
        r"robust(?:ness)?",
        r"cutting[- ]edge",
        r"state[- ]of[- ]the[- ]art",
        r"best[- ]in[- ]class",
        r"world[- ]class",
        r"holistic(?:ally)?",
        r"synerg(?:y|ies)",
        r"transformative",
        r"indispensable",
        r"unwavering",
        r"deep[- ]dive",
        r"crucial(?:ly)?",
        r"enhanc(?:e|es|ed|ing|ement|ements)",
        r"leverag(?:e|es|ed|ing)",
        r"utili[sz](?:e|es|ed|ing|ation)",
        r"comprehensive(?:ly)?",
        r"streamlin(?:e|es|ed|ing)",
        r"enduring",
        r"interplay",
        r"bolster(?:s|ed|ing)?",
        r"align(?:s|ed|ing)?\s+with",
        r"foster(?:s|ed|ing)?",
        r"prioriti[sz](?:e|es|ed|ing)",
    )
]

_SALES_FILLER: list[tuple[str, re.Pattern[str], float]] = [
    ("sales-hype", re.compile(r"\b(?:top[- ]notch|industry[- ]leading|next[- ]generation|mission[- ]critical|one[- ]stop[- ]shop|unparalleled|unrivall?ed|second[- ]to[- ]none)\b", re.IGNORECASE), 2.0),
    ("sales-hype", re.compile(r"\b(?:unlock\s+the\s+full\s+potential|take\s+\w+\s+to\s+the\s+next\s+level|tailored\s+to\s+(?:your|their|the)\s+needs)\b", re.IGNORECASE), 2.0),
    ("filler-phrase", re.compile(r"\b(?:in\s+order\s+to|it\s+is\s+important\s+to\s+note|serves?\s+as\s+(?:a|an|the)|(?:features?|offers?|provides?)\s+(?:a|an)\s+(?:wide|rich|robust|comprehensive|suite\s+of))\b", re.IGNORECASE), 1.5),
]

_PLAIN_SWAPS: dict[str, str] = {
    "utilize": "use",
    "utilise": "use",
    "utilizes": "uses",
    "utilises": "uses",
    "utilized": "used",
    "utilised": "used",
    "utilizing": "using",
    "utilising": "using",
    "utilization": "use",
    "leverage": "use",
    "leverages": "uses",
    "leveraged": "used",
    "leveraging": "using",
    "in order to": "to",
}

_VERSION_RE = re.compile(r"\b(?:v\d+(?:\.\d+)*|\d+(?:\.\d+)+)(?:(?:\.[A-Za-z_-]|[A-Za-z_-])[\w.-]*)?\+?(?![\w%])")
_NUMBER_RE = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?:%|x|KB|MB|GB|\+)?(?![\w])", re.IGNORECASE)
_IDENTIFIER_RES = (
    re.compile(r"(?<![\w-])[\w-]+_[\w-]+\b"),
    re.compile(r"(?<![\w-])[\w-]+(?:\.[A-Za-z][\w-]*)+\b"),
    re.compile(r"(?<!\w)--[A-Za-z0-9][\w-]*\b"),
    re.compile(r"(?<!\w)\.[a-z][a-z0-9]{0,15}\b"),
    re.compile(r"\b[a-z][a-z0-9]*[A-Z][A-Za-z0-9]*\b"),
)
_ACRONYM_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Z]{2,}(?:[0-9][A-Z0-9]*)?(?:[-.]\d+(?:\.\d+)*)*(?![A-Za-z0-9_])"
)

_PERM_OPT_TAIL = r"(?:\s+(?:ever\s+)?(?:(?:going\s+to\s+|have\s+|been\s+)?be\s+|(?:have\s+)?been\s+)?(?:allowed|permitted)(?:\s+to)?)?"
_REQ_REQ_TAIL = r"\s+(?:ever\s+)?(?:(?:going\s+to\s+|been\s+)?be\s+|(?:have\s+)?been\s+)?required(?:\s+to)?"
_NON_MODAL_IDIOM_RE = re.compile(
    r"\bcannot\s+help\s+but\b|\bmay\s+or\s+may\s+not(?:\s+(?:ever\s+)?(?:(?:going\s+to\s+)?be\s+|have\s+been\s+)?(?:(?:allowed|permitted|required)(?:\s+to)?|(?:forbidden|prohibited)(?:\s+(?:to|from))?|(?:have|need)\s+to))?\b|\bnot\s+only\s+required\b",
    re.IGNORECASE,
)
_DOUBLE_NEG_PERM_RE = re.compile(
    r"\bnever\s+not(?:\s+ever)?\s+(?:(?:going\s+to\s+)?be\s+|(?:have\s+)?been\s+)?(?:allowed|permitted)(?:\s+to)?\b"
    r"|\b(?:(?:is|are|was|were)\s+(?:not|never|no\s+longer)|(?:isn|aren|wasn|weren)['’]t|(?:has|have|had)\s+(?:not|never)(?:\s+ever)?\s+been|(?:hasn|haven|hadn)['’]t(?:\s+ever)?\s+been|(?:must|shall|should|will|may|might)\s+(?:not|never)|(?:won|mustn|shouldn|can)['’]t|cannot|can\s+not|never|not|no\s+longer)(?:\s+ever)?\s+(?:(?:going\s+to\s+)?be\s+|(?:have\s+)?been\s+)?(?:forbidden|prohibited)(?:\s+(?:to|from))?\b",
    re.IGNORECASE,
)
_NEG_REQ_RE = re.compile(
    r"\b(?:(?:must|shall|may|might|will|should)\s+(?:not|never)(?:\s+ever)?(?:\s+have\s+been)?|(?:won|shouldn|mustn)['’]t(?:\s+ever)?(?:\s+have\s+been)?|(?:cannot|can\s+not|can['’]t)(?:\s+ever)?(?:\s+have\s+been)?|(?:has|have|had)\s+(?:not|never)(?:\s+ever)?\s+been|(?:hasn|haven|hadn)['’]t(?:\s+ever)?\s+been|(?:(?:is|are|was|were)\s+)?(?:no\s+longer|not|never)|(?:isn|aren|wasn|weren)['’]t)"
    + _REQ_REQ_TAIL,
    re.IGNORECASE,
)
_MODAL_CLASSES: list[tuple[str, re.Pattern[str]]] = [
    (
        "forbidden",
        re.compile(
            r"\b(?:are|is|was|were|be)\s+(?:forbidden|prohibited)(?:\s+(?:to|from))?\b"
            r"|\b(?:forbidden|prohibited)\s+(?:to|from)\b"
            r"|\b(?:must|shall)\s+never(?:\s+ever)?(?!\s+(?:ever\s+)?(?:have|need)\s+to\b)" + _PERM_OPT_TAIL
            + r"|\b(?:must|shall|may|might|will)\s+not(?:\s+ever)?(?!\s+(?:ever\s+)?(?:have|need)\s+to\b)" + _PERM_OPT_TAIL
            + r"|\b(?:mustn|won)['’]t(?:\s+ever)?(?!\s+(?:ever\s+)?(?:have|need)\s+to\b)" + _PERM_OPT_TAIL
            + r"|\b(?:cannot|can\s+not|can['’]t)(?:\s+ever)?" + _PERM_OPT_TAIL
            + r"|\b(?:(?:(?:is|are|was|were)\s+(?:no\s+longer|not|never)|(?:isn|aren|wasn|weren)['’]t)|(?:has|have|had)\s+(?:not|never)(?:\s+ever)?\s+been|(?:hasn|haven|hadn)['’]t(?:\s+ever)?\s+been|(?:will|may|might)\s+never\s+be)(?:\s+ever)?\s+(?:going\s+to\s+be\s+)?(?:allowed|permitted)(?:\s+to)?"
            + r"|\b(?:no\s+longer|not|never)(?:\s+ever)?\s+(?:going\s+to\s+be\s+|been\s+)?(?:allowed|permitted)(?:\s+to)?\b"
            + r"|\bnever(?:\s+ever)?\s+be\s+(?:allowed|permitted)(?:\s+to)?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "discouraged",
        re.compile(
            r"\b(?:must|shall|should|may|might|will)\s+never(?:\s+ever)?(?:\s+(?:have|need)\s+to\b)?" + _PERM_OPT_TAIL
            + r"|\b(?:must|shall|may|might|will)\s+not(?:\s+ever)?\s+(?:have|need)\s+to\b"
            + r"|\b(?:mustn['’]t|will\s+not|won['’]t)(?:\s+ever)?\s+(?:have|need)\s+to\b"
            + r"|\bshould\s+not(?:\s+ever)?(?:\s+(?:have|need)\s+to\b)?" + _PERM_OPT_TAIL
            + r"|\bshouldn['’]t(?:\s+ever)?(?:\s+(?:have|need)\s+to\b)?" + _PERM_OPT_TAIL
            + r"|\b(?:do|does)\s+not(?:\s+ever)?(?:\s+(?:have|need)\s+to\b)?" + _PERM_OPT_TAIL
            + r"|\b(?:don|doesn)['’]t(?:\s+ever)?(?:\s+(?:have|need)\s+to\b)?" + _PERM_OPT_TAIL
            + r"|\b(?:need\s+not|needn['’]t)(?:\s+ever)?(?:\s+(?:have|need)\s+to\b)?" + _PERM_OPT_TAIL
            + r"|\bnever(?:\s+ever)?(?:\s+(?:have|has|need|needs)\s+to)?" + _PERM_OPT_TAIL,
            re.IGNORECASE,
        ),
    ),
    ("required", re.compile(r"\bmust\b|\bshall\b|\b(?:have|has)\s+to\b|\bneeds?\s+to\b|\brequired\s+to\b", re.IGNORECASE)),
    ("recommended", re.compile(r"\bshould\b|\bought\s+to\b", re.IGNORECASE)),
    ("permitted", re.compile(r"\bmay\b|\bcan\b|\b(?:allowed|permitted)\s+to\b", re.IGNORECASE)),
]

_OPPOSITE_PAIRS: list[tuple[set[str], set[str]]] = [
    ({"fail", "fails", "failed", "failing", "failure"}, {"succeed", "succeeds", "succeeded", "succeeding", "success", "successful"}),
    ({"enable", "enables", "enabled", "enabling", "allow", "allows", "allowed", "allowing", "permit", "permits", "permitted", "permitting", "accept", "accepts", "accepting", "approve", "approves", "approving"}, {"disable", "disables", "disabled", "disabling", "disallow", "disallows", "forbid", "forbids", "prohibit", "prohibits", "deny", "denies", "denying", "reject", "rejects", "rejecting", "refuse", "refuses", "refusing", "block", "blocks", "blocking"}),
    ({"increase", "increasing", "raise", "raising", "grow", "growing", "rise", "rising"}, {"decrease", "decreasing", "reduce", "reducing", "lower", "lowering", "shrink", "shrinking", "fall", "falling"}),
    ({"before", "prior", "earlier"}, {"after", "later"}),
    ({"start", "starting", "begin", "beginning"}, {"stop", "stopping", "halt", "halting", "end", "ending"}),
    ({"add", "adding", "insert", "inserting", "include", "includes", "including"}, {"remove", "removing", "delete", "deleting", "exclude", "excludes", "excluding"}),
    ({"required", "mandatory"}, {"optional"}),
    ({"valid"}, {"invalid"}),
    ({"secure", "safe"}, {"insecure", "unsafe"}),
    ({"public"}, {"private"}),
    ({"internal", "local"}, {"external", "remote"}),
    ({"read-only", "readonly"}, {"write", "writes", "writing", "mutate", "mutates", "mutating", "edit", "edits", "editing", "modify", "modifies", "modifying"}),
]
_OPP_MAP: dict[str, tuple[int, int]] = {}
for _idx, (_a, _b) in enumerate(_OPPOSITE_PAIRS):
    for _w in _a:
        _OPP_MAP[_w] = (_idx, 0)
    for _w in _b:
        _OPP_MAP[_w] = (_idx, 1)

_NEGATOR_RE = re.compile(r"^(?:not|no|never|cannot|neither|nor|unable)$|n['’]t$")
_WORD_RE = re.compile(r"[a-z0-9]+(?:[-'\u2019][a-z0-9]+)?")


def _is_mid_sentence_proper_noun(text: str, index: int, word: str = "") -> bool:
    if index <= 0 or not text[index : index + 1].isupper():
        return False
    if word and not any(c.islower() for c in word):
        return False
    prefix = text[max(0, index - 40) : index].rstrip()
    if not prefix:
        return False
    last = prefix[-1]
    if not (last.islower() or last.isdigit() or last in ",(" or last.isupper()):
        return False
    # Require an adjacent Title-Case word (not an acronym like "APIs") for multi-word proper noun (e.g. "Pivotal Tracker")
    end_idx = index + len(word) if word else index + 1
    after = text[end_idx : min(len(text), end_idx + 40)]
    if re.match(r"^[ \t]+[A-Z][a-z][A-Za-z0-9_-]*", after):
        return True
    if re.search(r"(?<=[\s(])[A-Z][a-z][A-Za-z0-9_-]*$", prefix):
        return True
    return False


def lint_description(text: str) -> dict[str, Any]:
    """Detect AI slop, sales hype, and filler in a skill description."""
    strong_hits: list[dict[str, Any]] = []
    medium_hits: list[dict[str, Any]] = []
    extra_hits: list[dict[str, Any]] = []

    for pat in _STRONG_SLOP:
        for m in pat.finditer(text):
            if _is_mid_sentence_proper_noun(text, m.start(), m.group(0)):
                continue
            w = m.group(0).lower()
            hit: dict[str, Any] = {"rule": "stock-vocab-strong", "kind": "slop", "text": w, "weight": 2.0}
            if w in _PLAIN_SWAPS:
                hit["suggest"] = _PLAIN_SWAPS[w]
            strong_hits.append(hit)

    for pat in _MEDIUM_SLOP:
        for m in pat.finditer(text):
            if _is_mid_sentence_proper_noun(text, m.start(), m.group(0)):
                continue
            w = m.group(0).lower()
            hit = {"rule": "stock-vocab-medium", "kind": "slop", "text": w, "weight": 1.0}
            if w in _PLAIN_SWAPS:
                hit["suggest"] = _PLAIN_SWAPS[w]
            medium_hits.append(hit)

    for rule_id, pat, weight in _SALES_FILLER:
        for m in pat.finditer(text):
            w = m.group(0).lower()
            hit = {"rule": rule_id, "kind": "slop", "text": w, "weight": weight}
            if w in _PLAIN_SWAPS:
                hit["suggest"] = _PLAIN_SWAPS[w]
            extra_hits.append(hit)

    # Same clustering rule as unslop-text: medium hits fire when >=1 strong or >=2 distinct medium
    distinct_medium = {h["text"] for h in medium_hits}
    findings = list(strong_hits) + list(extra_hits)
    if strong_hits or len(distinct_medium) >= 2:
        findings.extend(medium_hits)

    score = round(sum(float(f["weight"]) for f in findings), 2)
    return {"slop_score": score, "slop_findings": findings}


def _extract_facts(text: str) -> set[str]:
    facts: set[str] = set()
    for m in _VERSION_RE.finditer(text):
        tok = m.group(0).rstrip(".,;:")
        if tok:
            facts.add(tok)
    for m in _ACRONYM_RE.finditer(text):
        facts.add(m.group(0))
    without_ver = _ACRONYM_RE.sub(" ", _VERSION_RE.sub(" ", text))
    for m in _NUMBER_RE.finditer(without_ver):
        tok = m.group(0).replace(",", "")
        if tok != "1":
            facts.add(tok)
    for pat in _IDENTIFIER_RES:
        for m in pat.finditer(text):
            tok = m.group(0).rstrip(".,;:")
            if not re.fullmatch(r"\d+(?:\.\d+)?", tok) and tok.lower() not in ("e.g", "i.e", "vs", "etc"):
                facts.add(tok)
    return facts


def _modals_of(text: str) -> set[str]:
    found: set[str] = set()
    masked = _NON_MODAL_IDIOM_RE.sub(" ", text)
    if _DOUBLE_NEG_PERM_RE.search(masked):
        found.add("permitted")
        masked = _DOUBLE_NEG_PERM_RE.sub(" ", masked)
    if _NEG_REQ_RE.search(masked):
        found.add("discouraged")
        masked = _NEG_REQ_RE.sub(" ", masked)
    for cls_name, pat in _MODAL_CLASSES:
        if pat.search(masked):
            found.add(cls_name)
            masked = pat.sub(" ", masked)
    return found


def _opposites_of(text: str) -> dict[int, set[int]]:
    masked = _NON_MODAL_IDIOM_RE.sub(" __sep__ __sep__ ", text)
    words = _WORD_RE.findall(masked.lower())
    sides_by_pair: dict[int, set[int]] = {}
    for idx, w in enumerate(words):
        if w not in _OPP_MAP:
            continue
        pair_id, side = _OPP_MAP[w]
        window = words[max(0, idx - 2) : idx]
        neg_count = sum(1 for prev in window if _NEGATOR_RE.search(prev) or prev == "without")
        negated = (neg_count % 2) == 1
        eff_side = 1 - side if negated else side
        sides_by_pair.setdefault(pair_id, set()).add(eff_side)
    return sides_by_pair


def check_description_drift(baseline_desc: str, candidate_desc: str) -> dict[str, Any]:
    """Compare baseline vs candidate for dropped concrete facts, modal shifts, and opposite-word flips."""
    warnings: list[dict[str, Any]] = []
    if not baseline_desc or not baseline_desc.strip():
        return {"check_warnings": warnings}

    base_facts = _extract_facts(baseline_desc)
    cand_facts = _extract_facts(candidate_desc)
    dropped = sorted(base_facts - cand_facts)
    if dropped:
        warnings.append(
            {
                "code": "DROPPED_FACT",
                "tokens": dropped,
                "message": f"Baseline concrete tokens dropped in candidate: {', '.join(dropped)}",
            }
        )

    base_modals = _modals_of(baseline_desc)
    cand_modals = _modals_of(candidate_desc)
    removed_m = sorted(base_modals - cand_modals)
    added_m = sorted(cand_modals - base_modals)
    if removed_m or added_m:
        was_m = removed_m if removed_m else sorted(base_modals)
        now_m = sorted(cand_modals)
        warnings.append(
            {
                "code": "MODAL_CHANGED",
                "was": was_m,
                "now": now_m,
                "message": f"Modal strength shifted from {was_m} to {now_m}.",
            }
        )

    base_opp = _opposites_of(baseline_desc)
    cand_opp = _opposites_of(candidate_desc)
    for pair_id, b_sides in base_opp.items():
        c_sides = cand_opp.get(pair_id)
        if c_sides and len(b_sides) == 1 and len(c_sides) == 1 and b_sides != c_sides:
            warnings.append(
                {
                    "code": "OPPOSITE_WORD",
                    "pair_id": pair_id,
                    "message": "Polarity flipped on an opposite-word pair compared to baseline.",
                }
            )

    return {"check_warnings": warnings}


def check_description_hygiene(baseline_desc: str, candidate_desc: str) -> dict[str, Any]:
    """Combined portable slop + drift advisory report."""
    lint_res = lint_description(candidate_desc)
    drift_res = check_description_drift(baseline_desc, candidate_desc)
    return {
        "skipped": False,
        "engine": "portable-python",
        "slop_score": lint_res["slop_score"],
        "slop_findings": lint_res["slop_findings"],
        "check_warnings": drift_res["check_warnings"],
        "tool_errors": [],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="desc_hygiene.py", description="Portable description hygiene checker.")
    parser.add_argument("--desc", required=True, help="Candidate description string")
    parser.add_argument("--baseline", default="", help="Optional baseline description string")
    args = parser.parse_args(argv)
    print(json.dumps(check_description_hygiene(args.baseline, args.desc), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
