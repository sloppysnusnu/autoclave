"""YAML 1.2 frontmatter parser package (stdlib only)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from .flow import _parse_flow_mapping, _validate_flow_sequence
from .parser import (
    YAML_KEY_LINE_RE,
    _split_frontmatter_block,
    advance_yaml_flow_and_quote_state,
    advance_yaml_quote_state,
    extract_yaml_key_and_val,
    parse_frontmatter,
    parse_frontmatter_mapping,
    split_frontmatter_block,
)
from .scalars import (
    _advance_yaml_flow_and_quote_state_ex as advance_yaml_flow_and_quote_state_ex,
    _parse_yaml_double_quoted,
    _parse_yaml_single_quoted,
)

__all__ = [
    "YAML_KEY_LINE_RE",
    "_parse_flow_mapping",
    "_parse_yaml_double_quoted",
    "_parse_yaml_single_quoted",
    "_split_frontmatter_block",
    "_validate_flow_sequence",
    "advance_yaml_flow_and_quote_state",
    "advance_yaml_flow_and_quote_state_ex",
    "advance_yaml_quote_state",
    "extract_yaml_key_and_val",
    "parse_frontmatter",
    "parse_frontmatter_mapping",
    "split_frontmatter_block",
]
