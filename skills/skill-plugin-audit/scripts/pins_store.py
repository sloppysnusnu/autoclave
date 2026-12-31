#!/usr/bin/env python3
"""TOFU hash-pinning data model, extraction, validation, and atomic lockfile I/O (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
_PLUGIN_ROOT = str(Path(__file__).resolve().parents[3])
for _p in (_PLUGIN_ROOT, _SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib.constants import _strip_ext_path_prefix, is_int, read_json_object, strip_jsonc  # noqa: E402
from lib.inventory import collect_hashes  # noqa: E402
from lint_mcp import _iter_mcp_tool_defs  # noqa: E402
from lint_security import (  # noqa: E402
    _ENV_VAR_REF_RE,
    _SINGLE_BRACE_TEMPLATE_RE,
    _WIN_ENV_VAR_REF_RE,
    _has_inline_secret,
    _is_placeholder_value,
)
from mcp_rules import _MCP_URL_KEYS  # noqa: E402
from security_rules import _AUTH_SCHEME_PREFIX_RE, _SECRET_ENV_KEY_RE  # noqa: E402

PIN_SCHEMA_VERSION = 1
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_MCP_SERVER_CONTAINER_KEYS = ("mcpServers", "mcp_servers")
_MCP_SERVER_SCALAR_KEYS = ("command", "args", "type", "transport")
_MCP_URL_KEYS_LOWER = frozenset(k.lower() for k in _MCP_URL_KEYS)


def sha256_canonical(obj: Any) -> str:
    """Return lowercase hex SHA-256 of canonical UTF-8 JSON representation."""
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def normalize_pin_path(raw: str | Path) -> str:
    """Strip Windows extended-length prefixes and normalize to POSIX path string."""
    stripped = _strip_ext_path_prefix(str(raw)).replace("\\", "/")
    if not stripped:
        return stripped
    return posixpath.normpath(stripped)


def _cmp_key(norm_path: str, *, case_insensitive: bool | None = None) -> str:
    if case_insensitive is None:
        return os.path.normcase(norm_path).replace("\\", "/")
    return norm_path.lower() if case_insensitive else norm_path


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def _derive_mcp_server_name(fp: Path) -> str:
    if fp.parent.parent.name.lower() == "mcp" and fp.parent.name:
        return fp.parent.name
    if fp.parent.name.lower() == "mcp" and fp.stem:
        return fp.stem
    return fp.parent.name or fp.stem


_FULL_ANGLE_PLACEHOLDER_RE = re.compile(r"^<[A-Za-z_][A-Za-z0-9_.: -]*>$")


def _is_secret_placeholder_or_ref(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    v = val.strip()
    if v.startswith(("${", "{{")):
        return _is_env_var_ref(v)
    if v.startswith("<"):
        return bool(_FULL_ANGLE_PLACEHOLDER_RE.match(v))
    return _is_placeholder_value(val, min_len=0)


_FULL_TEMPLATE_DOLLAR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}$")
_FULL_TEMPLATE_DOUBLE_BRACE_RE = re.compile(r"^\{\{[A-Za-z_][A-Za-z0-9_.:-]*\}\}$")


def _is_env_var_ref(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    v = val.strip()
    return bool(
        _FULL_TEMPLATE_DOLLAR_RE.match(v)
        or _FULL_TEMPLATE_DOUBLE_BRACE_RE.match(v)
        or _SINGLE_BRACE_TEMPLATE_RE.match(v)
        or _ENV_VAR_REF_RE.match(v)
        or _WIN_ENV_VAR_REF_RE.match(v)
    )


def _fingerprint_env_value(key: str, val: Any) -> bool | str:
    """Build secret-safe fingerprint for one env/headers entry.

    Secret-named keys, exact env-var references (`${VAR}`, `$VAR`, `%VAR%`), and
    values matching inline secret or auth-scheme patterns stay boolean
    (placeholder/ref vs concrete). Non-secret concrete values (even words like
    'true'/'false'/'example' or whitespace) and templates with appended text
    are SHA-256 hashed so drift (e.g. NODE_OPTIONS, LD_PRELOAD, PATH) is
    detected without storing raw values in pins.json.
    """
    if _is_env_var_ref(val):
        return True
    is_secret_key = bool(_SECRET_ENV_KEY_RE.search(key))
    is_inline_or_auth = isinstance(val, str) and (
        _has_inline_secret(val) or bool(_AUTH_SCHEME_PREFIX_RE.match(val.strip()))
    )
    if is_secret_key or is_inline_or_auth:
        return True if _is_secret_placeholder_or_ref(val) else False
    return f"sha256:{sha256_canonical(val)}"


def _build_mcp_server_fingerprint(entry: dict[str, Any]) -> dict[str, Any]:
    """Build secret-safe canonical payload for one MCP server entry."""
    payload: dict[str, Any] = {}
    handled_keys: set[str] = set()
    for key in _MCP_SERVER_SCALAR_KEYS:
        if key in entry:
            payload[key] = entry[key]
            handled_keys.add(key)
    urls: dict[str, Any] = {}
    for k, v in sorted(entry.items(), key=lambda kv: (str(kv[0]).lower(), str(kv[0]) != str(kv[0]).lower(), str(kv[0]))):
        if isinstance(k, str) and k.lower() in _MCP_URL_KEYS_LOWER:
            kl = k.lower()
            if kl not in urls:
                urls[kl] = v
                handled_keys.add(k)
            else:
                # Case-variant duplicate URL key: keep concrete value under unique key
                # instead of leaking into extra where secret placeholder rules might apply.
                urls[k] = v
                handled_keys.add(k)
    if urls:
        payload["urls"] = urls
    env = entry.get("env")
    if isinstance(env, dict):
        payload["env"] = {
            str(k): _fingerprint_env_value(str(k), v)
            for k, v in sorted(env.items(), key=lambda kv: str(kv[0]))
        }
        handled_keys.add("env")
    headers = entry.get("headers")
    if isinstance(headers, dict):
        payload["headers"] = {
            str(k): _fingerprint_env_value(str(k), v)
            for k, v in sorted(headers.items(), key=lambda kv: str(kv[0]))
        }
        handled_keys.add("headers")
    extra: dict[str, Any] = {}
    for k, v in sorted(entry.items(), key=lambda kv: str(kv[0])):
        ks = str(k)
        if ks in handled_keys:
            continue
        extra[ks] = _fingerprint_env_value(ks, v)
    if extra:
        payload["extra"] = extra
    return payload


def _extract_mcp_servers(obj: Any, norm_path: str, out: dict[str, dict[str, Any]]) -> None:
    if not isinstance(obj, dict):
        return
    for container_key in _MCP_SERVER_CONTAINER_KEYS:
        servers = obj.get(container_key)
        if not isinstance(servers, dict):
            continue
        for srv_name in sorted(servers.keys(), key=str):
            entry = servers[srv_name]
            if not isinstance(entry, dict):
                continue
            key = f"{norm_path}#{srv_name}"
            if key in out:
                base_key = f"{norm_path}#{container_key}.{srv_name}"
                key = base_key
                suffix = 2
                while key in out:
                    key = f"{base_key}#{suffix}"
                    suffix += 1
            out[key] = {
                "config_sha256": sha256_canonical(_build_mcp_server_fingerprint(entry)),
                "source": norm_path,
            }


def _extract_mcp_tools(
    obj: Any,
    fp: Path,
    norm_path: str,
    out: dict[str, dict[str, Any]],
    *,
    collided_keys: set[str] | None = None,
) -> None:
    tools = _iter_mcp_tool_defs(obj, fp)
    if not tools:
        return
    server = _derive_mcp_server_name(fp)
    seen_collided = collided_keys if collided_keys is not None else set()
    def _alloc_free_key(prefix_path: str, preferred_suffix: str, fallback_idx: int) -> str:
        cand = f"{prefix_path}#{preferred_suffix}"
        if cand not in out:
            return cand
        fb = f"{prefix_path}#tool-{fallback_idx}"
        if fb not in out:
            return fb
        n_dup = 1
        while f"{prefix_path}#tool-{fallback_idx}-{n_dup}" in out:
            n_dup += 1
        return f"{prefix_path}#tool-{fallback_idx}-{n_dup}"

    for idx, tool in enumerate(tools):
        raw_name = tool.get("name")
        if isinstance(raw_name, str) and raw_name.strip():
            stripped_name = raw_name.strip()
            base_key = f"{server}/{stripped_name}"
            if base_key in seen_collided:
                key = _alloc_free_key(norm_path, stripped_name, idx)
            elif base_key in out:
                existing = out[base_key]
                existing_src = existing.get("source")
                # Keep keys order-independent across 2+ files: once base_key collides
                # across files, record it in seen_collided and migrate both to file-qualified keys.
                if existing_src and existing_src != norm_path:
                    seen_collided.add(base_key)
                    moved_key = _alloc_free_key(existing_src, stripped_name, 0)
                    out[moved_key] = out.pop(base_key)
                    key = _alloc_free_key(norm_path, stripped_name, idx)
                else:
                    key = _alloc_free_key(norm_path, f"tool-{idx}", idx)
            else:
                key = base_key
        else:
            key = _alloc_free_key(norm_path, f"tool-{idx}", idx)
        schema_val: Any = None
        for cand in ("inputSchema", "input_schema", "parameters"):
            if cand in tool:
                schema_val = tool[cand]
                break
        has_ann = "annotations" in tool and tool["annotations"] is not None
        out[key] = {
            "description_sha256": sha256_canonical(tool.get("description")),
            "schema_sha256": sha256_canonical(schema_val),
            "annotations_sha256": sha256_canonical(tool["annotations"]) if has_ann else None,
            "full_sha256": sha256_canonical(tool),
            "source": norm_path,
        }


def _is_mcp_tool_list(val: Any) -> bool:
    return (
        isinstance(val, list)
        and bool(val)
        and all(
            isinstance(item, dict)
            and any(tk in item for tk in ("inputSchema", "input_schema", "parameters", "description", "name"))
            for item in val
        )
    )


def _is_mcp_server_map(val: Any) -> bool:
    return isinstance(val, dict) and all(isinstance(sv, dict) for sv in val.values())


def _is_mcp_tool_dir_file(fp: Path) -> bool:
    return (
        (fp.parent.name.lower() == "mcp" or fp.parent.parent.name.lower() == "mcp")
        and fp.name.lower() not in ("mcp_config.json", ".mcp.json", "config.json", "hooks.json")
    )


def _is_standalone_tool_obj(obj: Any, *, is_root: bool = True, in_mcp_dir: bool = False) -> bool:
    if not isinstance(obj, dict):
        return False
    if any(k in obj for k in ("mcpServers", "mcp_servers", "tools", "hooks")):
        return False
    if "inputSchema" in obj or "input_schema" in obj:
        return True
    return bool(is_root and in_mcp_dir and ("name" in obj or "parameters" in obj))


def _strip_mcp_sections(obj: Any, *, _is_root: bool = True, in_mcp_dir: bool = False) -> Any:
    """Return JSON structure with MCP server/tool containers stripped for non-MCP tamper checks (iterative)."""
    if isinstance(obj, dict):
        if not _is_root and _is_standalone_tool_obj(obj, is_root=False, in_mcp_dir=in_mcp_dir):
            return None
        root_out: Any = {}
    elif isinstance(obj, list):
        root_out = []
    else:
        return obj
    stack: list[tuple[Any, bool, Any]] = [(obj, _is_root, root_out)]
    while stack:
        cur, is_r, dest = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if is_r and k in ("mcpServers", "mcp_servers") and _is_mcp_server_map(v):
                    continue
                if k == "tools" and _is_mcp_tool_list(v):
                    continue
                if _is_standalone_tool_obj(v, is_root=False, in_mcp_dir=in_mcp_dir):
                    continue
                if isinstance(v, dict):
                    child: Any = {}
                    dest[k] = child
                    stack.append((v, False, child))
                elif isinstance(v, list):
                    child = []
                    dest[k] = child
                    stack.append((v, False, child))
                else:
                    dest[k] = v
        elif isinstance(cur, list):
            for x in cur:
                if _is_standalone_tool_obj(x, is_root=is_r, in_mcp_dir=in_mcp_dir):
                    continue
                if isinstance(x, dict):
                    child = {}
                    dest.append(child)
                    stack.append((x, False, child))
                elif isinstance(x, list):
                    child = []
                    dest.append(child)
                    stack.append((x, False, child))
                else:
                    dest.append(x)
    return root_out


def collect_pin_data(
    roots: list[Path],
    *,
    target_label: str = "machine",
    harnesses: tuple[str, ...] | list[str] = ("antigravity",),
    follow_root_links: bool = False,
) -> dict[str, Any]:
    """Collect canonical file hashes, semantic MCP tool pins, and secret-safe MCP server pins."""
    snap = collect_hashes(roots, target_label=target_label, follow_root_links=follow_root_links)
    files_out: dict[str, str] = {}
    non_mcp_files: dict[str, str] = {}
    mcp_tools: dict[str, dict[str, Any]] = {}
    mcp_servers: dict[str, dict[str, Any]] = {}
    seen_file_cmp: dict[str, str] = {}
    collided_tool_keys: set[str] = set()

    for raw_path, raw_hash in sorted(snap["files"].items()):
        if isinstance(raw_hash, str) and raw_hash.startswith("<read-error:"):
            raise ValueError(f"Unreadable file cannot be pinned: {raw_path} ({raw_hash})")
        norm_path = normalize_pin_path(raw_path)
        ck = _cmp_key(norm_path)
        if ck in seen_file_cmp and seen_file_cmp[ck] != norm_path:
            raise ValueError(f"Case-colliding pin paths: {seen_file_cmp[ck]!r} vs {norm_path!r}")
        seen_file_cmp[ck] = norm_path

        raw_fp = Path(raw_path)
        fp = Path(_strip_ext_path_prefix(raw_path))
        if fp.suffix.lower() == ".json":
            tmp_servers: dict[str, dict[str, Any]] = {}
            try:
                raw_json_text = raw_fp.read_text(encoding="utf-8-sig")
                if fp.name.lower() == "plugin.json":
                    raw_json_text = strip_jsonc(raw_json_text)
                parsed = json.loads(raw_json_text)
                canon_hash = sha256_canonical(parsed)
                _extract_mcp_servers(parsed, norm_path, tmp_servers)
                in_mcp_dir = _is_mcp_tool_dir_file(fp)
                non_mcp_hash: str | None = None
                if (isinstance(parsed, dict) and not _is_standalone_tool_obj(parsed, is_root=True, in_mcp_dir=in_mcp_dir)) or isinstance(parsed, list):
                    non_mcp_hash = sha256_canonical(_strip_mcp_sections(parsed, in_mcp_dir=in_mcp_dir))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                files_out[norm_path] = raw_hash
            else:
                files_out[norm_path] = canon_hash
                mcp_servers.update(tmp_servers)
                _extract_mcp_tools(parsed, fp, norm_path, mcp_tools, collided_keys=collided_tool_keys)
                if non_mcp_hash is not None:
                    non_mcp_files[norm_path] = non_mcp_hash
        else:
            files_out[norm_path] = raw_hash

    return {
        "schema_version": PIN_SCHEMA_VERSION,
        "target": target_label,
        "harnesses": sorted(set(str(h) for h in harnesses)),
        "files": files_out,
        "non_mcp_files": non_mcp_files,
        "mcp_tools": mcp_tools,
        "mcp_servers": mcp_servers,
    }


def _validate_pin_data(data: Any, *, label: str = "pins.json") -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError(f"Malformed {label}: root must be a JSON object")
    ver = data.get("schema_version")
    if not is_int(ver) or ver != PIN_SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version in {label}: {ver!r} (expected {PIN_SCHEMA_VERSION})")
    target = data.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError(f"Malformed {label}: 'target' must be a non-empty string")
    harnesses = data.get("harnesses")
    if not isinstance(harnesses, list) or not harnesses or any(not isinstance(h, str) or not h.strip() for h in harnesses):
        raise ValueError(f"Malformed {label}: 'harnesses' must be a non-empty list of strings")

    files = data.get("files")
    if not isinstance(files, dict):
        raise ValueError(f"Malformed {label}: 'files' must be an object")
    for k, v in files.items():
        if not isinstance(k, str) or not k or not _is_hex64(v):
            raise ValueError(f"Malformed {label}: invalid file hash entry {k!r}")

    mcp_tools = data.get("mcp_tools")
    if not isinstance(mcp_tools, dict):
        raise ValueError(f"Malformed {label}: 'mcp_tools' must be an object")
    for k, entry in mcp_tools.items():
        if not isinstance(k, str) or not k or not isinstance(entry, dict):
            raise ValueError(f"Malformed {label}: invalid mcp_tools entry {k!r}")
        for hkey in ("description_sha256", "schema_sha256", "full_sha256"):
            if not _is_hex64(entry.get(hkey)):
                raise ValueError(f"Malformed {label}: mcp_tools[{k!r}] invalid {hkey!r}")
        if "annotations_sha256" not in entry:
            raise ValueError(f"Malformed {label}: mcp_tools[{k!r}] missing 'annotations_sha256'")
        ann = entry["annotations_sha256"]
        if ann is not None and not _is_hex64(ann):
            raise ValueError(f"Malformed {label}: mcp_tools[{k!r}] invalid 'annotations_sha256'")
        if not isinstance(entry.get("source"), str) or not entry["source"].strip():
            raise ValueError(f"Malformed {label}: mcp_tools[{k!r}] missing 'source'")

    mcp_servers = data.get("mcp_servers")
    if not isinstance(mcp_servers, dict):
        raise ValueError(f"Malformed {label}: 'mcp_servers' must be an object")
    for k, entry in mcp_servers.items():
        if not isinstance(k, str) or not k or not isinstance(entry, dict):
            raise ValueError(f"Malformed {label}: invalid mcp_servers entry {k!r}")
        if not _is_hex64(entry.get("config_sha256")):
            raise ValueError(f"Malformed {label}: mcp_servers[{k!r}] invalid 'config_sha256'")
        if not isinstance(entry.get("source"), str) or not entry["source"].strip():
            raise ValueError(f"Malformed {label}: mcp_servers[{k!r}] missing 'source'")

    if "non_mcp_files" in data:
        nmf = data["non_mcp_files"]
        if not isinstance(nmf, dict):
            raise ValueError(f"Malformed {label}: 'non_mcp_files' must be an object")
        for k, v in nmf.items():
            if not isinstance(k, str) or not k or not _is_hex64(v):
                raise ValueError(f"Malformed {label}: invalid non_mcp_files hash entry {k!r}")

    return data


def load_pins(pin_path: Path) -> dict[str, Any]:
    """Load and strictly validate a pins.json lockfile."""
    if not pin_path.is_file():
        raise ValueError(f"Pin lockfile not found: {pin_path}")
    data = read_json_object(pin_path)
    return _validate_pin_data(data, label=str(pin_path))


def write_pins_atomic(out_path: Path, pin_data: dict[str, Any]) -> None:
    """Atomically write validated pin lockfile via temp file + os.replace."""
    _validate_pin_data(pin_data, label=str(out_path))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(out_path.parent),
            prefix=".pins.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            tf.write(json.dumps(pin_data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


__all__ = [
    "PIN_SCHEMA_VERSION",
    "_cmp_key",
    "_validate_pin_data",
    "collect_pin_data",
    "load_pins",
    "normalize_pin_path",
    "sha256_canonical",
    "write_pins_atomic",
]
