# Autoclave

Offline, zero-dependency static security & integrity linter and trigger-collision optimizer for AI agent skills, plugins, rules, hooks, and MCP configs.

- **Stdlib-only Python >= 3.11** — no third-party packages, no API keys, no telemetry, no proxies.
- **Multi-harness** — Antigravity, Claude Code, Cursor, Codex, and Gemini CLI in one pass.
- **Security + routing** — catches prompt injection, tool poisoning, unpinned runners, wildcard binds, secret leaks, and `SKILL.md` trigger collisions.
- **MIT licensed** — see [LICENSE](https://github.com/sloppysnusnu/autoclave/blob/main/LICENSE).

## Quick Start

```bash
# Run without installing (uvx)
uvx --from . autoclave lint --workspace . --harness all --fail-on error --sarif-out autoclave.sarif

# Or run directly from the repo (stdlib only)
python -B skills/skill-plugin-audit/scripts/audit_tools.py lint --harness all --fail-on error
```

### GitHub Actions (SARIF 2.1.0)

```yaml
- uses: sloppysnusnu/autoclave@v1 # or ./ for a local checkout
  with:
    workspace: "."
    harness: "all"
    fail-on: "error" # error | warning | none
    sarif-out: "autoclave.sarif"
    upload-sarif: "true"
```

## Bundled Skills

- **`skill-plugin-audit`** (`skills/skill-plugin-audit/`): Inventory, token-budget, SHA-256 integrity snapshot, static lint, Python AST / JS MCP AST / shell RCE checks, SARIF 2.1.0 output, opt-in TOFU hash-pinning, and verification gate for `RED`/`GREEN` TDD evals and transcript adherence.
- **`skill-trigger-optimizer`** (`skills/skill-trigger-optimizer/`): Tunes `OWNED` skill YAML descriptions (single or pairwise) against the full host catalog using BM25 competitor ranking, blinded train-only rewriting, paired order shuffling, drift/slop hygiene checks, a 1-shot held-out gate, and atomic apply-with-rollback.

## Why Autoclave?

| Capability | Autoclave | Typical MCP/Skill Scanners |
| --- | --- | --- |
| Offline, zero-dep stdlib CLI | Yes | Often require API keys, packages, or cloud |
| Multi-harness (`antigravity`, `claude-code`, `cursor`, `codex`, `gemini-cli`) | Yes | Usually single-client |
| Opt-in TOFU hash-pinning (`pins.json`) | Yes | Varies |
| `SKILL.md` trigger-collision optimizer | Yes | Rare |
| SARIF 2.1.0 + composite GitHub Action | Yes | Varies |

Pair Autoclave with runtime/network tools when you need them: `snyk-agent-scan` (`mcp-scan`) for live MCP traffic proxying, Cisco `mcp-scanner` for remote server scanning, and `pip-audit` for Python dependency CVEs.

## Multi-Harness Support

Both skills default to `--harness antigravity`. Pass `--harness <csv|all>` (`antigravity`, `claude-code`, `cursor`, `codex`, `gemini-cli`, or `all`) and optional `--workspace <dir>` to `audit_tools.py` (`snapshot`, `pin`, `inventory`, `lint`, `verify`) and `optimizer_tools.py` (`prepare`, `apply`) to scan or optimize across harnesses with path deduplication and cross-harness collision checks.

## Opt-In TOFU Hash-Pinning

Pin MCP tool schemas, secret-safe server config metadata, and skill/rule/hook file hashes across sessions:

```powershell
# Create baseline lockfile outside scanned roots (refuses lint errors unless --allow-errors)
python -B skills/skill-plugin-audit/scripts/audit_tools.py pin --out pins.json

# Verify during lint (no behavior change when --pins is omitted)
python -B skills/skill-plugin-audit/scripts/audit_tools.py lint --pins pins.json

# Selectively re-approve a drifted or removed item (or <server>/ prefix)
python -B skills/skill-plugin-audit/scripts/audit_tools.py pin --pins pins.json --update <selector>
```

## Portability

All scripts resolve sibling paths relative to the plugin layout and use Python stdlib only. Invoke Python with `-B` to avoid writing `__pycache__` directories inside the plugin bundle. `audit_tools.py` optionally uses `node`, `bash`, or `pwsh` syntax checks when present on `PATH` (pass `--skip-external-syntax` to disable).

## Development

```powershell
# Run the test suite
python -B -m unittest discover -s tests -p 'test_*.py'

# Deploy runtime files and run agy plugin validate --strict
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```
