# Autoclave

Offline, zero-dependency static security & integrity linter and trigger-collision optimizer for AI agent skills, plugins, rules, hooks, and MCP configs.

- **Stdlib-only Python >= 3.11** — no third-party packages, no API keys, no telemetry, no proxies.
- **Multi-harness** — Antigravity, Claude Code, Cursor, Codex, and Gemini CLI in one pass.
- **Security + routing** — catches prompt injection, tool poisoning, unpinned runners, wildcard binds, secret leaks, and `SKILL.md` trigger collisions.
- **MIT licensed** — see [LICENSE](https://github.com/sloppysnusnu/autoclave/blob/main/LICENSE).

## Install

```bash
pip install autoclave
# or run without installing
uvx autoclave lint --workspace . --harness all --fail-on error
# or with pipx
pipx install autoclave
```

## Quick Start

```bash
# Lint the current workspace across all supported harnesses and emit SARIF 2.1.0
autoclave lint --workspace . --harness all --fail-on error --sarif-out autoclave.sarif

# Optimize an owned skill's YAML trigger description
autoclave-optimize prepare --help
```

### Sample `autoclave lint` Output

`autoclave lint` prints JSON to stdout by default (pass `--format text` for compact terminal output, `--out <path>` for JSON file output, and `--sarif-out <path>` for SARIF 2.1.0). Key fields shown (full schema in [schemas.md](https://github.com/sloppysnusnu/autoclave/blob/main/skills/skill-plugin-audit/references/schemas.md)):

```json
{
  "status": "FAIL",
  "skills_checked": 4,
  "plugins_checked": 1,
  "error_count": 1,
  "warning_count": 0,
  "findings": [
    {
      "severity": "ERROR",
      "code": "INLINE_SECRET",
      "path": "/abs/path/to/mcp_config.json",
      "message": "Possible hardcoded secret/token at line 12 (ghp_...1a)",
      "line": 12
    }
  ]
}
```

Exit codes: `0` when findings are below `--fail-on`, `1` when findings meet `--fail-on` (`error` by default, or `warning` / `none`) or on runtime error, `2` on invalid flags or inputs. Full rule-code and report schema list: [schemas.md](https://github.com/sloppysnusnu/autoclave/blob/main/skills/skill-plugin-audit/references/schemas.md).

### GitHub Actions (SARIF 2.1.0)

```yaml
- uses: sloppysnusnu/autoclave@v1.1.0 # or ./ for a local checkout
  with:
    workspace: "."
    harness: "all"
    fail-on: "error" # error | warning | none
    sarif-out: "autoclave.sarif"
    upload-sarif: "true"
```

## CLI Commands

Subcommands that accept `--harness <csv|all>` (`antigravity`, `claude-code`, `cursor`, `codex`, `gemini-cli`, or `all`; default: `antigravity`) and optional `--workspace <dir>`: `autoclave` (`snapshot`, `pin`, `inventory`, `lint`, `verify`; not `check-adherence`) and `autoclave-optimize` (`prepare`, `apply`).

### `autoclave` (security & integrity audit)

- `snapshot` — SHA-256 hash audited roots (or a single target) and diff against a prior snapshot.
- `pin` — Create or selectively update a TOFU `pins.json` lockfile for MCP schemas, configs, and assets (also accepts `--no-native`).
- `inventory` — Discover skills, plugins, rules, stray items, and token budget.
- `lint` — Run stdlib static checks (`--format json|text`, `--fail-on error|warning|none`, `--sarif-out`, `--pins`, `--exclude-tests`, `--skip-external-syntax`, `--skip-security-deep`, `--skip-mcp-deep`, `--no-native`).
- `verify` — Run Phase 3 completeness gate and JSON schema validation.
- `check-adherence` — Verify post-routing transcript adherence (`SKILL.md`, refs, scripts, tools).

### `autoclave-optimize` (trigger-collision optimizer)

Tunes `OWNED` skill YAML descriptions (single or pairwise) against the full host catalog using BM25 competitor ranking, blinded train-only rewriting, paired order shuffling, drift/slop hygiene checks, a 1-shot held-out gate, and atomic apply-with-rollback.

Subcommands: `prepare`, `check-candidate`, `render-catalog`, `score`, `verify-transcript`, `rewriter-brief`, `select`, `diff`, `apply`.

## Opt-In TOFU Hash-Pinning

Pin MCP tool schemas, secret-safe server config metadata, and skill/rule/hook file hashes across sessions:

```bash
# Create baseline lockfile outside scanned roots (refuses lint errors unless --allow-errors)
autoclave pin --out pins.json

# Verify during lint (no behavior change when --pins is omitted)
autoclave lint --pins pins.json

# Selectively re-approve a drifted or removed item (or <server>/ prefix)
autoclave pin --pins pins.json --update <selector>
```

## Scope & Limits

- Static, offline analysis only — no live MCP traffic proxying, no remote server scanning, and no dependency CVE database.
- Checks Python AST, JS MCP AST, shell/PowerShell syntax, JSON/frontmatter schemas, Unicode/secret/RCE markers, and cross-harness `SKILL.md` collisions.
- Optionally invokes `node`, `bash`, or `pwsh` syntax checks for `.js`/`.mjs`/`.cjs`/`.sh`/`.ps1` scripts when present on `PATH` (pass `--skip-external-syntax` to disable).
- Optional Rust SIMD/SWAR prefilter (`lib/native_prefilter.py`): accelerates whole-file scanning when built/bundled (falls back cleanly to pure Python when absent, e.g. PyPI installs). Disable via `--no-native` or `AUTOCLAVE_NO_NATIVE=1`; select backend via `AUTOCLAVE_NATIVE_BACKEND=auto|swar|avx2` (raises `ValueError` on unknown values).
- Pair Autoclave with runtime/network tools when you need them: `snyk-agent-scan` (`mcp-scan`) for live MCP traffic proxying, Cisco `mcp-scanner` for remote server scanning, and `pip-audit` for Python dependency CVEs.

## From Source / Plugin Bundle

When running directly from a source checkout or an Antigravity plugin bundle (without installing via PyPI), invoke the bundled scripts with Python `-B` to avoid writing `__pycache__` directories:

```bash
python -B skills/skill-plugin-audit/scripts/audit_tools.py lint --harness all --fail-on error
python -B skills/skill-trigger-optimizer/scripts/optimizer_tools.py prepare --help
```

From a source checkout (`tests/` is also included in the PyPI sdist; `build.ps1` is source-checkout-only):

```powershell
# Run the test suite
python -B -m unittest discover -s tests -p 'test_*.py'

# Deploy runtime files to the local Antigravity plugin folder and run agy plugin validate --strict
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1

# Deploy without building the optional Rust native prefilter (also removes any stale deployed lib\_native\)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -SkipNative
```
