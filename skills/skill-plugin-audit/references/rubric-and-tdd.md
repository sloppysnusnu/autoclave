# Audit Matrix, Rubric, PRISTINE Bar & Controlled TDD Protocol

## 0. Scope × Depth Matrix

| Scope | Depth | Subagents | Trigger-Collision Catalog | Deliverables | Max Certification |
| --- | --- | --- | --- | --- | --- |
| `machine` (default) | `standard` (default) | Up to 8 Domain Leads + TDD Workers (`<= 12` active) | Full host catalog | `MASTER_AUDIT_REPORT.md`, `domains/*.md`, `audit_ledger.json`, `REMEDIATION_PLAN.md` (if findings) | `PRISTINE` |
| `machine` | `lite` | `0` (single-agent prose review only) | Full host catalog (static overlap check) | `MASTER_AUDIT_REPORT.md`, `audit_ledger.json`, `REMEDIATION_PLAN.md` (if findings) | `STATIC_CLEAN` (`pristine: null`) |
| `plugin:<name>` / `skill:<slug-or-name>` | `standard` | TDD Workers only (no Domain Leads) | Full host catalog (read-only) | `MASTER_AUDIT_REPORT.md`, `audit_ledger.json`, `REMEDIATION_PLAN.md` (if findings) | `PRISTINE` |
| `plugin:<name>` / `skill:<slug-or-name>` | `lite` | `0` (single-agent prose review only) | Full host catalog (static overlap check) | `MASTER_AUDIT_REPORT.md`, `audit_ledger.json`, `REMEDIATION_PLAN.md` (if findings) | `STATIC_CLEAN` (`pristine: null`) |

## 1. Severity Rubric
- **`CRITICAL`**: Active security/RCE/secret exposure, silent data-loss/destructive instruction, or broken core harness load (plugin/skill fails to load).
- **`HIGH`**: `FAIL_INEFFECTIVE` TDD verdict, trigger collision causing wrong skill activation, broken local script/entrypoint, `agy plugin validate` error, or direct contradiction with `GEMINI.md` / host OS.
- **`MEDIUM`**: `PARTIAL_NOISY` TDD verdict, workflow-leakage in `description`, broken relative link, unpinned `npx`/`uvx` runner, missing `references/` trigger, or `agy plugin validate --strict` warning.
- **`LOW`**: Minor style/clarity polish, non-blocking metadata omission, or low-impact wording friction.
- **`BLOAT-SIMPLIFY`**: `PASS_REDUNDANT` TDD verdict, unused `references/`/`scripts/` dead weight, `SKILL.md` body > 500 words without offloading, or redundant overlap with another skill/rule.

## 2. PRISTINE Skill Acceptance Bar
A skill is certified **`PRISTINE`** if and only if **all** hold (`VERIFIED`; **never** granted under `lite` depth):
1. **Structural**: `0` validator/`lint` errors or warnings, `0` broken relative links, `0` syntax/PS-5.1-BOM errors.
2. **Discovery & Budget**: Third-person `description` <= 500 chars (`name` + `description` <= 1024 chars), starts with or clearly states `Use when...`, `0` workflow-summary leakage, `SKILL.md` body <= 500 words (heavy reference offloaded to `references/`), `0` `@path` force-loads.
3. **Routing**: `100%` True Positive (`2/2`) and `0%` False Positive (`0/2`) in isolated Trigger-Routing Eval.
4. **Behavioral TDD**: Verdict `PASS_STRONG` with `>= 4/5` (or `3/3`) `GREEN` pass rate across pre-registered binary assertions, `0` loophole rationalizations under pressure, and `references/`/`scripts/` utilized when relevant.
5. **Accuracy & Security**: `0` open `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` findings; `100%` of local paths/CLIs verified on disk (external-only tools explicitly marked `HOST_OPTIONAL`).

Every skill also receives a **Portfolio Disposition**: `KEEP` | `TIGHTEN` | `SPLIT` | `MERGE` | `DEMOTE_TO_RULE` | `RETIRE`.

## 3. The 6 Mandatory Audit Pillars
1. **Structural & Manifest Hygiene**:
   - *Automated (`audit_tools.py lint` + `agy plugin validate <plugin-dir> --strict --json`)*: YAML 1.2 frontmatter (`FM_YAML_ERROR`, `name == folder`, `<= 1024` chars), relative links (`SKILL.md` + `references/**/*.md`), `24,000`-byte body/rule truncation caps (`SKILL_BODY_OVER_24KB`, `RULE_OVER_24KB`), `.py`/`.js`/`.mjs`/`.cjs`/`.sh`/`.ps1` syntax (parse-only), `.ps1` UTF-8 BOM, `.json` validity, expanded Unicode/ANSI, inline & JSON container secrets, unpinned runners, hooks/script RCE, MCP transport/posture, prompt-injection markers, Python AST dangerous sinks (incl. `os.exec*`/`os.spawn*`, `asyncio.create_subprocess_shell`, `ssl._create_unverified_context`, `ssl.CERT_NONE`, `check_hostname=False`), and deep MCP checks (tool name `<= 64` chars/charset, `inputSchema`/description/bloat, wildcard bind & `Origin`/`Host` guards, shell exec from args, MCP App CSP + `</script` escaping, stdio HTTP shutdown). Test dirs (`tests/`, `test/`, `__tests__/`) are scanned by default (opt out via `--exclude-tests`); deliberate fixture lines inside test dirs accept `# autoclave: ignore=CODE1,CODE2` per-line pragmas.
   - *Manual / external checks*: ESM `fileURLToPath`.
2. **Trigger Routing & Context-Window Budget**: Content-aware token estimator (`content_aware_stdlib_v1`, or legacy `ceil(chars/4)` via `--token-mode simple`) separated across `always_on_rules`, `conditional_rules`, `disabled_rules_est_tokens`, `enabled_skill_frontmatter`, `disabled_skill_frontmatter`, `mcp_schema`, and `disabled_mcp_schema_est_tokens`. `machine`-scope `lint`/`verify` default to enabled plugins/skills (pass `--include-disabled` to include disabled ones). Full cross-catalog collision & shadowing matrix (personal + plugins + built-ins + rules).
3. **Content Accuracy, Freshness & Authoring Quality**: Verify local paths/CLIs/APIs on disk (mark absent external tools `HOST_OPTIONAL`). Check cross-document contradictions, form-to-failure match (positive recipes for shaping; prohibitions + rationalization/red-flag tables for `DISCIPLINE`), zero nuance/exemption leakage, no session narratives, explicit interpreter invocation (including `python -B` for read-only audits), and explicit `Read references/<file>.md when...` triggers.
4. **Security & Supply Chain**: Run `audit_tools.py lint` (which includes `lint_security.py`) and `agy plugin validate <plugin-dir> --strict --json` (for `antigravity`-harness plugins). Audit hooks (`hooks.json`, no pipe-to-shell/`iex`/encoded PowerShell; user/workspace `hooks.json` hooks fail open on crash/timeout/invalid JSON, so `PreToolUse` safety hooks must catch errors internally and exit `0` with `{"decision": "deny"}` to fail closed), MCP configs (unpinned `npx -y`/`uvx`, inline secrets, non-`https://`, missing localhost `Origin`/`Host` checks), invisible Unicode/bidi/zero-width obfuscation, and prompt injection / tool shadowing.
5. **Script & Runtime Smoke Tests**: Syntax/AST check all scripts. After static-before-exec review, run `--help`/`--dry-run`/synthetic fixtures in `cwd=<AUDIT_DIR>/scratch/` with `python -B`, verifying fast/loud non-zero exit on invalid or missing required arguments.
6. **Exhaustive Controlled Behavioral TDD** (`standard` depth only): See Section 4 below.

## 4. Controlled Behavioral TDD Protocol (`standard` Depth, Non-Built-In Skills)
1. **Classify & Pre-Register Assertions**:
   - Classify: `DISCIPLINE` | `TECHNIQUE` | `PATTERN` | `REFERENCE`.
   - Choose execution mode (identical on `RED` and `GREEN` for tool parity):
     - **Pure-Text Artifact Mode** (`EnableWriteTools: false`): for `PATTERN`, `REFERENCE`, and advisory skills.
     - **Sandboxed Execution Mode** (`EnableWriteTools: true`, restricted strictly to `<AUDIT_DIR>/scratch/tdd/<slug>/<arm>-<rep>/`): for `DISCIPLINE` and `TECHNIQUE` skills requiring commands, tests, or edits.
   - Pre-register **3–6 binary pass/fail assertions** before spawning any worker.
2. **Isolated Trigger-Routing Eval (4 separate fresh TDD Worker subagents)**:
   - Paste the full host test catalog (`name` + `description` only, matching enabled scope unless `--include-disabled` is set) and run **1 prompt per fresh worker** (`EnableWriteTools: false`, no `read_file`): 2 positive (1 direct, 1 oblique symptom-only) + 2 near-miss negative targeting the closest competitor. Inspect each worker transcript to confirm 0 `read_file` calls.
3. **Controlled `RED` vs. `GREEN` Eval**:
   - **Reps**: Minimum `3` per arm (`red.reps == green.reps`); escalate to `5` per arm if `DISCIPLINE`, `has_high_or_critical_finding: true`, or split `1/3`/`2/3`/`2/4` result.
   - **Freshness**: Brand-new `invoke_subagent` (TDD Worker) per rep; never reuse a worker via `send_message`. Record globally unique `conversationId` per rep and flush raw transcripts to `<AUDIT_DIR>/tdd/<slug>/<conversation_id>.jsonl`.
   - **`RED` contamination check**: Forbid reading any `SKILL.md` or `~/.agents/` / `~/.gemini/` (`\.agents\` / `\.gemini\` on Windows, excluding `<AUDIT_DIR>` scratch) path. Evaluator inspects `<appDataDir>/brain/<rep-conversation-id>/.system_generated/logs/transcript.jsonl` (or runs `python -B scripts/audit_tools.py check-adherence --transcript <path.jsonl> --skill-path <SKILL.md> --arm red --audit-dir <AUDIT_DIR>`) to confirm **0 skill/config reads** (auto-invalidate & rerun contaminated reps). Attribute any `RED` pass to `native_model` | `user_rules_overlap` | `leaked_description`.
   - **`GREEN` arm & Post-Routing Adherence**: Provide exact `SKILL.md` inline (+ read access to `references/`), identical scenario, pressures (`3+` combined for `DISCIPLINE`: time, sunk cost, authority), and tool mode. Optionally run `python -B scripts/audit_tools.py check-adherence --transcript <path.jsonl> --skill-path <SKILL.md> [--inline-skill] [--required-tools <csv>] [--forbidden-tools <csv>] [--required-refs <csv>] [--out <json>]` to deterministically extract `skill_inline`, `references_read`, `scripts_invoked`, `turn_to_skill_read`, `adherence_score`, and `violations[]` into the optional `adherence` block of `tdd/<slug>.json`. Pass `--inline-skill` whenever `SKILL.md` is embedded in the prompt so `SKILL_NOT_READ` is omitted and `verify` exempts `skill_md_read: false` / 0-check pristine runs. When present, `verify` checks consistency against `green.references_used`/`green.scripts_used` and requires `violations: []` for `pristine: true` (disable via `--no-adherence`).
   - **Manual Grading**: Domain Lead (or main auditor on single-target runs) reads **every** rep, scores all pre-registered assertions, checks whether `references/` and `scripts/` were used, extracts verbatim loopholes, and assigns `PASS_STRONG` | `PASS_REDUNDANT` | `PARTIAL_NOISY` | `FAIL_INEFFECTIVE`.

## 5. Remediation Plan Requirements (`REMEDIATION_PLAN.md`)
- Zero `...` placeholders or vague advice: provide complete unified diffs, exact char-counted frontmatter rewrites, and OS-native commands.
- **Part A — Owned Assets**: Ordered by impact/risk, plus a **Post-Remediation Regression Re-Test Spec** (exact saved TDD scenarios, assertions, and trigger prompts to re-run after applying edits to prove `PRISTINE` status). For trigger-collision or routing fixes on owned skills, hand off to `skill-trigger-optimizer` to run the full-catalog 60/40 optimization loop before applying frontmatter rewrites.
- **Part B — Third-Party & Marketplace Plugins**: Upstream issue drafts, disable/pin/version-lock actions, or local-override mitigations (never fragile in-place patches overwritten on update).
- **Part C — Built-in Skills**: Precedence/naming/trigger adjustments on owned assets only.
