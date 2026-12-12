---
name: disksweep
description: "Scan, classify, and safely reclaim developer build caches, compiler intermediates, and stray compiled test binaries across macOS, Linux, and Windows with the disksweep CLI. Use when auditing workspace or toolchain build-cache growth, explaining why a path matched cleanup rules, or reclaiming disk space via fingerprinted plans and reversible staging."
---

# disksweep CLI Skill

`disksweep` is an agent-friendly, zero-dependency CLI for context-aware developer build-cache discovery and reversible disk reclamation. Non-TTY execution automatically emits compact `{ok, data, error, meta}` JSON on stdout.

## 1. Probe Availability & Cold-Start Bootstrap

Resolve the binary once, check health, and inspect runtime capabilities before scanning or cleaning:

```sh
BIN="$(command -v disksweep || true)"
if [ -z "$BIN" ] && [ -x "$HOME/.local/bin/disksweep" ]; then BIN="$HOME/.local/bin/disksweep"; fi
"$BIN" version --json
"$BIN" doctor --json
"$BIN" describe --json
```

If `disksweep` is not installed, bootstrap it from an official release channel:

- macOS / Linux (Homebrew): `brew install x0c/tap/disksweep`
- macOS / Linux (Shell): `curl -fsSL https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.sh | bash`
- Windows (PowerShell): `irm https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.ps1 | iex`

Pin and reuse `"$BIN"` for the session. Whenever `disksweep` is invoked via an explicit path, `next_commands` and `restore_command` preserve that exact binary path.

## 2. Read-Only Discovery & Diagnosis (`risk: read`)

```sh
# Low-token overview (physical disk free, scan coverage, and ecosystem breakdown)
"$BIN" scan --summary --json

# Full autonomous scan across discovered workspaces, OS toolchain caches, and temp build trees
"$BIN" scan --limit 50 --json

# Include reinstallable package & browser caches (node_modules, .venv, Pods, uv, npm, Gradle, Playwright)
"$BIN" scan --min-age 24h --include-deps --json

# Explain why a specific directory or file matched (or did not match) loaded rules
"$BIN" rules explain ./target --json
```

- Always distinguish physical block usage (`reclaimable_bytes` / `physical_bytes`) from apparent file size (`apparent_bytes`), and inspect `summary.dirs_visited`, `summary.files_measured`, and `summary.permission_errors` (`meta.partial == true` indicates unreadable paths).
- Do not treat blocked items (`summary.blocked_bytes`) as immediately reclaimable; inspect each item's `blocks[].code`.

## 3. Read-Before-Write Cleanup Workflow (`risk: write_local`)

1. **Lock a fingerprinted plan**:
   ```sh
   "$BIN" plan --min-age 72h --json
   ```
   Read `data.plan_id`, `data.report.summary.reclaimable_human`, and `data.report.candidates`.
2. **Simulate or execute reversible staging (default mode)**:
   ```sh
   # Strictly read-only simulation returning the exact CleanReport schema
   "$BIN" clean --plan <plan_id> --dry-run --json

   # Reversible stage (moves items to ~/.config/disksweep/staging/<run_id>/)
   "$BIN" clean --plan <plan_id> --mode stage --json

   # Instant atomic rollback (idempotent: repeating returns status="unchanged")
   "$BIN" restore <run_id> --json

   # Permanently free space from a confirmed staging run
   "$BIN" staging purge <run_id> --json
   ```
3. **OS Trash or Permanent Deletion**:
   - `--mode trash`: Moves matched items to macOS `~/.Trash` or Linux FreeDesktop Trash.
   - `--mode permanent`: Permanently deletes verified caches (requires `--plan <plan_id>` in non-TTY shells; the pre-flight optimistic lock skips any item modified after plan creation with `modified_since_plan`). Verify physical free space before and after (`df -Pk` on Unix) and check `"$BIN" audit verify --json`.

## 4. Exit Codes & Safety Block Codes

- `0`: Success (`ok: true`; check `data.status` for `"applied"`, `"unchanged"`, `"dry_run"`, `"restored"`).
- `1`: Runtime or write error (`internal_error`, `write_failed`).
- `2`: Invalid usage or missing `--plan` (`invalid_argument`, `plan_required`, `rule_validation_failed`).
- `3`: Resource not found (`not_found`).
- `4`: Safety gate blocked (`safety_blocked`).
- `5`: State conflict (`plan_mismatch`, `output_exists` when `--out` target exists without `--force`).
- `6`: Partial completion (`meta.partial: true` due to permission-denied directories or partial item errors).
- Safety block codes (`blocks[].code`): `tracked_in_git`, `contains_deliverable_archive`, `in_use_by_process`, `project_build_active`, `dirty_or_unpushed_nested_git`, `is_symlink`, `foreign_owner`, `protected_system_or_personal_path`.
