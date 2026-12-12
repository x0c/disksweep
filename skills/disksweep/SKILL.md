---
name: disksweep
description: "Autonomously scan, identify, and safely reclaim developer build caches, compiler intermediates, and stray compiled test binaries across macOS, Linux, and Windows using the disksweep CLI. Use when diagnosing low disk space, auditing build cache growth, explaining why an artifact matched, or reclaiming space safely with reversible staging, OS Trash, or fingerprinted plans."
---

# disksweep CLI Skill

`disksweep` is an agent-friendly, zero-dependency CLI for context-aware build-artifact discovery and reversible cleanup. Non-TTY calls automatically emit compact `{ok, data, error, meta}` JSON.

## Availability & Self-Description
```bash
disksweep version --json
disksweep describe --json
```
If `disksweep` is not on `PATH`, check `~/.local/bin/disksweep` or build and install privilege-free from the repository checkout (`make install-local`). When invoking via an absolute path, `next_commands` and `restore_command` preserve that exact binary path.

## Read-Only Discovery & Diagnosis (`risk: read`)
```bash
# Low-token overview (disk free, coverage, and ecosystem breakdown only)
disksweep scan --summary --json

# Full autonomous scan across workspaces, toolchain caches, and temp build trees
disksweep scan --limit 50 --json

# Include reinstallable package/browser caches (node_modules, .venv, Pods, uv, npm, Gradle, Playwright)
disksweep scan --min-age 24h --include-deps --json

# Explain why a specific directory or file matched (or did not match) loaded rules
disksweep rules explain ./target --json

# Verify configuration, active compiler processes, and audit hash chain
disksweep doctor --json
```

## Safe Cleanup Workflow (`risk: write_local`, Read-Before-Write)
1. **Lock a fingerprinted plan**:
   ```bash
   disksweep plan --min-age 72h --json
   ```
   Inspect `data.plan_id` and `data.report.summary.reclaimable_human`.
2. **Simulate or execute reversible staging (default mode)**:
   ```bash
   # Strictly read-only simulation with identical CleanReport output shape
   disksweep clean --plan <plan_id> --dry-run --json

   # Reversible stage (moves items into ~/.config/disksweep/staging/<run_id>/)
   disksweep clean --plan <plan_id> --mode stage --json

   # Instant atomic rollback (idempotent: re-running returns status="unchanged")
   disksweep restore <run_id> --json

   # Permanently free space from confirmed staging run
   disksweep staging purge <run_id> --json
   ```
3. **OS Trash or Permanent Deletion**:
   - `--mode trash`: Moves matched items to macOS `~/.Trash` or Linux FreeDesktop Trash.
   - `--mode permanent`: Directly removes verified caches (requires `--plan <plan_id>` in non-interactive mode; pre-flight optimistic lock automatically skips any target modified after plan creation with `modified_since_plan`).

## Exit Codes & Output Reading
- `0`: Success (`ok: true`; check `data.status` for `"applied"`, `"unchanged"`, `"dry_run"`, `"restored"`).
- `1`: General / write failure (`error.code`: `internal_error`, `write_failed`).
- `2`: Invalid usage or missing `--plan` (`invalid_argument`, `plan_required`, `rule_validation_failed`).
- `3`: Resource not found (`not_found`).
- `4`: Safety gate blocked (`safety_blocked`).
- `5`: Conflict (`plan_mismatch`, `output_exists` when `--out` exists without `--force`).
- `6`: Partial success (`meta.partial: true` due to permission-denied directories or partial item failures).
- Safety block codes (`blocks[].code`): `tracked_in_git`, `contains_deliverable_archive`, `in_use_by_process`, `project_build_active`, `dirty_or_unpushed_nested_git`, `is_symlink`, `foreign_owner`, `protected_system_or_personal_path`.
