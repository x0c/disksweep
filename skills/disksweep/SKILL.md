---
name: disksweep
description: "Autonomously scan, identify, and safely reclaim developer build caches and temporary artifacts across macOS, Linux, and Windows using the disksweep CLI. Use when diagnosing low disk space, auditing build cache growth, explaining why an artifact directory matched, or reclaiming space safely with reversible staging, OS Trash, or fingerprinted plans."
---

# disksweep CLI Skill

`disksweep` is an agent-friendly, zero-dependency CLI for context-aware build-artifact discovery and reversible cleanup. Non-TTY calls automatically emit `{ok, data, error, meta}` JSON.

## Installation Check
Verify `disksweep` is installed:
```bash
disksweep version --json
```
If missing from `PATH`, check `~/.local/bin/disksweep` or install from source (`make install-local`).

## Read-Only Discovery & Diagnosis (Zero Risk)
```bash
# Autonomous zero-config scan across discovered workspaces & toolchain caches
disksweep scan --json

# Scan specific roots with custom quiet-age threshold and include dependency trees
disksweep scan --roots ~/Projects,~/Work --min-age 7d --include-deps --json

# Explain why a specific directory matched or did not match loaded rules
disksweep rules explain ~/Projects/demo/target --json

# Check environment, active build processes, and audit hash chain
disksweep doctor --json
```

## Safe Cleanup Workflow (Read-Before-Write)
1. **Lock a fingerprinted plan first**:
   ```bash
   disksweep plan --min-age 72h --json
   ```
   Read `data.plan_id` and inspect `data.report.candidates` (`status == "reclaimable"`).
2. **Preview or execute reversible staging (default mode)**:
   ```bash
   # Dry-run (strictly read-only)
   disksweep clean --plan <plan_id> --dry-run --json

   # Reversible stage (moves directories into ~/.config/disksweep/staging/<run_id>/)
   disksweep clean --plan <plan_id> --mode stage --json

   # Instant atomic rollback if needed
   disksweep restore <run_id> --json

   # Permanently free space from confirmed staging run
   disksweep staging purge <run_id> --json
   ```
3. **Direct OS Trash or Permanent Deletion**:
   - `--mode trash`: Moves matched caches to macOS `~/.Trash` or Linux FreeDesktop Trash.
   - `--mode permanent`: Directly deletes verified caches (requires `--plan <plan_id>` in non-interactive mode; pre-flight optimistic locking automatically skips any directory modified after the plan was created).

## Reading Output & Exit Codes
- `ok: true` (exit `0`, or exit `6` when `meta.partial: true` due to permission-denied directories).
- `data.coverage` separates `roots_scanned`, `dirs_visited`, and `files_measured` from `data.summary.total_candidates`.
- Candidate `status`:
  - `reclaimable`: Passed all 5 safety gates and older than `--min-age`.
  - `active_recent`: Contains files modified within `--min-age` (protected by default).
  - `opt_in_deps`: Reinstallable dependency folder (`node_modules`, `.venv`, `Pods`); requires `--include-deps`.
  - `blocked`: Hard-blocked by a safety gate (`blocks[].code`: `in_use_by_process`, `project_build_active`, `contains_deliverable_archive`, `dirty_or_unpushed_nested_git`, `is_symlink`, `foreign_owner`, `protected_system_or_personal_path`).
