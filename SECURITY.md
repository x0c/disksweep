# Security Policy

## Local Execution & Data Handling

- **100% Local Execution**: `disksweep` runs exclusively on your local machine as a standalone, zero-dependency Go binary (`CGO_ENABLED=0`). Zero telemetry, analytics, crash reports, or network requests are ever initiated by the CLI.
- **Read-Only Discovery by Default**: `disksweep scan`, `disksweep describe`, `disksweep rules`, `disksweep audit`, `disksweep doctor`, `disksweep schema`, and `disksweep clean --dry-run` never mutate the filesystem outside creating private state directories when explicitly writing a plan.
- **Private Configuration & Tamper-Evident Audit**: State directories (`~/.config/disksweep/` or platform config home) are created with `0700` permissions, and plan files plus the append-only SHA-256 hash-chained `audit.jsonl` ledger use `0600` permissions on Unix.

## Six-Gate Destructive-Write Boundary

Every matched directory or file must clear six independent safety gates before entering a reclaimable plan, and is re-verified immediately prior to mutation:

1. **Protected System & Personal Boundary Gate (`protected_system_or_personal_path`)**: Hard-blocks OS roots, home root, credential directories (`.ssh`, `.gnupg`, `.aws`, `.kube`), and personal content folders (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Movies`, `Music`).
2. **Symlink & Ownership Isolation Gate (`is_symlink`, `foreign_owner`)**: Uses `Lstat` exclusively—never traverses, follows, or deletes through symbolic links (protecting external cold-storage cache symlinks and preventing `--out` symlink clobbering) and refuses items owned by other UIDs.
3. **Active Compiler & Build Process Gate (`in_use_by_process`, `project_build_active`)**: Snapshots live compiler, linker, and bundler processes (`xcodebuild`, `swift-build`, `cargo`, `rustc`, `go`, `gradle`, `cmake`, `ninja`, `vite`, `next`, etc.) so active builds are never interrupted.
4. **Deliverable Archive Gate (`contains_deliverable_archive`)**: Protects build directories holding packaged user deliverables (`.xcarchive`, `.dmg`, `.pkg`, `.ipa`, `.msi`, `.apk`, `.aab`) while ignoring nested third-party package test fixtures.
5. **Enclosing Git Tracked-File Gate (`tracked_in_git`)**: Queries `git ls-files` on the enclosing repository so vendored or committed files inside directories named `dist/`, `build/`, or `target/` are never deleted.
6. **Nested VCS & Internal Quiet-Window Gate (`dirty_or_unpushed_nested_git`)**: Protects nested Git worktrees with uncommitted changes or unpushed commits, and measures quiet age from internal file modification timestamps rather than parent directory `mtime`.

## Pre-Flight Optimistic Lock & Reversible Staging

- **Mandatory Fingerprinted Plans in Non-Interactive Mode**: Non-TTY execution (including AI coding agents and CI scripts) requires an explicit `--plan <plan_id>` produced by `disksweep plan`.
- **Pre-Flight Optimistic Lock (`modified_since_plan`)**: Before moving or deleting any item, `disksweep clean` re-checks that neither the target entry nor its internal file timestamps changed after plan creation.
- **Reversible Default (`--mode stage`)**: By default, `disksweep clean` moves items into `~/.config/disksweep/staging/<run_id>/` with an atomic manifest so `disksweep restore <run_id>` can roll back instantly.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately through GitHub's private vulnerability reporting at `https://github.com/x0c/disksweep/security/advisories/new`. Do not open public issues for unpatched security bugs.
