# disksweep — Project Agent Specification

## Overview
`disksweep` is a zero-dependency, cross-platform (macOS, Linux, Windows) CLI for autonomous developer workspace discovery, context-aware build-cache identification, and reversible disk reclamation.

## Architecture & Module Ownership
- `cmd/disksweep/`: Entry point and `-ldflags` version/commit injection.
- `internal/types/`: Public JSON output envelope (`{ok, data, error, meta}`), P0-aligned exit codes (`0..6`), and domain types.
- `internal/config/`: Cross-platform XDG / `~/.config/disksweep/` configuration, state paths, and JSONC comment parser.
- `internal/platform/`: OS-split (`_unix.go` / `_windows.go`) filesystem block accounting (`statfs` / `GetDiskFreeSpaceExW`), `DARWIN_USER_CACHE_DIR` & developer cache discovery, hardlink `(dev, ino)` metadata, OS Trash routing, cross-volume safe moves, and active compiler/bundler process snapshots.
- `internal/discovery/`: Zero-config workspace root discovery and OS/toolchain cache discovery.
- `internal/rules/`: Embedded 33-rule declarative engine (`builtin_rules.json`) merged with user drop-in rules (`~/.config/disksweep/rules.d/*.jsonc`), supporting directory & file rules, parent project markers, interior signatures (`CACHEDIR.TAG`, Xcode `WorkspacePath` plist signature, SwiftPM `manifest.pif`, executable binary magic headers), and authored-source exclusions (`forbid_source_exts`).
- `internal/scanner/`: Bounded worker-pool concurrent directory scanner with early pruning, single-pass physical/apparent byte summation, hardlink deduplication, and internal file recency tracking.
- `internal/safety/`: Composable 6-gate safety chain (`protected_path`, `symlink_and_owner`, `active_process`, `deliverable_archive`, `git_tracked`, `nested_vcs`, plus quiet-window recency).
- `internal/cleaner/`: Fingerprinted read-before-write plan persistence, pre-flight optimistic lock (`modified_since_plan`), idempotent `stage` + `restore`, `trash`, `permanent` deletion, and SHA-256 hash-chained `audit.jsonl`.
- `internal/cli/`: Dual-audience CLI (`describe`, `scan`, `plan`, `clean`, `restore`, `staging`, `rules`, `audit`, `doctor`, `schema`, `version`) with binary-identity preservation, edit-distance suggestions, and `--summary`/`--verbose` token controls.
- `skills/disksweep/SKILL.md`: Companion agent skill.

## Verification & Build Gates
Run all checks before committing or installing:
- `make test` (`go test -race -v ./...`)
- `make lint` (`golangci-lint run --max-same-issues=0 --max-issues-per-linter=0 ./...`)
- `make vuln` (`govulncheck ./...`)
- `make build-all` (6-platform cross-compilation + `dist/manifest.json`)
- `make install-local` (atomic install to `~/.local/bin/disksweep` + `disksweep version --json` verification)

## Contract Rules
- Public JSON keys and exit codes only add, never rename or remove within v0.x/v1.x minor releases.
- Never follow symbolic links during scanning, `--out` export, or deletion.
- Never delete files or directories tracked by an enclosing Git repository (`tracked_in_git`).
- Never hardcode personal usernames, machine-specific directories, or private hostnames in code, rules, tests, or documentation.
