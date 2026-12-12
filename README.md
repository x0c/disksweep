# disksweep

[English](./README.md) | [简体中文](./README.zh-CN.md)

**disksweep** is a fast, zero-dependency, cross-platform CLI for autonomous developer workspace discovery, context-aware build-cache identification, and reversible disk reclamation on macOS, Linux, and Windows.

## Why disksweep?

Most developer disk cleaners either match blindly by directory name (risking authored `build/` packages or packaged release archives) or hardcode personal directory layouts and spawn slow `du` subprocesses. `disksweep` combines four guarantees:

1. **Zero-Config Autonomous Discovery**: Automatically locates active project workspaces under `~/` and OS/toolchain cache pools (`Xcode/DerivedData`, `~/.cache/*-release`, transient `/tmp` build trees) on any machine without configuration.
2. **Context-Aware Recognition (25 Built-In Rules + Drop-In JSONC)**: Matches artifact directories (`target`, `.build*`, `.derivedData*`, `cmake-build-*`, `.next`, `.turbo`, `dist`, `node_modules`, `.venv`, `CACHEDIR.TAG`, etc.) only when verified by parent project manifests (`Cargo.toml`, `Package.swift`, `project.yml`, `*.xcodeproj`, `go.mod`, `vite.config.*`) or interior cache signatures, while protecting directories containing authored source files.
3. **5-Gate Safety & Reversible Execution**:
   - **Boundary & Symlink Gate**: Refuses system/personal folders (`Desktop`, `Documents`, `Downloads`, `Pictures`) and never traverses or deletes through symlinks.
   - **Active Compiler Gate**: Detects live compiler/bundler processes (`xcodebuild`, `cargo`, `rustc`, `go`, `swift-build`, `gradle`, `vite`, `next`) and protects active builds.
   - **Deliverable Archive & Nested VCS Gate**: Protects directories holding user release archives (`.xcarchive`, `.dmg`, `.pkg`, `.ipa`, `.msi`, `.apk`) or nested dirty/unpushed `.git` repositories.
   - **Internal File Quiet-Window Gate**: Computes quiet age from internal file modification timestamps rather than parent directory `mtime`.
   - **Reversible Staging & Optimistic Lock**: Defaults to `--mode stage` with instant `disksweep restore <run_id>`, re-verifies `modified_since_plan` before touching any directory, and logs every write to a SHA-256 hash-chained `audit.jsonl`.
4. **High-Throughput Single Binary**: Pure Go (`CGO_ENABLED=0`) bounded worker-pool scanner with `d_type`-aware traversal, physical block (`st_blocks`) vs. apparent size accounting, and sharded `(dev, ino)` hardlink deduplication.

## Installation

### macOS & Linux
```bash
make install-local
```

### Windows (PowerShell)
```powershell
go build -trimpath -ldflags "-s -w" -o "$HOME\bin\disksweep.exe" ./cmd/disksweep
```

### Cross-Compile All 6 Platforms
```bash
make build-all
```

## Quick Start

```bash
# 1. Zero-config scan across discovered workspaces & toolchain caches
disksweep scan

# 2. Explain why any directory matched (or did not match)
disksweep rules explain ./my-project/target

# 3. Lock a fingerprinted cleanup plan (default quiet window: 72h)
disksweep plan --min-age 72h

# 4. Reclaim safely via reversible staging (default) and restore anytime
disksweep clean --plan <plan_id> --mode stage
disksweep restore <run_id>

# 5. Move to OS Trash or purge confirmed staging runs
disksweep clean --plan <plan_id> --mode trash
disksweep staging purge <run_id>
```

## Extending Rules (Zero Recompile)

Drop any `.json` or `.jsonc` file into `~/.config/disksweep/rules.d/` (or scaffold one via `disksweep rules init-custom`):

```jsonc
{
  // ~/.config/disksweep/rules.d/unity.jsonc
  "version": 1,
  "rules": [
    {
      "id": "unity-library-cache",
      "name": "Unity Engine Library & Temp Cache",
      "ecosystem": "unity",
      "tier": "safe",
      "priority": 90,
      "dir_names": ["Library", "Temp", "Obj"],
      "parent_markers": ["Assembly-CSharp.csproj", "ProjectSettings"]
    }
  ]
}
```

Validate custom rules and inspect the full JSON Schema:
```bash
disksweep rules validate ~/.config/disksweep/rules.d/unity.jsonc
disksweep schema
```

## User Configuration (`~/.config/disksweep/config.json`)

```jsonc
{
  "extra_roots": ["~/Workspaces"],
  "exclude_paths": ["~/Projects/keep-artifacts"],
  "disabled_rules": [],
  "default_min_age": "72h",
  "default_mode": "stage",
  "workers": 16
}
```

## Agent & CI Integration

When `stdout` is piped or `--json` is passed, `disksweep` emits a strict `{ok, data, error, meta}` JSON envelope with separated scan coverage (`dirs_visited`, `files_measured`) and semantic exit codes (`0` success, `2` usage/plan required, `3` not found, `4` conflict, `5` safety blocked, `6` partial coverage). A companion agent skill is bundled at `skills/disksweep/SKILL.md`.

## License

MIT
