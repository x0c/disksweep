**Languages:** English | [简体中文](README.zh-CN.md)

<h1 align="center">disksweep</h1>

<p align="center"><strong>Reclaim tens of gigabytes of developer build caches — without deleting source code, release archives, or active builds.</strong></p>

<p align="center">A fast, zero-dependency single binary for engineers and AI coding agents (Claude Code, Codex, Cursor, OpenCode) that autonomously discovers workspaces and toolchain caches across macOS, Linux, and Windows, verifies context with 33 rules and 6 safety gates, and cleans with instant reversible rollback.</p>

<p align="center">
  <a href="https://github.com/x0c/disksweep/releases/latest"><img src="https://img.shields.io/github/v/release/x0c/disksweep" alt="Latest Release"></a>
  <a href="https://github.com/x0c/disksweep/actions/workflows/ci.yml"><img src="https://github.com/x0c/disksweep/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="MITNC-1.0 License"></a>
</p>

<!-- no-claude-badge:start -->
<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/Anthropic_Claude-Prohibited-dc2626.svg" alt="Anthropic Claude: Prohibited" /></a>
</p>
<!-- no-claude-badge:end -->

> **100% Local Execution · Zero Telemetry · Zero External Dependencies · 6-Gate Safety · Reversible Rollback · Hash-Chained Audit**

```text
$ disksweep scan --min-age 72h
disksweep scan  (418ms · 18 roots · 142,810 dirs · 618,402 files · free 41.4 GiB)

Reclaimable (quiet >= 72h):  21.7 GiB physical  (24.1 GiB apparent) across 48 items
Protected by safety gates:    6.4 GiB across 5 items

  SIZE       AGE    ECOSYSTEM  RULE                           PATH
  8.4 GiB    11d    apple      xcode-derived-data             ~/Library/Developer/Xcode/DerivedData/AcmeApp-f8c2a1
  4.9 GiB     9d    rust       rust-cargo-target              ~/Projects/core-engine/target
  3.2 GiB    14d    apple      swiftpm-custom-build-signature ~/Projects/AcmeMac/.build-universal
  2.1 GiB     6d    cpp        cmake-build-dir                ~/Projects/vision-sdk/cmake-build-relwithdebinfo
  1.3 GiB     8d    web        nextjs-nuxt-cache              ~/Projects/console-web/.next

  BLOCKED    GATE                           PATH
  3.8 GiB    project_build_active           ~/Projects/live-service/target  (cargo pid 48210)
  2.2 GiB    contains_deliverable_archive   ~/Projects/AcmeMac/build        (AcmeMac-1.4.0.dmg)
  412 MiB    tracked_in_git                 ~/Projects/legacy-sdk/dist      (14 tracked files)
```

## Why `disksweep`?

Most developer disk cleaners match directory names like `build`, `target`, or `dist` and run `rm -rf` — risking committed assets, packaged `.dmg` / `.xcarchive` deliverables, or live compiler output in another terminal tab.

`disksweep` verifies **what a directory actually is** and **whether it is safe to touch right now**:

1. **Zero-Config Autonomous Discovery**: Finds active code workspaces under `~/` alongside OS and toolchain cache pools (`Xcode/DerivedData`, `CoreSimulator/Caches`, `org.swift.swiftpm`, `DARWIN_USER_CACHE_DIR` clang/Swift module caches, `~/.cache/*-release`, and `/tmp` build trees) without manual path lists.
2. **Context-Aware Recognition (33 Rules, Not Blind Name Matching)**: Matches artifact directories and stray compiled test binaries (`*.test`) using parent project manifests (`Cargo.toml`, `Package.swift`, `project.yml`, `*.xcodeproj`, `go.mod`, `CMakeLists.txt`, `vite.config.*`), interior cache signatures (`CACHEDIR.TAG`, Xcode `info.plist` `WorkspacePath`, SwiftPM `manifest.pif`, Mach-O/ELF/PE headers), and authored-source exclusions (`forbid_source_exts`).
3. **Six-Gate Destructive-Write Protection**: Automatically blocks git-tracked files (`git ls-files`), active compiler/bundler processes (`xcodebuild`, `cargo`, `rustc`, `go`, `swift-build`, `gradle`, `vite`, `next`), packaged release deliverables (`.xcarchive`, `.dmg`, `.pkg`, `.ipa`, `.msi`, `.apk`), dirty or unpushed nested Git worktrees, symlinks, and recently active internal files.
4. **Reversible Staging & Fingerprinted Plans**: Defaults to `--mode stage` (moving items into a local staging transaction so `disksweep restore <run_id>` rolls back atomically), re-checks `modified_since_plan` right before mutation, and records every operation in a SHA-256 hash-chained `audit.jsonl`.

### How It Compares

| Capability | `disksweep` | `kondo` | `npkill` | `find ... -exec rm -rf` |
|---|---|---|---|---|
| **Discovery scope** | Workspaces + OS/toolchain caches + `/tmp` builds | Project directories under target path | `node_modules` / selected target names | Manual path & name globs |
| **Interior cache signatures** | `CACHEDIR.TAG`, Xcode/SwiftPM plists, Mach-O/ELF/PE magic | Parent manifest markers | Directory name matching | None |
| **Git-tracked file protection** | Built-in `tracked_in_git` gate (`git ls-files`) | No | No | No |
| **Active compiler process check** | Snapshots live compilers/bundlers per project | No | No | No |
| **Release archive protection** | Protects `.xcarchive`, `.dmg`, `.pkg`, `.ipa`, `.msi`, `.apk` | No | No | No |
| **Reversible rollback** | `--mode stage` + `disksweep restore <run_id>` & OS Trash | Permanent deletion | Permanent deletion | Permanent deletion |
| **Agent & CI JSON contract** | `{ok, data, error, meta}`, fingerprinted `--plan`, hash audit | Human CLI / GUI | Interactive TUI / JSON stream | Raw shell exit codes |

## Supported Platforms

- **macOS** (Apple Silicon `arm64` & Intel `amd64`)
- **Linux** (`arm64` & `amd64`)
- **Windows** (`amd64` & `arm64`)

## Install

### macOS & Linux (Homebrew)

```sh
brew install x0c/tap/disksweep
```

### macOS & Linux (Shell Installer)

```sh
curl -fsSL https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.sh | bash
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.ps1 | iex
```

If `disksweep` is not found in a new shell, add the installer's reported directory (`~/.local/bin` on macOS/Linux or `%LOCALAPPDATA%\disksweep\bin` on Windows) to `PATH`.

For repeatable team or CI installations, pin an exact reviewed version instead of following `latest`:

```sh
# macOS / Linux
export DISKSWEEP_VERSION=v0.2.1
curl -fsSL https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.sh | bash
```

```powershell
# Windows PowerShell
$env:DISKSWEEP_VERSION = 'v0.2.1'
irm https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.ps1 | iex
```

### Optional: Companion Skill for AI Coding Agents

Give Claude Code, Codex, Cursor, OpenCode, and other coding agents the read-before-write `disksweep` workflow:

```sh
npx skills add x0c/disksweep -g
```

<details>
<summary>Alternative: Install with Go or build from source (Go 1.25+)</summary>

```sh
go install github.com/x0c/disksweep/cmd/disksweep@latest
```

Or clone and install locally:

```sh
git clone https://github.com/x0c/disksweep.git
cd disksweep
make install-local
```

</details>

## Quick Start

### Interactive Terminal Workflow

```sh
# 1. Scan workspaces and toolchain caches (read-only)
disksweep scan

# 2. Explain why any directory or file matched (or was skipped)
disksweep rules explain ./my-project/target

# 3. Lock a fingerprinted cleanup plan for caches idle for at least 72 hours
disksweep plan --min-age 72h

# 4. Reclaim via reversible staging (default) — restore instantly if needed
disksweep clean --plan <plan_id> --mode stage
disksweep restore <run_id>

# 5. Purge confirmed staging items, or clean directly to OS Trash / permanent
disksweep staging purge <run_id>
disksweep clean --plan <plan_id> --mode trash
```

### AI Coding Agent / Automation Workflow (`--json`)

When `stdout` is piped or `--json` is passed, `disksweep` emits a strict `{ok, data, error, meta}` JSON envelope with zero ANSI noise and semantic exit codes (`0` success, `2` usage/plan required, `3` not found, `4` safety blocked, `5` plan/output conflict, `6` partial coverage):

```sh
# Runtime capability & command contract introspection
disksweep describe --json

# Low-token summary for initial triage
disksweep scan --summary --json

# Plan -> Dry-Run -> Execute -> Verify Audit Chain
PLAN_ID="$(disksweep plan --min-age 72h --json | jq -r '.data.plan_id')"
disksweep clean --plan "$PLAN_ID" --dry-run --json
disksweep clean --plan "$PLAN_ID" --mode permanent --json
disksweep audit verify --json
```

## Built-In Ecosystem Coverage (33 Rules)

| Ecosystem | Safe Tier (Default) | Reinstallable Tier (`--include-deps`) |
|---|---|---|
| **Apple / Xcode / Swift** | `Xcode/DerivedData`, custom `*DerivedData*` (`info.plist` signature), `.build*`, custom SwiftPM (`manifest.pif` signature), `CoreSimulator/Caches`, `clang`/`swift` `ModuleCache.noindex`, `org.swift.swiftpm` | `Pods` (`Podfile`) |
| **Rust** | `target` (`Cargo.toml` / `CACHEDIR.TAG`) | — |
| **Go** | Stray compiled `*.test` binaries (verified by Mach-O / ELF / PE executable headers + `go.mod`) | — |
| **Web / Node / Frontend** | `.next`, `.nuxt`, `.svelte-kit`, `.astro`, `.turbo`, `.parcel-cache`, `.angular`, `.vite`, bundler `dist`/`build` (with `forbid_source_exts`) | `node_modules`, `~/.npm/_cacache`, `pnpm` store, `.yarn/cache`, Playwright/Cypress/Puppeteer browser caches |
| **Python** | `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, `.nox`, `.hypothesis` | `.venv` / `venv`, `uv` cache, `pip` http/wheels cache |
| **JVM / Android** | `.gradle`, Gradle/Maven `build` & `target` (`build.gradle*`, `pom.xml`) | `~/.gradle/caches` |
| **C / C++ & .NET** | `cmake-build-*`, `CMakeFiles`-verified `build*`, `.cache/clangd`, `bin`/`obj` (`*.csproj` / `*.fsproj`) | — |
| **Dart / Flutter / Elixir / Infra** | Flutter `.dart_tool` & `build`, Elixir `_build`, `.terraform` | — |
| **Universal Standard** | Any directory containing a valid `CACHEDIR.TAG` header (`Signature: 8a477f597d28d172789f06886806bc55`), `*-release` staging caches | — |

## Extending Rules (Zero Recompile)

Drop `.json` or `.jsonc` files into `~/.config/disksweep/rules.d/` (or scaffold a starter file with `disksweep rules init-custom`):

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
      "parent_markers": ["Assembly-CSharp.csproj", "ProjectSettings"],
      "forbid_source_exts": [".cs", ".shader"]
    }
  ]
}
```

Validate custom rules and inspect the full JSON Schema offline:

```sh
disksweep rules validate ~/.config/disksweep/rules.d/unity.jsonc
disksweep schema
```

## Configuration (`~/.config/disksweep/config.json`)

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

## Security & License

- [Security Policy & Six-Gate Trust Boundary](SECURITY.md)
- [MITNC-1.0 License](LICENSE)

If `disksweep` saves your disk from build-cache bloat, consider starring the repository so it is easy to find later.

## Related Tools

| Repository | Description |
|---|---|
| **[corral](https://github.com/corral-dev/corral)** | Search, resume, and hand off local Claude Code, Codex CLI, Cursor, and OpenCode sessions. |
| **[agent-dbctl](https://github.com/x0c/agent-dbctl)** | Safe database query & schema CLI for coding agents with Keychain secrets, EXPLAIN guardrails, and human Web approvals. |
| **[subswap](https://github.com/x0c/subswap)** | Check remaining quota and switch Claude Code, Codex, Cursor, Kimi Code, and OpenCode accounts without logging out. |
| **[agentsync](https://github.com/x0c/agentsync)** | Sync `AGENTS.md`, `CLAUDE.md`, skills, and MCP configs across coding agents from one local source of truth. |
| **[agent-doc-skills](https://github.com/x0c/agent-doc-skills)** | Navigable project knowledge base skills (`doc-init`, `doc-update`, `doc-compact`) for coding agents. |
| **[shell-gate](https://github.com/x0c/shell-gate)** | Self-hosted Go browser terminal gateway for ttyd with passkeys, TOTP 2FA, and persistent tabs. |
| **[seshkit](https://github.com/x0c/seshkit)** | Parse and export local Claude Code, Codex CLI, and Cursor session transcript files from disk. |
