**语言：** [English](README.md) | 简体中文

<h1 align="center">disksweep</h1>

<p align="center"><strong>安全释放数十 GB 开发者构建缓存——零误删业务源码、发版成品包与活跃编译任务。</strong></p>

<p align="center">面向工程师与 AI Coding Agent（Claude Code、Codex、Cursor、OpenCode）的零依赖单文件跨平台 CLI，在 macOS、Linux 与 Windows 上自主发现代码工作区和工具链缓存池，通过 33 条上下文规则与 6 重安全门禁精准识别，并提供事务级可逆暂存与一键恢复。</p>

<p align="center">
  <a href="https://github.com/x0c/disksweep/releases/latest"><img src="https://img.shields.io/github/v/release/x0c/disksweep" alt="Latest Release"></a>
  <a href="https://github.com/x0c/disksweep/actions/workflows/ci.yml"><img src="https://github.com/x0c/disksweep/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="MITNC-1.0 License"></a>
</p>

> **100% 本地执行 · 零遥测上报 · 零外部运行时依赖 · 6 重安全门禁 · 可逆暂存回滚 · SHA-256 哈希链审计**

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

## 为什么选择 `disksweep`？

大多数清理工具或手写脚本仅凭目录名（`build`、`target`、`dist`）直接执行 `rm -rf`，极易误删入库静态资源、刚打好的 `.dmg` / `.xcarchive` 交付包，或是另一个终端里正在编译的工程产物。

`disksweep` 在动手前同时验证**目录的真实身份**与**当前时刻的安全性**：

1. **零配置自主发现（任何电脑开箱即用）**：自动识别 `~/` 下的开发工作区及系统/工具链缓存池（`Xcode/DerivedData`、`CoreSimulator/Caches`、`org.swift.swiftpm`、`DARWIN_USER_CACHE_DIR` 下的 clang/Swift 模块缓存、`~/.cache/*-release` 与 `/tmp` 临时构建树），无需硬编码目录清单。
2. **上下文感知规则引擎（33 条内置规则）**：结合父级工程清单（`Cargo.toml`、`Package.swift`、`project.yml`、`*.xcodeproj`、`go.mod`、`CMakeLists.txt`、`vite.config.*`）、内部缓存指纹（`CACHEDIR.TAG`、Xcode `info.plist` `WorkspacePath`、SwiftPM `manifest.pif`、Mach-O/ELF/PE 可执行文件魔数）与源码后缀保护（`forbid_source_exts`），连自定义命名的构建目录和散落的 `*.test` 测试二进制也能精准识别。
3. **6 重破坏性写入门禁**：自动拦截 Git 已跟踪文件（`git ls-files`）、活跃编译器与打包进程（`xcodebuild`、`cargo`、`rustc`、`go`、`swift-build`、`gradle`、`vite`、`next`）、含正式交付物的目录（`.xcarchive`、`.dmg`、`.pkg`、`.ipa`、`.msi`、`.apk`）、含未提交或未推送改动的嵌套 Git 工作树、符号链接以及近期活跃的内部文件。
4. **可逆暂存与乐观锁计划指纹**：默认采用 `--mode stage` 暂存事务（支持 `disksweep restore <run_id>` 原子级原路恢复），执行前逐项复核 `modified_since_plan`，并将每次变更写入 SHA-256 哈希链审计日志 `audit.jsonl`。

### 同类工具对比

| 能力维度 | `disksweep` | `kondo` | `npkill` | `find ... -exec rm -rf` |
|---|---|---|---|---|
| **扫描发现范围** | 代码工作区 + 系统/工具链缓存池 + `/tmp` 构建树 | 指定路径下的项目目录 | `node_modules` 等指定目录名 | 手写路径与名称通配 |
| **内部缓存特征签名** | `CACHEDIR.TAG`、Xcode/SwiftPM Plist、Mach-O/ELF/PE 魔数 | 父目录工程清单文件 | 纯目录名匹配 | 无 |
| **Git 入库文件保护** | 内置 `tracked_in_git` 门禁（`git ls-files`） | 无 | 无 | 无 |
| **活跃编译进程检测** | 按工程实时快照检测运行中的编译器与打包器 | 无 | 无 | 无 |
| **发版交付包保护** | 自动保护 `.xcarchive`、`.dmg`、`.pkg`、`.ipa`、`.msi`、`.apk` | 无 | 无 | 无 |
| **可逆回滚机制** | `--mode stage` + `disksweep restore <run_id>` 及系统废纸篓 | 直接永久删除 | 直接永久删除 | 直接永久删除 |
| **Agent 与 CI JSON 契约** | `{ok, data, error, meta}`、指纹化 `--plan`、哈希链审计 | 终端交互 / GUI | 交互式 TUI / JSON 流 | 仅原始退出码 |

## 支持的平台

- **macOS**（Apple Silicon `arm64` 与 Intel `amd64`）
- **Linux**（`arm64` 与 `amd64`）
- **Windows**（`amd64` 与 `arm64`）

## 安装

### macOS 与 Linux（Homebrew）

```sh
brew install x0c/tap/disksweep
```

### macOS 与 Linux（一键脚本）

```sh
curl -fsSL https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.sh | bash
```

### Windows（PowerShell）

```powershell
irm https://raw.githubusercontent.com/x0c/disksweep/main/scripts/install.ps1 | iex
```

若新终端提示找不到 `disksweep`，请按安装脚本输出提示将安装目录（macOS/Linux 为 `~/.local/bin`，Windows 为 `%LOCALAPPDATA%\disksweep\bin`）加入 `PATH`。

在团队环境或 CI 中固定安装已审阅的指定版本：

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

### 可选：为 AI Coding Agent 安装配套 Skill

让 Claude Code、Codex、Cursor、OpenCode 等助手自动遵循「先扫描锁计划、再安全清理并校验」的标准流程：

```sh
npx skills add x0c/disksweep -g
```

<details>
<summary>备选方案：通过 Go 安装或从源码构建（Go 1.25+）</summary>

```sh
go install github.com/x0c/disksweep/cmd/disksweep@latest
```

或克隆仓库本地构建安装：

```sh
git clone https://github.com/x0c/disksweep.git
cd disksweep
make install-local
```

</details>

## 快速上手

### 终端日常清理流程

```sh
# 1. 零配置扫描工作区与工具链缓存（纯只读）
disksweep scan

# 2. 诊断任意目录或文件命中（或跳过）规则的详细证据链
disksweep rules explain ./my-project/target

# 3. 为静置满 72 小时的缓存生成带 SHA-256 指纹的清理计划
disksweep plan --min-age 72h

# 4. 默认通过可逆暂存模式清理——随时可一键原路恢复
disksweep clean --plan <plan_id> --mode stage
disksweep restore <run_id>

# 5. 确认无误后清空暂存区，或直接移入系统废纸篓
disksweep staging purge <run_id>
disksweep clean --plan <plan_id> --mode trash
```

### AI Coding Agent 与自动化集成（`--json`）

当 `stdout` 处于非交互管道或传入 `--json` 时，`disksweep` 自动输出零 ANSI 噪音的 `{ok, data, error, meta}` JSON 结构与语义化退出码（`0` 成功、`2` 参数或缺少 `--plan`、`3` 资源不存在、`4` 安全门禁拦截、`5` 计划或输出冲突、`6` 部分目录权限受限）：

```sh
# 运行时命令契约与安全门禁自描述
disksweep describe --json

# 低 Token 汇总视图（用于快速评估磁盘余量与各生态缓存分布）
disksweep scan --summary --json

# 生成计划 -> Dry-Run 预演 -> 执行清理 -> 校验哈希审计链
PLAN_ID="$(disksweep plan --min-age 72h --json | jq -r '.data.plan_id')"
disksweep clean --plan "$PLAN_ID" --dry-run --json
disksweep clean --plan "$PLAN_ID" --mode permanent --json
disksweep audit verify --json
```

## 内置 12 大生态覆盖（33 条规则）

| 技术生态 | Safe 安全层（默认开启） | Reinstallable 重装层（`--include-deps`） |
|---|---|---|
| **Apple / Xcode / Swift** | `Xcode/DerivedData`、自定义 `*DerivedData*`（`info.plist` 签名）、`.build*`、自定义 SwiftPM 目录（`manifest.pif` 签名）、`CoreSimulator/Caches`、`clang`/`swift` `ModuleCache.noindex`、`org.swift.swiftpm` | `Pods`（`Podfile`） |
| **Rust** | `target`（`Cargo.toml` / `CACHEDIR.TAG`） | — |
| **Go** | 散落编译生成的 `*.test` 测试二进制（校验 Mach-O / ELF / PE 可执行魔数 + `go.mod`） | — |
| **Web / Node / 前端** | `.next`、`.nuxt`、`.svelte-kit`、`.astro`、`.turbo`、`.parcel-cache`、`.angular`、`.vite`、打包器 `dist`/`build`（带 `forbid_source_exts` 源码保护） | `node_modules`、`~/.npm/_cacache`、`pnpm` store、`.yarn/cache`、Playwright/Cypress/Puppeteer 浏览器缓存 |
| **Python** | `__pycache__`、`.pytest_cache`、`.mypy_cache`、`.ruff_cache`、`.tox`、`.nox`、`.hypothesis` | `.venv` / `venv`、`uv` 缓存、`pip` http/wheels 缓存 |
| **JVM / Android** | `.gradle`、Gradle/Maven `build` 与 `target`（`build.gradle*`、`pom.xml`） | `~/.gradle/caches` |
| **C / C++ 与 .NET** | `cmake-build-*`、`CMakeFiles` 校验 `build*`、`.cache/clangd`、`bin`/`obj`（`*.csproj` / `*.fsproj`） | — |
| **Dart / Flutter / Elixir / Infra** | Flutter `.dart_tool` 与 `build`、Elixir `_build`、`.terraform` | — |
| **通用缓存规范** | 含标准 `CACHEDIR.TAG` 签名头的任意缓存目录、`*-release` 发版构建缓存池 | — |

## 自定义规则扩展（无需重新编译）

将 `.json` 或 `.jsonc` 规则文件放入 `~/.config/disksweep/rules.d/`（可通过 `disksweep rules init-custom` 一键生成模板）：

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

离线校验自定义规则语法与导出 JSON Schema：

```sh
disksweep rules validate ~/.config/disksweep/rules.d/unity.jsonc
disksweep schema
```

## 用户配置（`~/.config/disksweep/config.json`）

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

## 安全策略与许可证

- [安全策略与 6 重门禁信任边界](SECURITY.md)
- [MITNC-1.0 License](LICENSE)

如果 `disksweep` 帮你省下了宝贵的磁盘空间，欢迎点个 Star 收藏，方便日后查找。

## 关联工具

| 仓库 | 简介 |
|---|---|
| **[corral](https://github.com/corral-dev/corral)** | 统一检索、恢复并交接本地 Claude Code、Codex CLI、Cursor 与 OpenCode 会话历史。 |
| **[agent-dbctl](https://github.com/x0c/agent-dbctl)** | 面向 Coding Agent 的数据库安全执行边界 CLI，支持 Keychain 凭据托管、EXPLAIN 风险拦截与本地 Web 审批。 |
| **[subswap](https://github.com/x0c/subswap)** | 查看剩余额度并在 Claude Code、Codex、Cursor、Kimi Code 与 OpenCode 之间免退出切换账号。 |
| **[agentsync](https://github.com/x0c/agentsync)** | 从单一本地真源跨宿主同步 `AGENTS.md`、`CLAUDE.md`、Skills 与 MCP 配置。 |
| **[agent-doc-skills](https://github.com/x0c/agent-doc-skills)** | 面向 Coding Agent 的可导航项目知识库技能套件（`doc-init`、`doc-update`、`doc-compact`）。 |
| **[shell-gate](https://github.com/x0c/shell-gate)** | 基于 Go 的自托管 ttyd 浏览器终端网关，支持 Passkey、TOTP 两步验证与持久标签页。 |
| **[seshkit](https://github.com/x0c/seshkit)** | 解析并导出本机 Claude Code、Codex CLI 与 Cursor 会话记录文件。 |
