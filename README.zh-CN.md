# disksweep

[English](./README.md) | [简体中文](./README.zh-CN.md)

**disksweep** 是一个零外部依赖、跨平台（macOS、Linux、Windows）的高性能开发者磁盘与构建缓存清理 CLI，支持**零配置自主扫描、上下文感知自动识别、五重安全门禁与一键可逆恢复**。

## 核心特性

1. **零配置自主发现（任何电脑开箱即用）**：无需硬编码个人目录，自动识别 `~/` 下的代码工作区以及各平台工具链缓存池（如 `Xcode/DerivedData`、`~/.cache/*-release`、`/tmp` 临时构建树等）。
2. **上下文感知规则引擎（内置 25 条规则 + JSONC 热扩展）**：结合父级工程清单（`Cargo.toml`、`Package.swift`、`project.yml`、`*.xcodeproj`、`go.mod`、`vite.config.*` 等）、内部缓存签名（`CACHEDIR.TAG`、Xcode `.noindex`）与源码文件保护（`forbid_source_exts`），精准区分构建产物与名叫 `build/` 或 `target/` 的业务源码目录；同时自动捕获 `.derivedData-mac`、`.build-arm64` 等带后缀分身目录。
3. **五重安全门禁与事务级可逆清理**：
   - **系统与个人目录保护 + 符号链接隔离**：拒绝触碰系统目录、`Desktop`/`Documents`/`Downloads`/`Pictures`，且绝不穿透或删除符号链接（保护外置冷缓存软链）。
   - **活跃编译进程门禁**：单次快照检测正在运行的 `xcodebuild`、`cargo`、`rustc`、`go`、`swift-build`、`gradle`、`vite` 等构建进程，自动跳过活跃工程。
   - **成品归档与嵌套 Git 门禁**：自动识别并保护内含 `.xcarchive`、`.dmg`、`.pkg`、`.ipa`、`.msi` 正式交付物（自动忽略第三方依赖包内的测试夹具）或含未提交/未推送嵌套 Git 仓库的目录。
   - **内部文件静置期校验**：基于目录内真实文件的最新修改时间（忽略 `.DS_Store` / `Thumbs.db`）计算静置时长，避开父目录 `mtime` 失真陷阱。
   - **乐观锁计划指纹 + 可逆暂存（Stage & Restore）**：默认采用 `--mode stage` 暂存模式，支持 `disksweep restore <run_id>` 原路无损恢复；写入前二次校验 `modified_since_plan`，并维护 SHA-256 哈希链防篡改审计日志 `audit.jsonl`。
4. **高性能单二进制**：纯 Go 标准库实现（`CGO_ENABLED=0`），有界并发协程池 + 早剪枝目录遍历，一次遍历同时完成物理磁盘块（`st_blocks`）与逻辑体积统计、硬链接 `(dev, ino)` 去重及最新文件时间采集。

## 安装

### macOS 与 Linux
```bash
make install-local
```

### Windows（PowerShell）
```powershell
go build -trimpath -ldflags "-s -w" -o "$HOME\bin\disksweep.exe" ./cmd/disksweep
```

### 一键交叉编译全平台（6 平台产物 + SHA-256 清单）
```bash
make build-all
```

## 快速上手

```bash
# 1. 零配置自主扫描全机开发工作区与构建缓存
disksweep scan

# 2. 诊断任意目录命中（或未命中）规则的具体证据
disksweep rules explain ./my-project/target

# 3. 生成带 SHA-256 指纹的清理计划（默认静置期 72h）
disksweep plan --min-age 72h

# 4. 默认可逆暂存清理（随时可一键恢复）
disksweep clean --plan <plan_id> --mode stage
disksweep restore <run_id>

# 5. 确认无误后清空暂存区，或直接移入系统废纸篓
disksweep staging purge <run_id>
disksweep clean --plan <plan_id> --mode trash
```

## 自定义规则扩展（无需重新编译）

在 `~/.config/disksweep/rules.d/` 下放入任意 `.json` 或 `.jsonc` 文件（可通过 `disksweep rules init-custom` 一键生成模板）：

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

校验规则语法与导出 JSON Schema：
```bash
disksweep rules validate ~/.config/disksweep/rules.d/unity.jsonc
disksweep schema
```

## Agent 友好契约

在非交互管道环境或传入 `--json` 时，自动输出零噪音 `{ok, data, error, meta}` 结构化 JSON，严格分离扫描覆盖率（`dirs_visited`、`files_measured`）与候选统计，配套 Agent Skill 位于 `skills/disksweep/SKILL.md`。

## 许可证

MIT
