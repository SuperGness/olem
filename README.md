<div align="center">

![Olem](assets/olem-hero.jpg)

# Olem

**跨宿主 AI 编程加速与确定性验证引擎**

*Cross-Host AI Coding Acceleration & Deterministic Verification Engine*

[![Rust 2024](https://img.shields.io/badge/Rust-2024_Edition_(1.96%2B)-F74C00?logo=rust)](Cargo.toml)
[![Hosts](https://img.shields.io/badge/Hosts-Claude_Code_%7C_Codex_%7C_Antigravity_%7C_DSH-3B82F6)](crates/olem-host/src/installer.rs)
[![License](https://img.shields.io/badge/License-MIT_OR_Apache--2.0-8B5CF6)](THIRD_PARTY_NOTICES.md)

</div>

---

## 简介

Olem 是一个用 Rust 2024 编写的本地代码智能引擎，编译为**单个零运行时依赖的二进制文件**。它通过紧凑的 stdio MCP 协议、轻量生命周期 Hook 与仓库级守护进程，为 AI 编程宿主提供四类能力：

| 能力 | 说明 |
| :--- | :--- |
| **代码检索** | 一次调用批量执行词法、正则、AST 查询与符号大纲，会话内自动读去重 |
| **影响面分析** | 跨文件调用链、接口动态分发、Git 历史共变与函数内逆向切片 |
| **事务编辑** | 多文件修改先在内存合并并通过语法门禁，再以可恢复事务原子落盘 |
| **隔离验证** | 在写时复制快照中运行测试，OS 级写围栏保护原工作区 |

支持的宿主：**Claude Code**、**Codex CLI**、**Google Antigravity**、**DeepSeek Harness (`dsh`)**。

### 设计目标

- **控制上下文开销**：合并多次检索为一次调用；折叠构建噪音、脱敏凭据；大输出转存本地索引，只返回摘要与取回句柄。
- **减少漏改返工**：修改前给出调用者、受影响测试与隐式耦合文件（如 Rust DTO 与 SQL 迁移脚本）。
- **保证工作区安全**：语法损坏的修改不会写盘；崩溃可恢复且不覆盖用户的并发修改；测试不会污染原仓库。
- **保持工具定义精简**：按运行模式裁剪工具集，所有 Schema 兼容 Gemini `FunctionDeclaration`。

---

## 架构

![Olem 系统架构](assets/olem-architecture.svg)

工作区由 9 个 crate 组成，静态链接 SQLite（WAL + FTS5）、QuickJS、Oxc 与 10 种 Tree-sitter 语法，最终产出单个 `olem` 可执行文件。

| Crate | 职责 | 关键实现 |
| :--- | :--- | :--- |
| `olem-proto` | 协议与公共基础 | MCP / IPC 数据模型、编码与换行识别、Git 工作树发现、许可证审计 |
| `olem-store` | 持久化存储 | SQLite WAL 单写队列、Porter + Trigram 双分词 FTS5、AST 缓存、遥测账本 |
| `olem-graph` | 检索与影响面 | Tree-sitter + `ast-grep`、Rust / TS / JS / Go / Java / Python / C++ / SCIP 调用图、多语言逆向切片、Git 共变挖掘 |
| `olem-firewall` | 上下文防火墙 | 敏感路径拦截、凭据脱敏、日志折叠、大输出溢出摘要、U 型注意力排序 |
| `olem-edit` | 事务化编辑 | 符号 / 容错块替换、落盘前 AST 门禁、`fsync` 事务日志与重启恢复、推理侧车 |
| `olem-verify` | 隔离验证 | CoW 快照、Seatbelt / Landlock 写围栏、DAP 失败快照、并行变异测试 |
| `olem-sandbox` | TS 编排沙箱 | Oxc 转译、独立 QuickJS Worker 进程、双层堆配额与两级超时 |
| `olem-host` | 服务与接入 | 多工作树守护进程、MCP 服务、四宿主安装器 |
| `olem-cli` | 命令行入口 | Daemon / MCP / Hook / CLI 直调、`olem gain` 收益面板 |

---

## MCP 工具

| 工具 | 模式 | 作用 |
| :--- | :---: | :--- |
| `olem_explore` | 全部 | 批量检索、文件大纲、符号 / 行范围读取、溢出结果分页取回 |
| `olem_apply` | 全部 | AST 门禁保护的多文件事务编辑，可内联触发验证 |
| `olem_verify` | 全部 | 快照隔离验证、失败诊断快照、变异测试 |
| `olem_impact` | `full` / `ultra` | 影响面、受影响测试、Git 共变与逆向切片 |
| `olem_code_mode` | `full` / `ultra` | 在只读沙箱中运行 TypeScript 脚本编排多步查询 |

### `olem_explore` · 批量探索

- L0 项目地图优先列出业务符号（跳过 `from` / `fmt` 等通用方法），`other:` 先列源码目录，根目录文件置后，锁文件与图片等归并为 `+N meta/asset files`。

- 单次最多 **20 条查询**（词法、正则、`ast-grep` 模式、Git 只读状态、`spill_id` 取回）与 **40 个文件大纲**。
- 内置 10 种语言：Rust、TypeScript、TSX、JavaScript、Python、Go、Java、C、C++、Bash。
- 支持 `path#Symbol` 符号切片与 `path:start-end` 行范围读取。追加 `?fresh` 可强制返回当前源码，例如 `src/lib.rs:51-150?fresh`。
- 响应按宿主总预算自适应收敛（DSH 7.7 KB、Antigravity 9.5 KB、Claude Code 46 KB）：先对匹配、大纲与 Git 输出做结构化降级，再对读取内容小文件优先放行、必要时截断或改为大纲；超出预算的范围以可直接复制的 `read_files` 列出，不再整体溢出到 FTS5。
- 同一会话再次读取已显示的源码时，Olem 会比较脱敏、行号、表头和分隔符所占的字节。只有提示更短时才显示 `[Cache Hit]`。部分重叠至少需要连续 8 行。立即重读刚用提示省略的行会返回源码。
- 文件改动后，Olem 可从已有文档缓存核对同一路径的新旧版本，复用两端连续相同且已显示的行。表头给出当前行号和 `rev`，提示给出旧版来源。旧文档已被移除或无法核对脱敏结果时，会重新显示源码。
- 守护进程在同一 IPC 连接上收到客户端确认后才登记已读。影响分析和失败诊断的附加源码只登记最终保留的行。确认只覆盖 Olem 客户端收到的响应，无法判断外部宿主是否已读取标准输出。
- 结果较少时，匹配行带所在符号标记（`[→L结束行]` 或 `@ 符号 L起-止`），便于下一步直接读取 `path#Symbol`；带 `path` / `glob` 限定却零命中的查询，会提示其他位置的少量命中。
- 切片使用 `行号|代码` 格式，表头携带 `rev=xxxxxx` 内容版本。

### `olem_impact` · 影响面分析

| 分析 | 说明 |
| :--- | :--- |
| 静态调用者 | 基于 Rust / TypeScript / JavaScript / Go / Java / Python / C++ 与 SCIP 的二跳调用图，区分精确边与推断边 |
| 动态分发 | Trait / Interface 实现候选 |
| Git 共变 | 扫描最近 1,000 次提交（跳过改动超过 30 个文件的提交），支持度 ≥ 3 且条件概率 ≥ 0.75 时报告；前 3 组附带最近 2 次共变提交中共变文件的改动片段，无需再执行 `git show` |
| 逆向切片 | 从报错行或目标变量沿控制依赖与定值-引用链回溯，保留原始行号 |
| 修复线索 | 召回同一符号"测试失败 → 修复通过"的历史记录，最多 2 条脱敏提示 |

### `olem_apply` · 事务编辑

1. **内存合并**：所有文件的修改先在内存中完成，保留原编码、换行与文件权限。
2. **语法门禁**：Tree-sitter 检测到新增 `ERROR` / `MISSING` 节点时，全部目标文件保持不变，并返回出错位置附近的源码。
3. **事务落盘**：写入 `Prepared` 日志 → 临时文件 `fsync` → 复核磁盘版本 → 原子 `rename`。
4. **崩溃恢复**：重启时按哈希核对，只回滚本事务写入的内容，不覆盖用户的并发修改。

支持按行范围编辑 `{path,start_line,end_line,rev,replacement}`，无需重复旧文本；`rev` 取自切片表头，文件已变化时拒绝并提示重新读取。

支持 `verify="affected" | "full"` 一步完成编辑与验证；可选接入本地推理侧车执行 `draft` 快速合并。

### `olem_verify` · 隔离验证

| 特性 | 说明 |
| :--- | :--- |
| 快照隔离 | macOS 使用 APFS `clonefile`，Linux 使用 reflink / 复制；原仓被并发修改时标记 `tainted_by_concurrent_edit` |
| 写围栏 | macOS Seatbelt、Linux Landlock；默认拒绝写入 `$HOME` 与原仓路径 |
| 失败诊断 | 自动附加 `lldb-dap` / `codelldb` 抓取不超过 5 层栈帧、2 层变量、1.5 KB 的脱敏快照；不可用时退回 `RUST_BACKTRACE=1` + 静态切片 |
| 变异测试 | `ultra` 模式下对核心目录生成最多 4 个变异体，在独立副本中并行执行（单个限时 3 秒），输出 `Killed` / `Survived` / `Timeout` / `EquivalentCandidate` |

### `olem_code_mode` · TS 编排沙箱

用 Oxc 将 TypeScript 转译为 JS，在独立的 QuickJS 进程中调用只读 `olem.*` SDK，一次往返完成多步查询与聚合。

| 限制 | 取值 |
| :--- | :--- |
| JS 堆配额 | 64 MB |
| 总托管内存配额 | 128 MB |
| 协作中断 | 500 ms |
| 进程强杀 | 650 ms |

---

## 宿主接入

| 宿主 | 写入的配置 | 集成方式 |
| :--- | :--- | :--- |
| **Claude Code** | `.mcp.json`、Hook、受管规则 | `SessionStart` 注入 L0 项目地图；`PreToolUse` 改写简单搜索命令；`PostToolUse` 与 `PreCompact` 维护会话状态；MCP 条目带 `alwaysLoad`，工具随会话直接加载，省去一次 `ToolSearch` |
| **Codex CLI** | `.codex/config.toml`、`AGENTS.md` | MCP 工具，外加 `olem exec`（日志蒸馏）与 `olem exec-slice`（逆向切片）CLI 降级 |
| **Antigravity** | MCP 配置、`PreInvocation` Hook、规则 | 识别 `/compact` 后重置读去重状态并注入连续性账本；检测到二进制更新时空闲退出 |
| **DeepSeek Harness** | `.dsh/olem.patch.yml`、`AGENTS.md`、`.dsh/skills/olem/SKILL.md` | 通过 MCP `initialize.instructions` 注入 L0 地图；`--dsh-profile` 可写入 Profile，保留 `!!js` 标签与注释 |

安装与卸载均为幂等操作，只改动 Olem 管理的条目，保留用户已有配置。

安装时，每个宿主的配置文件一起处理。已有文件在替换前会备份到同目录的 `.olem.bak` 文件。若写入失败，安装器会逆序恢复配置和旧备份，保留检测到的并发修改并报告未能恢复的路径。项目级 DSH 安装指定的 `--dsh-profile` 也在同一组内。可用 `--dry-run` 预览。

回滚范围限于单个宿主的安装配置，不包括全局二进制准备、其他宿主和卸载。若进程被强制终止或机器断电，安装器不会在下次启动时自动恢复配置。

### 上下文防火墙

- 拦截 `.env*`、私钥等敏感文件，脱敏输出中的 API Key / Token。
- 折叠编译过程与已通过用例的日志噪音，并折叠连续的近似重复行（数字 / 十六进制差异）；超出 8 KB 溢出之前，先以 panic / 断言为锚点保留失败窗口。
- 超过 **8 KB** 的输出存入 SQLite FTS5，向模型返回约 4 KB 摘要与 `spill_id`。
- 结果按 U 型注意力排序：首部为签名变化与首个错误，中部为代码摘录，尾部为关联测试。

### `olem gain` 收益面板

读取本机宿主日志，统计 Token 用量、缓存命中率与节省成本，并标注数据来源：

| 标记 | 含义 |
| :--- | :--- |
| `measured` | 服务商返回的实测值 |
| `estimated` | 按本地字节数折算的估算值 |
| `missing` | 宿主未记录 |

Antigravity 采用双层解析：L1 增量扫描 `transcript.jsonl`，剔除回退分支与压缩摘要，并归因缓存失效原因（`model_switch` / `idle_ttl` / `prefix_break`）；L2 只读解析 `.db` 补充首字延迟与思考 Token。

---

## 快速开始

### 1. 一键安装与交互式宿主勾选（推荐）

以下任一方式均会自动安装预编译单二进制（无需本机安装 Rust 工具链），并自动检测本机已安装的 **Google Antigravity**、**Claude Code**、**Codex CLI** 与 **DeepSeek Harness (`dsh`)**，进入交互式多选列表由你手动勾选需要接入的工具（`↑/↓` 移动、`Space` 勾选、`a` 全选、`d` 仅已检测、`Enter` 确认、`q`/`Esc` 取消）：

#### 方式 A：通过 npm / `npx`（跨平台零配置）

```bash
# 下载平台原生二进制并打开交互式宿主勾选向导
npx -y @olemer/cli setup

# 或全局安装以便日常终端直调与升级
npm install -g @olemer/cli
olem setup

# CI / 非交互式环境自动配置已检测到的宿主（或用 --host 指定）
olem setup --yes
olem setup --host agy,claude
```

#### 方式 B：一键 Shell / PowerShell 脚本

**macOS / Linux：**
```bash
# 交互式检测已安装开发工具并手动勾选需要配置的宿主
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh

# 非交互式 / CI：自动配置已检测工具，或显式指定宿主
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh -s -- --yes
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh -s -- --host agy,claude
```

**Windows (PowerShell)：**
```powershell
# 交互式检测已安装开发工具并手动勾选需要配置的宿主
irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex

# 非交互式 / CI：自动配置已检测工具，或显式指定宿主
$env:OLEM_YES='1'; irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
$env:OLEM_HOSTS='agy,claude'; irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
```

#### 方式 C：Homebrew Tap（macOS / Linux）

```bash
brew install SuperGness/tap/olem
olem setup
```

#### 方式 D：`cargo-binstall` 或从源码编译

```bash
# 通过 cargo-binstall 直接拉取预编译 Release 包（免编译）
cargo binstall olem-cli
olem setup

# 或从源码构建（需要 Rust 1.96+，Edition 2024）
cargo build --release -p olem-cli
./target/release/olem setup
```

### 2. 环境自检与宿主接入管理

#### 全局模式 vs 单仓库（团队共享）模式

```bash
# 查看 PATH、5 工具 Schema 预算、各宿主配置状态与守护进程健康度
olem doctor

# 交互式检测并手动勾选需要配置的宿主（--yes 自动确认已检测宿主，--host 指定宿主，--all 配置全部）
olem setup --mode full
olem setup --host agy,claude --mode full

# 仅针对单个宿主执行全局安装 / 交互式卸载
olem install --global --host agy --mode full
olem uninstall                         # 交互式检测已配置宿主并手动勾选卸载
olem uninstall --host agy,claude       # 指定宿主卸载（保留用户原有配置）
olem uninstall --all --yes             # 非交互卸载全部已配置宿主

# 团队项目级接入（写入目标仓库配置，支持 --dry-run 预览变更）
olem install --host claude --target-dir /path/to/repo --mode full
olem install --host codex --target-dir /path/to/repo --mode full
olem install --host agy --target-dir /path/to/repo --mode full
olem install --host dsh --target-dir /path/to/repo --mode full
dsh web --patch /path/to/repo/.dsh/olem.patch.yml

# 单仓库卸载（仅移除 Olem 受管条目，完整保留用户原有配置）
olem uninstall --host claude --target-dir /path/to/repo
# 检查更新 / 自升级并自动刷新已配置宿主的受管规则（保留各宿主原有模式）
olem update --check
olem update
```

#### 一键卸载脚本（交互式勾选宿主、二进制与缓存）

**macOS / Linux：**
```bash
# 交互式勾选需要移除的宿主配置、olem 二进制与缓存（保留宿主内个人配置）
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh

# 非交互卸载已配置宿主与二进制（加 --purge 同时清理缓存与 ~/.config/olem）
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh -s -- --yes
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh -s -- --host claude --keep-binary
```

**Windows (PowerShell)：**
```powershell
# 交互式勾选需要移除的宿主配置、olem.exe 与缓存（自动清理 User PATH）
irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex

# 非交互卸载（$env:OLEM_PURGE='1' 同时清理缓存与配置）
$env:OLEM_YES='1'; irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex
```

### 运行模式

| 模式 | 工具 | 适用场景 |
| :--- | :--- | :--- |
| `lite` | `explore` / `apply` / `verify` | 最小上下文占用 |
| `full`（默认） | 全部 5 个工具 | 日常开发 |
| `ultra` | 全部 5 个工具 + 核心目录变异测试 | 核心模块的高可靠修改 |

### 命令行

| 命令 | 用途 |
| :--- | :--- |
| `olem setup` | 检测本机已安装宿主并提供交互式多选配置（支持 `--host`、`--all`、`--yes`、`--mode`、`--dry-run`） |
| `olem update` | 检查并自升级 `olem` 二进制（SHA-256 校验 + 原子替换 + 仅刷新已配置宿主，别名 `upgrade`，支持 `--check`、`--version`、`--force`、`--no-refresh`、`--dry-run`、`--json`） |
| `olem doctor` | 自检二进制 `PATH`、MCP Schema 预算、四宿主配置状态与守护进程版本健康度 |
| `olem mcp` | 启动 stdio MCP 服务（`--global` 启用跨仓库动态路由） |
| `olem daemon` / `status` / `stop` | 管理仓库级守护进程 |
| `olem explore` | 批量检索与符号大纲 |
| `olem apply` | 执行 JSON 描述的事务编辑 |
| `olem verify` | 快照隔离验证 |
| `olem exec` | 经防火墙执行命令（脱敏、折叠噪音、保留失败详情） |
| `olem exec-slice` | 计算函数内逆向切片 |
| `olem install` / `uninstall` | 宿主接入管理（支持交互式勾选、`--host` 多宿主、`--all`、`--yes`、`--global` 或 `--target-dir`） |
| `olem gain` | 查看 Token 与缓存收益 |
| `olem gc` | 清理验证构建缓存并压缩数据库 |
| `olem audit-licenses` | 依赖许可证审计 |

示例：

```bash
# 批量检索 + 符号大纲
olem explore --root . \
  --lexical "VerifyScope" \
  --ast 'fn $NAME($$$ARGS) -> Result<$RET>' --lang rust \
  --outline crates/olem-host/src/mcp.rs

# 逆向切片
olem exec-slice --root . --path crates/olem-verify/src/lib.rs --line 145 --var scope

# 经防火墙运行测试
olem exec --root . -- cargo test --workspace

# 隔离验证受影响范围
olem verify --root . --scope affected --changed crates/olem-edit/src/lib.rs
```

### 配置

| 配置项 | 位置 | 说明 |
| :--- | :--- | :--- |
| 验证联网 | `~/.config/olem/config.toml` 的 `[verify] allow_network = true`，或 `OLEM_VERIFY_ALLOW_NETWORK=1` | 默认禁止联网；只能由用户本地开启，模型无法通过 MCP 参数放行 |
| 推理侧车 | `<repo>/.olem/config.toml` 的 `[sidecar]`，或 `OLEM_SIDECAR_URL` / `OLEM_SIDECAR_BACKEND` / `OLEM_SIDECAR_MODEL` | 支持 vLLM、SGLang、MLX、MindIE 与 OpenAI 兼容接口；未配置时自动隐藏 `draft` / `warp_grep` 参数 |
| SCIP 索引 | `OLEM_SCIP_PATH` | 指定外部 SCIP 索引以增强调用图 |

---

## 测试与评估

[功能与性能测试方案](docs/benchmark.md) 包含四宿主配对实验、功能验收、引擎基准、随机排期和结果判定方法。

## 平台支持

| 平台 | 守护进程通信 | 验证隔离 | 写围栏 |
| :--- | :--- | :--- | :---: |
| macOS (`aarch64` / `x86_64`) | Unix Domain Socket + `flock` | APFS `clonefile` | Seatbelt |
| Linux (`x86_64` / `aarch64`) | Unix Domain Socket + `flock` | reflink / 复制快照 | Landlock（内核 ≥ 5.13） |
| Windows (`x86_64` / `aarch64`) | Named Pipe + `LockFileEx` | 快照目录 + Win32 Job Object | 无（`write_fenced=false`） |

## 已知限制

- **深层语义分析**：Rust / TypeScript / JavaScript / Go / Java / Python / C++ 均已提供原生跨文件调用图、接口/继承多态候选与函数内逆向切片；其中纯 Tree-sitter 推断边明确标注为 `inferred`，如需编译器级精确边可额外通过 `OLEM_SCIP_PATH` 叠加 SCIP 索引（如 `scip-go`、`scip-java`、`scip-python`、`scip-clang`）。
- **验证耗时**：快照验证与 `ultra` 变异测试会增加单次工具调用的本地耗时，简单改动建议使用 `full` 模式。
- **macOS DAP 附加**：需要执行 `DevToolsSecurity -enable`，否则自动退回静态诊断。
- **推理侧车**：仅支持本地明文 HTTP/1.1，远程 HTTPS 服务需经本地反向代理。
- **Antigravity L2 解析**：依赖宿主未公开的数据结构，格式变化时自动退回 L1 解析。
- **外部文件变更**：绕过 Olem 的磁盘修改依赖 FSEvents / inotify 刷新索引，不支持文件事件的环境退回到 250 ms 元数据租约。

---

## 发布新版本

在干净的 `main` 分支上运行，需安装 Node.js 和 Rust 1.96+，并具备远程仓库的推送权限。

```bash
node scripts/release.mjs 0.1.2
# 使用 SSH 推送
node scripts/release.mjs 0.1.2 git@github.com:SuperGness/olem.git
```

脚本同步 `Cargo.toml` 和 `Cargo.lock`，创建版本提交和 Git 标签，并一起推送到远程。推送失败后可以用同一条命令重试。六个平台全部通过检查后才会发布。 [GitHub Actions](https://github.com/SuperGness/olem/actions)

---

## 许可证

本项目采用 [MIT OR Apache-2.0](Cargo.toml) 双许可证。依赖许可证可通过 `olem audit-licenses` 审计，第三方声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
