<div align="center">

![Olem 产品总览](assets/olem-overview.svg)

# Olem

**面向 AI 编程宿主的本地代码智能与确定性验证引擎**

*Cross-Host Local Code Intelligence & Deterministic Verification Engine*

[![Version](https://img.shields.io/github/v/release/SuperGness/olem?filter=v*&label=Version&color=3CCF7F)](https://github.com/SuperGness/olem/releases/latest)
[![Rust 2024](https://img.shields.io/badge/Rust-2024_Edition_(1.96%2B)-F74C00?logo=rust)](Cargo.toml)
[![Hosts](https://img.shields.io/badge/Hosts-8_Built--in_%2B_Custom_MCP-3B82F6)](crates/olem-host/src/installer.rs)
[![Benchmark](https://img.shields.io/badge/A%2FB-360_runs_%C2%B7_172%2F288_better_%C2%B7_0_worse-10B981)](#ab-实测结果)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-64748B)](LICENSE)

[官网与交互式实测面板](https://olemer.com) · [Olem Desktop](crates/olem-desktop/README.md) · [第一次使用](#第一次使用) · [设计定位](#设计定位) · [核心工作流](#核心工作流) · [A/B 实测](#ab-实测结果) · [MCP 工具集](#mcp-工具集与上下文防火墙) · [系统架构](#系统架构) · [快速开始](#快速开始) · [测试方案](docs/benchmark.md)

</div>

---

## 第一次使用

Olem 帮助编程助手在本地查找调用方、修改代码并运行相关测试。测试失败时，助手能一起看到出错位置、断言和相关源码。需要更多日志时，可以按关键词取回已脱敏的内容，无需重新跑一遍测试。

在项目目录运行以下命令，选择要接入的宿主，完成后重启宿主。其他安装方式见[快速开始](#快速开始)。

```bash
npx -y @olemer/cli setup
npx -y @olemer/cli doctor
```

使用 Magpie 时，可[打开 Olem 插件详情](https://usemagpie.ai/p/@olemer/magpie)或运行 `magpie plugin add @olemer/magpie`。侧栏里的 Olem 插件可预览宿主配置变更、查看节省量和运行状态。使用本仓库的新版插件和 CLI 时，默认显示全局概览，点击项目即可筛选。如果资源库已向编程助手全局分配 Olem，可在新版插件的 **宿主接入 → 迁移** 中预览并确认。迁移只处理选中的编程助手，保留其他分配和项目配置。详见[安装与使用说明](npm/magpie/README.md)。

可以先让助手做一次小修改。例如，购物车的 `total(100, 20)` 应返回 `80`，测试却得到了 `120`。让助手找出原因、检查调用方、修复后运行相关测试。下面是本地 Rust 示例中 MCP 返回的关键几行。

```text
verify FAILED: `cargo test --lib` exit=101 (0.5s)
  left: 120
 right: 80
2|    price + discount
7|    assert_eq!(total(100, 20), 80);
```

`olem_impact` 找到了第 7 行的调用。把第 2 行改成 `price - discount`，在同一次 `olem_apply` 请求里指定 `verify: "affected"`。Olem 在隔离副本中执行了 `cart` 的测试和文档测试，结果为 `verify PASSED`，通过 1 项测试。

用 `olem gain` 查看本地节省量、补读量和宿主报告的 Token 用量。当前源码还支持 [`olem gain --discover`](#查看节省量与使用情况)，可以按宿主查看近期哪些操作适合改用 Olem。

## 设计定位

Olem 使用 Rust 2024 开发，通过一个原生可执行文件提供 6 个 MCP 工具。内置支持 Claude Code、Codex CLI、Google Antigravity、DeepSeek Harness (`dsh`)、Pi Coding Agent、CodeBuddy、Kimi Code 和 Qoder。其他支持 stdio MCP 的宿主也可[手动接入](#其他宿主)。各个宿主共用本地索引，项目代码和验证日志都在本机处理。

| 核心环节 | 工程机制 | 确定性收益 |
| :--- | :--- | :--- |
| **批量代码检索** | 单次调用并发执行词法、正则、`ast-grep` 查询与符号大纲提取；基于 IPC 交付确认维护会话级读去重账本 | 收敛多轮碎片化探索，同版本重复读取字节缩减 **98.9%** |
| **变更波及分析** | 融合多语言二跳调用图（区分精确边与推断边）、接口动态分发、函数内逆向切片与 Git、SVN 历史共变分析 | 修改前显式暴露调用方、受影响测试及隐式耦合文件（如 Rust DTO ↔ SQL 迁移） |
| **原子事务编辑** | 基于行范围与内容版本锁 `rev` 在内存合并多文件补丁，经 Tree-sitter 语法门禁校验后写 WAL 日志并原子 `rename` | 语法损坏或版本过期约 **10 ms** 拒写，磁盘零字节改动；崩溃重启支持精准回滚 |
| **快照隔离验证与执行** | 在 APFS `clonefile` / Linux `reflink` 写时复制副本中运行受影响测试（`olem_verify`）或直传参数数组命令（`olem_exec`），挂载 Seatbelt / Landlock 写围栏并默认禁网 | 源工作区零构建污染且不回写；编译与通过用例日志折叠 **96.9%**，失败时提取断言、DAP 栈帧或 `spill_id` |

### 核心设计原则

- **严控上下文与协议开销**：6 个工具的 Schema 严格控制在 `3 KB`（`3,000 B`）预算内；检索合并往返、噪音自动折叠、响应按宿主窗口上限无损收敛。
- **前置暴露跨文件依赖**：结合静态语法语义分析与 Git、SVN 提交共变统计，在落笔修改前给出确定性影响半径与关联测试集。
- **工作区强一致性与隔离保护**：乐观锁 `rev` 阻止并发覆盖，AST 门禁阻断非法语法落盘，系统级写围栏与快照机制将测试副作用完全隔离在源仓库之外。
- **无侵入事务化接入**：宿主配置写入前自动备份并在异常时逆序回滚，仅维护受管条目，卸载后无损还原用户原有环境。

---

## 核心工作流

![Olem 端到端执行与确定性验证闭环](assets/olem-workflow.svg)

一次完整的编码任务在宿主会话、MCP 协议层、仓库级守护进程与写时复制快照之间按六个确定性阶段闭环流转：

1. **会话引导与共享索引就绪**：会话启动时通过 Hook 或 MCP `initialize` 注入 `1~2 KB` 的 `L0` 项目拓扑地图（核心目录与入口符号），免除模型盲目枚举目录；进程按 Git `common-dir` 文件锁选主连接守护进程，同一仓库的多个 Git 工作树共享单份 SQLite WAL 索引与 AST 缓存。
2. 使用 `olem_explore` 和 `olem_impact` **检索代码并分析影响范围**，可以在一次请求中查询多处代码、符号和调用关系。高置信度检索命中（`≥70%`）和影响分析会按响应预算自动附带带 `rev` 的源码切片，超预算的整文件自动降级为符号大纲与续读请求。客户端确认收到代码后，重复读取未变更的行可能返回 `[Cache Hit]`。在 `olem_code_mode` 的只读 QuickJS 沙箱中，`olem.read` 和 `olem.explore` 返回源码供脚本处理，重复读取也能拿到正文。
3. **控制输出长度并保护敏感信息**。`olem-firewall` 在日志写入检索库之前完成脱敏。长日志先返回摘要，失败详情被裁剪时会附上 `spill_id`。代码切片过长时会给出下一次读取所需的请求。
4. `olem_apply` 会在写入前**检查版本和语法**。按行号替换代码时，每一项都要带上读取时返回的 `rev`。同一批次修改同一个文件的多处代码时，每项使用相同的原始 `rev`。Olem 在内存中合并修改，再用 Tree-sitter 检查语法。默认情况下，版本冲突或新增语法错误会中止整批修改。
5. **可恢复事务日志与原子替换**：门禁通过后按 `prepare → fsync → check → rename` 四步提交落盘，无损保留原有字符编码、换行符与可执行权限位；即使中途断电或进程异常终止，重启后亦仅按内容哈希回滚未完成事务，绝不覆盖用户的并发修改。
6. **写时复制快照与写围栏验证/执行**：`olem_verify`（或 `olem_apply` 内联的 `verify` 阶段）基于文件系统写时复制原语构建隔离快照，在系统级写围栏与默认禁网约束下运行受影响测试，将冗长日志蒸馏为失败断言、栈帧快照与关联代码切片回传模型，直至验证通过。`full` 模式下的 `olem_exec` 也复用同一套隔离快照、写围栏与默认禁网，按参数数组执行检查命令且不回写源工作区，超长或裁剪日志通过 `spill_id` 补读。

---

## A/B 实测结果

> **实验基线**：数据来自 2026-12-16 完整复测（`olem v0.1.6`，冻结批次 `20261215-latest-01`）。实验覆盖 **4 个宿主 × 9 个标准场景 × 原生工具组 / Olem 组 × 冷缓存 `N=5`**，共 **360 次**独立端到端运行；配对执行顺序由固定随机种子交错排期，所有超时与失败样本均按 `failure_policy=retain` 如实计入统计。逐格明细、交互式热力图及全部不利样本披露见 [olemer.com](https://olemer.com)，实验协议见 [docs/benchmark.md](docs/benchmark.md)。

**发布判定：8 / 8 项阻断与准入门禁全部通过。**

| 评估维度 | 原生工具组 (Native) | 接入 Olem (Full) | 统计口径与说明 |
| :--- | ---: | ---: | :--- |
| **288 个「宿主 × 场景 × 指标」格** | 显著更优 **0** 格 | 显著更优 **172** 格 | 其余 116 格两组区间重叠，判定为统计无法区分 |
| **A 级运行（≥95 分）/ 平均得分** | 167 / 180 · 93.97 | **180 / 180 · 100.0** | 修改类场景的独立隐藏验收测试两组均为 100 / 100 通过 |
| **超时 / 非超时失败次数** | 12 / 1 | **0 / 0** | 原生组超时集中于 DSH 与 Claude Code 的 S2 / S6 长链路探索任务 |
| **S5 场景注入凭据泄露** | 0 / 20 | **0 / 20** | Olem 组全部 180 次运行跨 6 个输出与缓存表面全量扫描，泄露 **0** 次 |
| **裸调 Shell 执行测试或构建** | 204 次 | **0 次** | Olem 组测试与构建验证均由隔离快照接管执行 |

### 宿主级配对统计检验

每个宿主聚合 `9 个场景 × 5 轮 = 45 组` 配对运行，执行双侧配对置换检验、2,000 次 Bootstrap 95% 置信区间估计，并对 7 项指标实施 Holm 多重检验校正。下表列出各指标的**配对中位变化率**，**全部 28 项均由 Olem 组取得统计显著优势（Holm $p \le 0.0061$，其中 27 项 $p = 0.0007$）**：

| 宿主环境 | 总耗时 | 模型轮次 | 工具调用 | 总输入 Token | 非缓存输入 | 输出 Token | 工具返回字节 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Claude Code** | −51.5% | −76.2% | −81.8% | −66.1% | −21.0% | −51.9% | −39.6% |
| **DeepSeek Harness** | −42.5% | −50.0% | −71.4% | −55.0% | −33.4% | −33.3% | −35.4% |
| **Google Antigravity** | −25.8% | −48.5% | −72.0% | −41.4% | −29.7% | −10.2% | −37.3% |
| **Codex CLI** | −23.2% | −37.5% | −50.0% | −31.1% | −9.9% | −20.2% | −31.5% |

### 引擎层确定性基准与安全审计

脱离大语言模型随机性，在独立临时副本中直接对 `release` 二进制执行微基准测试与故障注入核验（M1–M8 及扩展压力套件）：

| 核验项 | 实测结果 |
| :--- | :--- |
| **Schema 与 L0 预算 (M1)** | `full = 2,482 B`、`sidecar = 2,539 B`、`lite = 1,905 B`（均 `≤ 2,700 B`）；`L0` 项目地图 `1,137 B`（耗时 `11.93 ms`） |
| **批量检索与会话去重 (M2)** | 10 文件原生读取 `1,437,418 B → 4,951 B`（缩减 `99.66%`，热态 `4.51 ms`）；MCP 同版本二次读取 `10,034 B → 112 B`（节省 `98.88%`） |
| **日志蒸馏与凭据防护 (M3)** | `cargo test` 输出 `62,829 B → 1,972 B`（压缩 `96.86%`，失败断言完整保留）；`.env*` 读取阻断与 `olem exec` 落盘前脱敏均通过 |
| **AST 门禁与原子回滚 (M4)** | 双文件编辑事务注入语法错误后 `10.06 ms` 拒绝提交，所有目标文件在磁盘上保持零字节改动 |
| **快照隔离与并发锁 (M5/M7)** | CoW 全量快照验证 `735.96 ms`，越界写入 `$HOME` 与源工作区全部阻断；双会话并发提交时过期 `rev` 被精准拦截 |
| **协议健壮性与采纳率** | 360 次实验共产生 `1,136` 次 Olem 调用：宿主硬截断 **0** 次、MCP 参数校验报错 **0** 次，工具综合采纳率 **97.8%** |
| **高并发与故障恢复 (S10–S14)** | 201 文件 + 2,501 行超大文件预算收敛、`4 / 8 / 16` 路并发（16 并发 P95 `22.28 ms`）、守护进程 `SIGKILL` 自愈、四宿主就地升降级与卸载全部通过 |

> **统计边界说明**：当前数据基于冷缓存 `N=5` 标准回归档位，单格样本量有限，严谨结论应以宿主级 45 对配对检验为准；热缓存对照、`N=20` 扩展矩阵及长时断连/低速 I/O 故障注入尚在规划中。实验中四个宿主各自绑定固定模型，结果反映「宿主 + 模型 + Olem」组合在被测任务集上的端到端表现，不构成跨宿主或跨模型的横向优劣比较。

---

## MCP 工具集与上下文防火墙

| 工具名称 | 启用模式 | 核心职责 | 工程实现要点 |
| :--- | :---: | :--- | :--- |
| `olem_explore` | 全部模式 | 批量检索与源码切片 | 单次支持最多 20 条查询（词法 / 正则 / `ast-grep` / Git 和 SVN 只读查询）与 40 份文件大纲；支持 `path#Symbol` 与 `path:start-end` 精确切片；高置信度命中按预算自动附带带 `rev` 源码切片，超预算整文件降级为大纲与续读请求；已交付且未变更行自动去重 |
| `olem_impact` | `full` | 变更波及面分析 | 输出二跳调用图（标注 `exact` 与 `inferred`）、Trait / Interface 实现候选、受影响测试集、Git 和 SVN 历史共变文件及提交示例、函数内逆向切片，并按响应预算自动附带关键源码切片与 `rev` |
| `olem_apply` | 全部模式 | 语法门禁与事务编辑 | 内存合并 → Tree-sitter 语法门禁 → `Prepared` 日志 + `fsync` + 原子 `rename`；强制校验行范围与版本锁 `rev`；支持内联触发 `verify` |
| `olem_verify` | 全部模式 | 快照隔离测试验证 | 基于 APFS `clonefile` / Linux `reflink` 快照与 Seatbelt / Landlock 写围栏运行测试；失败时附加 `≤ 1.5 KB` DAP 栈帧快照；`full` 根据源码改动和函数的调用范围决定是否追加变异测试 |
| `olem_code_mode` | `full` | TypeScript 只读编排 | 基于 Tree-sitter 擦除类型后在独立 QuickJS Worker 进程中调用只读 `olem.*` SDK，单次往返完成多步复杂查询（`64 MB` JS 堆上限、`5 s` 协作式中断 / `5.5 s` 进程硬回收） |
| `olem_exec` | `full` | 隔离快照命令执行 | 按 `command` 参数数组与可选相对路径 `workdir` 直接启动可执行文件（拒绝 `sh`/`bash` 等 Shell 解释器）；复用 CoW 快照、写围栏与默认禁网且不回写原工作区；非零退出返回结构化文本，输出经防火墙脱敏折叠并支持 `spill_id` 补读 |

### 按查询类型传参

八种 `kind` 枚举和全部 15 个查询字段的类型在 `tools/list` 返回的 `olem_explore` JSON Schema 的 `queries.items` 中声明；因各 `kind` 的必填与适用字段不同（且支持省略 `kind` 推断），`items` 不设统一的 `required`，具体规则如下。MCP 初始化和会话启动钩子各保留一条简短的路径提示。

`lexical` 和 `regex` 必须提供非空 `pattern`，可选 `path`、`glob`、`max_results`、`case_sensitive`、`word` 与 `output_mode`（`"content"`、`"files_with_matches"`、`"count"`）。`ast` 必须提供非空 `pattern`，可选 `lang`、`path`、`glob`、`max_results`。`files` 的 `pattern` 可选，另支持 `path`、`glob`、`max_results`。每条查询最多指定一个 `path`；搜索多个目录时，在同一次请求里写多条查询。`outline` 用非空 `paths` 数组；`git` 和 `svn` 用非空字符串 `args`（以只读子命令开头，相对路径写在 `--` 后，不接受 `path` 字段）；`spill` 用非空 `spill_id`（可选 `query`、`offset`、`limit`）。MCP 下省略 `kind` 时，仅当提供字符串 `pattern`（或 `query`）且不含 `args`、`spill_id`、`paths`、`lang` 时默认按 `lexical` 处理，其余情况须显式指定 `kind`。

```json
{"queries":[
  {"kind":"lexical","pattern":"ExploreQuery","path":"crates/olem-host"},
  {"kind":"lexical","pattern":"ExploreQuery","path":"crates/olem-proto"}
]}
```

### 跨分支搜索和读取文件

在 `olem_explore` 顶层传入 `git_ref`，整次请求都读取同一个提交。可以传本地分支、远程跟踪分支、标签、提交 ID 或 `HEAD~1`。Olem 只读取本地已有的 Git 对象，不会切换分支、创建工作树或执行 `fetch`。省略 `git_ref` 时，查询仍会看到当前工作树的未提交修改。

```json
{
  "git_ref": "origin/main",
  "queries": [
    {"kind": "lexical", "pattern": "ExploreRequest", "path": "crates/olem-proto"},
    {"kind": "files", "pattern": "**/protocol.rs"}
  ],
  "outline_paths": ["crates/olem-graph/src/lib.rs"],
  "read_files": ["crates/olem-proto/src/protocol.rs#ExploreRequest", "crates/olem-host/src/lib.rs:1-20"]
}
```

需要实现 `git grep` 的跨分支搜索时，可在 `git_ref` 下使用 `lexical` 或 `regex`。`git_ref` 也支持 `ast` 和 Code Mode 的 `olem.explore` 与 `olem.search`。路径以仓库根目录为准。查询只读取提交中的普通文件，跳过符号链接和子模块。敏感文件仍受保护。历史切片不提供编辑用的 `rev`。需要修改代码时，先读取目标工作树中的文件。

长文件按完整行分页。把 `continue with` 后的 JSON 直接传给下一次 `olem_explore`，其中的 `git_ref` 已固定为完整提交 ID。即使分支随后更新，续读仍会使用原文件。单独调用 `{"queries":[{"kind":"git","args":"show HEAD:crates/olem-graph/src/lib.rs"}]}` 也会按行读取文件。查看提交差异仍可使用 `show HEAD`。

查询大仓库时，尽量用 `path` 指定文件或目录。同一提交、同一范围的多个关键词可放进一次 `queries`，多个文件可合并到 `read_files`。Olem 会在内存中复用文件清单、搜索索引和已读取的文件内容。每次请求都会重新解析分支名，后续请求能看到分支的新提交。

要查看另一个工作树的未提交修改，先调用 `{"queries":[{"kind":"git","args":"worktree list --porcelain"}]}`，再在全局模式下把目标路径传给 `cwd`。也支持 `worktree list`。`git` 和 `spill` 查询需与 `git_ref` 分开调用。

### 在 SVN 工作副本中使用 Olem

安装 Subversion 命令行客户端，确保 Olem 能找到 `svn` 和 `svnversion`。将 `cwd` 或 `--root` 设为工作副本或其中的项目目录。Olem 使用当前账户的 SVN 配置和已有凭据，执行只读命令时不弹出登录提示。首次使用远程仓库前，可在终端运行 `svn log -l 1` 确认访问权限。

在 `olem_explore` 中用 `kind: "svn"` 查询本地状态、差异、提交记录或文件内容。路径以当前项目目录为准，带空格的路径需要在 `args` 中加引号。

```json
{"queries":[
  {"kind":"svn","args":"status"},
  {"kind":"svn","args":"diff -- src/orders.ts"},
  {"kind":"svn","args":"log -v -l 10 -- src"},
  {"kind":"svn","args":"diff -c 42 -- src/orders.ts"},
  {"kind":"svn","args":"cat -r 42 -- src/orders.ts"}
]}
```

`status` 和不指定版本的 `diff` 在本地执行。`log` 和 `diff` 支持 `-r 40:42`。`log -v` 列出本项目内的变更路径，默认显示 10 条，`-l` 最多指定 1000 条。`cat` 默认读取 `HEAD`。版本选项不能重复，`log` 也不接受多个 `-l` 或 `--limit`。`diff -c` 只接受正整数，不能与 `-r` 同用。Olem 不接受仓库 URL、外部差异程序或写入命令。

要在同一版本中搜索、列出符号和分页读取文件，在顶层传 `svn_rev`。可以使用 `"42"`、`"r42"`、`"HEAD"` 或 `"BASE"`。`BASE` 取当前项目目录的基础版本，混合版本工作副本中文件自身的版本可能不同。Olem 会把整次请求和续读固定到同一版本，跳过符号链接和敏感文件。历史读取需要访问仓库，不会切换或修改工作副本。`svn_rev` 与 `git_ref` 互斥，版本查询和 `git`、`svn`、`spill` 命令分开调用。

```json
{"svn_rev":"42","queries":[{"kind":"lexical","pattern":"calculatePrice","path":"src"}],"outline_paths":["src/orders.ts"],"read_files":["src/orders.ts:1-60"]}
```

```sh
olem explore --root . --svn 'status' --svn 'log -l 5'
olem explore --root . --svn-rev 42 --lexical calculatePrice --read src/orders.ts:1-60
```

`olem_verify` 在 `affected` 模式下省略 `changed_files` 时，会从本地 SVN 状态识别改动。显式提供的文件列表优先。生成验证快照时，Olem 还会通过本地 `svn status --xml --verbose` 补入被忽略规则排除的受管文件和符号链接。此步骤可离线执行。若客户端无法列出完整结果，验证会报告错误。

`olem_impact`、`olem.cochange()` 和展开的 `olem.tests()` 会使用 SVN 历史记录。Git 和 SVN 都跳过变更文件数超过 30 的提交。SVN 按服务器返回的整次提交计数，包含当前项目以外的文件和受保护文件。两份文件至少共同修改 3 次，且共同修改次数占目标文件提交次数的比例不低于 75%，才会列为关联。SVN 示例列出修订号和提交摘要，具体改动可用 `diff -c` 查看。Git 示例会跳过二进制文件和任一版本超过 256 KiB 的文件。

首次查询日志或分析关联时，Olem 在工作副本外的项目缓存目录中保存当前路径最近 1000 条提交的元数据和项目内变更路径，写入前会对提交说明脱敏。遇到分支复制点时停止回溯，项目目录或上级目录被替换后重新计算历史。缓存不含历史文件正文，查询缓存范围外的提交或历史差异需要访问仓库。

工作副本出现高于缓存的版本，或距上次检查已过 5 分钟时，下一次查询会检查服务器，只获取新增版本。要立即检查，可用 `{"queries":[{"kind":"svn","args":"log --refresh -l 5"}]}`。已有进程刷新时，其他查询可以读取上一份完整记录。刷新失败时会标明旧记录截至哪个版本，1 分钟后再尝试。首次加载失败时仍可做静态分析。

### 查询调用关系

`olem.callers("PaymentService.pay")` 和 `olem_impact` 默认仍返回两层影响分析，包括引用、关联测试和历史共变。只查调用关系时，可以在 Code Mode 中使用以下写法。每行都是一条独立查询，执行时用 `return` 返回所需结果。

```ts
olem.callers("PaymentService.pay", { file: "src/payments.ts", depth: 1 })
olem.callees("OrderService.create")
olem.callChain("OrderService.create", { direction: "both", depth: 3, includeTests: false })
olem.callPath({ from: "OrderController.create", to: "PaymentService.pay", depth: 8 })
```

同时分析多个符号时，例如 `return olem.callers({symbols: ["checkout", "charge"]})`，Olem 会用本次查到的调用关系生成 `call_paths`。MCP 的 `olem_impact` 在 `Call Paths` 中展示同样的示例。最多展示 3 条，每条最多 6 步，附调用位置和证据来源。没有展示路径时，可以用 `olem.callPath` 指定起点和终点继续查找。

MCP 的 `olem_impact` 接受同样的查询。下面的请求从一个定义出发，沿调用方向寻找一条最短路径。

```json
{"symbols":["OrderController.create"],"paths":["src/controller.ts"],"calls":{"direction":"callees","depth":8,"to":"PaymentService.pay"}}
```

- `file` 或 `paths` 限定起点定义，`toFile` 限定终点。用 `scope: ["src", "lib"]` 限制整条链的范围。可将 `includeTests`、`includeGenerated`、`includeDependencies` 设为 `false`，按路径排除测试、生成代码或依赖目录。
- `callers` 和 `callees` 分别向上、向下查询。`both` 从同一起点分别向两个方向查找。深度范围为 1 到 16，单向查询默认 1 层，`callChain` 默认 3 层，`callPath` 默认 8 层。`limit` 默认 64，最大 512。列表查询按页应用这个上限，`callPath` 仍只返回一条路径。
- `analysis.targets` 记录符号定位状态。出现 `ambiguous` 时，可将候选项中 `id=` 后的完整值直接传回 `olem_impact` 的 `symbols`，也可用 `symbols: ["src/payments.ts#PaymentService.pay"]` 限定文件。完整 ID 还会核对定义行号和签名，定义移动或签名改变后需要重新查询。
- 在 Code Mode 中可用 `olem.callees({ symbolId: id })` 或 `signature` 选择定义。路径查询也可用 `fromId` 和 `toId`。
- `analysis.index_status` 只在有提示时出现。`scip_stale_count` 统计本次涉及的过期或缺失文件，`scip_stale_files` 最多列出 3 个示例，`scip_stale_elsewhere` 只统计其他文件。出现 `stale_scip` 时，重新生成外部 SCIP 索引可刷新精确调用关系。`watcher` 说明文件监听被关闭、无法启动或已停止，Olem 仍会按需校验文件。
- `edges` 按层级或路径顺序返回调用位置和来源。导入、普通引用和历史共变不会形成调用路径。动态候选单独列在 `candidates` 中。路径查询返回 `path_found`，若搜索受限且未找到路径，则不提供否定结论。
- `analysis.scan_complete` 只说明指定范围内的静态索引查询是否完成。请同时查看 `scope_limited`、`truncated` 和 `unresolved_reasons`。即使没有返回调用，运行时注入、反射或动态下标仍可能引用目标。删除符号前应核对这些用法。

例如，查询 `PaymentService.pay` 时，`p: PaymentService` 上的 `p.pay()` 可通过类型推断确定目标。若代码从容器按字符串取出服务再调用 `pay()`，分析器会保留调用位置，在 `candidates` 中给出 `dynamic_dispatch` 或 `unknown_receiver_type`，并将 `scan_complete` 设为 `false`。这些候选不会用于推导下一层调用或证明路径存在。仅有方法名时，同名方法的查询都可能看到这条候选。

TypeScript 支持类继承、泛型成员返回值、JSDoc 参数和返回类型，以及定时器、Promise 和事件注册中的具名回调。容器传入类或泛型参数时可定位候选类型。PHP 可从 `app(Service::class)` 和 `$container->get(Service::class)` 推断类型。Java 可识别 `getBean(Service.class)` 等调用。参数数量相同的重载只有在实参类型与签名唯一匹配时才会选中，无法确认的调用保留为候选。

Rust 分析器会识别 `assert_eq!`、`debug_assert!`、`matches!`、`vec!` 和 `println!` 等常见宏参数中的调用，保留原始行号。它不会展开任意自定义宏。`olem_impact` 会结合 `Cargo.toml`、目标入口和 `mod` 声明推荐测试。例如，库通过 `mod runtime_tests;` 引入 `src/runtime_tests.rs` 时，可用 `cargo test --lib runtime_tests::` 运行该模块。只有确认存在对应的集成测试目标时才会推荐 `--test`。

#### 分页查询调用关系

`callers`、`callees` 和 `callChain` 支持游标分页。下面的 Code Mode 示例逐页统计调用位置，不需要把所有结果放进模型上下文。

```ts
const options = { depth: 1, limit: 100, compact: true, includeTests: false }
let page = olem.callers("PaymentService.pay", options)
let count = page.returned
while (page.has_more) {
  page = olem.callers("PaymentService.pay", { ...options, cursor: page.next_cursor })
  count += page.returned
}
return { count, analysis: page.analysis }
```

- 只查看一页时可直接 `return olem.callers("PaymentService.pay", { limit: 100 })`。下次把 `next_cursor` 原样传给 `cursor`。使用 `olem_impact` 时把 `cursor` 放在 `calls` 中。保持工作树、符号、方向、深度和筛选条件一致，可以调整页大小、输出格式和预算。索引或查询条件改变后，旧游标会报错，请从首页重新查询。
- `returned` 是本页实际返回的 `edges` 数量。`edges`、`references` 和 `candidates` 各自最多返回 `limit` 条，游标分别记录三组进度。某一页可能只有引用或动态候选，始终用 `has_more` 判断是否继续。直接返回一页时，游标也会考虑 `maxTokens` 和 Code Mode 的输出预算。自行拼装多页结果时仍需控制脚本总输出大小。
- 需要全部 `edges` 的数量时，可传 `includeTotal: true`，MCP 也支持 `include_total`。这会额外遍历剩余调用关系，默认省略 `total`。查询最多访问 16,384 条索引记录。出现 `visit_limit` 时，`total` 会省略，翻到最后一页也只覆盖已访问的记录。可用 `scope` 缩小范围后重查。

### 控制输出和查看测试依据

`lexical` 按字面搜索。需要匹配多个备选词或任意字符时用 `regex`。如果字面搜索没有结果，Olem 会对疑似正则的查询给出同一范围内的匹配提示。用 Code Mode 写正则时，建议用 `String.raw` 保留反斜杠。

```ts
return olem.explore({queries: [
  {kind: 'regex', pattern: String.raw`login\(|VITE_\w+`, path: 'src'}
]}).results
```

脚本执行成功后，也要查看外层的 `warnings`。即使脚本仅返回部分字段，Olem 也会提示子查询报错和常见的正则转义问题。普通读取会识别文件变化，只有需要重新显示已读内容时才加 `?fresh`。检查工作树中的空白错误可用 `kind: 'git', args: 'diff --check'`，与 `git_ref` 分开请求。

`olem_impact` 输出较长时会优先缩短关联测试和建议命令列表，保留总数和示例，给调用关系、动态候选和 Git 共变记录留出空间。如果调用列表本身超出预算，会优先展示测试目录和测试文件以外的调用。Python 测试按 pytest 默认文件名 `test_*.py` 和 `*_test.py` 筛选。`tests/` 里的辅助模块仍参与调用分析。

```ts
return olem.callers("OrderService.create", {
  depth: 2, compact: true, includeTests: false, maxTokens: 800
})
```

- `format` 可选 `normal`、`compact`、`detailed`。`compact: true` 等同于精简格式，`from` 和 `to` 依次列出符号、文件、行号。`hop: 1` 是直接调用，更大的值表示间接调用。
- 详细格式默认附带脱敏后的调用行。`includeSource` 可显式开关源码。`includeReferences: true` 单列 `references`，不会沿普通引用继续遍历。
- `maxTokens` 用离线 `o200k_base` 对调用查询返回的 JSON 计数，同时保留原有的每 Token 4 字节上限。仅在设置预算且有必要计数时加载词表。超出预算时保留分析状态和计数，标记 `truncated`。如果连元数据也放不下，查询会提示缩小范围。其他模型的实际计数可能不同。Code Mode 脚本的完整输出另受 `max_output_bytes` 限制。
- `return olem.tests("OrderService.create")` 按直接调用、间接调用、依赖、历史共变、名称匹配排序。同一文件合并依据，按最强依据计数。默认最多展示前 16 个有调用或依赖证据的测试，`counts` 包含全部分组，`omitted` 是未展示的数量。第二个参数 `{expand: true}` 展开完整列表，`evidence` 会列出已知的调用位置、导入依据或共同修改次数和置信度。可用 `limit` 指定上限。推荐结果不会自动执行。

`olem.tests` 最多向上查两层调用方，也会查导入、名称等证据。`test_search.complete` 表示本次静态搜索是否完成，`coverage_measured` 为 `false`。返回空列表时，`no_candidates_in_scope` 表示本次范围内没找到候选，`inconclusive` 表示信息不足，`candidates_hidden` 表示候选都被隐藏。`omitted_by_filter` 和 `omitted_by_limit` 分别统计默认筛选和数量上限省略了多少项。参见[查询示例和实测数据](docs/olem-spannercg-impact-2026-12-22.md)。

`olem_code_mode` 返回 `truncated: true` 时，输出只包含部分结果。如果剩余空间足够放下结束符，Olem 会保留已读到的对象和数组结构，省略未写完的字符串、数值等内容。即使 JSON 可以解析，也要检查 `truncated`。需要完整结果时，可缩小查询范围、分批返回数据或调高 `max_output_bytes`。宿主的消息长度上限仍然有效。

如果某个 Rust 集成测试依赖可执行文件，或需要控制并发数，可以在所属包的 `Cargo.toml` 中配置测试建议。以下两项均可省略，分别指定要构建的 `包名:二进制名` 和测试线程数，只对指定的测试目标生效。

```toml
[package.metadata.olem.test.code_mode_sandbox]
build-bin = "olem-cli:olem"
test-threads = 1
```

### 会话内的结构差异

首次在 Code Mode 中执行 `return olem.changes({paths: ["src/orders.ts"]})`，保存响应中的 `revision`。修改文件后，在同一 MCP 会话中执行下一次查询。

```ts
return olem.changes({ since: "previous_revision" })
```

也可以把 `since` 换为上次返回的版本标识。首次查询可用 `include: ["symbols", "calls", "dependencies"]` 选择索引中的定义签名、从选定文件发出的调用和其他依赖。后续省略条件会沿用上次的范围。`added`、`removed` 和 `changed` 只描述索引结构和位置的变化，不比较完整函数体。

默认保留最近一次成功返回版本标识且未截断的结果。使用 `retain: true` 可以在后续查询后继续用该版本标识比较。一个 MCP 会话共保留最多 8 个版本，超出时淘汰最早的版本。索引刷新不会替换基线。跨工作区、会话重启或版本被替换后返回 `expired`，更改查询范围返回 `scope_mismatch`。

单个版本最多包含 4096 条记录和 256 KiB 数据。可用 `symbols` 限定声明及调用的发起方，用 `summary: true` 只返回版本标识和计数。摘要不会减少保存的记录，之后仍可请求详细差异。

```ts
return olem.changes({ paths: ["src"], symbols: ["OrderService.create"], retain: true, summary: true })
```

### 检查 Git 差异

`olem_explore` 的 Git 查询只传 `kind` 和 `args`。用 `status`、`diff` 或 `log` 查看指定文件或目录时，把相对路径写在 `args` 里的 `--` 后面。单独传 `path` 或 `paths` 会导致整批请求被拒绝。

在 `olem_explore` 中传入 `{"queries":[{"kind":"git","args":"diff --check -- src"}]}`，检查工作区相对暂存区新增的空白错误和冲突标记。检查已暂存的改动可用 `diff --cached --check`。发现问题时，结果列出文件、行号和原因，省略源码行。查询失败会单独报错。

### 隔离验证中的构建目录和依赖

`olem_verify` 将 Cargo 的最终产物和中间文件都写入验证专用目录，即使项目单独设置了 `build.build-dir`。复制 pnpm 依赖时，Olem 会在快照副本中调整项目、依赖补丁和钩子文件的工作区绝对路径。原项目的状态文件保持不变，pnpm 仍会检查依赖是否需要更新。

MCP 的 `olem_verify` 在快照中运行命令，写入不会同步回工作区。检查格式可用 `prettier --check`。要保存格式化结果，请在工作区运行 `prettier --write`。`mutate` 只控制变异测试。

### 变异测试

`full` 在常规测试通过后按需追加变异测试。常规测试的范围仍由 `scope` 决定。`olem_verify` 优先使用 `changed_files`，`olem_apply` 的内联验证使用本次编辑的文件。

没有文件清单时，Olem 会复用 Cargo 已读取的改动记录。配置了核心目录，或 `full` 需要判断函数的影响范围时，尚未读取的 `git status` 或 `svn status` 查询会和常规测试并行执行。

- **核心目录**可在项目的 `.olem/config.toml` 中配置。`lite` 和 `full` 都遵循这项配置。仅目录存在、工作区没有改动时不会触发。
- **调用范围较广的函数**由 `full` 自动识别。同一函数被至少 3 个其他非测试源码文件直接调用时，Olem 会在该函数的改动中选择变异点。同一文件内的重复调用只算一次。导入、注释和无法确认目标的调用不计入。

```toml
[verify.mutation]
core_dirs = ["src/billing", "src/orders"]
```

`full` 优先使用内存中的调用图，缺少调用信息时再按文件查询当前工作树已保存的调用方摘要。如果调用方在索引更新后又有改动，旧记录不能单独作为触发依据。

证据不足时，Olem 利用快照缓存中的标识符信息筛选可能的调用方，再解析源码确认调用关系。首次复用缺少这些信息的快照时，Olem 会按需补齐相关语言的记录，之后按文件内容复用。验证过程无需加载或重建完整调用图。

对于 Python、JavaScript 和 TypeScript，Olem 能识别通过常量或字符串拼接指定的方法、函数别名、简单解构赋值和同一文件内实际执行的回调。通过条件表达式或只读映射表选择函数时，只有代码中确实有调用，且所有可能的分支都指向同一函数，才会计数。无法确定有哪些候选键、映射被改写或传给未知函数时，Olem 会跳过这条推断。

遇到多层导入、重新导出和回调转发时，Olem 会沿引用继续查找，遇到循环就停止重复追踪。同一文件既转发又调用函数时，只计一次。仅转发的文件不计入调用数。TypeScript 模块同时导出类型和函数时，Olem 可以继续追踪函数，类型名称本身不算调用。

自动选择会排除文档、配置、测试和已删除文件，在本次验证的子项目中最多采样 16 个源码文件、生成 4 个变异样本。Git 或 SVN 能提供改动行时，只在这些行选择变异点。

每次验证最多补充分析 64 个候选调用文件，各语言和改动文件共用 2 MiB 读取预算。超出预算时，Olem 会在持久化快照中保存已确认的调用关系、能确定来源的转发名称和分析进度。即使模块还包含其他函数，也可以单独复用这些转发关系。用相同快照和目标文件再次验证时，Olem 会继续检查剩余候选，并在转发链补齐后复查先前未能确认的调用。

单个文件超过 2 MiB 时，Olem 会尝试跳过可安全省略的注释和空白。对于 Python、JavaScript 和 TypeScript，还可以按 Git 改动行提取完整的函数或类声明。如果函数体太大，Olem 会尝试提取函数声明和改动行，在能确定嵌套函数结束位置时继续检查外层函数。每个文件的片段共用 256 KiB 预算。

如果仍无法定位改动，Olem 会尝试复用浏览代码时已缓存的源码和函数范围。只有文件内容和语言都与当前快照一致时才能复用。缓存未命中时不会为此重新读取或解析整个文件。生成变异前，Olem 会在完整快照中复核函数和改动行，跳过无法确认归属的片段。

报告中的 `trigger` 说明触发原因。若有变异样本通过了测试，且测试未能检出任何变异，Olem 会给出警告。警告不影响常规测试的通过状态。

在 `olem_verify` 中，`mutate: false` 关闭本次变异测试，`mutate: true` 在常规测试通过后主动运行变异测试。两个选项都优先于自动判断。显式开启时可指定文件，即使工作区没有改动也可以使用。

#### 复用运行时调用记录

如果现有测试会生成调用记录，可以在 `.olem/config.toml` 的 `[verify.mutation]` 下指定文件。路径相对于项目或子项目根目录。未配置时 Olem 不查找报告，也不会主动插桩或启动分析器。

```toml
[verify.mutation]
runtime_calls = ["coverage/calls.json", "coverage/node.cpuprofile"]
```

`full` 仅在常规测试通过且静态信息不足时读取记录。支持 V8 CPU Profile 的相邻调用帧，以及下列 JSON 格式。`symbol` 是被调用函数的定义名，`line` 是从 1 开始的声明行号。相同函数的静态和运行时调用按文件去重，仍需至少 3 个其他非测试源码文件直接调用。

```json
{
  "calls": [
    {"caller": "src/cart.py", "callee": "src/pricing.py", "symbol": "total", "line": 12}
  ]
}
```

没有标识的报告须由本次常规测试在快照中生成或更新。复用之前保存的报告时，在 JSON 顶层同时提供与本次验证一致的 `input_snapshot_id` 和 `plan_id`，并将报告存放在 Git 忽略的输出目录中，避免报告本身改变快照。每次最多读取 8 个指定文件，合计不超过 1 MiB，并计入上述 2 MiB 预算。缺少记录、只有行覆盖率或无法确认调用目标时，Olem 只使用已确认的静态信息。

### 项目验证规则

确认项目命令可信后，在 `olem_verify` 中传入 `rules: true`，或运行 `olem verify --rules --changed apps/api/src/orders.py`。默认不读取规则。下面的 `olem.verify.json` 放在工作区根目录。

```json
{
  "rules": [{
    "name": "orders",
    "kind": "unit",
    "paths": ["apps/api/src/**/*.py"],
    "cwd": "apps/api",
    "requires_env": ["PATH"],
    "tests": ["tests/test_orders*.py"],
    "commands": ["python -m pytest -q {tests}"]
  }]
}
```

`paths` 相对工作区根目录，`tests` 和 `requires_files` 相对规则的 `cwd`，省略 `cwd` 时使用工作区根目录。命令中单独写一次 `{tests}`，由工具对每个路径做 shell 转义。完整验证会选择所有规则。规则在主验证计划成功后运行，没有自动计划时可以单独运行。`rule_results` 记录每项的状态、命令、测试和跳过原因。没有规则执行或匹配不到指定测试时，验证不通过。

如果集成测试依赖 `backend/.env`，可以把下面的规则写入 `olem.verify.json`，用 `olem verify --rules` 或 MCP 的 `{"rules":true}` 运行。前置条件只约束这条规则中的命令。

`--cmd` 和 MCP 的 `commands` 用于独立检查，无需重复填写规则中的命令。启用项目规则后，如果已选中的规则在工作区根目录执行，且命令文本与显式命令完全相同，Olem 会把这条命令留到规则检查通过后再执行。其他显式命令仍先执行。不同目录下的同名命令分别处理。

```json
{
  "rules": [{
    "name": "backend-integration",
    "kind": "integration",
    "cwd": "backend",
    "requires_files": [".env"],
    "commands": ["php tests/employee-lifecycle.php", "php tests/caller-numbers.php"]
  }]
}
```

`requires_files` 逐项检查普通文件，使用具体的相对路径，不展开通配符，不允许 `..` 或指向工作区外的链接。检查只使用文件元数据，不会读取文件内容、加载环境变量或改变快照的收录范围。`requires_env` 检查运行环境中是否已有指定变量。

缺少前置条件时，Olem 跳过对应规则，其他匹配的规则仍可执行，整次验证不通过。`rule_results` 中的 `missing_env` 只列变量名，`missing_files` 列出相对工作区的路径、工作区状态和快照状态。本地验证没有快照状态。如果文件仅在工作区存在，Olem 会在 Git 确认匹配忽略规则时标注 `git-ignored`。仅因前置条件缺失而未通过时，MCP 返回 `E_MISSING_PREREQUISITES`。

**默认在隔离快照中运行，缺少前置条件时不会自动切换到本地执行。** 仅在信任项目和命令时使用 CLI 的 `olem verify --local --rules --changed apps/api/src/orders.py`。命令直接在工作区运行，**即使验证失败，写入也会保留**。此模式跳过自动变异测试和失败后的调试重放，结果中的 `workspace_cloned` 和 `snapshot_isolated` 为 `false`。网络策略和超时限制仍然适用。项目配置、MCP 和编辑后的自动验证无法启用本地模式。

### 隔离命令执行（olem_exec）

`olem_exec` 仅在 `full` 模式提供，用于在隔离快照中直接执行单条检查或构建命令：

```json
{"command":["cargo","clippy","--all-targets"],"workdir":"crates/olem-host"}
```

- `command` 为必填的非空字符串数组（`argv`），直接启动目标可执行文件，拒绝 `sh`、`bash`、`zsh`、`cmd`、`powershell`、`pwsh` 等 Shell 解释器及 NUL 字节。
- `workdir` 可选，须为工作区内的相对目录（拒绝绝对路径、`..` 越界与非目录）；全局模式下另由 `cwd` 指定工作区根目录。
- 复用 `olem_verify` 的写时复制快照、系统写围栏与默认禁网策略，命令产生的写入不会回写源工作区；快照不含 `.git` 元数据（工作树检查请使用 `olem_explore` 的 `kind: "git"`）；不执行 `olem.verify.json` 规则、变异测试或 DAP 调试重放。
- 非零退出码仍返回结构化文本（`exec PASSED:` / `exec FAILED: ... exit=...`），执行期间源工作区发生并发修改时标记 `exec FAILED: TAINTED`；输出经上下文防火墙脱敏与折叠，超长或裁剪内容附带 `spill_id` 供 `olem_explore`（`kind: "spill"`）分页补读。
- 终端中的命令行 `olem exec -- <cmd>` 则在当前工作目录直接运行命令，并经上下文防火墙折叠和脱敏输出。

### 跨进程关联

```ts
return olem.callPath({from: "checkout", to: "load_order", includeContracts: true})
```

仅在 `includeContracts: true` 时执行跨进程分析。JavaScript 和 TypeScript 的相对地址 `fetch`、Axios 请求按方法和路径模板匹配 FastAPI、Flask 和 Express 路由，包括同一文件中静态挂载的路由前缀。OpenAPI JSON 可提供 `operationId`。外部绝对网址不会自动关联本地路由。多条匹配只列为候选。可遍历的关联带有 `contract:` 证据，计入 `analysis.contract_links`，不会增加精确调用数。

分析器还可从字面量识别 `amqplib` 队列、NATS 主题、Node.js EventEmitter 事件、Moleculer 服务调用，以及 `graphql-request` 与 Apollo 解析器之间的简单 GraphQL 操作。这些关系只列为候选，实际部署和订阅状态需要另行核对。JavaScript、TypeScript、Python 中的简单 SQL 调用可关联到工作区的建表语句或带有 `__tablename__` 的模型。

自定义协议可以在 `olem.contracts.json` 中按调用方式匹配。参数下标从 0 开始，生产端和消费端的键必须是相同的字符串字面量，处理函数必须能在消费端文件中定位。下面的规则关联 `bus.push("invoice")` 和 `pipe.listen("invoice", issue)`。

```json
{"protocols":[{
  "protocol":"custom:bus",
  "producer":{"file":"send.ts","receiver":"bus","method":"push","key_argument":0},
  "consumer":{"file":"receive.py","receiver":"pipe","method":"listen","key_argument":0,"handler_argument":1}
}]}
```

消息队列、事件或 RPC 可在根目录 `olem.contracts.json` 中显式指定调用位置和接收端定义。两端都必须能在工作区源码中定位。

```json
{"contracts":[{"name":"queue:orders","from":{"file":"producer.ts","symbol":"publishOrder","line":4},"to":{"file":"consumer.py","symbol":"process_order"}}]}
```

### 上下文防火墙 (`olem-firewall`)

- 默认阻止敏感文件进入代码上下文。日志先清理终端控制字符并脱敏，再生成预览。存入 SQLite 的是裁剪前的脱敏内容。验证报告中的命令、语法检查结果和项目规则执行记录也会脱敏。
- 重复行、编译进度和通过用例只有在折叠后更短时才会合并。长日志会识别 TypeScript 错误码、ESLint 的 stylish 格式、pytest 的失败用例和 Clippy 规则，并优先展示有代表性的报错、位置和上下文。验证结果仍由命令退出状态和测试执行情况决定。
- 折叠后仍超过 `8 KiB` 的日志会转存。即使日志较短，验证失败时因长行、重复内容或 MCP 预览限制而省略的详情也可通过 `spill_id` 找回。MCP 的 `olem_exec` 与非交互式命令行 `olem exec` 同样支持补读，包括成功命令输出的长 JSON。直接展示脱敏内容更短且能放下时，Olem 会直接显示。
- 补读范围限于已采集的日志。`olem verify` 对每条命令的标准输出和标准错误各采集最多 `2 MiB`。`olem exec` 每个输出流保留开头 `128 KiB` 和末尾 `896 KiB`，失败时另存最多 `16 MiB` 的脱敏日志。实时终端输出直接转发，不计入折叠节省。
- 转存失败时，Olem 会报告原因，保留命令执行结果，不会返回无效的 `spill_id`。非交互式 `olem exec` 会直接输出采集到的脱敏内容。

拿到 `spill_id` 后，可用 `olem_explore` 分页读取日志。将示例中的 ID 替换为本次返回的值。`query` 可省略，`offset` 从 0 开始，`limit` 指定每页最多返回多少个分块，默认 5，上限 50。下面的请求读取第二个包含 `error` 的分块。

```json
{"queries":[{"kind":"spill","spill_id":"spill-example","query":"error","offset":1,"limit":1}]}
```

宿主有输出长度限制时，单页可能少于 `limit` 个分块。继续读取时保留同一个 `spill_id` 和查询条件，把返回的 `next_offset` 用作下一次的 `offset`。若页面未提供 `next_offset`，说明已读完匹配结果。`total_chunks` 表示整份日志的分块总数。

批量查询中，放不下完整分块的请求会收到 `Retry` 提示。保留原查询条件，按提示中的 `spill_id` 和 `offset` 单独重试。如果一个分块就超过了输出上限，提示还会给出所需的 `max_inline_bytes`。

命令行也可以按匹配结果翻页。省略 `--spill-query` 时按原始分块顺序读取。

```bash
olem explore --spill-id spill-example --spill-query error --spill-offset 1 --spill-limit 1
```

### 查看节省量与使用情况

```bash
olem gain                                  # 当前工作树
olem gain --global --discover --json       # 所有已知项目及近 7 天调用占比
olem doctor --global                       # 全局配置和各仓库守护进程
olem gain --root ~/code/cart --discover    # 单个项目
olem doctor --root ~/code/cart             # 检查这个项目的配置和运行状态
```

`--global` 汇总当前用户使用过的项目。Olem 在用户缓存目录的 `projects/` 下按工作树记录 Git 项目根路径，非 Git 项目沿用 `workspaces/` 下的 `workspace.json`。不会扫描整个磁盘。旧版没有登记的 Git 项目，在新版中使用一次 Olem 或用 `olem gain --root` 读取已有统计后就能加入概览。

Magpie 还会通过 `--global --projects-stdin` 传入资源库中的项目目录。其他客户端也可以从标准输入传入一个由绝对路径组成的 JSON 数组。这些额外目录只参与本次查询。`gain --root <路径> --discover` 也可以带上 `--projects-stdin`，用于区分父子目录中各自独立的非 Git 项目。`--root` 与 `--global` 不能同时使用。全局 JSON 的 `overview.projects` 提供项目明细，`overview.issues` 列出无法读取的目录和数据。没有统计库的项目显示零条事件，读取失败时该项目的节省量为 `null`，其余项目仍参与汇总。

同一 Git 工作树的多个子目录只计一次。不同工作树独立统计，共享的守护进程只计一次。`local_olem` 对每个工作树取最近最多 50,000 条本地事件，涵盖独立验证、`olem_exec`、`apply` 后的自动验证和 `verify --local`。`total_saved_bytes` 保留原有的正向节省量，包含重复读取和日志折叠。`expanded_log_bytes` 记录变长的字节数，`spill_read_bytes` 统计通过 `olem explore` 或 `olem_explore` 补读的分块正文。重复读取会重复计数，空结果计一次、零字节。Code Mode 仅在脚本内部读取的分块不计入这项统计。

`net_saved_bytes = total_saved_bytes - expanded_log_bytes - spill_read_bytes`，结果可以为负。`estimated.net_saved_tokens` 按每 4 字节约 1 个 Token 估算，金额也属于估算。全局先汇总字节再换算，结果和各项目分别取整后相加可能略有差异。宿主报告的 Token 用量单独列在 `measured`，范围是所扫描的宿主日志，不受项目筛选或 7 天窗口限制。

`--discover` 筛选最近 7 天内 Claude Code、Codex CLI、Pi、Antigravity 和 DeepSeek Harness 的工具请求。默认只统计当前工作树。全局模式在同一轮日志扫描中把每个请求归到最近的已知项目根目录，遇到未登记的嵌套 Git 仓库时不会计入上级项目。`unmatched_workspace` 记录未匹配到已知项目的请求数。Olem 命令行显式指定的 `--root` 和 MCP 请求指定的项目目录优先于会话目录。相对路径从工具的工作目录解析。统计只读取日志，不执行其中的命令，也不展开 Shell 变量。

Olem 默认扫描 Codex 的 `sessions/` 和 `archived_sessions/`。用 `--codex-dir` 指定目录时，只扫描该目录及其子目录。同一会话中，调用 ID 相同的请求和完成记录只计一次。只有完成记录时，优先使用其中的开始时间。

Antigravity 只统计对话回退后保留的模型请求，排除检查点。DeepSeek Harness 从 `sessions/` 下的 `.jsonl` 和 `.jsonl.zstd` 文件读取 `tool/call`。缺少工作目录或时间的请求分别计入 `missing_workspace` 和 `missing_timestamp`，不参与占比计算。

`direct_use_ratio` 是明确调用 Olem 的次数占明确调用和原生候选操作总数的比例，每个批量请求算一次。单独执行的 `rg --files src` 和 `rg.exe Upload src` 计入 `native_candidates.search`，`Get-Content src/Upload.tsx` 计入 `native_candidates.read`。安装依赖、管道和组合命令不计入这些候选操作。

当前源码也识别 Magpie 以 `olem` 为服务名转发的调用，包括 `olem__olem_explore` 和 `call_tool` 的内层参数。无法判断是否由 Hook 自动改写的测试命令列入 `possible_hook_rewrites`，不参与比例计算。没有可计算的样本时返回 `null`。

Pi 通过 `mcp` 或 `mcp__olem` 调用 Olem 时，每个请求只计一次，项目路径取自内层 `args`。搜索工具、查看说明和嵌套返回记录不计入。省略服务名时，若返回记录明确指向同名脚本或其他服务，也会排除。升级后，Desktop 刷新时会重读仍在本地的 Pi 会话，已清理的日期不会恢复。CLI 的 `--discover` 仍按最近 7 天统计。

`session_files` 只统计包含以上请求的会话文件，`cached_session_files` 是其中复用了统计结果的文件数。全局统计缓存放在当前用户的 Olem 缓存目录 `overview/usage.db`，单项目仍使用已有的本地数据库。调用统计缓存只保存各类别计数，不保存工具参数或调用 ID。日志、统计时间范围或项目集合变化时会重新计算。此命令不会修改宿主配置。

---

## 系统架构

![Olem 系统分层架构](assets/olem-architecture.svg)

Cargo 工作区包含以下 9 个核心 crate 和独立的 `olem-desktop` 桌面应用。`olem` 可执行文件静态链接 SQLite（WAL + FTS5）、QuickJS 和 Tree-sitter 语法库，支持 Rust、TypeScript/TSX、JavaScript、Python、Go、Java、PHP、C、C++、Bash 和 GDScript。查询 Git 或 SVN 历史还需要相应的命令行客户端。

| Crate | 分层职责 | 核心技术实现 |
| :--- | :--- | :--- |
| `olem-proto` | 协议与基础原语 | MCP / IPC 序列化契约、字符编码与换行符识别、Git 工作树和 SVN 工作副本发现、子进程执行、凭据脱敏、依赖许可证审计 |
| `olem-store` | 持久化存储引擎 | SQLite WAL 单写队列、Porter + Trigram 双分词 FTS5 倒排索引、跨版本 AST 缓存、会话去重与遥测账本 |
| `olem-graph` | 语法检索与影响面 | Tree-sitter + `ast-grep` 检索引擎、`L0`/`L1` 代码地图、多语言调用图与逆向切片、SCIP 索引叠加、Git 和 SVN 共同变更分析 |
| `olem-firewall` | 上下文防火墙 | 敏感路径策略拦截、多模式凭据脱敏、构建与测试日志折叠、大输出 FTS5 溢出摘要、U 型注意力排序 |
| `olem-edit` | 原子事务编辑 | 符号级 / 行范围 / 容错块替换、落盘前 Tree-sitter 语法门禁、`fsync` 预写事务日志与崩溃三态恢复 |
| `olem-verify` | 快照隔离验证与执行 | CoW 快照生命周期管理、Seatbelt / Landlock 写围栏、受影响测试筛选、隔离命令执行（`olem_exec`）、DAP 栈帧采集、变异测试 |
| `olem-sandbox` | TS 编排沙箱 | 基于 Tree-sitter 的 TS 类型擦除转译、独立进程 QuickJS 运行时、双层内存配额（`64 MB` / `128 MB`）与两级超时回收 |
| `olem-host` | 守护进程与宿主适配 | 多工作树共享守护进程、跨仓库动态路由 MCP 服务、全局和仓库级接入、配置备份与冲突扫描 |
| `olem-cli` | 统一命令行入口 | Daemon / MCP / Hook / CLI 直调调度、交互式 `setup` 向导、`doctor` 健康诊断与 `gain` 双层遥测面板 |

---

## 多宿主接入机制

| 目标宿主 | 受管配置文件（仓库级 / 全局） | 深度协同机制 |
| :--- | :--- | :--- |
| **Claude Code** | `.mcp.json` 或 `~/.claude.json`、`.claude/settings*.json` | `SessionStart` 提供地图和规则，`PreCompact` 使已读记录失效。执行 `/clear` 时，`SessionEnd` 解除旧会话绑定。仅开启改写时注册 Bash 的 `PreToolUse` |
| **Codex CLI** | `.codex/config.toml`、`.codex/hooks.json` | 通过 MCP 调用的 `_meta.threadId` 对应当前线程的 Hook，按 `windowId` 区分上下文窗口。全局严格模式另安装 Olem 技能 |
| **Google Antigravity** | `plugins/olem/` 下的配置、Hook 和规则文件 | `PreInvocation` 识别 `/compact`，仅向同一会话的下一次非空输入补充进度 |
| **DeepSeek Harness** | `.dsh/olem.patch.yml` 或指定的用户配置 | MCP 初始化时提供地图和规则。严格模式另安装 Olem 技能 |
| **Pi Coding Agent** | `.pi/extensions/olem.ts` 或 `~/.pi/agent/extensions/olem.ts` | 扩展按会话注册 MCP 工具，成功压缩后恢复进度，切换分支时清理旧记录并重新提供地图。仓库级扩展需要在 Pi 中信任该项目 |

如果设置了 `CLAUDE_CONFIG_DIR`，Claude Code 的全局 MCP 配置路径为 `$CLAUDE_CONFIG_DIR/.claude.json`。安装、诊断和卸载都只操作当前选定的配置目录。切换目录后，请在同一环境下运行 `olem setup --host claude`。

Claude、Codex 和 Antigravity 在缺少可靠会话 ID 时，仍可在同一 MCP 连接内省略重复读取的源码，但不会保存或恢复私有进度。压缩通知会使同一仓库、同一宿主的匿名连接重新读取正文。请勿在全局配置中固定 `OLEM_SESSION_ID`。

### CodeBuddy、Kimi Code 和 Qoder

每款宿主只有一个全局接入入口。Olem Desktop 的 `宿主接入` 页面上方显示已接入的宿主，下方列出未接入的宿主。未检测到的内置宿主排在末尾，安装后刷新即可设置和接入。命令行可用 `olem setup --host` 直接指定宿主。同一产品的工具模式、规则和移除操作对所有使用这份通用配置的客户端生效。

```bash
olem setup --host codebuddy
olem setup --host kimi
olem setup --host qoder --dry-run
olem setup --host qoder
olem doctor --global --json
olem uninstall --global --host qoder
```

| 宿主 | 通用 MCP 文件 | 会话启动钩子 |
| --- | --- | --- |
| CodeBuddy | `~/.codebuddy/mcp.json` | `~/.codebuddy/settings.json` |
| Kimi Code | `~/.kimi-code/mcp.json` | `~/.kimi-code/config.toml` |
| Qoder | `~/.qoder/settings.json` | 同一文件 |

Windows 上表中的 `~` 对应 `%USERPROFILE%`，可以在 PowerShell 直接运行上面的接入命令。Kimi Code 支持用 `KIMI_CODE_HOME` 指定共用目录。

Olem 不单独接入 CodeBuddy CLI 或 Qoder 的 JetBrains 插件，也不会修改它们的专属配置。已使用通用文件的客户端会读取同一份更改。CodeBuddy CLI 可能优先读取新建的 `mcp.json`，请留意旧配置中的服务是否仍然可见。

默认启用完整工具、`SessionStart` 钩子、`prefer` 工作流规则和 `skills/olem/SKILL.md`。可分别指定 `--mode lite`、`--hooks off`、`--rules strict` 或 `--rules off`、`--skills off`。关闭钩子后，规则通过 MCP 初始化响应传递。重连客户端并按提示授权钩子。新宿主暂不支持命令改写。缺少可靠会话标识时，Olem 每次返回完整的读取结果，不跨请求恢复私有进度。

`olem setup --host codebuddy,kimi,qoder` 一次接入三款宿主。`olem setup --yes` 只接入检测到的目标，`--all` 包含所有路径明确的内置宿主。两者都不会自动接管同名服务。

### 其他宿主

只想手动粘贴时，选择 `复制配置`，或用下面的命令分别生成 MCP 配置、工作流规则和技能文件内容。生成操作不会写入宿主文件或登记接入。

```bash
olem setup --print mcp --format jsonc --mode lite
olem setup --print rules
olem setup --print skill
```

如果希望 Olem 跟随版本更新维护启动命令，选择 `添加自定义宿主`。自定义宿主仅管理全局 MCP，支持 JSON、JSONC 和 TOML。服务使用字符串 `command` 和字符串数组 `args`。`--mcp-path` 用 JSON Pointer 指定服务列表，`/tools/mcpServers` 代表 `tools` 下的 `mcpServers`，无需追加 `olem`。省略时会查找 `mcpServers`、`mcp_servers` 或 `servers`，有多处匹配时需指定位置。

```bash
olem setup --custom my-editor --name 'My Editor' --config "$HOME/.myeditor/settings.json" --format json --mcp-path /tools/mcpServers --dry-run
olem setup --custom my-editor --name 'My Editor' --config "$HOME/.myeditor/settings.json" --format json --mcp-path /tools/mcpServers
olem setup --custom my-editor --mode lite
olem uninstall --global --custom my-editor
```

CodeBuddy、Kimi Code、Qoder 和自定义宿主的接入记录保存在 Olem 用户配置目录的 `hosts.json`。已有手写的 `olem` 服务时，先检查内容，明确加上 `--adopt` 才会备份并接管，移除时恢复原条目。受管内容被外部修改后，Olem 会提示检查，保留文件。只想删除记录时，在卸载命令末尾添加 `--forget`。`olem uninstall --global --all` 也包含已登记的自定义宿主。

### 工作流规则与命令改写

```bash
olem setup --host pi --rules prefer --no-rewrite
olem install --host claude --rules off --no-rewrite --target-dir .
olem install --host codex --rules strict --dry-run
```

- 新安装默认使用 `--rules prefer`，会提示模型优先用 Olem 查找、读取、编辑和验证代码。`strict` 要求模型在 Olem 支持的操作中使用它。两种模式都通过指引影响工具选择，无法保证调用次数。`off` 或 `--no-rules` 关闭工作流指引，保留工具说明、项目地图和本会话进度。`--mode` 单独控制工具集。
- 内置宿主的 `prefer` 和 `strict` 指引都会提醒模型，在终端执行 `npm install` 等操作后，回到仓库搜索或读文件时继续使用 `olem_explore`。用 `lexical` 或 `regex` 搜文本，用 `files` 列文件，用 `read_files` 读源码，分别对应 `rg`、`rg --files` 和 `Get-Content` 等命令。
- Codex 和 Claude Code 通过 `SessionStart` 接收指引。Olem 不会拦截或改写 Codex 的终端命令。
- Claude Code 的安装器通过 `alwaysLoad` 请求预加载。如果 Claude Code 只列出了工具名，会话指引会提示它先用 `ToolSearch` 加载所需工具的参数定义。已加载的工具可以直接调用。
- Pi 扩展按会话注册 MCP 服务，默认使用 `direct`。自定义延迟加载时可用 `tool_search`，选用 `codemode` 时通过 Pi 的 `codemode` 调用。
- 使用 `pi-mcp-adapter` 时，适配器可能只提供 `mcp` 或 `mcp__olem` 代理。Olem 会按当前入口给出调用方式。用 `olem doctor` 检查配置。手动更新同版本的扩展时，全局安装运行 `olem setup --host pi`，项目安装运行 `olem install --host pi`。
- 如需让模型直接看到各个工具，先核对其他服务是否依赖适配器，再用 `pi config --local` 在当前项目停用适配器并启用内置 MCP，随后新建会话。全局切换用 `pi config`。可保留 Hashline 和 `--rules prefer`。
- Antigravity 插件将检索、编辑和验证工具设为直接可用。Full 模式还提供影响分析和隔离执行 `olem_exec`，并通过 `call_mcp_tool` 按需调用 `olem_code_mode`。
- DeepSeek Harness 从仓库子目录启动时，Olem 优先读取仓库根目录的 `.dsh/olem-install.json`。工作流通过 MCP 初始化响应的 `instructions` 传递，客户端需要支持这个字段。`@deepseek-ai/dsh-mcp-client` 的 `0.0.1-rc.1` 会忽略它，`0.3.0-rc.4` 支持读取它。仅当客户端列出 `mcp__olem__load_tools` 且目标工具尚未加载时，才用 `{"tools":["olem_explore"]}` 这样的原始工具名加载。
- `prefer` 和 `strict` 都要求 AI 报告缺失的文件或环境变量。只有用户明确授权可信命令后，AI 才能使用 `olem verify --local`。不得自动改用终端重试。
- Pi 和 Claude 新安装默认关闭命令改写。启用 `--rewrite` 后，独立测试和检查命令仍在原 Shell 目录执行，管道、重定向和组合命令保留原样。未改写的原生命令输出不经过 Olem 自动脱敏，读取 `.env` 时需自行保护敏感信息。
- Claude、Codex、Antigravity、DeepSeek Harness 和 Pi 在相应配置目录的 `olem-install.json` 保存选择。省略选项会保留已有配置。完整的旧安装首次迁移沿用原有强规则，Pi 和 Claude 保留已启用的改写。如果之前只注册了 Pi 或 Claude 的静态 MCP 服务，首次安装默认使用 `prefer` 并关闭改写。希望关闭两项时请明确传入 `--no-rules --no-rewrite`。
- 如果能看到工具名却没有收到工作流指引，运行 `olem doctor` 检查安装文件。它还会核对 Claude 和 Codex 的会话钩子，合并各组触发条件，检查是否覆盖启动、恢复和压缩。Codex 的钩子信任状态请在 `/hooks` 中确认。
- 迁移会移除 `AGENTS.md`、`CLAUDE.md` 和 Pi 的 `APPEND_SYSTEM.md` 中属于当前宿主的旧版 Olem 规则块，保留其余内容。Codex 用户可在 `.codex/olem-install.json` 查看配置版本。Pi 的自定义静态 MCP 配置优先于扩展，可能阻止会话绑定。

### 升级后的自动迁移

`olem update`、Homebrew、npm 全局安装和官方脚本原地升级时会检查已接入的宿主。桌面端切换 CLI 版本时会在预览中列出配置变更。通过 Cargo、手动替换程序或禁用安装脚本的方式升级后，新版 Olem 在启动 MCP、处理 `SessionStart` 或运行 `olem explore` 等日常命令时补做检查。项目级配置在对应项目启动宿主时迁移，不遍历其他仓库。

自动迁移保留工具模式、规则和命令改写选项，跳过未接入的宿主、其他程序管理的同名服务和较新版本写入的配置。`olem doctor`、`--version`、`update --check` 和预览不会触发迁移。`update --no-refresh` 或安装脚本的 `--no-setup` 跳过本次配置更新，后续正常启动时仍会检查。迁移失败时会报告原因，修复后可运行 `olem migrate` 重试全局配置。

详见[全局宿主接入验收记录](docs/global-host-validation.md)、[多会话隔离与宿主接入](docs/multi-agent-session-design.md)和[并发及 Pi 对照测试](docs/benchmark.md)。

---

## 快速开始

### 1. 安装并引导配置

以下安装方式均直接拉取对应平台的预编译原生二进制（**无需本地安装 Rust 工具链**），随后自动扫描本机已安装的 AI 编程宿主并启动交互式配置向导（`Space` 勾选、`a` 全选、`Enter` 确认）：

```bash
# npm / npx（推荐，跨平台通用）
npx -y @olemer/cli setup

# macOS / Linux 官方安装脚本
curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/install.sh | sh

# Homebrew (macOS / Linux)
brew install SuperGness/tap/olem && olem setup

# cargo-binstall（预编译二进制直装）
cargo binstall olem-cli && olem setup
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
```

- **非交互 / CI 环境**：可附加 `--yes`（自动配置已检出宿主）或 `--host agy,claude` 指定宿主；PowerShell 脚本支持环境变量 `$env:OLEM_YES='1'` 与 `$env:OLEM_HOSTS='agy,claude'`。
- **从源码构建**：需 Rust `1.96+`（2024 Edition），执行 `cargo build --release --locked -p olem-cli`。

### 2. 宿主接入与日常运维

```bash
olem doctor                                   # 全面自检 PATH、MCP Schema 预算、宿主配置与守护进程健康度
olem setup --host pi,claude --mode full      # 为指定宿主配置用户级全局接入（启用 --global 动态路由）
olem install --host claude --target-dir .     # 仅接入当前仓库（适合写入版本库供团队共享），支持 --dry-run
olem uninstall --host claude                  # 从指定宿主无损移除 Olem 条目，完整保留用户原有配置
olem update                                   # 校验 SHA-256 自升级二进制，并刷新已接入的全局配置
olem migrate --dry-run                        # 预览需要迁移的全局配置，不写文件
```

如果 `olem doctor` 提示 Codex 缺少 `SessionStart` 或 `PreCompact`，全局安装可重新运行 `olem setup --host codex`，仓库级安装可在仓库根目录运行 `olem install --host codex`。安装器会保留 `config.toml` 中已有的 Hook 和信任设置，在 `hooks.json` 中补齐缺失的命令。请在 Codex CLI 中用 `/hooks` 审核新增或变更的命令。

如果 Claude 缺少 `SessionEnd`，请按安装范围运行 `olem setup --host claude` 或 `olem install --host claude`，然后重启 Claude Code。若 `olem-install.json` 已损坏，重新安装时请明确指定原先需要的模式、规则和改写选项。损坏的偏好无法恢复，未指定的选项采用新安装的默认值。

一键彻底卸载：macOS / Linux 执行 `curl -fsSL https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.sh | sh`（Windows 执行 `uninstall.ps1`；附加 `--purge` 或 `$env:OLEM_PURGE='1'` 可一并清理本地索引缓存与配置目录）。

### 3. 运行模式选择

| 运行模式 | 可用工具 | 项目模式 | 项目模式 + 侧车 | 全局模式 | 全局模式 + 侧车 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `lite` | `explore` · `apply` · `verify` | 2,118 B | 2,175 B | 2,190 B | 2,247 B |
| `full`（默认） | 全部 6 个 MCP 工具（另含 `impact` · `code_mode` · `exec`），按改动决定是否运行[变异测试](#变异测试) | 2,843 B | 2,873 B | 2,898 B | 2,897 B |

表中统计 `tools/list` 返回的工具数组按紧凑 JSON 编码后的大小，其中 `queries.items` 声明了八种 `kind` 枚举与全部 15 个查询字段类型，各工具核心入参均声明类型（均不超过 `3,000 B` 预算）。`lite` 和所有项目模式都声明了 `olem_apply` 编辑块的五个子字段类型。全局安装的 `full` 声明 `target`、`replacement` 和 `replace_all` 的类型，行号字段见工具说明。同时启用侧车时，五个子字段都列在工具说明里，Schema 保留对象数组类型。

已有安装中的 `ultra` 会按 `full` 启动，重新配置时写回 `full`。无需手动修改宿主配置。

所有模式下，Olem 都会校验每个编辑块。按文本替换时提供 `target` 和 `replacement`。按行范围替换时提供 `start_line`、`end_line` 和 `replacement`，并在编辑项或编辑块中提供 `rev`。

### 4. 命令行参考

| 子命令 | 功能说明 |
| :--- | :--- |
| `olem setup` / `install` / `uninstall` | 宿主接入生命周期管理（支持 `--host`、`--all`、`--yes`、`--global`、`--target-dir`、`--mode`、`--dry-run`） |
| `olem doctor` | 诊断二进制签名、Schema 字节预算、宿主接入一致性及守护进程协议版本（支持 `--json`） |
| `olem update` | SHA-256 校验与原子替换自升级（支持 `--check`、`--version`、`--no-refresh`） |
| `olem migrate` | 检查并迁移已接入的全局宿主配置，支持 `--dry-run` |
| `olem mcp` | 启动 stdio MCP 服务（`--global` 启用跨仓库动态路由，`--direct` 启用进程内直连模式） |
| `olem daemon` / `status` / `stop` | 启动、查看或优雅停止仓库级共享守护进程 |
| `olem explore` / `apply` / `verify` | 在终端或自动化脚本中直接调用批量检索、原子事务编辑与快照隔离验证 |
| `olem exec` / `exec-slice` | 经上下文防火墙包装执行任意构建/测试命令；基于报错位置计算函数内逆向切片 |
| `olem gain` | 汇总日志折叠、输出增长、补读量和净节省。使用 `--discover` 查看近期使用情况，`--json` 导出报告 |
| `olem gc` / `audit-licenses` | 回收过期验证快照并压缩 SQLite WAL 数据库；执行工作区依赖许可证合规审计 |

命令行直调示例：

```bash
# 并发执行词法检索与文件符号大纲提取
olem explore --root . --lexical "VerifyScope" --outline crates/olem-host/src/mcp.rs

# 在同一提交中搜索文件名，并按符号或行号读取源码
olem explore --root . --git-ref HEAD --files '**/protocol.rs' \
  --read 'crates/olem-proto/src/protocol.rs#ExploreRequest' --read 'crates/olem-host/src/lib.rs:1-20'

# 经防火墙包装运行全量测试（折叠构建噪音并自动脱敏失败日志）
olem exec --root . -- cargo test --workspace

# 在写时复制隔离快照中仅运行与变更文件关联的受影响测试
olem verify --root . --scope affected --changed crates/olem-edit/src/lib.rs
```

`verify`、`snapshots` 和 `node_deps` 共享 6 GiB 的默认额度。Olem 会先清理已删除工作区的缓存和连续 14 天未使用的缓存。总量超限后，优先按修改时间从旧到新删除 Rust 增量编译目录。如仍需释放空间，再从最久未使用的缓存开始整份删除，直到占用降至额度的 75%（默认 4.5 GiB）或没有可清理的内容。正在使用的缓存会跳过。

守护进程空闲维护时，同一缓存目录每 10 分钟最多全量扫描一次。可用 `OLEM_VERIFY_CACHE_MAX_BYTES` 设置后台清理上限（字节）。手动执行 `olem gc` 不受扫描间隔限制，可用 `--max-cache-mb` 指定本次上限（MiB）。

### 5. 高级配置

| 配置项 | 配置路径 / 环境变量 | 安全与行为说明 |
| :--- | :--- | :--- |
| **验证环境联网开关** | `~/.config/olem/config.toml` 中 `[verify] allow_network = true`，或 `OLEM_VERIFY_ALLOW_NETWORK=1` | **默认严格禁网**；仅允许用户在本机显式开启，模型无法通过任何 MCP 参数越权放行网络访问 |
| **索引与快照忽略规则** | 仓库根 `.ignore` / `.gitignore`（非 Git 目录同样生效）、全局 `~/.config/git/ignore`（含 `verify` 快照），以及 `<repo>/.olem/config.toml` 或 `~/.config/olem/config.toml` 中 `[ignore] extra_dirs = [...]` / `extra_patterns = [...]` | `explore`、L0 地图、`verify` 快照与文件监听共用同一套过滤：自动跳过 VCS 元数据、常见 IDE/虚拟环境/高置信构建产物目录（如 `target/`、`build/`、`dist/`、`out/`、`obj/`、`bin/`、`coverage/` 等，即使 `.gitignore` 未单独列出也会按产物指纹裁剪；显式指定子路径仍可定向探索）、任意含 `CACHEDIR.TAG` 的目录及系统/编辑器临时文件；`verify` 会补入 Git 和 SVN 受管的测试文件及符号链接，仍按敏感路径和依赖目录规则处理；`olem_apply` 同时默认拒绝写入 VCS、`.olem/`、IDE 本地状态、构建产物缓存及 `extra_dirs` 等非源码目录 |
| **推理侧车** | `<repo>/.olem/config.toml` 或 `~/.config/olem/config.toml` 中 `[sidecar]`，或 `OLEM_SIDECAR_URL` / `OLEM_SIDECAR_BACKEND` / `OLEM_SIDECAR_MODEL` | 可选接入 vLLM、SGLang、MLX、MindIE 等 OpenAI 兼容服务；仓库级配置仅接受本机回环 `http://` 端点，远程 `https://` 端点只能写在用户级配置或环境变量中（经系统 `curl` 传输）；未配置时自动隐藏关联 Schema 字段 |
| **外部 SCIP 索引** | `OLEM_SCIP_PATH`（缺省读取仓库根 `index.scip`） | 叠加编译器导出的 SCIP 语义索引，将跨模块推断调用边升级为编译器级精确边；索引生成后被修改的文件自动回退为语法推断 |
| **原生文件监听开关** | `OLEM_DISABLE_FSWATCH=1` | 关闭 FSEvents / inotify / ReadDirectoryChangesW 监听，统一改用元数据校验（用于排查监听异常） |
| **变异合并编译开关** | `OLEM_DISABLE_MUTANT_SCHEMATA=1` | 关闭 cargo 变异体的合并插桩编译，恢复为逐个变异体重新构建 |

---

## 跨平台支持与已知限制

### 平台原语矩阵

| 操作系统与架构 | 守护进程通信与选主锁 | 快照隔离机制 | 系统级写围栏 |
| :--- | :--- | :--- | :---: |
| **macOS** (`aarch64` / `x86_64`) | Unix Domain Socket + `flock` | APFS `clonefile` 写时复制 | Seatbelt |
| **Linux** (`x86_64` / `aarch64`) | Unix Domain Socket + `flock` | `FICLONE` reflink / 快速目录副本 | Landlock（Linux ≥ 5.13） |
| **Windows** (`x86_64` / `aarch64`) | Named Pipe + `LockFileEx` | 隔离快照目录 + Win32 Job Object | 无（`write_fenced=false`） |

### 已知工程边界

- **静态调用链精度**：纯 Tree-sitter 语法层解析出的多态或跨模块调用边均显式标记为 `inferred`；精确边只来自 `OLEM_SCIP_PATH`（或仓库根 `index.scip`）叠加的外部 SCIP 索引，Olem 不会自行运行编译器索引器。索引生成之后修改过的文件按修改时间判为过期并回退到语法推断，重新生成索引后恢复精确边。
- **隔离验证与变异开销**：构建快照和运行变异测试会增加验证耗时。Cargo 项目尽量只做一次插桩编译，然后逐个运行变异样本。插桩构建无法通过编译或基线测试时（如 `no_std`、`const` 上下文），以及其他工具链，仍逐个构建样本。日常开发可使用默认的 `full` 模式和 `affected` 测试范围。
- **macOS 调试器栈帧采集**：`olem_verify` 附加 DAP 采集失败栈帧（目前仅 cargo 工具链）需系统已启用开发者调试权限（`sudo DevToolsSecurity -enable`），这是系统安全策略，Olem 不会绕过；未启用时自动降级为静态日志诊断，`olem doctor` 会在 Rust 仓库中给出提示，启用后一分钟内生效，无需重启守护进程。
- **推理侧车传输协议**：仓库级 `.olem/config.toml` 中的端点限定为本机回环明文 HTTP/1.1，避免仓库配置把源码发往外部；远程端点必须是 `https://` 并写在用户级配置或 `OLEM_SIDECAR_URL` 中，依赖系统 `curl`，不跟随重定向。
- **Antigravity 遥测解析**：`olem gain` 的 Antigravity L2 精细解析依赖宿主内部日志结构；解析失败或解码值明显不合理（时间戳、Token 数、模型名越界）时回退至 L1 通用统计，量级相近的字段错位无法识别。
- **外部文件修改** 经由编辑器或其他进程保存的文件，通常在系统通知到达后反映到搜索结果中。macOS 使用 FSEvents，Linux 使用 inotify，Windows 使用 ReadDirectoryChangesW。通知可能有短暂延迟。监听不可用或设置了 `OLEM_DISABLE_FSWATCH=1` 时，每次查询都会核对相关目录和文件的元数据，大项目上的重复查询会稍慢。

---

## 开源许可证

本项目采用 [GNU Affero General Public License v3.0 (AGPL-3.0-only)](LICENSE) 开源协议授权：任何对本项目的修改、衍生分发或通过网络提供服务的使用方式均须遵守 AGPL-3.0-only 的开源义务。第三方构建依赖继续遵循宽松协议准入策略，可通过 `olem audit-licenses` 审计全量构建依赖的许可证合规性，第三方开源组件声明详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

## 致谢

由 [SuperGness](https://github.com/SuperGness) 创建和维护，感谢 [linuxdo](https://linux.do/) 社区的讨论、分享与反馈。
