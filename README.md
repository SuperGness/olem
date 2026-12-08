<div align="center">

![Olem Hero Banner](assets/olem-hero.jpg)

# Olem

**跨宿主 AI 编程加速与确定性验证引擎**  
*Cross-Host AI Coding Acceleration & Deterministic Verification Engine*

[![Rust 2024](https://img.shields.io/badge/Rust-2024_Edition_(1.88%2B)-F74C00?logo=rust)](Cargo.toml)
[![Single Binary](https://img.shields.io/badge/Binary-23.24_MiB_%2F_24.37_MB_(%3C25_MB)-10B981)](M4_RELEASE_REPORT.md)
[![MCP Schema](https://img.shields.io/badge/5--Tool_Schema-1%2C765_B_(%E2%89%A41%2C843_B)-06B6D4)](crates/olem-host/src/mcp.rs)
[![Hosts](https://img.shields.io/badge/Hosts-Claude_Code_%7C_Codex_%7C_Antigravity_%7C_DSH-3B82F6)](crates/olem-host/src/installer.rs)
[![License](https://img.shields.io/badge/License-MIT_OR_Apache--2.0-8B5CF6)](THIRD_PARTY_NOTICES.md)

</div>

---

## 一、工具定位与核心作用

**Olem** 是一个采用 Rust 2024 构建的**单二进制、零外部运行时依赖**的本地代码智能、事务编辑与隔离验证引擎。它通过超紧凑的 `stdio MCP` 协议、毫秒级生命周期 Hook 与仓库级守护进程，统一赋能 **Claude Code**、**Codex CLI**、**Google Antigravity** 与 **DeepSeek Harness (`dsh`)** 四大 AI 编程宿主。

### 为什么需要 Olem？（解决四大工程痛点）

1. **终结“碎片化检索与上下文膨胀”**：原生 Agent 往往依赖多次串行 `grep` / `cat` 试探代码，重复读取相同文件，或被冗长编译/测试日志刷屏并意外读入 `.env` 凭据，不仅消耗高昂 Token，还会频繁击穿大模型 Prompt Cache 前缀。
2. **消除“跨模块盲改与编译返工”**：修改底层函数或数据结构时，原生工具缺乏跨文件调用链、接口动态实现以及隐式耦合（如 `Rust DTO ↔ SQL 迁移文件`）的前置感知，导致首轮漏改、反复触发编译错误重试。
3. **杜绝“半成品写入与工作区污染”**：多文件替换中途失败或语法损坏容易污染工作树；直接在主目录执行测试可能改写快照文件甚至破坏正在并发编辑的源码。
4. **治理“MCP 工具定义膨胀与兼容陷阱”**：传统插件动辄注入数万字节 JSON Schema 挤占上下文窗口；Olem 将全量 5 个工具的序列化定义严格控制在 **`1,765 B`**（开启侧车时 `1,802 B`，`lite` 模式 `1,206 B`），且全部数组字段均通过 Gemini `FunctionDeclaration` 校验（Antigravity 12/12 场景兼容套件通过）。

---

## 二、系统架构与工作区模块

![Olem 系统架构图](assets/olem-architecture.svg)

Olem 由 **9 个高内聚的 Rust Crate** 组成，静态编译为单个 `olem` 可执行文件（内嵌 SQLite WAL+FTS5、QuickJS、Oxc 与 10 语言 Tree-sitter 语法器）：

| Crate | 核心职责 | 关键技术实现 |
| :--- | :--- | :--- |
| `olem-proto` | 协议契约、预算控制与许可审计 | MCP/UDS 请求响应模型、编码/换行识别、Git 工作树发现、SPDX + Cargo `/` 许可证白名单审计 |
| `olem-store` | 仓库级持久化与单写队列存储 | SQLite WAL 单写入队列、Porter + Trigram 双分词器 FTS5 溢出库、跨工作树 AST 缓存、遥测水位线账本 |
| `olem-graph` | 语法检索、语义影响面与逆向切片 | 10 语言 Tree-sitter + `ast-grep`、Rust/TS/SCIP 二跳调用图、函数内逆向切片、Git 历史共变挖掘 |
| `olem-firewall` | 上下文防火墙与注意力重排 | 敏感路径拦截与凭据脱敏、构建噪音折叠、`>8 KB` 自动溢出摘要、会话级读去重、U 型注意力重排 |
| `olem-edit` | 落盘前语法门禁与事务化编辑 | 符号/容错块替换、落盘前 Tree-sitter AST 错误拦截、`Prepared` 日志 + `fsync` 三态回滚与重启恢复、可选侧车草稿合并 |
| `olem-verify` | 快照隔离验证、DAP 诊断与变异测试 | APFS `clonefile` CoW 快照、macOS Seatbelt / Linux Landlock 写围栏、`≤1.5 KB` DAP 失败栈帧快照、`ultra` 并行变异测试 |
| `olem-sandbox` | 受限 TypeScript 编排沙箱 | Oxc 极速 TS 转译、独立 `QuickJS` Worker 进程、`RustAllocator` 双层堆配额（`64 MB / 128 MB`）、`500 ms / 650 ms` 两级超时取消 |
| `olem-host` | 守护进程、MCP 服务与四宿主安装器 | Git Common-Dir 多工作树选主 UDS Daemon、`lite/full/ultra` 动态 Schema、Claude / Codex / Antigravity / DSH 幂等安装与规则注入 |
| `olem-cli` | 单二进制统一入口与评测面板 | 集成 Daemon、MCP、Hook、CLI 直调、`olem gain` 双层收益分析与 M1–M4 自动化基准评测套件 |

---

## 三、核心功能详解

### 1. 五大紧凑型 MCP 工具（按模式动态裁剪）

- **`olem_explore`（多维批量探索与精确读取）**
  - 单次调用可并发执行最多 **20 条检索查询**（词法、正则、`ast-grep` 语法模式、Git 只读状态、`spill_id` 溢出分页取回）与 **40 个文件符号大纲**。
  - 原生内嵌 **10 种 Tree-sitter 语言语法**：Rust、TypeScript、TSX、JavaScript、Python、Go、Java、C、C++、Bash（自动转换非 JS 语言的 `$METAVAR` 占位符）。
  - 支持 `path#Symbol` 符号级切片与 `path:start-end` 行范围读取，结合文件哈希自动命中会话读去重缓存（`[Cache Hit]`），支持 `?fresh` 强制刷新。
- **`olem_impact`（跨文件影响面、共变与切片分析，`full/ultra` 启用）**
  - **多源影响面融合**：合并二跳静态调用者（Rust / TypeScript / SCIP 索引）、Trait/Interface 动态分发候选与受影响测试清单，明确区分精确边与推断边。
  - **Git 历史隐式共变挖掘**：扫描最近 1,000 次提交（自动跳过 `>30` 个文件的大规模格式化/重构提交），在支持度 `≥ 3` 且条件概率 `≥ 0.75` 时精准捕获跨语言隐式耦合（例如修改 Rust DTO 时主动预警同步修改 `.sql` 迁移脚本）。
  - **函数内逆向程序切片（`backward_slice`）**：基于控制依赖与变量定值-引用链（覆盖提前返回、变量遮蔽、可变借用、解构与异常分支），从报错行或目标变量反向提取决定结果的核心语句并保留原行号。
  - **历史修复线索召回**：自动关联同一符号“测试失败 → 后续修复通过”的历史轨迹，返回最多 2 条 `≤120` 字的脱敏修复提示。
- **`olem_apply`（AST 门禁保护的多文件事务编辑）**
  - 支持精确符号替换、容错块替换、新文件创建以及可选本地推理侧车的 `draft` Fast Apply。
  - **落盘前语法门禁**：在内存中合并全部跨文件修改并用 Tree-sitter 校验，一旦检测到新增 `ERROR` 或 `MISSING` 语法节点，目标文件保持**零字节改动**并返回错误现场上下文。
  - **崩溃安全的持久化事务与三态恢复**：写入含权限与新旧哈希的 `Prepared` 日志并同步目录 → 临时文件继承 `0755` 等权限并 `fsync` → 原子 `rename` 前复核磁盘版本。发生冲突或进程崩溃重启时，严格核对哈希：**仅还原事务写入版本，绝不覆盖用户并发保存的新内容**。
  - **内联验证与读缓存预埋**：支持 `apply(verify="affected"|"full")` 一步完成修改与测试验证，并将新文件哈希自动写入当前会话 `SessionReadState`，避免后续校验重复读取全文。
- **`olem_verify`（OS 写围栏快照验证、DAP 快照与变异测试）**
  - **零污染隔离执行**：在 macOS 上通过 APFS `clonefile` 毫秒级构建写时复制（CoW）快照并启用 `Seatbelt` 沙箱写围栏；在 Linux 上支持 `Landlock` 写限制。任何快照更新或指向原仓绝对路径的写入均被严格拦截在副本内；若验证冻结期间原仓被并发修改，明确标记 `tainted_by_concurrent_edit`。
  - **失败测试自动诊断（DAP Snapshot）**：测试失败时自动探测 `lldb-dap` / `codelldb` 在影子副本重跑，抓取最多 **5 层栈帧、2 层局部变量展开、总计 `≤ 1.5 KB`** 的脱敏现场快照；未开启调试权限时无阻塞降级为 `RUST_BACKTRACE=1` 堆栈 + 静态逆向切片。
  - **`ultra` 并行变异测试**：基线测试通过后，针对核心目录自动生成最多 **4 个语法级边界变异体**，在独立 CoW 副本中并行限时 **3 秒**执行，输出 `Killed`、`Survived`、`Timeout`、`EquivalentCandidate` 四态判定证据，反向检验测试集有效性。
- **`olem_code_mode`（双层配额 TypeScript 只读编排沙箱，`full/ultra` 启用）**
  - 使用 Oxc 将模型编写的 TypeScript 脚本即时转译为 JS，在隔离进程 `olem __code-mode-worker`（QuickJS）中调用只读 `olem.*` SDK，一次往返完成复杂多步图谱遍历与过滤聚合。
  - 通过自定义 `ManagedTrackingAllocator` 实施 **JS 堆 `64 MB` 子配额 + 原生解析合计 `128 MB` 总配额**，配合 `500 ms` 协作中断与 `650 ms` 进程强杀，确保调用方在 `700 ms` 内稳定拿到响应。

### 2. 上下文防火墙、多宿主深度协同与 `olem gain` 收益面板

- **防火墙与溢出检索（`olem-firewall`）**：拦截 `.env*`、私钥等敏感文件并脱敏 API Key/Token；自动折叠编译过程与通过用例噪音；超过 `8 KB` 的大输出自动存入 SQLite FTS5，向模型返回保留全量命中文件骨架的 `~4 KB` 摘要与 `spill_id`，结果遵循 **U 型注意力排序**（首部核心签名/首个报错、中部代码摘录、尾部关联测试）。
- **四宿主原生适配**：
  - **Claude Code**：自动配置 `.mcp.json`、`SessionStart`（`<6 ms` 注入 L0 项目地图，冷仓异步后台预热）、`PreToolUse`（安全改写基础搜索命令，跳过复杂管道命令）、`PostToolUse` 与 `PreCompact`。
  - **Codex CLI**：注入 `.codex/config.toml`、`.agents/skills/olem/SKILL.md`，并提供 `olem exec`（日志蒸馏）与 `olem exec-slice`（CLI 逆向切片）命令行直调能力。
  - **Google Antigravity**：配置 `PreInvocation` 钩子识别 `/compact` 自动清空陈旧读去重状态并在压缩后尾部追加连续性账本，针对宿主特性将单次切片内联上限收口至 `8.6 KB`，且支持 `olem mcp` 空闲检测二进制更新平滑退出。
  - **DeepSeek Harness (`dsh`)**：一键生成项目级 `.dsh/olem.patch.yml`（`@deepseek-ai/dsh-mcp-client` stdio 补丁层）、`AGENTS.md` 受管工作流与零首轮损耗 CLI 降级技能 `.dsh/skills/olem/SKILL.md`，并支持 `--dsh-profile <desktop|web|tui|headless>` 在字节级保留 `!!js` 表达式与注释的前提下幂等注入/卸载 Profile 配置；在 `--host dsh` 下通过 MCP `initialize.instructions` 在 `<6 ms` 内自动向 `mcp:olem` 系统提示段注入 `[olem L0 map]`，自动剥离 `sandbox_permissions`/`justification` 宿主包装字段，并由 `olem gain` 原生解析 `~/.dsh/storages/session_projcache/sessions/` 实测会话指标。
- **可选推理侧车接入（`olem-edit/sidecar`）**：零 TLS 依赖的纯 Rust HTTP/1.1 客户端，支持对接本地 `vLLM`、`SGLang`、`MLX`、`MindIE` 推理服务（发送各后端专属扩展参数实现草稿快速合并与 `WarpGrep` 剪枝）；侧车未配置或离线时自动从 MCP Schema 中隐藏 `draft` 与 `warp_grep` 字段。
- **可溯源本地收益面板（`olem gain`）**：严格区分服务商返回实测值（`measured`）、本地字节折算值（`estimated`）与未埋点缺失值（`missing`）。针对 Antigravity 实现**双层日志解析**：L1 基于字节水位线增量扫描 `transcript.jsonl`，用 `step_index` 单调栈剔除回退死分支、过滤 `CHECKPOINT` 摘要尖峰，并输出 `model_switch / idle_ttl / prefix_break` 三类缓存暴跌归因；L2 以容错只读方式解析 `.db` Protobuf 补充 `ttft_ms`（首字延迟）与 `thinking_tokens`。

---

## 四、实测效果对比

![Olem 实测效果对比](assets/olem-benchmarks.svg)

以下全部数据均在 **Apple M4（macOS `aarch64`）** 主机上通过工作区内置评测套件实测取得（详见 [M4_RELEASE_REPORT.md](M4_RELEASE_REPORT.md)）。

### 1. 双生工作区确定性工具流仿真对比（Scripted Pipeline Baseline: Native vs Olem）

> **方法学说明**：下表为基于 Blake3 初始目录树一致的双生工作区**确定性工具流脚本仿真**（Token 按实际工具输入/输出字节 `bytes / 4` 折算估算，非实时云端大模型随机采样会话）。如需执行真实宿主多轮盲测并输出置信区间，请使用 `./target/release/olem bench run --out-dir ./bench-runs/ab --host claude --trials 5`；如需执行 6 万文件 / 204 万符号超大规模仓库压测，请使用 `./target/release/olem bench scale --files 60000 --dirs 6661 --funcs-per-file 34`。

| 任务类别 | 方案 | 结果 | 交互轮次 | 估算 Tokens (输入 / 输出 / 总计) | 首次语法 / 首次编译 | 变异得分 (严格击杀率) | 核心收益对比 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **跨模块重构**<br>`cross_module_refactor` | Native | PASS | 7 轮 | 4,125 / 110 / **4,235** | `true` / `false` | N/A | 基线（漏改下游调用方触发编译返工） |
| **跨模块重构**<br>`cross_module_refactor` | **Olem** | **PASS** | **3 轮** | 878 / 282 / **1,160** | **`true` / `true`** | **50.0%** (`50.0%`) | **Tokens -72.6% · 轮次 -57.1%** |
| **隐式历史共变**<br>`implicit_cochange` | Native | PASS | 6 轮 | 1,241 / 688 / **1,928** | `true` / `false` | N/A | 基线（漏改耦合 SQL 迁移文件） |
| **隐式历史共变**<br>`implicit_cochange` | **Olem** | **PASS** | **2 轮** | 455 / 143 / **598** | **`true` / `true`** | **100.0%** (`100.0%`) | **Tokens -69.0% · 轮次 -66.7%** |
| **并发边界修复**<br>`concurrency_boundary_fix` | Native | PASS | 5 轮 | 2,919 / 1,263 / **4,181** | `true` / `true` | N/A | 基线 |
| **并发边界修复**<br>`concurrency_boundary_fix` | **Olem** | **PASS** | **3 轮** | 1,959 / 73 / **2,032** | **`true` / `true`** | **100.0%** (`50.0%`) | **Tokens -51.4% · 轮次 -40.0%**（读去重省 4,417 B） |
| **三类任务均值汇总** | **Olem vs Native** | **100% PASS** | **-54.6%** | **平均节省 64.3% Tokens** | **语法 100% / 编译 100%** | **83.3%** (严格 **66.7%**) | Stryker/PIT 变异得分 `(killed+timeout)/effective` 达标 `≥75%`；严格击杀率独立报告 |

### 2. 十万行大型代码库（105,000 LOC）与多工作树性能/资源实测

在包含 **250 个源文件、105,000 行代码**的基准仓及 **8 个并发 Git Worktree** 压测下，Olem 各项指标均大幅优于 PRD 预算上限：

| 评测维度 | PRD 目标上限 / 要求 | Apple M4 实测结果 | 裕度 / 状态 |
| :--- | :--- | :--- | :---: |
| **单次热检索延迟** (`n=50`) | P95 `< 35 ms` | P50 **`0.39 ms`** · P95 **`0.59 ms`**（冷首查 `4.77 ms`） | **快 59 倍 (PASS)** |
| **20 查询批量检索延迟** (`n=30`) | P95 `< 35 ms` | P50 **`0.82 ms`** · P95 **`1.13 ms`** | **快 31 倍 (PASS)** |
| **8 工作树 × 20 查询并发延迟** (`n=80`) | P95 `< 35 ms`、0 锁超时 | P50 **`4.84 ms`** · P95 **`5.38 ms`**（锁超时 `0`，AST 复用率 **`96%`**） | **快 6.5 倍 (PASS)** |
| **语义影响面 + 逆向切片延迟** (`n=30`) | P95 `< 50 ms` | P50 **`0.87 ms`** · P95 **`12.64 ms`** | **快 4 倍 (PASS)** |
| **同步生命周期 Hook 延迟** (`SessionStart`) | 冷/热 P95 `< 12 ms` | 热态 P50 **`3.25 ms`** / P95 **`3.60 ms`**；冷态 P95 **`5.85 ms`** | **PASS** |
| **单文件事务提交延迟**（含 `fsync` 持久日志） | 原子落盘可恢复 | P50 **`25.8 ms`** · P95 **`27.4 ms`**（`n=80` 成对测试） | **PASS** |
| **守护进程空闲内存 (Idle RSS)** | `< 80 MB` | **`7.17 MB`** | **仅占上限 9.0% (PASS)** |
| **105K LOC 全量索引峰值内存 (Peak RSS)** | `< 250 MB` | **`26.92 MB`**（全仓索引挂钟耗时仅 **`86 ms`**） | **仅占上限 10.8% (PASS)** |
| **Code Mode 沙箱超时取消响应** | 500ms 协作 / 700ms 内返回 | 协作取消 **`503 ms`** · 强制终止 **`651 ms`** | **PASS** |
| **DAP 失败诊断快照体积与脱敏** | `≤5` 帧、`≤2` 层、`≤1.5 KB` | 实时 DAP **`1,230 B`**（脱敏 5 处）；静态回退 **`902 B`** | **PASS** |
| **5 工具总 MCP Schema 体积** | `≤ 1,843 B` + 数组 `items` 合法 | **`1,765 B`**（侧车关闭）/ **`1,802 B`**（侧车开启；`lite` `1,206 B`） | **PASS** |
| **Release 单二进制体积 & 许可证审计** | `< 25 MB`（十进制 `< 25,000,000 B`）、0 违规 | **`23.24 MiB`（`24,367,344 B` / `24.37 MB`）**（355 个外部依赖 Crate，**`0` 违规**） | **PASS** |
| **多宿主兼容度套件（AGY `12/12` + DSH `5/5`）** | 全场景无阻塞通过 | **AGY `12 / 12 PASS` · DSH `5 / 5 PASS`**（全部 5 工具通过 Gemini `items` 与 DSH `assertSupportedJsonSchema` 双向校验） | **PASS** |
| **6 万文件 / 204 万符号大仓热检索** (`6,661` 目录) | 单查 / 20 批查 / 高频词 `< 35 ms` | 单查 P50 **`0.051 ms`** · P95 **`0.114 ms`**；20 并发批查 **`0.85 ms`**；双字符高频早停 **`2.30 ms`**；新建文件后热查 P50 **`0.056 ms`**（冷构建 `736.4 ms`） | **PASS** |
| **6 万文件 / 204 万符号影响面与资源水位** | 热态 `< 50 ms`、增量亚秒级 | 热查 **`39.02 ms`** · 单文件增量重链+落库 **`144.1 ms`**（冷全量 `10.73 s`；进程 `ps` RSS **`1.27 GB`**、SQLite 库体积 **`902.8 MB`**，5 万文件单函数仓 RSS `194 MB`） | **PASS** |

### 3. Live Antigravity Hermetic Matrix（真实宿主隔离态 A/B 实测）

基于 Google Antigravity CLI（`gemini-4-carbon-high`，双臂并行、全部 `21` 组配对试验 / `42` 次真实会话均在统一 Round-2 二进制下实测完成），主矩阵（`fast-off`，`n=5`）临时禁用全局 `agy-fast` 插件以排除批处理插件混淆，共存矩阵（`fast-on`，`n=2`）作参考对照。成本公式 `(input*3 + cache_read*0.30 + output*15) / 1e6` USD（`output` 已含 `thinking_tokens`），配对差值 `olem - native` 的 95% 置信区间由 10,000 次确定性 bootstrap（`seed=0x5EED`）计算：

| 组别 / 任务 | `n` | 通过率（隐藏裁判） | 成本中位数 Native / Olem | 成本配对差值（95% CI） | 输入 Token 中位差（95% CI） | 挂钟耗时中位差（95% CI） | 轮次中位数 Native / Olem |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `fast-off` · **`cochange-scale`** | 5 | 100% / 100% (`100%`/`100%`) | \$0.4543 / **\$0.1815** | **`-60.3%`** (`[-0.2865, -0.2701]`) | **`-75.8%`** (`[-45107, -33292]`) | **`-49.6%`** (`[-91.6s, -64.6s]`) | `14.0` / **`3.0`** |
| `fast-off` · **`ledger-symptom`** | 5 | 100% / 100% | \$0.5922 / **\$0.3207** | **`-46.4%`** (`[-0.3632, -0.2125]`) | **`-41.8%`** (`[-26557, -18070]`) | **`-51.1%`** (`[-159.2s, -52.5s]`) | `10.0` / **`3.0`** |
| `fast-off` · **`ledger-spoiler`** | 5 | 100% / 100% | \$0.4111 / **\$0.2877** | **`-30.9%`** (`[-0.1525, -0.0566]`) | **`-32.4%`** (`[-21628, -9168]`) | **`-15.3%`** (`[-63.1s, +35.0s]`) | `10.0` / **`3.0`** |
| `fast-on` · `cochange-scale`（参考） | 2 | 100% / 100% (`100%`/`100%`) | \$0.3775 / **\$0.1923** | **`-49.3%`** (`[-0.2064, -0.1640]`) | **`-58.3%`** (`[-26644, -23269]`) | **`-35.2%`** (`[-55.9s, -33.5s]`) | `7.0` / **`3.0`** |
| `fast-on` · `ledger-symptom`（参考） | 2 | 100% / 100% | \$0.4724 / **\$0.3621** | **`-23.5%`** (`[-0.1320, -0.0886]`) | **`-18.4%`** (`[-9321, -7180]`) | **`-23.1%`** (`[-78.6s, -15.1s]`) | `5.0` / **`3.0`** |
| `fast-on` · `ledger-spoiler`（参考） | 2 | 100% / 100% | \$0.3735 / **\$0.3235** | **`-11.7%`** (`[-0.1087, +0.0087]`) | `-6.5%` (`[-22362, +6836]`) | **`-24.0%`** (`[-86.7s, -6.1s]`) | `5.0` / **`3.0`** |

- **首轮前置 Prompt 开销探针**（相对裸宿主 `9,979.5 tok`）：Olem `lite` **`+1,210.5 tok`**；Olem `full` **`+1,500.0 tok`**（L0 map `100.5` + 规则 `522.5` + eager 工具定义约 `877.0`；`olem_impact` 增量 `289.5`，`olem_code_mode` 懒加载）；全局 `agy-fast` **`+4,138.5 tok`**（约 Olem `full` 的 **2.76 倍**）。
- **稳定性表现**：全部 `21/21` 次 Olem 试验（覆盖 6 个分组）均稳定在 **`3` 轮**完成、**`0` 工具报错**、`100%` 可见与隐藏裁判通过；虽然共存态（`fast-on`）已 3/3 全面反超仅开 `agy-fast` 的基线，但因双插件叠加前置上下文，**日常仍推荐单开 Olem（`fast-off` 成本与耗时全面优于 `fast-on`）**。

### 4. Live DeepSeek Harness (`dsh` · `obu / DeepSeek-V4.1-Flash`) A/B 实测

基于本机 DeepSeek Harness（`0.2.2-rc.5`，`dsh --profile headless --json`，模型路由 `obu/4.1-flash` → `obu/DeepSeek-V4.1-Flash`，三类任务各 `n=3` 双臂并行配对盲测，共 `9` 组配对 / `18` 次真实会话，汇总数据见 `bench-runs/dsh-verify/report.md`）：

| 任务 | `n` | 通过率（隐藏裁判） | 成本中位数 Native / Olem | 成本配对差值（95% CI） | 输入 Token 中位差（95% CI） | 挂钟耗时中位差（95% CI） | 轮次中位数 Native / Olem |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`ledger-symptom`** | 3 | 100% / 100% | \$1.4473 / **\$0.3099** | **`-78.6%`** (`[-1.7677, -0.4870]`) | **`-78.5%`** (`[-472871, -136212]`) | **`-69.2%`** (`[-101.2s, -25.6s]`) | `17.0` / **`5.0`** |
| **`cochange-scale`** | 3 | 100% / 100% (`100%`/`100%`) | \$2.8569 / **\$0.4498** | **`-71.7%`** (`[-2.6497, -0.4480]`) | **`-72.1%`** (`[-750712, -115403]`) | **`-60.8%`** (`[-92.4s, -31.5s]`) | `24.0` / **`8.0`** |
| **`ledger-spoiler`** | 3 | 100% / 100% | \$0.3674 / **\$0.1728** | **`-46.8%`** (`[-0.3420, -0.1349]`) | **`-49.5%`** (`[-95152, -39875]`) | **`-30.7%`** (`[-13.7s, -3.1s]`) | `7.0` / **`3.0`** |

- **全量零工具报错**：全部 `9/9` 次 Olem 试验（以及 `D4` 全量五工具端到端测试）均为 **`0` 工具错误**、`100%` 裁判通过；`ledger-spoiler` 中位数仅用 **`3.0` 步 / `2.0` 次工具调用 / `17.4s`** 完成 6 文件跨模块重构与快照测试，`ledger-symptom` 挂钟耗时从 `111.3s` 缩短至 **`28.0s`**（提速 **4.0 倍**）。
- **网关计量口径说明**：`obu`（`anthropic-messages` 兼容代理）在返回 `cache_read_input_tokens` 的同时将 `input_tokens` 记为当步完整 Prompt Token（与 DSH `session_projcache` 口径一致），两臂在同一网关与同一计费公式下严格配对比较。

### 5. 语义影响面召回质量与真实宿主 `olem gain` 观测

- **影响面与测试预测准确率（M3-09）**：在 `ledger-kit::compute_shipping` 与 `dto-sql::price+cochange` 基准中，**受影响源文件 Precision = `100%`、Recall = `100%`**（零漏报、零误报）；**受影响测试集 Recall = `100%`**（零漏测）。
- **本机多宿主历史日志实测解析（`olem gain`）**：
  - **Google Antigravity**（66 个会话，16,737 个有效步骤）：实测缓存命中率 **`87.3%`**，累计节省缓存成本 **`$2,360.59`**；自动剔除 12 个回退分支与 41 个压缩检查点输入尖峰，精准定位缓存跌落原因（`prefix_break=130`、`idle_ttl=56`、`model_switch=34`），L2 增强层 100% 解析成功（平均 TTFT `8.52 s`）。
  - **Codex CLI**（85 个会话，2,152 条记录）：实测缓存命中率 **`95.5%`**，累计节省缓存成本 **`$559.13`**。
  - **DeepSeek Harness (`dsh`)**（105 个会话文件，95 个实测有效会话）：自动解析 `session_projcache` Token 账本，输出可溯源 `measured` 缓存命中率与节省明细。

---

## 五、客观优缺点与适用边界分析

### 核心优势（Pros）

1. **显著降低 Token 成本与返工轮次**：通过单次多查询批处理、会话读去重、大日志 FTS5 溢出折叠以及前置调用链/共变分析，将跨模块任务的平均 Token 消耗压降 **64.3%**，首次编译通过率提升至 **100%**，同时极大减少大输出冲刷上下文导致的 Prompt Cache 失效。
2. **极致的单二进制轻量级与超大规模仓库扩展性**：无 Node.js / Python / Docker / 外部数据库依赖，单个 `23.24 MiB`（`24.37 MB`）二进制即可启动；守护进程空闲内存仅 `~7 MB`，10.5 万行代码全量索引仅需 `86 ms` / `27 MB RSS`；在 **60,000 文件 / 204 万符号**大仓上通过 64 分片 Trigram 倒排索引、OS 文件监听（macOS `FSEvents` / Linux `inotify`）与按文件增量语义持久化，热态 20 并发批检索仅需 **`0.85 ms`**、新建文件后热查仍保持 **`0.056 ms`**、单文件增量影响面更新仅需 **`144.1 ms`**。
3. **生产级编辑安全性与严格默认拒绝沙箱隔离**：落盘前 AST 语法门禁杜绝写入残缺代码；`fsync` 事务日志保证崩溃可恢复且绝不误删用户并发修改；CoW 快照 + OS 级 `$HOME` 默认拒绝读写白名单（仅放行显式工具链目录与隔离构建缓存）确保对原工作区与个人家目录**零副作用**，且沙箱联网开关仅允许由用户本地配置（`~/.config/olem/config.toml` 或 `OLEM_VERIFY_ALLOW_NETWORK=1`）开启，禁止模型通过 MCP 参数自行放行。
4. **跨宿主无缝迁移与数据可观测性**：一套引擎同时覆盖 Claude Code、Codex、Antigravity 与 DeepSeek Harness (`dsh`)，且 `olem gain` 严格区分实测值与估算值，让上下文优化收益透明可审计。

### 局限性与当前不足（Cons & Known Limitations）

1. **单轮深度核验带来的本地挂钟耗时权衡**：当开启快照隔离验证及 `ultra` 模式并行变异测试时，本地工具单次执行挂钟时间会从原生裸跑的 `~0.9–1.3s` 增加到 `~2.1–4.8s`。在真实云端大模型场景下，省去 2–4 轮 API 往返（通常每轮数秒至数十秒）整体仍显著更快；但对于极简单的单行小改动，开启 `ultra` 变异测试略显厚重（建议日常使用 `full` 模式，核心模块使用 `ultra` 模式）。
2. **深层跨文件语义目前聚焦于 Rust 与 TypeScript/TSX**：虽然词法/正则、`ast-grep` 结构化搜索、符号大纲与落盘前 AST 门禁完整覆盖 **10 种语言**，但二跳静态调用图与函数内数据流逆向切片目前优先深耕 **Rust**（支持 SCIP 与 `rust-analyzer`）和 **TypeScript/TSX**；Python、Go、Java、C/C++ 等语言在无外部 SCIP 索引时主要依托语法级分析与 Git 历史共变。
3. **跨操作系统支持能力矩阵**：
   - **macOS (`aarch64` / `x86_64`)**：Tier 1 完备支持（UDS + `flock` + APFS `clonefile` + `Seatbelt` 写/读/网络围栏）。
   - **Linux (`x86_64` / `aarch64`)**：完整支持 UDS + `flock` + `Landlock` 沙箱围栏与持久增量快照（内核 `< 5.13` 自动降级为独立快照目录隔离）。
   - **Windows (`x86_64` / `aarch64`)**：支持 Named Pipes（`\\.\pipe\olem-*`）守护进程传输、`LockFileEx` 跨进程排他锁、Win32 Job Objects（进程树强杀、内存与并发进程数硬限额、UI 隔离）及 `cmd.exe` 快照目录隔离执行（如实报告 `snapshot_isolated=true, write_fenced=false`，不伪称内核文件系统写围栏）。
4. **部分高级特性受宿主环境约束**：
   - **macOS 实时 DAP 调试器附加**：系统未开启 `DevToolsSecurity -enable` 时无法无弹窗附加 `lldb-dap`，此时会自动降级为 `RUST_BACKTRACE=1` 堆栈 + 静态逆向切片（不阻塞无人值守运行）。
   - **推理侧车仅支持明文本地 HTTP/1.1**：为严格将单二进制控制在 `25 MB` 以内未引入 TLS 依赖，连接远程 HTTPS 侧车需经过本地反向代理转发。
   - **Antigravity L2 数据库解析为尽力而为（Best-Effort）**：`.db` 内嵌 Protobuf 属于宿主内部未公开结构，若宿主升级调整字段，Olem 会静默回退至稳定的 L1 `transcript.jsonl` 解析。
   - **超大规模仓库外部文件变更的事件投递窗口**：通过 `olem_apply` 执行的修改为 `0 ms` 即时可见；对绕过 Olem 直接在磁盘外部修改/新建的文件，`≥1,024` 文件大仓依托 macOS `FSEvents`（`NoDefer` 异步事件管线约 `~10–15 ms`）与 Linux `inotify`（`< 1 ms`）增量刷新索引，无操作系统事件支持的环境回退至 `250 ms` 元数据租约。
5. **测试集推荐采取“保召回率优先”的保守策略**：为确保不漏掉回归风险（`test_recall = 100%`），在共享辅助模块的改动上可能会多纳入少量相邻测试文件（如基准测试中 `test_precision = 66.7%`）。

---

## 六、快速开始与常用命令

### 1. 编译构建

环境要求：Rust `1.88+`（Edition 2024）。

```bash
# 构建经过 LTO 与体积裁剪的 Release 单二进制
cargo build --release -p olem-cli

# 查看版本与命令帮助
./target/release/olem --help
```

### 2. 一键接入四大 AI 编程宿主

支持 `--dry-run` 预览变更，卸载时完整保留用户自定义规则与其余 MCP 配置：

```bash
# 接入 Claude Code（注入 .mcp.json、生命周期 Hook 与受管工作流规则）
./target/release/olem install --host claude --target-dir /path/to/your-repo --mode full

# 接入 Google Antigravity（配置 MCP、PreInvocation 连续性钩子与规则）
./target/release/olem install --host agy --target-dir /path/to/your-repo --mode full

# 接入 DeepSeek Harness (dsh)：生成项目级 .dsh/olem.patch.yml、AGENTS.md 与降级技能
# （可选追加 --dsh-profile desktop 或 --dsh-profile web 直接挂载到 DSH Profile，无损保留 !!js 标签）
./target/release/olem install --host dsh --target-dir /path/to/your-repo --mode full

# CLI 启动 DSH 时挂载项目级 Olem 补丁层（已配置 --dsh-profile 时无需手传 --patch）
dsh web --patch /path/to/your-repo/.dsh/olem.patch.yml

# 接入 Codex CLI（配置 .codex/config.toml、SKILL.md 与 CLI 降级工具）
./target/release/olem install --host codex --target-dir /path/to/your-repo --mode full

# 幂等卸载（仅移除 Olem 受管条目，支持 --host claude|agy|dsh|codex）
./target/release/olem uninstall --host dsh --target-dir /path/to/your-repo
```

> **运行模式说明**：
> - `lite`：暴露核心 3 工具（`olem_explore`、`olem_apply`、`olem_verify`），极致精简。
> - `full`（默认推荐）：开放全部 5 工具（新增 `olem_impact` 影响面分析与 `olem_code_mode` TS 沙箱）。
> - `ultra`：在 `full` 基础上对核心目录默认激活并行变异测试（Mutation Testing）。

### 3. CLI 日常直调与可观测工具

除作为后台 MCP 服务外，`olem` 也可直接在终端独立使用：

```bash
# 批量执行词法/AST 检索并提取文件符号大纲
./target/release/olem explore --root . \
  --lexical "VerifyScope" \
  --ast 'fn $NAME($$$ARGS) -> Result<$RET>' --lang rust \
  --outline crates/olem-host/src/mcp.rs

# 计算指定报错行与目标变量的函数内逆向切片
./target/release/olem exec-slice --root . \
  --path crates/olem-verify/src/lib.rs --line 145 --var scope

# 通过防火墙执行测试命令（自动脱敏、折叠构建噪音并保留失败详情）
./target/release/olem exec --root . -- cargo test --workspace

# 在 CoW 隔离快照中执行受影响范围验证
./target/release/olem verify --root . --scope affected --changed crates/olem-edit/src/lib.rs

# 查看本机多宿主 Token 缓存命中率、成本节省与缓存跌落归因报告
./target/release/olem gain --root .

# 运行锁定依赖许可证合规审计
./target/release/olem audit-licenses --workspace-root .
```

### 4. 复现全套基准评测套件

```bash
# 运行 M2 故障恢复、8 工作树并发与 10.5 万行代码库 SLA 基准
./target/release/olem bench m2

# 运行 M3 五工具 Schema 契约、三宿主端到端联通与影响面质量基准
./target/release/olem bench m3

# 运行 M4 双生工作区三类任务 A/B 对照、DAP/变异测试/侧车验收并生成发布报告
./target/release/olem bench m4 --markdown-out M4_RELEASE_REPORT.md

# 使用真实宿主 CLI（claude / agy / dsh）准备并执行双生工作区多轮盲测对比
./target/release/olem bench prepare --out-dir ./bench-runs/ab-01
./target/release/olem bench run --out-dir ./bench-runs/ab-01 --host dsh --model obu/4.1-flash --trials 3 --parallel-arms
```

---

## 七、合规与许可证

- 本项目采用 **[MIT OR Apache-2.0](Cargo.toml)** 双许可证发布。
- 全部 355 个锁定外部依赖与静态内嵌组件（SQLite Public Domain、QuickJS MIT）均通过 `olem audit-licenses` 自动化白名单核验，完整第三方声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)，里程碑发布验收详情见 [M4_RELEASE_REPORT.md](M4_RELEASE_REPORT.md) 与 [TASKS.md](TASKS.md)。
