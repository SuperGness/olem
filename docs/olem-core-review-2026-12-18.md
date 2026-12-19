# Olem 核心路径复核与故障定位

2026-12-18 · macOS arm64 · Apple M4 · Rust 1.96.0 · Node.js 22.22.3

本文保留第一轮的测量结果。全仓重构、故障复测和后续接口变化见 [12 月 19 日复核](olem-refactor-review-2026-12-19.md)。

**最值得优先解决的技术债是把不同的结果压成一个成功标记。** 读不到测试夹具、测试全部跳过、查询失败和响应未送达，过去都可能被上层当成成功。最危险的一例是验证命令在缺少夹具的快照里返回 0，工作区里的同一条命令实际会返回 23。现在快照读取失败会带着阶段和路径中止，测试数量按实际执行统计，写入与验证分别出具结果。

## 值班时的前五分钟

| 时间 | 操作 | 判断依据 |
|---|---|---|
| 第 1 分钟 | 在出错的工作区运行 `olem status --root . --diagnose` | 核对 `worktree_root`、`repo_id` 和 `daemon_online`。连接异常看 `daemon_error`。锁探测失败看 `tx_lock_error`，不能把空值当成锁空闲 |
| 第 2 分钟 | 查看 `latest_issue` 和 `flight_log_tail` | 从最近 15 条记录里找时间最近的警告或错误。按 `req_id` 对齐 `tool`、`shape`、`dur_ms`、`error_code` 和磁盘读写量。需要更早的记录时按 `flight_log_path` 查原文件。日志读取失败见 `flight_log_error`，损坏的记录标为 `flight_log_decode_failed` |
| 第 3 分钟 | 写入前后断连时，先运行 `olem status --root . --op "$OP_ID"` | 看 `found`、`in_progress`、`response.edit_status`、`response.verify_status`。仍在执行就等待。文件已提交且验证失败时只重跑验证。部分提交先核对 `files` 和 `failed_files`。找不到回执时先核对磁盘和事务日志，不要换一个操作 ID 重发 |
| 第 4 分钟 | 根据下面的阶段定位输入、进程或文件 | `tx_lock_held=true` 只说明有人持锁。结合 `status.diagnostics` 和请求耗时判断持有者是否仍在工作。保留事务日志和失败回执 |
| 第 5 分钟 | 在原工作区重放最小的只读请求，或仅运行失败的验证命令 | 核对行号、文件版本、执行目标和实际测试数量。`passed`、`commands_succeeded`、`verified_scope` 和 `tainted_by_concurrent_edit` 要一起看 |

| 阶段或现象 | 下一步 |
|---|---|
| `stage=admission`、JSON-RPC `-32000` | 该请求尚未开始。等在途调用结束，降低并发后重试。不要把相同的策略用于已经派发的写入 |
| `stage=stdio_read`、`ipc_header`、`ipc_payload` | 检查消息长度、分片和提前关闭。IPC 的 `received` 与 `expected` 可区分帧头残缺和正文被截断 |
| `stage=stdio_write`、`stdio_drain`、`ipc_write` | 检查调用方是否持续读取响应。输出中断不代表写入被撤销。有操作 ID 时先查回执 |
| `stage=explore_query`、`search_walk`、`search_read`、`ast_parse` | 按从 0 开始的 `query_index` 找原请求。看响应里的路径、权限或正则错误。查询日志只记录阶段和序号，避免复制搜索内容 |
| `stage=outline_read`、`read_slice` | 核对 `unavailable_outlines`、出错切片的序号、文件路径和起始行。混合请求中其余文件的结果仍可用 |
| `stage=snapshot_walk`、`snapshot_stat`、`snapshot_sync` | 检查报错路径及父目录的读取权限和源文件变更。修复后重新生成快照。退出码 68 表示本次验证未覆盖目标，检查是否整个套件都被跳过 |
| `stage=prewarm_lock`、`prewarm_reserve`、`prewarm_spawn` | 检查对应工作区锁文件和预热子进程。后台失败按 10、30、60 秒退避，手动 `olem prewarm --root .` 可以立即重试。不要删除活跃进程的锁 |

## 性能与代码量

基线采用改动前保存的工作区，参与对照的源码与 `5155775` 一致。两版使用同一份基准程序，在同一台机器按仓库的 release 配置运行，未增加机器、并行度或结果缓存。

### 从 MCP 调用方计时

[直连基准](../scripts/bench-impact.mjs) 为每个版本创建独立的临时 Git 仓库，生成 4,096 个 Rust 类型和 4,096 个调用点。完成 MCP 初始化后，从写入请求计时到读到完整响应。每次查 512 个不同类型的 `run` 方法，按顺序轮换 8 组，每组查两次。每轮分别记录首次请求和其余 15 次的中位数。三轮按旧版先行、新版先行、旧版先行执行。三轮共 48 对响应，每份结果都逐一核对了 512 个调用点的文件、符号与行号，两版的完整 MCP 结果也一致。

| 阶段 | 旧版三轮，毫秒 | 新版三轮，毫秒 | 两版中位数之比 |
|---|---|---|---:|
| 首次查询，包含首次索引 | 2,067.784、2,035.016、2,034.355 | 61.720、67.759、63.794 | 31.9 倍 |
| 连续查询 | 1,925.671、1,939.014、1,950.196 | 13.972、16.759、14.187 | **136.7 倍** |

另用已有的 `bench-mcp-ab.mjs` 指定的 Claude 输出预算复测。两版都报告 512 个调用点，展示 453 条，明确提示另有 59 条被省略。这是 Olem 在发送前按预算裁剪的结果。原脚本的 `host_truncated` 记录宿主收到响应后做的截断，不能据此判断调用点是否全部展示。上表使用 `--direct --mode full`，任何缺行都会使基准失败。

### 库函数计时

[影响分析基准](../crates/olem-graph/examples/bench_impact_batch.rs) 每轮重新构建图，预热一次后测量 31 次，取从小到大第 16 和第 30 个样本。每轮在计时结束后核对全部调用点的行号、次序和边类型。表中时间均为毫秒。

| 图中边数 | 查询目标数 | 路径数 | 符号分布 | 中位数，改前 → 改后 | P95，改前 → 改后 |
|---:|---:|---:|---|---:|---:|
| 4,096 | 512 | 0 | 不同类型都实现 `run` | **1,808.547 → 4.712** | **1,849.588 → 4.754** |
| 4,096 | 1 | 0 | 同上 | 8.500 → 3.509 | 8.643 → 3.535 |
| 64 | 1 | 0 | 同上 | 0.192 → 0.114 | 0.198 → 0.117 |
| 512 | 1 | 1 | 名称各异 | 1.060 → 0.960 | 1.454 → 1.498 |
| 512 | 1 | 512 | 名称各异 | 2.344 → 2.349 | 2.901 → 3.118 |
| 512 | 512 | 1 | 名称各异 | 0.981 → 0.779 | 0.994 → 0.785 |
| 512 | 128 | 128 | 名称各异 | 1.313 → 1.160 | 1.379 → 1.187 |
| 512 | 512 | 512 | 名称各异 | 3.427 → 2.971 | 3.506 → 2.992 |

同名方法的大批次加速约 **384 倍**。原来每条候选边要与同名查询逐个拆分比较。现在用标准库 `HashMap` 和向量建立[反向字典树](../crates/olem-proto/src/impact_query.rs)，从方法名沿类型和模块向前匹配。查询集合保持不变，简写 `A::run` 命中后不会把无关的 `beta::A::run` 引入 `alpha::A::run` 的结果。完整图、分段索引和跨语言查询共用匹配规则。交替读取 32 个同规模投影时，相关存储读取从 96 次降到最多 32 次。

[批量编辑基准](../crates/olem-edit/examples/bench_edits.rs) 每组预热一次，测量 9 次，再取三轮配对中位数。基准核对落盘字节。准备包括读取、解码、版本校验、编辑、编码和摘要计算。总耗时还包括发布和同步。

| 单文件场景 | 准备，毫秒 | 含落盘，毫秒 |
|---|---:|---:|
| 50,000 处替换，再按原始行号改 50,000 行 | 13.002 → 10.788 | 19.864 → 16.838 |
| 20,000 处替换，无按行修改 | 3.687 → 2.268 | 9.862 → 8.754 |
| 50,000 处忽略行首尾空白的多行匹配 | 7.107 → 5.591 | 13.804 → 11.839 |
| 200,001 行，混合换行，改中间一行 | 15.154 → 13.439 | 21.790 → 19.887 |

[位置映射](../crates/olem-edit/src/position_map.rs) 从 741 行减至 339 行，减少 **54.3%**。单次和批量编辑共用有序区间扫描，稀疏位置用二分定位。原有 25,000 轮随机对照、插入后删除、Unicode 和混合换行用例保留。歧义替换只保留前 12 个位置供诊断，仍统计全部命中。另一次开发构建对照中，2,097,152 处相同目标的峰值常驻内存从 61.05 MiB 降到 26.98 MiB，两个版本都没有写文件。

搜索统一按行定位和截取结果，文件名查询只维护需要返回的前若干项。普通字面量查询借用原始搜索词，为每条区分大小写、无需整词匹配的查询准备一次 `memchr` 查找器，所有候选文件共用它。原有的语法树模式也改用只读引用，避免重复复制。移除 `grep-searcher` 及随之消失的 `encoding_rs_io`、`memmap2`，运行和构建依赖审计从 121 项降到 118 项。保留正则引擎、语法解析、编码和数据库支持。试用另一种正则接口时，400 组对照中有 20 组出现差异，未采用该方案。

[搜索密度基准](../crates/olem-graph/examples/bench_search_density.rs) 对同一个文件运行计数查询，预热一次后测量 13 次，三轮交替执行两版程序，取各轮中位数的中位数。每次都校验命中行数，且不允许计数被截断。逐行调用 `str::find` 的试验版本在 22 万行长词样本中耗时达到 15.15 毫秒，因此保留已有的 `memchr` 字节查找实现。

| 场景 | 改前，毫秒 | 改后，毫秒 |
|---|---:|---:|
| 单行 150 万个相同字符 | 2.427 | 0.157 |
| 2,000 行，每行重复 145 个相同词 | 2.105 | 0.435 |
| 22 万行，每行一个相同长词 | 3.252 | 3.177 |
| 30 万行，每行一个相同字符 | 2.185 | 2.206 |
| 25 万行后才出现一个指定字符 | 2.158 | 2.198 |
| 25 万行后才出现一个指定长词 | 2.280 | 2.251 |
| 正则逐行命中 | 31.233 | 28.197 |
| 正则只命中文件末尾 | 2.432 | 2.484 |
| 正则匹配行首词边界 | 27.710 | 15.184 |

## 五类能拦住事故的回归测试

| 风险 | 如何触发 | 必须满足的结果 |
|---|---|---|
| 同名调用点串到其他模块 | [显式限定名](../crates/olem-graph/tests/impact_batch.rs) 命中短别名，或[交替加载等大投影](../crates/olem-host/tests/cross_language_impact.rs) | 只返回当前命名空间的调用点。现有图索引通过弱引用核对输入身份，释放后的地址不能冒充同一份数据 |
| 错行、错列或错文件 | [搜索测试](../crates/olem-graph/src/search.rs) 覆盖长中文行、字节正则、连续回车、空匹配跨空行。[读取测试](../crates/olem-host/src/mcp.rs) 覆盖第 0 行、倒序、起点越界及符号和范围混用 | 按原匹配位置计算列号，合法结束行可延伸至文件末尾。越界起点不能冒充最后一行 |
| 未执行的测试被算成通过 | [验证测试](../crates/olem-verify/src/lib.rs) 使用不可读夹具、全跳过套件、空脚本和无关命令成功的组合 | 快照不完整就中止。跳过、待办、取消不计入已运行测试。其他命令的成功不能掩盖指定目标未执行 |
| 误用接口后执行了别的操作 | [CLI 回归](../crates/olem-cli/tests/request_errors.rs) 拼错 `verify`，或 [MCP 请求](../crates/olem-host/src/jsonrpc.rs) 把 `arguments` 拼成 `argumens` | 写入前拒绝未知字段。错误参数不能触发默认验证。重复请求返回原回执，冲突保留磁盘内容并返回非零退出码 |
| 断连或竞争导致丢响应、误重试 | [IPC 取消](../crates/olem-proto/src/ipc.rs)、[分片与复用请求 ID](../crates/olem-host/src/jsonrpc.rs)、[预热锁](../crates/olem-cli/src/main.rs) | 不完整帧明确报错，已完成请求有对应回包，取消后的旧任务不能应答新请求。保留重复文件描述符也能释放预热锁 |

## 压力与故障注入结果

- 同一仓库和独立仓库分别用 1、4、8 个客户端各跑 3 轮，启动、验证、Hook、重置和重读合计 330 项，无失败、无超时。
- MCP 混合换行和 `Content-Length`，随机分片并交替使用整数和字符串 ID。最后一轮 2,560 个完整请求中，260 个心跳成功、1,109 个工具调用成功、888 个输入错误、303 个在派发前返回繁忙。逐个核对 ID 和帧格式，没有丢失或重复。另有 3 个截断尾帧均以读取错误退出。暂停接收后恢复，6,000 个心跳响应顺序正确。读端消失时约 1 秒退出，完全不读取时约 31 秒退出。
- 8 个本机 Unix 套接字客户端并发跑 40 组。每片延迟 0 到 2 毫秒，逐字节发送帧头。280 个正常心跳、200 个非法消息、40 个截断帧头和 40 个截断正文均按预期处理。守护进程保持同一进程 ID。本机 TCP 测试还覆盖慢速 HTTP 分片共用一次截止时间、截断或空响应不能发布合并结果。
- 两个后台线程持续启动子进程时，旧预热锁在 1,500 次已过退避期的重试中误拒绝 20 次。仅加显式解锁后为 0 次。合并两套锁逻辑后再测 7,500 次，误拒绝 0 次。锁状态按原规则交接，保留了原有退避断言。
- 与改动前对照 2,240 组文本查询，命中数、路径、行号和文本一致。193 组的列号有变化，主要是旧版裁掉行尾后重新匹配失败，回填了第 1 列。另有 384 组文件名查询输出完全一致。
- Rust 按 29 个套件的最后一次结果汇总，共 586 项通过。全量运行暴露预热锁问题后，修复并复测了命令行和宿主的 17 个套件。Pi 扩展 9 项通过。严格 Clippy、依赖许可证、npm 包装器和 `git diff --check` 均通过。

## 如何复测

在仓库根目录执行。旧版在临时目录中构建，避免改动当前工作区。两版只共享基准源码。以下为一轮对照，做三轮配对时在第二轮反转两个版本的运行顺序。

```sh
base=$(mktemp -d)
git archive 5155775 | tar -x -C "$base"
cp crates/olem-graph/examples/bench_impact_batch.rs "$base/crates/olem-graph/examples/"
cp crates/olem-graph/examples/bench_search_density.rs "$base/crates/olem-graph/examples/"
(cd "$base" && cargo run --release --locked -p olem-graph --example bench_impact_batch)
cargo run --release --locked -p olem-graph --example bench_impact_batch
(cd "$base" && cargo run --release --locked -p olem-graph --example bench_search_density)
cargo run --release --locked -p olem-graph --example bench_search_density
(cd "$base" && cargo run --release --locked -p olem-edit --example bench_edits)
cargo run --release --locked -p olem-edit --example bench_edits
cargo run --release --locked -p olem-edit --example bench_interleaved
cargo test --locked --workspace --no-fail-fast
cargo clippy --locked --workspace --all-targets --no-deps -- -D warnings
(cd "$base" && cargo build --release --locked -p olem-cli --bin olem)
cargo build --release --locked -p olem-cli --bin olem
node scripts/bench-impact.mjs "$base/target/release/olem" target/release/olem
node scripts/bench-concurrency.mjs --binary=target/release/olem --workers=1,4,8 --rounds=3
node scripts/bench-concurrency.mjs --binary=target/release/olem --workers=1,4,8 --rounds=3 --multi-repo
```

## 从零设计与最简替代方案

如果从零实现，我会让 CLI、MCP 和守护进程共用一套经过校验的请求类型。每个查询只绑定一个工作区版本，按需生成行偏移表和符号信息。调用关系按文件和符号建立反向索引，邻接表用连续数组保存，查询时再构建小型反向字典树。工作区变更后发布新版本，仍在执行的查询继续使用自己的输入。

写入只由一个事务执行器负责，按原始版本校验、临时文件落盘、原子发布和回执持久化的顺序执行。验证引用明确的输出版本，分别记录命令执行结果、实际测试数量和覆盖范围。协议层只管收发、取消与超时。值班人员可以独立判断文件是否写入、是否验证以及调用方是否收到答复。

如果只服务单人、小仓库的日常找代码和改文本，可以删掉常驻服务、跨语言索引和会话去重。用 `git ls-files -co --exclude-standard -z` 枚举工作树，先做根目录和敏感路径检查，用 `BufRead` 与 `str::find` 逐行找字面量。写入要求目标唯一、核对旧版本、同目录临时文件原子发布。最后运行 `git diff --check` 和项目指定的测试命令。需要精确的跨语言调用关系、多人并发写入、故障恢复或隔离验证时，保留相应模块。

## 接口变化与已知边界

- 100 倍加速发生在同名方法的大批次。单目标配 512 条路径的对照，中位数慢约 0.2%，P95 也更高。9 项搜索中有 3 项慢约 1% 到 2.2%，最大差值 0.053 毫秒。库基准不包括宿主通信、模型请求或整个项目的外部测试。按 `crates/*/src/**/*.rs` 的 78 个文件统计，包含文件内测试的物理行数从 133,556 降到 132,883，约减少 0.5%。减半的是位置映射模块。简化方案能覆盖的真实需求比例需要按实际请求分布测量。
- `explore`、`apply`、`verify`、`impact`、`code_mode` 的结构化请求拒绝未知字段。MCP 的 `tools/call` 只接受 `params.name`、可选的对象 `params.arguments` 和 `params._meta`。CLI 拒绝空查询及缺少对应主参数的 `--lang`、`--spill-query`。查询报错、显式大纲读取失败、写入冲突、部分提交和请求的验证失败均返回非零退出码，已生成的 JSON 回执仍写到标准输出。MCP 按原约定保留缺失大纲的提示和混合请求的有效结果。
- 每个 MCP 连接同时受理最多 64 个工具调用，未完成请求的编码正文合计最多 64 MiB，单帧仍为 32 MiB。写出单帧、输入结束后的收尾分别限时 30 秒。已开始的外部进程和已经发布的文件不会因客户端取消自动回滚。
- Rust 调用 `analyze_impact_shared_with_csr` 现传入 `ImpactInput` 和图引用。`ExploreResponse` 新增 `unavailable_outlines`，值为零时不会写入 JSON。仓库内调用方已更新。直接使用结构体字面量的外部 Rust 调用方需补上该字段或使用 `..Default::default()`。
- 实际运行环境为 macOS。Windows x86-64 做了全工作区交叉编译检查，Linux x86-64 检查了 `olem-proto`。未在这两个系统上实跑。原子新建要求文件系统支持不覆盖重命名或硬链接。已有文件在最后一次内容校验和替换之间，仍可能被不参与事务锁的外部程序改写。
- 本次故障注入覆盖上述触发条件。网络抖动来自本机 TCP、Unix 套接字和标准输入输出。`cargo fmt --all -- --check` 仍报告 35 个文件的既有格式差异，本次没有顺带重排无关代码。
