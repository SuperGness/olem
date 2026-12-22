# 从 SpannerCG 借鉴的调用图查询与 SCIP 导入优化

在 [SpannerCG 的 TypeScript 源码](https://github.com/cloudspannerecosystem/spannercg/tree/0be8aa41994daa80a3f2262bed4c6ff12dc4494b)上，选择 `src/` 中 100 个具名函数和方法，逐个查询四层下游调用。Olem 的 MCP 往返总耗时中位数从 **251 毫秒降到 166 毫秒，减少 33.7%**。已导出函数的单跳查询耗时基本持平。两组都使用 Olem，基线为 `8b29fb8`。SpannerCG 提供了设计参考和测试源码。

[第二轮对照](olem-spannercg-workflows-2026-12-22.md)继续检查了连续修改、空索引和调用路径输出。以下数据保留第一轮的测量结果。

## 哪些设计适合本地引擎

| 上游设计 | Olem 中的取舍 |
| --- | --- |
| [按广度优先遍历的层级合并读取](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/graph/traversal.ts#L188-L269) | SpannerCG 借此减少远程请求。Olem 的边已经在内存中，主要成本在同一文件的重复扫描。对同层、同文件的多个下游查询，只扫描一次该文件在每份图中的分段。单个函数仍直接查找。 |
| [分别索引来源和目标](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/memory-mirror.ts#L106-L138) | 私有函数可能只出现在其他文件的调用目标中。Olem 合并现有的源文件分段与指向该文件的反向索引，保留原始遍历次序，文件内调用只处理一次。无需复制全图或升级数据库。 |
| [按文件和行复用 SCIP 定位结果](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/extraction/scip-adapter.ts#L485-L567) | 源码比索引更新时，先按完整名称和短名分别建立有序行号表，再二分查找最近定义。对仍然有效的引用，按行号顺序找出最小覆盖范围，再按原始引用顺序输出。临时表随文件处理结束释放。 |
| [统一各后端的边顺序](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/driver.ts#L96-L122) | 首次访问次序决定等长路径选哪一条，也影响截断前能看到哪些调用。Olem 保留原有排序、编译器证据优先级和访问上限，按节点原顺序扣减访问次数。 |
| [按请求合并相同读取](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/batching-store.ts#L20-L55) | 远程存储可以短暂等待其他请求，合并网络往返。Olem 在开始处理一层时已经知道这一层有哪些节点，直接分组即可，额外等待会增加本地延迟。 |
| [先筛文件，再计算内容哈希](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/extraction/index.ts#L2784-L2829) | Olem 的[文件哈希缓存](../crates/olem-graph/src/search.rs#L528-L546)已有类似机制。在本机还会检查文件编号和状态变更时间，可识别部分保留了原大小和修改时间的改写，继续沿用。 |

SpannerCG 的[集中索引和团队共享](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/README.md#the-two-roles)适合多个用户读取同一份已发布的代码图。Olem 直接处理本地未提交的修改。本轮保留现有的工作树隔离、SQLite 和分段索引，没有加入云端依赖或常驻结果缓存。

改动集中在 [调用查询](../crates/olem-graph/src/calls.rs)、[分段索引](../crates/olem-proto/src/segmented_csr.rs)和 [SCIP 导入](../crates/olem-graph/src/scip_wire.rs)。分组额外保存当前层命中边的位置，按图分开存放。目录范围仍包含子目录。没有指定文件时，私有符号查询可能仍需遍历全图，先用已有的短名编号筛选候选。

## MCP 往返实测

2026-12-22，macOS arm64，Apple M4，Rust 1.96.0，使用仓库的 release 配置。两版查询同一份源码。SpannerCG 的 TypeScript 语法索引包含 31,329 条边。

| 查询样本 | 每批 100 次，改前 → 改后 | 单次 P95，改前 → 改后 | 每批耗时变化 |
| --- | ---: | ---: | ---: |
| `src/` 具名函数和方法，向下查 4 层 | 250.53 → 166.17 ms | 8.33 → 2.07 ms | −33.7% |
| 全仓调用次数最多的起点，向下查 4 层 | 846.18 → 174.41 ms | 10.59 → 2.22 ms | −79.4% |
| `src/` 已导出的函数和方法，向上查 1 层 | 119.01 → 119.18 ms | 1.39 → 1.40 ms | +0.1% |

前两组按每个调用方发出的调用数降序排列，只统计已知目标文件的非动态调用。数量相同时按文件和符号名排序。每次传入一个 `paths` 文件和一个 `symbols` 名称，`calls.direction` 为 `callees`，`depth` 为 4，返回数量沿用默认值 64。第一组取 `src/` 下 1,789 个具名调用方中的前 100 个。第二组取全仓前 100 个，其中 83 个来自测试目录，82 个是模块顶层代码，两者有重叠。这类符号通常没有导出记录，原先更容易触发全图扫描。

第三组在 `src/` 中找出 506 个可以通过文件和名称唯一确定的导出函数及方法，按文件和名称排序后等距选取 100 个。用 `文件#符号` 指定起点，`calls.direction` 为 `callers`，`depth` 为 1。这条路径原本就能快速定位定义。

使用 `olem mcp --direct --mode full`，通过标准输入输出顺序发送 `tools/call`。每组交替运行 3 对独立进程，每个进程先执行 100 次预热，再计时 3 批。每批累计从发送请求到收到响应的时间，取 9 批中位数。三组每版共 2,700 次计时请求，逐项比较两版的完整 `result`，全部一致。

## 分项实测

| 测量范围 | 改前 | 改后 | 耗时减少 |
| --- | ---: | ---: | ---: |
| 全仓高频调用方的 100 次内存图查询，含测试代码 | 465.73 ms | 22.51 ms | 95.2% |
| 同文件 128 条分支、4,096 条无关边，目标位于最后一条分支 | 92.23 ms | 1.23 ms | 98.7% |
| 128 条分支分布在不同文件，只包含路径查询用到的边 | 0.366 ms | 0.315 ms | 14.0% |
| SCIP 重新定位 4,096 个已移动的定义 | 748.53 ms | 23.29 ms | 96.9% |
| SCIP 处理 8,192 个调用函数，每行重复调用 4 次，索引有效 | 149.63 ms | 105.27 ms | 29.6% |

第一行用 SpannerCG 源码，后四行用合成数据。内存图查询只测 `analyze_calls`，不含建图、结果序列化和进程通信。SCIP 从已解码的文档开始计时，包含源文件读取、语法解析和边提取。两个示例都先预热一次，三轮交替执行，取各轮中位数的中位数。每轮 TypeScript 查询 11 批，合成图每个场景 31 次，SCIP 每个场景 5 次。

## 正确性与测量边界

- 相关测试共 288 项通过，包括图查询和协议测试 273 项、跨语言和持久化结果对照 7 项、脚本沙箱测试 8 项。Clippy 与格式检查通过。
- 另将新旧算法用于同一份图。SpannerCG 和 Olem 各 700 次真实查询，加上 8,000 次固定种子的生成查询，返回的调用分析 JSON 逐字节一致。覆盖多份图、循环、重载、动态候选、路径查找和截断。
- 用 `@sourcegraph/scip-typescript@0.4.0` 为 SpannerCG 生成 218 份文档和 158,572 个符号位置。分别保留原顺序、反转每份文档的符号出现顺序、将 4 个源文件的修改时间调到索引之后。三组新旧版本的边序列分别逐字节一致，依次为 42,142、42,142 和 37,910 条边。
- 最小单跳样本只有两条边，三轮单次计时从 2.79 微秒变为 3.13 微秒。另做 101 对交替测量，每次连续查询并释放 1,024 份结果，折合单次中位数为 2.58 和 2.34 微秒。两种口径的变化方向不同，无法据此认定小图有稳定收益。
- 结果适用于本机已预热的查询和列出的导入场景。首次建索引、远程服务延迟和完整编程任务耗时不在测量范围内。

## 复测

在仓库根目录运行以下命令复测分项耗时和相关测试。`SPANNERCG` 指向上述提交的独立检出目录，目录内没有额外的 `index.scip`。比较旧版时，将同一份[调用查询示例](../crates/olem-graph/examples/bench_call_queries.rs)和 [SCIP 示例](../crates/olem-graph/examples/bench_scip.rs)复制到 `8b29fb8` 的独立工作树，分别使用各自的构建目录。

```sh
unset OLEM_SCIP_PATH
cargo run --locked --release -p olem-graph --example bench_call_queries -- "$SPANNERCG"
cargo run --locked --release -p olem-graph --example bench_call_queries
cargo run --locked --release -p olem-graph --example bench_scip
cargo test --locked -p olem-graph -p olem-proto --lib --tests
cargo build --locked -p olem-cli --bin olem
cargo test --locked -p olem-host --test cross_language_impact --test impact_parity
cargo test --locked -p olem-host --test code_mode_sandbox -- --test-threads=1
```

也可以用现有的 [MCP 对照脚本](../scripts/bench-mcp-ab.mjs)逐条检查三组样本。`OLD_OLEM` 和 `NEW_OLEM` 分别指向两版 `cargo build --locked --release -p olem-cli --bin olem` 的可执行文件绝对路径。下面的命令重复测量各组的一条请求，完整批次的取样和统计方法见上文。

```sh
node scripts/bench-mcp-ab.mjs --rounds=3 --seed=1222 "$OLD_OLEM" "$NEW_OLEM" "$SPANNERCG" 9 \
  'olem_impact={"symbols":["TreeSitterExtractor.extractCall"],"paths":["src/extraction/tree-sitter.ts"],"calls":{"direction":"callees","depth":4}}' \
  'olem_impact={"symbols":["<module>"],"paths":["__tests__/extraction.test.ts"],"calls":{"direction":"callees","depth":4}}' \
  'olem_impact={"symbols":["src/bin/command-supervision.ts#installCommandSupervision"],"calls":{"direction":"callers","depth":1}}'
```
