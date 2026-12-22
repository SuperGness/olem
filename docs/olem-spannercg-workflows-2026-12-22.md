# 再看 SpannerCG 的索引更新和调用路径输出

[第一轮](olem-spannercg-review-2026-12-22.md)优化了图遍历和 SCIP 导入。第二轮沿着文件修改、索引刷新、查询和输出的顺序检查了三个问题。优先级最高的是旧调用残留，它会让已经改名的函数看起来仍被调用。

## 1. 连续修改后，精确调用必须指向当前定义

SpannerCG [同时核对源码、提取器版本和 SCIP 文档](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-push.ts#L394-L423)。这条思路可以直接用来判断缓存是否还能复用。凡是会改变分析结果的输入，都要参与判断。

Olem 原先检查 `index.scip` 的内容和每个文件相对于索引的状态。函数连续移动两次时，文件两次都比索引新。TypeScript 分析器已经知道新位置，跨语言索引却可能复用第一次移动后的结果。两份结果合并后，同一次调用就出现了两个定义行号。反过来，只改调用文件的修改时间，也会改变 SCIP 证据是否可用，原来的 Rust 和 TypeScript 缓存没有记录这一点。

现在 [ScipOverlay](../crates/olem-graph/src/scip_wire.rs#L625-L764) 共用文件内容哈希、文档顺序和新旧状态。检查全部语言时，每个 SCIP 文档只检查一次文件状态，单独建索引时只处理对应语言的文档。文件内容哈希复用[已有缓存](../crates/olem-graph/src/search.rs#L528-L555)。[Rust 语法缓存](../crates/olem-graph/src/semantic_rust.rs#L575-L621)单独核对 Cargo 配置和编译目标。SCIP 调用关系变化时，未修改的 Rust 文件可以复用解析结果。没有有效 SCIP 调用方时，源码修改仍可走原有的增量更新流程。

用 `@sourcegraph/scip-typescript@0.4.0` 为 [SpannerCG 0be8aa4](https://github.com/cloudspannerecosystem/spannercg/tree/0be8aa41994daa80a3f2262bed4c6ff12dc4494b) 生成一次索引。在独立副本中修改 [computePushDiff](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-push.ts#L444)，连续查询 [pushGraphToSpannerAuto](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-push-auto.ts#L152) 的下游调用。表中只统计来源为 `scip`、目标名为 `computePushDiff` 的行号。

| 操作 | 原版 | 优化版 |
| --- | --- | --- |
| 初次查询 | 444 | 444 |
| 文件开头加 2 行 | 446 | 446 |
| 再加 7 行 | 446、453 | 453 |
| 重启 MCP，复用同一数据库 | 446、453 | 453 |
| 把定义改为 `computeNewDiff` | 446 | 无 |
| 恢复原名，保留 1 行空行 | 445、446 | 445 |

## 2. 成功分析后没有调用，也要保存结果

SpannerCG [先保存节点和边，再写文件记录](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-store.ts#L2543-L2621)。文件处理进度和边数各自记录。Olem 原先在找不到有效 SCIP 调用时返回 `None`，与完全没有索引文件的情况相同。旧快照一直留在 SQLite，每次新查询都会再次尝试解析。

现在只有索引缺失才返回 `None`。有效索引即使没有边也会写入当前版本的空快照。匹配时[直接返回空结果](../crates/olem-host/src/engine/impact_verify.rs#L495-L513)，文件或索引变化后重新检查。所有文件都比索引新时，没有文件能提供有效调用，跳过这次 SCIP 语法解析。语法分析器仍可返回带有推断标记的调用。索引损坏或哈希读取失败会报错。

| 合成样本，每次 MCP 往返 | 原版 | 优化版 | 耗时减少 |
| --- | ---: | ---: | ---: |
| 64 个文件都晚于索引，SCIP 没有可用的边 | 12.928 ms | 0.525 ms | 95.9% |
| 同一批文件都早于索引，SCIP 有效 | 0.794 ms | 0.493 ms | 37.9% |

原版为 Olem `8b29fb8`，优化版包含两轮改动。两者使用相同的 release 配置。上表衡量两轮合计收益。单独验证空结果处理时，以已经优化过 SCIP 提取和缓存判断的中间版本为起点，全部过期的样本从 6.84 ms 降到 0.57 ms。每个 Python 文件有 32 组函数定义和调用，共 2,048 组。每组条件交替运行 5 对独立 MCP 进程，每个进程预热 10 次，随后计时 5 批，每批 10 次。表中为 25 批单次平均耗时的中位数。逐条核对了两版返回值。两种条件下分别保留语法推断和 SCIP 精确调用。

## 3. 预算紧张时优先保留完整路径

SpannerCG [先为调用路径上的代码分配空间](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/mcp/tools.ts#L4284-L4330)。Olem 在 [MCP 和 Code Mode 共用的输出逻辑](../crates/olem-proto/src/calls.rs#L214-L349) 中落实了这一点。找到路径后，超限时先缩短旁支引用和动态候选列表，再从末尾移除源码预览，必要时省略两端的签名和候选详情。剩余空间仍然不够时，保留从起点开始的最长连续路径。各步的位置和证据来源一起保留。

测试使用六跳路径 `checkout → assemble → allocate → authorize → persist → submit → charge`。每个调用行都附有长中文注释。下表为 `detailed` 格式，`depth` 为 8。

| `maxTokens` | 原版返回步数 | 优化版返回步数 | 优化版保留的源码行 | 优化版 JSON 字节数 |
| --- | ---: | ---: | ---: | ---: |
| 未设置 | 6 | 6 | 6 | 6,942 |
| 800 | 2 | 6 | 1 | 2,818 |
| 450 | 0 | 6 | 0 | 1,619 |
| 250 | 0 | 2 | 0 | 757 |

超出预算时按删除字段实际占用的 JSON 字节数成批裁剪，再检查完整结果。只有 Token 数超限时逐项调整并重新计数。保留 `o200k_base` 和每 Token 4 字节两项约束。`path_found` 表示搜索找到了路径，`truncated` 和 `output_budget` 表示输出省略了信息。查询本身的 `limit`、作用范围和遍历深度继续生效。

## 后续落地情况

前三项已在[第三轮实现并复测](olem-spannercg-impact-2026-12-22.md)。下表保留设计来源和处理方式。

| 设计 | Olem 的做法 |
| --- | --- |
| [区分本次引用的过期文件、其他待同步文件和监听故障](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/mcp/tools.ts#L444-L495) | 查询时校验输入，单独提示相关文件的 SCIP 状态、其他文件数量和监听状态。 |
| [用已有子图解释短调用链](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/context/index.ts#L331-L426) | 从本次影响分析已有的调用关系中选出最多 3 条示例。遇到重载时核对定义行号。 |
| [按实际搜索范围表述测试覆盖](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/mcp/tools.ts#L2935-L2977) | `olem.tests` 区分范围内未找到、搜索不完整、候选被隐藏和已展示候选，分别统计筛选与数量限制。 |
| [更新目标文件后恢复来自未修改文件的调用](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-push.ts#L343-L369) | 在本地继续使用 [SQLite 事务](../crates/olem-store/src/lib.rs#L1329-L1382)，核对前一版索引后一起提交清单与分段。将来扩展增量索引时，应覆盖只修改被调用方、调用方保持不变的情况。 |

## 验证和适用范围

- 相关测试共 353 项通过，包括 8 项系统沙箱集成测试。格式检查和 Clippy 通过。关键回归测试覆盖了[连续编辑、重启和空结果恢复](../crates/olem-host/tests/cross_language_impact.rs#L116-L216)、[语言隔离](../crates/olem-graph/src/scip_wire.rs#L1158)、[Rust 语法复用和增量更新](../crates/olem-graph/src/semantic_rust.rs#L3627-L3691)和[路径输出的字节边界](../crates/olem-graph/tests/call_queries.rs#L313-L414)。
- 比较三种格式、七档预算，共 21 组结果。无需裁剪时，输出保持一致。MCP 和 Code Mode 在 800、450 和 250 三档返回相同的调用步骤。另用逐项裁剪实现作为对照，检查批量裁剪的 1,680 组组合，结果一致。
- 重放第一轮取自 SpannerCG 的 300 条普通查询，每版计时 2,700 次，完整返回值一致。具名函数查询和包含测试代码的高频查询，每批 100 次的中位耗时分别为 238.08 → 156.79 ms、739.72 → 162.54 ms。已导出函数的单跳查询为 110.01 → 109.76 ms，基本持平。
- 测量环境为 macOS arm64、Apple M4、Rust 1.96.0。耗时只代表列出的预热样本。保留更多路径信息也有成本。在另一组 16 跳长注释样本中，450 Token 时单次中位耗时为 0.396 → 0.437 ms。极小预算可能省略端点 ID 或部分步骤，连必要元数据都无法容纳时仍会报错。外部 SCIP 是否过期继续依据文件修改时间判断，源码变更后仍建议重新生成编译器索引。
