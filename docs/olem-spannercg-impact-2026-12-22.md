# 影响分析的索引状态、短调用链和关联测试

本轮在[前两轮优化](olem-spannercg-workflows-2026-12-22.md)基础上实现三项设计。对照版本已经包含前两轮改动。用 [SpannerCG 0be8aa4](https://github.com/cloudspannerecosystem/spannercg/tree/0be8aa41994daa80a3f2262bed4c6ff12dc4494b) 验证时，四组多符号查询都展示了与源码吻合的调用链。300 条普通调用查询的完整结果保持一致，耗时接近。

## 1. 判断索引状态会不会影响本次结论

借鉴 SpannerCG [按关联程度显示提示](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/mcp/tools.ts#L444-L495)的做法。Olem 在查询时主动检查输入，[直接使用这次检查得到的文件状态](../crates/olem-graph/src/scip_wire.rs#L749)，不另起后台同步任务。

- 本次涉及的文件比外部 SCIP 索引新，或已从工作区删除时，`analysis.index_status.scip_stale_count` 给出总数，`scip_stale_files` 最多列出 3 个非敏感文件。`scan_complete` 为 `false`，原因包含 `stale_scip`。重新运行项目使用的索引器后，下一次查询会重新判断。
- [判断相关文件](../crates/olem-graph/src/freshness.rs)时会检查选择的定义、路径和调用位置。未找到路径时也会检查沿途访问的文件。若证据不完整，结果省略 `path_found: false`。仍能确认的路径会保留，并列出每步证据。
- `scip_stale_elsewhere` 只统计其他文件。MCP 有剩余空间时才在末尾提示。`watcher` 可能为 `disabled`、`unavailable` 或 `stopped`，表示监听已关闭、启动失败或中途停止。此时仍按需检查文件。只有其他文件过期或监听停用时，不会因此把当前查询标成不完整。没有异常时省略 `index_status`。

使用 `@sourcegraph/scip-typescript@0.4.0` 为 SpannerCG 生成索引，查询 [pushGraphToSpannerAuto 第 152 行](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-push-auto.ts#L152) 调用的 [computePushDiff](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/db/spanner-push.ts#L444)。只改被调用方，保留原来的调用文件。

| 操作 | SCIP 调用指向的定义行 | 过期提示 |
| --- | ---: | --- |
| 初次查询 | 444 | 无 |
| 文件开头加 2 行 | 446 | `src/db/spanner-push.ts` |
| 再加 7 行 | 453 | 同上 |
| 重启守护进程，复用数据库 | 453 | 同上 |
| 将函数改名 | 原名无精确调用 | 同上 |
| 恢复原名，保留 1 行空行 | 445 | 同上 |
| 重新生成 SCIP | 445 | 无 |

## 2. 从本次影响分析中展示调用链

```ts
return olem.callers({symbols: ["pushGraphToSpannerAuto", "computeFingerprint"]}).call_paths
```

普通 `olem_impact` 也可直接传 `symbols`。生成索引后，原始源码中的示例如下。

```text
pushGraphToSpannerAuto -> computePushDiff -> computeFingerprint
src/db/spanner-push-auto.ts:152 scip -> src/db/spanner-push.ts:459 scip -> src/db/spanner-push.ts:413
```

只修改第二个文件后，第一步仍有编译器证据，第二步改为 `syntax_inferred`。重建索引后两步都恢复为 `scip`。

沿用 SpannerCG [从已有关系解释调用流程](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/context/index.ts#L331-L426)的设计。[短路径搜索](../crates/olem-graph/src/calls/paths.rs)只连接已经唯一定位的查询端点。沿调用方向做广度优先搜索，优先保留经过更多查询符号的路径，去掉已有路径中重复的片段。普通影响分析仍查两层上游，多个符号的查询结果重叠时可以连成更长的链。最多展示 3 条，每条最多 6 步。没有示例时，可用 `olem.callPath` 单独指定起点、终点和深度。

导入、历史共变、动态候选和目标文件未知的调用不能组成示例。[分段索引](../crates/olem-proto/src/segmented_csr.rs#L1197)在多符号查询时补充必要的重载定义行，[跨索引测试](../crates/olem-host/tests/cross_language_impact.rs#L335)覆盖了 Java 提供声明、SCIP 提供调用的情况。跨语言调用方超过 1,024 组时，沿用原有的查询上限，保留原始调用和可核对的直接示例，省略依赖中间定义的多步示例。

## 3. 解读关联测试

```ts
const r = olem.tests("computePushDiff")
return {search: r.test_search, counts: r.counts, filtered: r.omitted_by_filter, limited: r.omitted_by_limit}
```

借鉴 SpannerCG [按实际检查的范围描述测试证据](https://github.com/cloudspannerecosystem/spannercg/blob/0be8aa41994daa80a3f2262bed4c6ff12dc4494b/src/mcp/tools.ts#L2935-L2977)的做法。Olem 沿用两层调用方搜索，结合导入、名称、Rust 内联测试和可用的历史共变记录。`test_search.complete` 表示本次静态搜索是否完成，`coverage_measured` 为 `false`。SpannerCG 的 SCIP 样本里，`computePushDiff` 找到 8 个有间接调用证据的候选测试。

| `test_search.status` | 小型 TypeScript 样本 | 含义 |
| --- | --- | --- |
| `candidates_found` | `olem.tests("charge")` | 展示了 1 个直接和 1 个间接测试，仍可查看 `complete` |
| `candidates_hidden` | `olem.tests("charge", {limit: 0})` | 找到 2 个，展示 0 个，`omitted_by_limit` 为 2 |
| `no_candidates_in_scope` | `olem.tests("unused")` | 本次搜索完成，范围内没有候选 |
| `inconclusive` | `olem.tests("totallyMissing")` | 找不到目标定义，无法判断 |

`omitted_by_filter` 统计默认筛选隐藏的弱证据，`omitted_by_limit` 统计显示上限省略的条目。两者相加等于 `omitted`。`expand: true` 可以查看弱证据。读取或解析未完成的文件计入 `incomplete_files`，遍历失败或缺少可搜索名称时分别标记 `walk_failed`、`no_search_terms`。测试推荐不会自动执行。

[测试发现](../crates/olem-graph/src/impact.rs#L103)支持短名称、目录导入和路径别名。按文件查找时先核对别名实际指向的模块，再解析可能相关的测试。[三元组索引](../crates/olem-graph/src/trigram.rs#L1150)记录因二进制内容或体积超过 32 MiB 而跳过的文件编号，复用缓存时无须重新读取这些文件。已验证在 [640 个普通文件的样本](../crates/olem-cli/tests/trigram_persist.rs#L139)里，重载缓存并改变文件顺序后，跳过的测试文件仍计为 2 个，删除和修复后依次变成 1 个、0 个。

## 测试与性能

在 Apple M4、macOS arm64、Rust 1.96.0 上比较两份 release 构建。改前版本包含前两轮优化。计时采用无外部 SCIP 的同一份 SpannerCG 源码，通过 MCP 标准输入输出测量，包含查询和返回结果的耗时。每轮交替安排新旧版本的先后顺序，单独准备用户目录，不计进程启动和预热时间。

六组影响分析各运行 5 轮，每轮预热 2 次后计时 12 次。下表单位为毫秒。每行每版 60 次。

| 查询 | 改前中位数 | 改后中位数 | 改前 P95 | 改后 P95 |
| --- | ---: | ---: | ---: | ---: |
| `computePushDiff` | 51.15 | 51.29 | 59.85 | 56.69 |
| `pushGraphToSpannerAuto → computePushDiff → computeFingerprint` | 53.30 | 54.09 | 58.87 | 57.80 |
| `pushGraphToSpannerAuto → computePushDiff → localSlabContext`，限定文件 | 96.66 | 95.71 | 104.49 | 99.10 |
| `pushGraphToSpanner → stampMetadata → gitHead` | 24.54 | 24.34 | 30.52 | 26.79 |
| `pushGraphToSpannerAuto → planFromEnv → computePushPlan` | 48.18 | 48.54 | 51.42 | 49.94 |
| `src/db/spanner-push-auto.ts` 按路径 | 20.31 | 19.53 | 22.67 | 21.38 |

300 条普通调用查询逐条比较完整结果，每版计时 2,700 次。三类查询的单次中位数分别为 1.596 → 1.607、1.642 → 1.643、1.095 → 1.096 毫秒。六组影响分析的中位数变化均在 1 毫秒以内。本轮收益主要是调用依据和搜索范围更清楚。

相关测试共 383 项通过，覆盖图和协议、宿主影响分析、存储、三元组索引持久化及 Code Mode 沙箱。另核对了 21 组路径格式与输出预算。独立构建副本通过格式检查和 Clippy。

## 使用边界

- 静态结果不能证明运行时执行或测试覆盖率。未找到关联证据时，需结合搜索范围、未检查文件和实际测试判断。过期判断沿用外部索引与源码修改时间的比较。
- 三元组缓存格式由 2 更新到 3，首次打开旧缓存会自动重建。项目源码和 SQLite 语义索引无须迁移。
- 完整 SpannerCG 仓库在新旧两版 `mcp --direct` 下运行 Code Mode 时，独立工作进程都会触及 256 MiB 内存上限。上述真实仓库的 Code Mode 检查使用默认守护进程，普通 `olem_impact` 的直接模式和小项目的两种执行方式均已验证。未改动沙箱内存限制。
