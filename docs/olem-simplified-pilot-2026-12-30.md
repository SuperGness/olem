# 简化工具能完成哪些开发任务

2026-12-30 在固定的 Olem 源码上做了 24 题独立实验。六类任务各通过 4 题，合计 **24/24**，超过事前约定的 22 题门槛。结果支持给小范围改动提供简化的工作方式。建议保留完整版，尤其是写入恢复、隔离验证和跨语言影响分析。

## 如何判分

[任务分类](benchmark.md)沿用配置定位、影响分析、边界修复、跨文件迁移、日志排障和补测试。每类四题依次使用 Rust 协议库、Pi 扩展、Python 发布脚本和 Magpie 管理插件。每题从独立副本开始，输入来自同一快照 `8b1750acc3116de53ee8504ba7e4d0c0740a5fb7`。题干、初始故障、允许的操作、项目测试和评分程序均在分发前固定。

两名未参与出题的开发代理各做 12 题。只能列出文件、查找字面文本、按文件版本和精确匹配次数替换一份文件、运行预先指定的项目测试。没有调用完整 Olem、IDE 或语法分析器补全答案。记录共 4 次文件清单、89 次文本查找、29 次替换请求和 21 次测试请求，包含未成功的操作。

原始项目测试分别为 122、4、4、26 项，均通过。Pi 使用实际模板和模拟宿主，Python 使用本地 npm 打包。C、E 类 8 个预置故障在分发前均已确认会导致隐藏测试失败。A、B 类核对文字回答，遗漏必需项或误报均不得分。D 类另查所有直接调用和兼容要求，F 类另查只增加测试且能检出对应错误。每题只计全对或失败。

## 逐题结果

表内使用冻结时的路径和接口名。D 类改名仅用于实验副本。

| 题号 | 实际核对内容 | 结果 |
| --- | --- | --- |
| A1 | `crates/olem-proto/src/git.rs` 的 `non_git_workspaces_root` 优先用 `OLEM_WORKSPACE_DATA_DIR`。否则依次在 `OLEM_CACHE_DIR`、`XDG_CACHE_HOME/olem`、`HOME/.cache/olem`、临时目录下的 `olem-cache` 中取首个可用配置并加 `workspaces`。空白配置跳过。不可写时转入临时目录下的 `olem-workspaces/<仓库编号前16位>/olem` | 通过 |
| A2 | `installer/pi-extension.ts` 中 `projectOwnsHooks` 要求全局配置的 `root` 为 `null`、项目可信、`.pi/extensions/olem.ts` 以 `// OLEM_MANAGED_EXTENSION` 开头。文件缺失时由全局继续处理，其他读取错误上报 | 通过 |
| A3 | `scripts/magpie_release.py` 的 `build` 默认写到仓库的 `dist/magpie`。`--out-dir` 可替换路径，`--check-npm` 才会查注册表，脚本自身不发布 | 通过 |
| A4 | `npm/magpie/lib/cli.mjs` 的 `findBinary` 先校验显式程序的绝对路径、可执行权限和文件类型。显式值非法时报错。未指定时依次查 `PATH`、`OLEM_INSTALL_DIR`、`~/.local/bin`、`~/.cargo/bin`、`/opt/homebrew/bin`、`/usr/local/bin`，跳过相对目录和重复项 | 通过 |
| B1 | `encoding.rs` 的 `select_non_fast_encoding` 由 `from_bytes`、`decode_text` 直接调用，`decode_text_owned` 间接使用。UTF-16 输入覆盖 `owned_read_only_decoding_matches_borrowed_and_reuses_utf8_storage`、`utf16_preserves_byte_order_and_rejects_truncated_input` | 通过 |
| B2 | `pi-extension.ts` 的 `prepare` 从 `session_start`、`session_compact`、`session_tree` 调用 hook，`pi-rewrite.ts` 从 `tool_call` 调用。`pi.test.mjs` 中对应 `open session`、`compact and branch`、`rewrite recognized bash command` | 通过 |
| B3 | `magpie_release.py` 的 `stable` 由 `metadata`、`should_publish` 直接调用，经 `build` 和脚本入口到达。`test_magpie_release.py` 内涉及包与源码、同版本重发、稳定版本标签的三项测试经过校验，注册表报错用例不经过 | 通过 |
| B4 | `lib/manager.mjs` 中 `status` 查询、`preview` 的 setup 预览和 `dispatch` 的 usage 操作调用 `workspace`。`manager.test.mjs` 直接调用的测试为 `invalid inputs never reach an executable` 和 `global queries take project hints from the library, never the browser` | 通过 |
| C1 | Unicode 省略标记计入总字符预算，覆盖零预算和无需截断的输入 | 通过 |
| C2 | Pi 跳过含分号的复合命令，单条合法命令仍调用 hook | 通过 |
| C3 | 中英文商店简介统一按 UTF-8 字节计数，允许正好 300 字节 | 通过 |
| C4 | 仅 `undefined` 和空字符串可表示未选择工作区，`null`、`false` 和 `0` 在访问文件前报错 | 通过 |
| D1 | Rust 包内迁移到 `normalize_relative_path`，包根和 `arena_csr` 仍能按旧名调用同一函数 | 通过 |
| D2 | 两个 Pi 模板的 hook 统一改用选项对象，保留事件、默认参数、超时和外发内容 | 通过 |
| D3 | 发布模块及测试迁移到 `read_npm_files`，旧名仍指向同一函数 | 通过 |
| D4 | Magpie 实现和测试迁移到 `resolveWorkspace`，保留旧导出和 `options.workspace` 字段 | 通过 |
| E1 | 日志中 `U+0061` 读成 `U+6100` 源于字节序颠倒。修复 UTF-16BE 往返和只读解码，保留小端行为 | 通过 |
| E2 | 切换会话后前一会话的延迟回包污染新上下文。只接受当前会话的结果 | 通过 |
| E3 | 按字符串比较导致 `0.1.10` 被判为早于 `0.1.9`。按数字分段比较，保留降级和同版本内容校验 | 通过 |
| E4 | 同一确认可重复生效。确认后再次请求返回失效错误，只执行一次 | 通过 |
| F1 | 新增普通文件恰好达到字节限制和超限返回 `InvalidData` 的测试 | 通过 |
| F2 | 新增读取大写 `.ENV` 与普通文件的对照，检查 hook 参数和调用次数 | 通过 |
| F3 | 新增含重复许可文件的合法 npm 包结构，核对拒绝原因 | 通过 |
| F4 | 新增临时目录和符号链接，核对解析结果为规范的实际路径 | 通过 |

## 结果的适用范围

这 24 题都来自同一仓库，调用关系有限，故障是预先注入的。样本没有要求在大型陌生仓库穷举跨语言调用方，没有并发写入期间的跨文件回滚、进程中断恢复、受限网络和写入隔离，也没有考察交付时间、成本和人工复核负担。四种简化操作无法提供这些保证，因此不应据此删除整个模块，或推断真实需求的成功率为 100%。

验收包中的 `pilot/suite/tasks.md` 给出题干，`frozen.sha256` 记录输入清单，`answers/`、`red/` 和 `final/` 分别保留逐题操作、故障复现和判分结果。按 `pilot/READ-ME.md` 在新目录运行 `python3 -B pilot/replay.py` 可重放修改和测试。只读题的文字答案见上表，重放只能确认这些题没有修改源码。
