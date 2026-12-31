# Olem 多会话隔离与宿主接入

[原始反馈](https://chatgpt.com/s/t_6b24cbab228881919c082f0d3e861d8d)涉及七项问题。本次合并处理会话隔离、命令改写、规则开关、Pi 生命周期、第三方压缩兼容、跨平台并发测试及 Pi 对照实验。行为基线为 Olem v0.1.12 和 Pi 1.9.0。

## 会话与上下文

同一仓库仍可共享守护进程、索引、语法树和 Git 历史。独立会话修改同一文件时，仍须通过版本校验或独立工作树控制冲突。

| 数据 | 生效范围 | 失效条件 |
|---|---|---|
| 基础项目地图 | 工作树 | 沿用原有缓存更新条件 |
| 进度、地图交付时间、待发送的压缩摘要 | 工作树 + 宿主 + 宿主会话 | 切换会话树分支时清除旧进度 |
| 读取失效通知 | 仓库 + 宿主 + 宿主会话 | 恢复、切换分支或压缩时更新，同一仓库的所有工作树都能看到变化 |
| 已读区间与等待确认的响应 | MCP 连接 + 源码路径 + 当前上下文 | 重新连接、收到失效通知或切换线程和上下文窗口后重新读取正文 |

[会话状态](../crates/olem-host/src/session.rs)记录在 Git 公共目录下的 `olem/sessions/`。进度文件名包含工作树标识、宿主和会话 ID 的摘要。写入时先在锁内更新临时文件，同步数据后再原子替换。进度最多保留 12 条、780 字节，同一操作 ID 只保留最后结果。旧的工作树级摘要和压缩标记没有会话归属，不再读取。

独立的 `.reads` 文件只传递失效通知，不包含源码和进度。首次读取时，MCP 会预先创建可写的通知文件。Hook 先更新通知再等进度锁，锁超时仍能通知 MCP。若 MCP 无法读写通知文件，就返回正文，恢复后重新建立读记录。`.branch` 标记用于识别旧分支的进度。即使切换分支时没有拿到进度锁，下一次读取也会丢弃旧摘要。

会话 JSON 损坏后按空状态处理，下次更新时重建。存储出错会写入标准错误，Hook 继续输出地图和可用的规则。守护进程空闲维护和 `--direct` 打开仓库时，每天最多自动清理一次超过 30 天的文件。手动 `olem gc` 随时可用，若会话清理失败，报告保留其他结果并提供 `sessions_error`。

[MCP 服务](../crates/olem-host/src/mcp.rs)在确定实际工作树后读取失效通知，在连接内将变更转换为递增序号。文件读写和等锁使用 Tokio 的阻塞线程池。编辑提交或验证结束时，只有原进度序号仍然有效才写入进度。写入失败会单独报告，避免重复执行已提交的编辑。凭据使用已有的脱敏逻辑。普通 CLI 操作不会写入其他会话的进度。

[读取逻辑](../crates/olem-host/src/engine/explore.rs)在同一把锁内检查序号并获取已读记录。序号变大时，清空旧记录。迟到的旧请求只使用临时记录。旧响应的确认无法恢复已失效的记录。仓库模式、全局动态路由和 `--direct` 共用这一机制。内部守护进程协议改为 4，模型调用参数保持不变。

### 从协议 3 升级

即使两个程序都显示 `0.1.12`，守护进程的协议版本也可能不同。可用 `olem doctor --json` 查看 `repository.daemon_protocol_version`。首次访问仓库时，新版会请空闲的协议 3 守护进程退出，等它释放 `daemon.lock` 后再启动协议 4。若旧宿主仍有会话或任务在运行，先等任务结束并关闭旧客户端，再在原来的新版 MCP 连接中重试。需要手动停止时，在对应仓库运行 `olem stop`，这会断开该仓库各工作树的客户端连接。

### 宿主如何标识会话

- Claude Code 给 stdio 子进程传递 `CLAUDE_CODE_SESSION_ID`。执行 `/clear` 时，`SessionEnd` 用旧 ID 通知 MCP 停止向原会话写进度，随后 `SessionStart` 使用新 ID。继续运行的旧 MCP 子进程按匿名连接处理，直到重新连接。旧安装需要更新 Hook。
- Codex 优先使用每次 `tools/call` 的 `params._meta.threadId` 和 `windowId`。子代理的 `PreCompact` 通过 `agent_id` 对应子线程，父会话的 `session_id` 不能用来清除子线程的记录。安装器不额外转发 `CODEX_THREAD_ID`。配置中的 `env_vars` 只能转发启动环境里的值，嵌套运行时可能指向父线程。参见 Codex 的 [MCP 调用元数据](https://github.com/openai/codex/blob/ca74c263f5cab9007e69f59b913ee81151438fff/codex-rs/core/src/mcp_tool_call.rs#L1743-L1775)和 [Hook 实现](https://github.com/openai/codex/blob/ca74c263f5cab9007e69f59b913ee81151438fff/codex-rs/core/src/hook_runtime.rs#L621-L631)。
- Pi 扩展通过 `ctx.sessionManager.getSessionId()` 取得 ID，同时传给 Hook 和新注册的 MCP 服务。缺少 ID 的静态 Pi 服务不跨调用省略源码。
- 除 Codex 调用元数据外，MCP 先检查 `OLEM_SESSION_ID`，再检查宿主变量。Hook 优先使用事件中的 ID。请勿在全局环境中固定所有客户端共用的 ID。

Claude、Codex 和 Antigravity 没有可靠 ID 时，读记录仅在各自的 MCP 连接内生效，不读写私有进度。同一仓库、同一宿主的匿名连接共享失效通知，所以其他会话压缩时可能多读一次正文。只有能确认同一会话已收到地图，MCP 才会省略首次调用的备用地图。

## Pi 与第三方压缩扩展

[Pi 扩展](../crates/olem-host/src/installer/pi-extension.ts)使用以下事件。

| 事件 | 处理 |
|---|---|
| `session_start` | 注册会话独立的 MCP 服务。启动和新建会话准备地图，恢复时读取同一会话进度，重载时检查现有消息 |
| `session_compact` | 成功后切换序号，准备地图及本会话进度。在压缩前不写通知，也不修改第三方摘要 |
| `session_compact_failed` 或取消 | 保留已读记录和原有上下文 |
| `before_agent_start` | 按安装策略提供工作流并发送待处理消息。使用 pi-mcp-adapter 时，优先使用可用的直连工具名，其次使用 `mcp__olem` 或 `mcp` 代理 |
| `context` | 溢出重试直接续跑时补充消息，过滤重复或其他会话遗留的 Olem 消息 |
| `session_tree` | 清空旧分支的待发消息、进度及已读记录。下一次请求只发送新分支地图，不带旧摘要。如果失效通知写入失败，扩展会重新注册 MCP，在下次恢复进度前重试清理 |
| `session_shutdown` | 原生 MCP 注销服务，pi-mcp-adapter 自行关闭会话连接，避免重复关闭。丢弃内存中的待发消息 |

Antigravity 的 `/compact` 仅在本会话保留 10 分钟的一次性通知，空输入不会消费通知。Claude 和 Codex 的压缩前通知只使已读记录失效，普通启动不会因此恢复其他进度。

## 安装和升级

[自动迁移](../crates/olem-cli/src/migration.rs)在升级后检查已有的安装记录和旧版托管标记，并核对宿主的启动命令及安装范围。只有发现待迁移项时才申请进程锁。拿到锁后再次检查版本，避免 `SessionStart` 和 MCP 同时启动时重复写入。每个宿主沿用安装器的备份和事务机制，共用 MCP 字段的客户端一起更新。迁移诊断写入标准错误，MCP 和 Hook 的标准输出仍保留原有协议格式。

[安装策略](../crates/olem-host/src/installer/policy.rs)按宿主和安装范围保存。优先采用显式参数，其次读取 `olem-install.json`。升级旧安装时先查看实际 MCP 启动参数，再参考属于本宿主的旧规则。这样 Codex 和 DSH 即使共用过 `AGENTS.md` 也能恢复各自的工具模式。

全局安装时，如果 PATH 中的 `olem` 指向所选程序，配置保留该入口的绝对路径，避免写入 Homebrew 的版本目录。如果两者指向不同文件，则保留所选程序。偏好文件损坏时，Hook 保留地图、跳过无法确认的规则和命令改写。`olem doctor` 会列出文件及修复命令。重新安装时，无法解析的偏好按新安装默认值和显式参数重建。

- 新安装使用 `--rules prefer --no-rewrite`。完整的旧安装升级时沿用强规则以及原有 Pi、Claude 改写行为。只有静态 MCP 条目的 Pi 不会自动开启改写。命令示例见 [README](../README.md#工作流规则与命令改写)。
- Claude 和 Codex 在会话启动时提供规则，DSH 在 MCP 初始化时提供，Pi 使用扩展，Antigravity 使用插件内的规则文件。迁移只清理能识别归属的旧块。Pi 项目级 `APPEND_SYSTEM.md` 仅含旧块时会删除，避免空文件遮蔽全局提示。
- 同时安装 Pi 全局和仓库级扩展时，受信任项目由仓库级扩展注册服务。自定义静态 MCP 条目优先于扩展，安装器保留该条目并提示冲突。自定义同名扩展也会保留。
- Pi 关闭改写时不注册 Bash 处理器。Claude 只移除所选范围内的 Olem Bash Hook。若宿主同时加载全局 Hook，仓库级关闭配置会阻止它改写命令。原生 Shell 输出不会经过 Olem 的自动脱敏。
- 自动改写使用 `olem exec --root <仓库> --cwd . -- <命令>`，在实际 Shell 目录启动测试。带管道、组合、重定向或命令替换的命令原样执行。手动省略 `--cwd` 时保留原来的根目录行为。

## 验证

- [Pi 扩展回归测试](../scripts/test-pi-extension.mjs)使用安装器实际生成的扩展、模拟事件分发器和真实 Olem 进程，覆盖第三方扩展加载顺序、取消、成功、续跑、重载、分支切换、两种相反的根项目与子项目退出码以及升级和卸载。
- [守护进程回归测试](../crates/olem-host/tests/session_delivery.rs)覆盖旧请求、迟到确认、取消和重连。[宿主测试](../crates/olem-host/tests/hosts_e2e.rs)用真实的 Olem 子进程检查各宿主会话变量、Codex 线程元数据、Claude 的 `/clear`、匿名连接、关联工作树、只读目录、损坏文件和锁超时。
- [并发基准与 Pi 对照实验](benchmark.md#6-windowsmacoslinux-并发测试)提供同仓及多仓测试和七组 Pi 配置。短测试验证接入与正确性，真实性能结论需要固定硬件、真实任务和模型数据。

Pi 1.9.0 依据包括[事件类型](https://unpkg.com/@earendil-works/pi-coding-agent@1.9.0/dist/core/extensions/types.d.ts)、[事件分发](https://unpkg.com/@earendil-works/pi-coding-agent@1.9.0/dist/core/extensions/runner.js)、[压缩与续跑](https://unpkg.com/@earendil-works/pi-coding-agent@1.9.0/dist/core/agent-session.js)、[扩展与 MCP 注册](https://unpkg.com/@earendil-works/pi-coding-agent@1.9.0/docs/extensions.md)、[配置优先级](https://unpkg.com/@earendil-works/pi-coding-agent@1.9.0/docs/configuration.md)及[环境变量](https://unpkg.com/@earendil-works/pi-coding-agent@1.9.0/docs/environment-variables.md)。
