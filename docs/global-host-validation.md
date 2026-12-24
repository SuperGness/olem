# 全局宿主接入验收记录

2026-12-24 在 macOS、Apple Silicon 上使用本地构建的 Olem CLI 和 Olem Desktop 验证。各客户端使用独立临时主目录。Kimi Code 的模型请求只发往本机测试服务。测试未使用个人账户和项目内容。

## 通用配置核对

| 宿主 | 通用 MCP 文件 | 客户端验证依据 |
| --- | --- | --- |
| CodeBuddy | `~/.codebuddy/mcp.json` | [IDE 文档](https://www.codebuddy.cn/docs/ide/User-guide/MCP)、[VS Code 和 JetBrains 插件](https://www.codebuddy.cn/docs/plugin/%E6%93%8D%E4%BD%9C%E6%8C%87%E5%8D%97/MCP%20Server)的 4.12.44272834 和 4.12.43685444 发行包均指向通用配置。钩子使用 `settings.json` |
| Kimi Code | `~/.kimi-code/mcp.json` | [CLI](https://www.kimi.com/code/docs/kimi-code-cli/customization/mcp.html) 2.11.0 的 `kimi doctor config` 接受两种 TOML 钩子写法。[ACP](https://www.kimi.com/code/docs/kimi-code-cli/reference/kimi-acp.html) 实测完整模式 5 个工具，精简模式 3 个工具。同一进程连续两个会话都收到规则和项目地图。[VS Code 扩展](https://www.kimi.com/code/docs/kimi-code-for-vscode/configuration.html) 0.11.4 使用 CLI 配置 |
| Qoder | `~/.qoder/settings.json` | [CLI](https://docs.qoder.com/zh/cli/mcp-reference) 1.2.4 的 `qodercli mcp list` 和 `qodercli mcp get olem` 显示全局服务连接成功。[IDE](https://docs.qoder.com/zh/user-guide/chat/model-context-protocol) 0.6.11 发行包标明相同的默认路径。钩子与 MCP 在同一个文件中 |

## 每款产品只接入一次

- 同一产品有多个安装来源时，检测结果和接入记录各保留一项。仅安装 CodeBuddy CLI 或 Qoder JetBrains 插件时，不会因此勾选对应产品。接入、更新和卸载均保留它们的专属文件。
- CLI 测试检查 `setup`、`install --global`、`doctor --global`、`update` 和 `uninstall --global` 的产品标识及配置内容。重复指定产品只处理一次，调整一个产品不改写其他产品。
- 桌面端用离屏渲染和交互测试检查首页、宿主接入和健康检查。宿主接入页按已接入、未接入分组，每款产品只显示一次。点击齿轮在当前行展开设置，一次只展开一个宿主。切换宿主、取消或按 Esc 不写入配置。未检测到的内置宿主排在末尾，不能设置或接入，刷新后检测不到的宿主会收起设置。自定义宿主保留文件选择、多候选位置、复制、接管恢复和解除管理功能。
- 用生成的 MCP 启动命令在同一连接上交替指定两个临时 Git 仓库，逐次检查 `olem_explore` 的正文和仓库归属。缺少可靠会话标识时不共享私有进度。

## 宿主版本检测

- 桌面端刷新时查询宿主版本。配置预览不启动宿主。宿主接入和健康检查使用同一份版本信息，Olem CLI 版本单独显示。
- 用临时目录中的 macOS 应用包、命令行程序、VS Code 插件清单和 JetBrains 插件 JAR 验证来源优先级、不同版本共存、读取失败及卸载后刷新。界面测试检查了版本号、路径提示和未检测到时的显示。
- Windows 测试覆盖程序文件的产品版本、命令行启动脚本和插件清单。此处已交叉编译，尚未在 Windows 实机执行。

## Windows 构建检查

在 macOS 上使用 `x86_64-pc-windows-gnu` 目标交叉构建了 `olem.exe` 和 `olem-desktop.exe`。`olem-host`、`olem-cli`、`olem-desktop` 的 Windows 测试目标也通过了 `cargo check --tests`。这次检查未在 Windows 上运行程序。

## 仍需实机验证

Windows 和 Linux 的安装、PowerShell 脚本、各 IDE 和编辑器插件的完整图形界面授权及会话流程还需在目标系统验证。验证时用独立用户目录，接入后重连并确认信任，调用 `olem_explore` 读取测试项目，再切换模式、移除接入并检查原服务。

在 macOS 的 `olem_verify` 隔离副本中，`hosts_e2e` 有 17 项通过。`all_hosts_invoke_all_five_mcp_tools_within_1843_byte_schema` 在 Claude 的 `olem_code_mode` 调用时收到 `sandbox_init: Operation not permitted`，无法在外层 Seatbelt 沙箱中再次初始化工作进程沙箱。该项未通过，测试断言和系统防护均保留。
