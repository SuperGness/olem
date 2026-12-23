# Olem Desktop

Olem Desktop 使用 Rust 和 CPUI，支持 macOS 和 Windows。主窗口跟随系统的浅色和深色外观。关闭窗口后默认保留菜单栏或系统托盘图标，每五分钟刷新一次统计。可以在偏好设置中关闭常驻。退出客户端后，命令行和已接入的宿主仍可使用 Olem。

## 第一次使用

1. 在 macOS 打开 DMG，将 Olem Desktop 拖入应用程序。在 Windows 运行与系统架构对应的安装程序。安装包按用户安装。
2. 首页顶部的两张卡片显示当前 CLI 版本和健康状态。点击版本卡片可检查程序路径和来源。没有检测到 Olem 时，可以选择本机程序，或检查更新并安装官方版本。点击健康状态卡片可查看需关注的条目并运行诊断。
3. 首页只列出已全局接入的宿主。点击最后一格的 `接入宿主`，从本机已检测到的宿主中选择要接入的一个。点击 `管理` 或任一宿主可查看所有支持的宿主，逐个接入、调整工具模式和工作流规则，或设置 Claude Code 和 Pi 的命令改写。更改后请在任务结束时重连宿主。Codex 用户还需在 `/hooks` 中确认信任状态。
4. 首页的收益概览固定显示近 7 天的预估净节省、今日净节省、调用次数和每日趋势。点击 `明细` 可按日期查看宿主占比、本地节省构成和各工具的调用次数与预估净节省。明细页的日期筛选不会影响首页。将鼠标移到工具调用次数上可查看宿主分布。导出会生成所选日期范围的 CSV。
5. 详情页左上角的返回按钮、`Esc` 或 `⌘/Ctrl+[` 回到首页。快捷键 `⌘/Ctrl+1–5` 依次打开首页、收益明细、宿主接入、版本管理和健康检查，`⌘/Ctrl+,` 打开偏好设置，`⌘/Ctrl+R` 刷新。

宿主接入和健康检查页面在宿主名称后显示本机安装的宿主版本。将鼠标移到版本号上可查看程序路径。Antigravity 和 DeepSeek Harness 优先显示桌面应用版本，其他宿主读取命令行版本。只检测到配置或无法读取版本时显示 `版本未知`。

## 健康检查

刷新会按已全局接入的宿主检查配置、钩子和插件。只列出不建议与 Olem 同时启用的插件。同一宿主中，插件的 MCP 服务、钩子和工作流规则合并计为一项，可分别复制配置路径。

点击 `解决冲突` 查看将移除的条目和备份位置。确认 `备份并停用` 后，客户端只处理所选宿主的这个插件，再次检查全局配置。配置文件在原目录另存为 `.olem.bak`，已有备份时另用新文件名。Antigravity 的插件目录会改名为以 `.olem-disabled` 结尾的隐藏目录。需要恢复时，请先对比备份与现有配置，再恢复相应条目或目录名。Magpie 管理的接入和 DSH 的 YAML 服务配置请按页面提示手动处理。更改后请在任务结束时重连宿主。

点击 `运行诊断` 还会核对新终端使用的 CLI，并检查已知项目的守护进程。旧版 CLI 无需支持 `doctor --global`。已经不存在的历史项目目录汇总显示，可复制清单。偏好设置中指定的目录无法访问时会单独提示。

## 检查客户端更新

打开 `偏好设置`，在 `关于` 中点击 `检查客户端更新`。客户端会通过系统自带的 curl 向发布服务查询当前版本和平台对应的更新。检查失败后可以再次点击。此操作与 CLI 更新相互独立。

有新版本时可查看发布日期、安装包大小和更新说明。点击 `下载安装包` 后，默认浏览器会打开适用于本机的下载链接。可点击 `复制 SHA-256` 自行核对文件。下载后按首次安装步骤手动更新，客户端不会自动安装或运行下载的文件。

## 检查 CLI 更新

客户端启动时读取上次检查结果。首次使用或距离上次成功检查已满 1 小时，客户端会在后台向发布服务查询适用于本机的 CLI 正式版和更新日志。运行期间每小时检查一次，关闭窗口后常驻时也会检查。网络不可用或请求受限时保留上次结果，版本管理页会显示错误。点击 `检查更新` 或在托盘选择 `检查 CLI 更新` 可立即联网检查。

首页只提示适用于本机的较新稳定版。自动检查仅读取发布信息。点击版本卡片可查看最近 5 个正式版。点击 `加载更多` 继续查看较早的版本。输入版本号可筛选已获取的结果。查找尚未加载的版本时，输入完整版本号（例如 `v0.1.9` 或 `0.1.9`），按回车或点击查询按钮。点击每个版本号后的文档图标可阅读并复制更新说明。

## 本机版本与全局配置

客户端从 PATH、常用安装目录和现有全局直连配置中寻找 Olem。识别后直接使用现有文件。扫描不会复制程序、改写宿主或修改 PATH。已有多处安装时可选择使用哪一处，客户端不会自行删除其他安装。已有全局直连可在版本页同步到当前路径。Magpie 管理的接入只读，项目配置保持不变。

独立安装在原位置更新。确认前会从 GitHub Releases 下载适配本机的程序，核对 SHA-256 和版本号，并列出将要修改的文件。取消后清理临时下载。成功切换后只记录上一个版本和路径，回退可能需要重新下载。使用 Homebrew 或 npm 安装的程序由相应的包管理器更新，完成后在客户端刷新即可。

首次安装或改用其他路径时，客户端会为 zsh、bash 或 fish 更新用户启动配置，在 Windows 更新用户 PATH。切换前会在临时用户目录中运行目标 CLI 的接入预览。若旧版不支持现有宿主或偏好，确认后才会解除受影响的全局直连。失败时尝试恢复原程序、配置及偏好。遇到恢复失败，请保留错误中列出的文件，比较同目录的 `.olem.bak` 和当前内容，再修复相应条目。

在新终端运行 `olem --version` 可核对结果。若有别名或系统 PATH 优先项，请通过 `command -v olem` 或 PowerShell 的 `Get-Command olem -All` 检查终端实际使用的路径。

以下数据位于当前用户目录下的 `.olem/desktop`。卸载桌面客户端时保留用户数据、CLI 和全局接入配置。

| 相对路径 | 用途 |
| --- | --- |
| `bin/olem` 或 `bin/olem.exe` | 没有本机安装时，由客户端首次安装的程序 |
| `versions/<版本>/` | 旧客户端留下的副本，可在版本页清理 |
| `selection.json` | 用户选择的程序和可回退的上一个版本 |
| `preferences.json` | 常驻设置和补充扫描目录 |
| `cli-releases.json` | 上次成功检查的时间、本机平台、近期 CLI 版本和更新说明 |
| `history.sqlite3` | 本机每日汇总、覆盖状态、同步进度和清理范围 |

## 统计口径

- 预估净节省沿用 `olem gain` 的算法。将重复读取和日志折叠节省的字节相加，减去额外展开和补读字节，按每 4 字节约 1 Token 换算。先合计再换算，保留负值。
- 每日按本机日历日期划分，所选起止日都计入。数据完整且上期基数非零时才显示变化。横线和曲线断点代表没有可核实的记录，明确记录的零值会显示为零。
- 调用次数和宿主占比来自 Claude Code、Codex、Pi、Antigravity 和 DeepSeek Harness 的结构化会话记录。Antigravity 只统计回退后保留的模型请求，排除检查点。DSH 从普通或 zstd 压缩的会话日志读取 `tool/call`。
- 首次同步会重新读取可用日志。对于旧版 CLI 未登记的 Git 仓库，客户端从 Olem 请求的工作目录向上查找已有的 Olem 数据库，按工作树分别汇总。不会遍历整台电脑，也不会给没有执行记录的仓库创建数据库。对于已无法重读的会话，保留之前的汇总。
- 每个工具的预估收益取自本地节省记录。补读成本归入检索。可统计调用但没有可核实的节省字节时，收益显示为 `—`。各工具分别换算后的合计可能与整体略有差异。
- 支持每日汇总的引擎会在写入事件的同一 SQLite 事务中更新仓库统计。旧引擎仅能补算尚未清理的事件。客户端长期保留本机每日汇总、数据来源和同步进度，不复制会话正文、命令参数或密钥。可以在偏好设置里补充扫描目录。
- 偏好设置中的 `清理历史` 显示 `history.sqlite3` 的文件大小。清理全部历史会永久排除截至当天的本机统计，包括当天后续的调用。原仓库数据和宿主日志不受影响。SQLite 会复用空闲空间，清理后文件不一定立即变小。

## 构建与验证

在仓库根目录执行以下命令。

```sh
cargo run --locked -p olem-desktop
cargo build --locked -p olem-cli --bin olem
cargo test --locked -p olem-desktop
cargo test --locked -p olem-desktop --lib real_cli_import_and_all_global_hosts -- --ignored
cargo clippy --locked -p olem-desktop --all-targets --no-deps -- -D warnings
```

真实 CLI 测试使用临时用户目录。在 macOS 上，`published_release_roundtrip` 会下载两个官方包并运行 zsh 验证切换和回退。`real_legacy_cli_keeps_compatible_hosts` 需要通过 `OLEM_TEST_LEGACY_CLI` 指定从 `v0.1.1` 标签构建的早期可执行文件。两者都需显式传入 `-- --ignored`。如需检查渲染，将 `OLEM_DESKTOP_RENDER_DIR` 指向已有目录，再运行 `cargo test -p olem-desktop --bin olem-desktop desktop_pages_render_and_navigate`。渲染测试使用独立样本。

打包需要 Python 3.11 或以上、对应的 Rust 目标和系统工具。macOS 使用 `codesign` 和 `hdiutil`。Windows 使用 NSIS 的 `makensis`，另需 Windows SDK 的 `rc.exe` 或 MinGW 的 `windres` 将图标嵌入可执行文件。图标源文件和官网同步方法见[更新图标](../../site/README.md#更新图标)。

在 Apple Silicon 上执行 `python3 scripts/package-desktop.py aarch64-apple-darwin`，在 Windows x64 上执行 `python scripts/package-desktop.py x86_64-pc-windows-msvc`。产物和 SHA-256 文件写入 `dist/desktop/`。

桌面版本由本包的 `Cargo.toml` 单独管理。[打包工作流](../../.github/workflows/desktop.yml) 可手动运行，也可通过匹配版本的 `desktop-v*` 标签触发。工作流构建 macOS 的 Apple Silicon 和 Intel 包、Windows 的 x64 和 ARM64 包。macOS 默认使用本地临时签名。Developer ID 签名、公证和 Windows 代码签名需另行完成。

客户端默认使用 `https://release.olemer.com`。自定义构建可在编译时用 `OLEM_RELEASE_ADMIN_URL` 指定其他 HTTPS 根地址，留空时使用默认地址。原有 `workers.dev` 接口继续为旧客户端提供服务。

桌面客户端通过 `/api/public/projects/olem-desktop/updates/check` 检查自身更新。CLI 列表使用 `/api/public/projects/olem/versions?target=<平台>&limit=5&offset=<偏移量>`，指定版本使用 `/api/public/projects/olem/versions/<版本号>`。查询无需凭据，CLI 安装包和 SHA-256 校验文件仍从 `SuperGness/olem` 的 GitHub Releases 下载。
