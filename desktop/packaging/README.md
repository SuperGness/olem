# 桌面端构建与发布

本目录只生成桌面文件，不上传安装包、不更新远端清单。CLI、npm 和 Homebrew 继续使用原有发布流程。用户操作见[桌面应用指南](../../docs/desktop.md)。

## 生成本地预览包

在仓库根目录使用 Rust 1.96、Python 3.11 或更高版本。macOS 需要 Apple Silicon 和 Xcode 命令行工具。Windows 需要 x64 MSVC 构建工具、Windows SDK 和 PowerShell。以下命令使用本机默认工具链。

```sh
python3 -m unittest discover -s desktop/packaging -v
python3 desktop/packaging/package.py --out dist/desktop/preview
python3 desktop/packaging/smoke.py dist/desktop/preview
```

Windows 可以将 `python3` 换为 `python`。输出目录须为新目录。省略 `--out` 时按模式和目标平台命名，例如 `dist/desktop/preview-aarch64-apple-darwin`。

| 环境 | 预览产物 | 检查 |
| --- | --- | --- |
| Apple Silicon | 本机临时签名的 `Olem.app` 和 DMG | 程序签名完整性、磁盘映像校验、离线安装 |
| Windows x64 MSVC | 便携 ZIP | 归档完整性、MakeAppx 清单与打包验证、离线安装 |
| 交叉构建 x64 GNU | 便携 ZIP | 可执行文件和归档完整性，仍需 Windows 验证 |

三个预览包都不携带自动更新源。Windows 便携版应保留 `OlemDesktop.exe` 旁的 `engine` 目录。两端桌面程序的文件名与 CLI 不同，避免不区分大小写的系统在 PATH 中认错程序。

运行 `smoke.py` 时使用隔离目录及 `OLEM_NO_PATH_UPDATE=1`，避免改动用户 PATH。脚本会检查桌面程序对版本查询的响应，以及缺少校验文件、错误校验值、版本不匹配、成功安装和拒绝覆盖。

在已配置 MinGW 和 `x86_64-pc-windows-gnu` Rust 目标的开发机上，可以交叉构建 Windows 便携版。

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  python3 desktop/packaging/package.py --windows-gnu
```

交叉构建不会运行 Windows 程序，也不会生成 MSIX。正式发布只接受原生构建。

## 开发和回归

```sh
cargo run --locked -p olem-desktop
cargo test --locked -p olem-desktop
cargo build --locked -p olem-cli
OLEM_TEST_CLI="$PWD/target/debug/olem" cargo test --locked -p olem-desktop --test local_engine -- --ignored --exact installed_cli_round_trip --nocapture
cargo run --locked -p olem-desktop --example window_smoke
```

`cargo run` 直接运行桌面应用时不包含安装资源。可用已安装的引擎验证界面，首次安装应使用完整预览包。`window_smoke` 需可显示图形窗口的登录会话，会创建临时用户目录，检查原生窗口关闭、通过托盘回调恢复到项目页和退出。手工验收仍需点击系统菜单栏或托盘图标。

在 Windows PowerShell 中单独指定测试引擎。

```powershell
$env:OLEM_TEST_CLI = (Resolve-Path .\target\debug\olem.exe).Path
cargo test --locked -p olem-desktop --test local_engine -- --ignored --exact installed_cli_round_trip --nocapture
```

[Desktop previews](../../.github/workflows/desktop.yml) 在两种原生环境中分别构建，只有全部常规检查通过才上传 `desktop-preview-*` 工作流产物。图形会话检查通过手动运行时的 `window_smoke` 选项启用。工作流没有发布权限。桌面文件不会进入 CLI 的 `release-*` 归档集合。

## 生成正式候选包

在专用发布环境中运行 `python3 desktop/packaging/package.py --release`。脚本先检查配置，将文件写到临时目录，验证成功后才移动到输出目录。没有发行凭证时应使用预览模式。

两个平台都需要 `UPDATE_BASE_URL`，内容为各自的 HTTPS 更新目录，不能带认证信息或查询参数。应用展示版本和包内引擎版本来自工作区的 `X.Y.Z`。为了让系统包在 0.x 阶段也使用正主版本号，系统构建号映射为 `(X+1).Y.Z`，Windows 追加 `.0`。Sparkle 和 App Installer 均使用对应系统构建号判断新旧。不要用同一版本号替换已经发布过的包。

### macOS

- `APPLE_SIGN_IDENTITY` 指向有效的 Developer ID Application 签名身份。`APPLE_NOTARY_PROFILE` 指向已配置的 `notarytool` 钥匙串资料。
- `SPARKLE_PUBLIC_KEY` 为签名公钥。`SPARKLE_PRIVATE_KEY_FILE` 指向发布环境中的 Sparkle 私钥文件。不得将密钥放进仓库、日志或构建产物。
- 脚本会获取固定的 [Sparkle 2.11.0](https://github.com/sparkle-project/Sparkle/releases/tag/2.11.0) 归档，或读取 `SPARKLE_ARCHIVE` 指定的本地副本。在解包前校验 SHA-256，核对许可证并把完整声明写入 `Contents/Resources/Sparkle-LICENSE`。这部分依赖独立于 Cargo 的许可审计。升级框架时需复核上游声明，包含 Sparkle 的 MIT 许可及其附带的 BSD、Zlib 等声明。
- 脚本依次签名引擎、框架内服务、框架和应用，执行公证与票据验证，制作并验证 DMG。`sign_update` 为 DMG 和 `appcast.xml` 签名，CryptoKit 使用实际写入应用的公钥复核安装包。已启用签名清单、应用标识匹配和解压前验证。
- 候选产物为 `Olem-desktop-<版本>-macos-arm64.dmg`、同名 `.sha256` 和 `appcast.xml`。先在测试更新源完成一次从旧版到新版的升级，检查签名错误时旧版仍能正常启动。

### Windows

- `WINDOWS_CERT_THUMBPRINT` 指向 `Cert:\CurrentUser\My` 中受信任的代码签名证书。脚本从证书读取发布者，签名两个可执行文件、安装脚本和 MSIX，并校验签名。需要可用的 Windows SDK `makeappx.exe`、`signtool.exe` 和时间戳服务。
- 应用使用固定包名 `SuperGness.Olem` 和 `Windows.FullTrustApplication`。按微软的[文件与注册表虚拟化说明](https://learn.microsoft.com/en-us/windows/msix/desktop/flexible-virtualization)声明 `unvirtualizedResources`，关闭文件和注册表写入重定向，使包外的 CLI 和宿主可访问同一目录。需要在安装后、升级后和卸载后分别实测。
- 候选产物为 `Olem-desktop-<版本>-windows-x64.msix`、同名 `.sha256` 和 `Olem.appinstaller`。通过 [App Installer](https://learn.microsoft.com/en-us/windows/msix/app-installer/update-settings) 安装才能使用启动检查与后台更新。更新的包名和证书发布者必须与旧版一致。

## 发布前检查

使用独立账户完成[验收记录](../../docs/desktop-acceptance.md)中未验证的项目。核对安装包、校验文件和签名清单，先放置带版本号的安装包，最后更新固定地址的清单。若任一验证失败，保留原更新源。
