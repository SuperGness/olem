# 发布 Olem CLI 和 Olem Desktop

## Olem CLI

[Release 工作流](https://github.com/SuperGness/olem/actions/workflows/release.yml) 支持三种入口。

- **推送标签**。照常在干净的 `main` 上运行 `node scripts/release.mjs 0.1.17`，将示例版本换为目标版本。手动推送与 Cargo 版本一致的 `vX.Y.Z` 标签也会自动触发构建。
- **从管理台发布新版本**。输入高于 `main` 上 `[workspace.package].version` 的稳定版本。管理台向 `release.yml` 的 `main` 分支发送 `workflow_dispatch`，传入 `tag`、`prepare_release=true`、确认过的 40 位 `expected_sha` 和 `request_id`。运行名称为 `Olem <tag> <request_id>`，便于查找对应任务。
- **重跑已有标签**。在 Actions → Release → Run workflow 选择 `main`，填写已有标签，保持 `prepare_release=false`。勾选 `notes_only` 只更新现有 GitHub Release 的说明。`macos_intel_runner` 和 `npm_package_name` 仍可用于完整发布。

管理台发版时，准备任务使用仓库的 `GITHUB_TOKEN` 和 `scripts/release.mjs` 更新 `Cargo.toml`、`Cargo.lock`，再提交并创建附注标签。脚本先核对本地和远程 `main`，推送时再次检查分支和标签，将两项更新作为一次原子操作提交。若 `main` 已改变，请重新确认最新提交。仓库规则需要允许该令牌更新 `main` 并创建版本标签。

`GITHUB_TOKEN` 推送的标签不会另起一次构建。当前工作流直接取标签指向的提交构建和发布。若标签已经推送但后续任务失败，可重跑失败的任务，或使用已有标签重新发布，无需再次创建版本。

## Olem Desktop

桌面端使用独立的 [Desktop packages 工作流](https://github.com/SuperGness/olem/actions/workflows/desktop.yml)，版本取自 `crates/olem-desktop/Cargo.toml`。工作流不会触发 CLI 发版、创建 GitHub Release 或自动生成发布说明。

- **在管理台创建版本**。输入桌面端版本，管理台在 `main` 上触发 `desktop.yml`，参数为 `tag=desktop-vX.Y.Z`、`prepare_release=true`、`expected_sha` 和 `request_id`。脚本只调整桌面端版本及 `Cargo.lock`。首次发版若版本与清单一致且标签尚不存在，脚本会创建一条空提交，确保更新 `main` 和创建标签时仍能一起检查分支是否移动。
- **推送标签**。推送与桌面端版本一致的 `desktop-vX.Y.Z` 也会触发打包。若未配置 Worker 地址，工作流会提示原因，仅保存 Actions 构建产物。
- **重试或仅打包**。上传失败时可单独重跑 `Upload desktop packages and create a draft`。如需重新构建，在 Actions → Desktop packages → Run workflow 选择 `main`，填写已有标签，保持 `prepare_release=false`。留空标签只保存 Actions 构建产物，不会上传到 R2 或创建草稿。

工作流使用同一个标签提交构建 macOS 的 Apple Silicon、Intel 两个 DMG 和 Windows 的 x64、ARM64 两个安装程序。四个包都构建成功后，上传任务检查每个文件的大小和 `.sha256`，再依次将安装包发给 Worker。Worker 将文件写入 R2。所有文件上传成功后，工作流才提交这四个包的清单，生成一份草稿。管理员或操作员手动填写更新说明，管理员确认发布后，公开接口才会返回该版本。R2 使用公开域名，发布前请勿分发草稿中的直接下载链接。

打包时会将 `OLEM_RELEASE_ADMIN_URL` 作为更新服务地址编译进客户端。用户可在偏好设置 → 关于中点击检查客户端更新，查看说明并下载本机安装包。用户端的请求无需管理密钥，详见[桌面应用说明](../crates/olem-desktop/README.md#检查客户端更新)。

## 管理台连接配置

在仓库 Settings → Secrets and variables → Actions 中配置以下两项。

| 类型 | 名称 | 值 |
| --- | --- | --- |
| Variable | `OLEM_RELEASE_ADMIN_URL` | `https://release.olemer.com`，不附加路径。CLI 回调、Desktop 上传和客户端更新检查共用此地址 |
| Secret | `OLEM_RELEASE_CALLBACK_SECRET` | 与管理台 Worker 共用的随机密钥，至少 32 个字符 |

两个工作流共用这两项配置。`release.olemer.com` 将 `/api/*` 转发到发布系统 API。旧客户端仍可访问 `https://codey-release-admin.kimzane9991.workers.dev`。GitHub Actions 无需 R2 凭据。桌面端管理台请求缺少地址或密钥时会在创建标签前失败。

### CLI 同步发布说明

未配置地址时，CLI 工作流会跳过同步。GitHub Release 上传成功或单独更新说明成功后，`notify-admin` 任务向 `/api/internal/projects/olem/releases` 发送带时间戳和 HMAC-SHA256 签名的通知。通知包含仓库、标签、标签指向的提交、工作流运行编号、尝试次数和请求编号。手动执行或推送标签时，请求编号默认为空。管理台从 GitHub 读取正式发布说明。

即使 npm 或 Homebrew 后续失败，已上传的 GitHub Release 仍会同步。密钥配置错误、网络异常或服务返回非成功状态时，同步任务会显示失败，无需撤销分发。修复后在 Actions 中单独重跑 `Sync GitHub Release to the release console` 即可。

## 本地验证

运行 `node --test scripts/test-distribution.mjs`，通过临时 Git 仓库和模拟的网络请求验证两个项目的版本更新、标签、签名通知和桌面端上传。
