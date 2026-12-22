# 发布 Olem for Magpie

插件的版本由 `npm/magpie/package.json` 决定。CLI 使用 `Cargo.toml` 中的版本，两者独立发布。日常修复 CLI 时无需修改插件版本。

## 发布新版插件

1. 在 `npm/magpie` 中完成变更。若增加运行时文件，请同时检查 `package.json` 的 `files` 和 `scripts/magpie_release.py` 的 `FILES`。
2. 在该目录运行 `npm version patch --no-git-tag-version`，按需要把 `patch` 换为 `minor` 或 `major`。提交变更及 `package-lock.json`，不要手工创建 CLI 版本标签。
3. 将变更合入 `main` 后，[Publish Magpie plugin](https://github.com/SuperGness/olem/actions/workflows/magpie.yml) 会运行测试、打包和 npm 试发布。发版任务只使用已经测试的 TGZ，附带 npm 来源证明。公开下载地址可能稍后生效，流程会等待最多十分钟，从 npm 下载该版本并与本地构建逐字节比对，通过后再创建插件的 GitHub Release。插件 GitHub Release 的标签为 `magpie-vX.Y.Z`，不占用 CLI 的 Latest 标记。
4. 在 [npm](https://www.npmjs.com/package/@olemer/magpie) 核对版本和来源，再通过[安装链接](https://usemagpie.ai/p/@olemer/magpie)打开 Magpie。用干净的配置验证首次配对和预览，确认前不应写入宿主设置。

发布任务仅在 `SuperGness/olem` 的 `main` 上执行。首次发布需要有 `@olemer` 作用域新建公开包权限的 `NPM_TOKEN` 仓库密钥。若使用 npm 可信发布，请在 npm 将此仓库与 `magpie.yml` 关联。凭据只交给发布步骤，构建和测试不用它。

## CLI 发版时

[Release](https://github.com/SuperGness/olem/actions/workflows/release.yml) 在 Linux x64 上使用本次编译的 Olem 验证插件，按标签里的源码打包一次，将通用 ZIP、TGZ 和各自的 SHA-256 校验文件加入原有 GitHub Release。两个包都计入 `SHA256SUMS`。这条流程不发布插件 npm 包。仅重新生成发布说明时跳过，早于插件的历史标签也不需要插件文件。

插件首次接入宿主时会从 npm 安装 `@olemer/cli@latest`。CLI 发布流程会等各平台的安装包都能从公开 npm 地址下载，再发布主包并检查其下载地址。每个包最多等待 15 分钟。若超时，检查日志里的地址，恢复后用原标签重跑发布流程，已经上传的版本会跳过上传并重新检查。

## 本地验证

在仓库根目录执行以下命令，需要 Node.js、npm、Python 3.10 或更新版本、Rust 和 Chrome。GitHub 发版使用 Node.js 24。

```sh
cargo build --locked -p olem-cli
npm --prefix npm/magpie ci --ignore-scripts
node --test npm/magpie/test/*.test.mjs npm/magpie/test/browser.mjs
python3 -B scripts/test_magpie_release.py
python3 scripts/magpie_release.py --check-npm
```

最后一条只读取公开 registry，不会上传文件。离线打包可省略 `--check-npm`。产物位于 `dist/magpie/`。在产物目录用 `sha256sum --check *.sha256` 校验，macOS 可用 `shasum -a 256 -c *.sha256`。ZIP 解压后可直接作为本地插件目录加载，TGZ 用于 npm 分发。

## 中断与重试

- 在 Actions 的 **Publish Magpie plugin → Run workflow** 选择 `main` 重新运行。npm 上同版本的完整性值一致时跳过上传。若内容不同，请检查变更并升级插件版本。新版本必须高于 npm 的 `latest`。
- 如果 npm 成功、GitHub 上传失败，重跑 GitHub 任务即可。流程会比对已有附件并补齐缺失文件，不覆盖内容不同的同名附件。若 npm 回执丢失，重新运行整条流程以重新查询 registry。
- 发现页依赖 npm 索引和 GitHub 话题缓存。确保仓库保留 `magpie-plugin` 话题和根目录的 `magpie-plugin.json`。npm 上的 `repository` 必须指向本仓库。按照[官方上架说明](https://usemagpie.ai/docs/zh/plugins#publish)，第三方插件列在非官方插件和 npm 搜索结果中。无需向社区精选仓库提交收录申请。
