# Olem 官网

纯静态站点（无构建步骤），通过 Cloudflare Workers Static Assets 部署。

```
site/
├── public/              # 部署目录
│   ├── index.html
│   ├── styles.css       # 浅色 / 深色双主题
│   ├── app.js           # 读取 data/bench.json 渲染全部图表，以及全站动效
│   ├── assets/magpie/   # 官网插件预览图，更新截图时从仓库根目录 assets/magpie/ 复制到这里
│   └── data/bench.json  # 由实测报告生成
├── scripts/parse-report.mjs
└── wrangler.jsonc
```

## 本地预览与部署

```bash
cd site
npm install
npm run dev        # http://localhost:8787
npx wrangler login # 首次部署需要登录
npm run deploy
```

也可以在 Cloudflare 控制台里用 Git 集成部署：根目录设为 `site`，部署命令设为 `npx wrangler deploy`。

## Olem Desktop 下载

官网的 [桌面端下载区](https://olemer.com/#desktop) 从[公开版本接口](https://release.olemer.com/api/public/projects/olem-desktop/versions?limit=1) 读取最新正式版，按平台匹配 macOS 的 Apple Silicon、Intel 和 Windows 的 x64、ARM64 安装包。管理台[发布桌面版](../docs/release.md#olem-desktop)后，刷新页面即可看到新版本，无需重新部署官网。查询失败时可在下载区重试。

## 更新图标

官网页眉、页脚和快速跳转面板使用 `public/assets/olem-blue.svg`，浅色主题下自动改用 `public/assets/olem-blue-light.svg`。标签页使用 `public/favicon.svg`，兼容图标为 `public/favicon.ico`。Apple 主屏幕使用 `public/apple-touch-icon.png`。

桌面端使用对应的两张 512 × 512 透明 PNG。打包时从 [olem.png](../assets/olem.png) 生成 macOS 和 Windows 应用图标。浅色界面使用 [olem-light.png](../assets/olem-light.png)。

## 更新实测数据

新版报告沿用相同的 Markdown 章节与表格结构（`olem_eval_report_YYYYMMDD.md`）时，重新生成 JSON 即可，页面上的所有数字、图表和判定统计都会随之更新：

```bash
npm run data -- /path/to/olem_eval_report_20261216.md
```

脚本按表头只提取页面用到的部分：被测版本与宿主、分宿主分场景统计、等级分布、宿主级 Holm 汇总、失分与超时明细、M1–M8 与扩展检查、安全审计和测试矩阵；发布门禁、优化演进、改进建议等报告过程信息不会进入页面。运行后会打印各类条目的数量和 288 格判定统计，用于和报告核对；输出中残留本地路径时会给出警告。

## 问题反馈二维码

二维码图片托管在 `https://oss.olemer.com/olem-qr.png`（地址见 `app.js` 的 `QR_SRC`），所有入口都从这里读取：导航栏「交流群」按钮、首屏「加入微信交流群」链接、右下角悬浮按钮、安装区「装不上、跑不通？」卡片、页脚，以及命令面板。页面会在地址后拼上当天日期（`?v=YYYYMMDD`），因此每天都会拉到最新的图，站点本身无需重新部署。图片加载失败时入口自动隐藏。

首次访问时导航按钮和悬浮按钮会显示提醒圆点；打开任一二维码入口后写入 localStorage 的 `olem-qr-seen`，之后圆点不再显示。悬浮按钮第一次出现时会弹出「有问题？扫码进群直接问」气泡，6 秒后消失，只弹一次（localStorage 的 `olem-qr-tip`；已打开过二维码的用户不弹）。

微信群二维码 7 天过期，直接覆盖 OSS 上的同名文件即可。

## 交互彩蛋

- `⌘K` / `Ctrl K` / `/`：命令面板，跳转章节、复制安装命令、切换主题、重放回放、打开问题反馈群。
- 首屏调用图：悬停节点看波及面，点击任意空白处发出冲击波。
- 系统开启「减少动态效果」时，以上动效全部关闭，内容直接显示。
