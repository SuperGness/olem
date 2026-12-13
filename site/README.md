# Olem 官网

纯静态站点（无构建步骤），通过 Cloudflare Workers Static Assets 部署。

```
site/
├── public/              # 部署目录
│   ├── index.html
│   ├── styles.css       # 浅色 / 深色双主题
│   ├── app.js           # 读取 data/bench.json 渲染全部图表，以及全站动效
│   ├── community/       # 微信群二维码（wechat-qr.png，不提交也能正常部署）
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

## 更新实测数据

新版报告沿用相同的 Markdown 表格结构时，重新生成 JSON 即可，页面上的所有数字、图表和判定统计都会随之更新：

```bash
npm run data -- /path/to/olem_vN_reproducible_ab_report.md
```

脚本会打印各类条目的数量与 288 格判定统计，用于和报告核对；输出中残留本地路径时会给出警告。

## 微信群二维码

把二维码图片放到 `public/community/wechat-qr.png`（建议 ≥ 336×336 的正方形 PNG）后重新部署即可。页面顶部细条右侧和页脚会出现「微信交流群」入口；文件不存在时入口自动隐藏。

微信群二维码 7 天过期，需要定期替换。`/community/*` 只缓存 5 分钟，换图后很快生效。

## 交互彩蛋

- `⌘K` / `Ctrl K` / `/`：命令面板，跳转章节、复制安装命令、切换主题、重放回放、打开微信群。
- 首屏调用图：悬停节点看波及面，点击任意空白处发出冲击波。
- 系统开启「减少动态效果」时，以上动效全部关闭，内容直接显示。
