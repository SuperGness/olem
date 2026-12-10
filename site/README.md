# Olem 官网

纯静态站点（无构建步骤），通过 Cloudflare Workers Static Assets 部署。

```
site/
├── public/              # 部署目录
│   ├── index.html
│   ├── styles.css       # 浅色 / 深色双主题
│   ├── app.js           # 读取 data/bench.json 渲染全部图表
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
