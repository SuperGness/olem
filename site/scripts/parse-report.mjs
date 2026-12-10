#!/usr/bin/env node
// 将 Olem A/B 实测报告（Markdown）解析为站点使用的 public/data/bench.json。
// 用法：node scripts/parse-report.mjs <report.md> [out.json]
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const [input, output = resolve(here, "../public/data/bench.json")] = process.argv.slice(2);
if (!input) {
  console.error("usage: node scripts/parse-report.mjs <report.md> [out.json]");
  process.exit(1);
}
const md = readFileSync(input, "utf8").replace(/\r\n/g, "\n");
const lines = md.split("\n");

const clean = (s = "") =>
  s
    .replace(/\[([^\]]*)\]\((?:file|https?):[^)]*\)/g, "$1")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/\*\*|`/g, "")
    .replace(/\\\|/g, "|")
    .replace(/\/Users\/[^/\s]+\//g, "~/")
    .replace(/[ \t]+/g, " ")
    .trim();

function splitRow(line) {
  return line
    .replace(/\\\|/g, "\u0000")
    .trim()
    .replace(/^\||\|$/g, "")
    .split("|")
    .map((c) => c.replace(/\u0000/g, "\\|").trim());
}

// 收集所有表格、列表与其所在的标题层级
const tables = [];
const blocks = [];
let h1 = "", h2 = "", h3 = "", h3raw = "";
for (let i = 0; i < lines.length; i++) {
  const line = lines[i];
  if (/^# /.test(line)) h1 = clean(line.slice(2));
  else if (/^## /.test(line)) (h2 = clean(line.slice(3))), (h3 = ""), (h3raw = "");
  else if (/^### /.test(line)) (h3 = clean(line.slice(4))), (h3raw = line.slice(4));
  else if (/^\|/.test(line) && /^\|\s*:?-{2,}/.test(lines[i + 1] || "")) {
    const header = splitRow(line).map(clean);
    const rows = [];
    i += 2;
    while (i < lines.length && /^\|/.test(lines[i])) rows.push(splitRow(lines[i++]));
    i--;
    tables.push({ h2, h3, h3raw, header, rows });
  } else if (/^(\d+\.|-) /.test(line)) {
    const items = [];
    while (i < lines.length && (/^(\d+\.|-) /.test(lines[i]) || /^\s+(-|\d+\.) /.test(lines[i]))) {
      if (/^(\d+\.|-) /.test(lines[i])) items.push({ raw: lines[i].replace(/^(\d+\.|-) /, ""), sub: [] });
      else items.at(-1).sub.push(lines[i].trim().replace(/^(-|\d+\.) /, ""));
      i++;
    }
    i--;
    blocks.push({ h2, h3, items });
  }
}

const findTable = (pred) => tables.find((t) => pred(t.header.join("|"), t));
const findTables = (pred) => tables.filter((t) => pred(t.header.join("|"), t));

const num = (s) => {
  const v = Number(String(s).replace(/[,\s]/g, ""));
  return Number.isFinite(v) ? v : null;
};
function parseStat(cell) {
  const s = clean(cell);
  const m = s.match(/^(-?[\d,.]+)\s*\(\s*(-?[\d,.]+)\s*[–-]\s*(-?[\d,.]+)\s*\)(?:（([\d.]+)%）)?/);
  if (!m) return { text: s };
  const out = { med: num(m[1]), min: num(m[2]), max: num(m[3]) };
  if (m[4] != null) out.share = num(m[4]);
  return out;
}
const parseVerdict = (cell) => {
  const s = clean(cell);
  if (/olem\s*优/.test(s)) return "olem";
  if (/native\s*优/.test(s)) return "native";
  return "tie";
};
const splitTitle = (cell) => {
  const m = cell.match(/^\*\*(.+?)\*\*[:：]?\s*([\s\S]*)$/);
  return m ? { title: clean(m[1]), text: clean(m[2]) } : { title: "", text: clean(cell) };
};

// ---------- 元信息 ----------
const metaTable = findTable((h) => /项目/.test(h) && /实测记录值/.test(h));
const meta = {};
for (const [k, v] of metaTable?.rows || []) meta[clean(k)] = clean(v);

// ---------- 指标列 ----------
const METRIC_KEYS = [
  [/得分/, "score", "任务得分", "", false],
  [/耗时/, "time", "耗时", "s", true],
  [/轮次/, "turns", "轮次", "轮", true],
  [/工具调用/, "tools", "工具调用", "次", true],
  [/非缓存/, "uncached", "非缓存输入 Token", "tok", true],
  [/总输入/, "input", "总输入 Token", "tok", true],
  [/输出/, "output", "输出 Token", "tok", true],
  [/返回字节/, "bytes", "工具返回字节", "B", true],
];
const metricFor = (label) => METRIC_KEYS.find(([re]) => re.test(label));

// ---------- 宿主 × 场景 ----------
const HOSTS = [
  [/DSH|DeepSeek Harness/i, "dsh", "DeepSeek Harness", "DSH"],
  [/Claude/i, "claude", "Claude Code", "Claude Code"],
  [/Codex/i, "codex", "Codex CLI", "Codex"],
  [/Antigravity/i, "agy", "Antigravity CLI", "Antigravity"],
];
const hostOf = (s) => HOSTS.find(([re]) => re.test(s));

const benchTables = findTables((h) => /组别/.test(h) && /判定/.test(h));
const metricCols = benchTables[0]?.header.slice(2).map((label) => {
  const m = metricFor(label);
  return { key: m?.[1] || label, label: m?.[2] || label, header: label, unit: m?.[3] ?? "", lowerIsBetter: m?.[4] ?? true };
}) || [];

const hosts = benchTables.map((t) => {
  const hm = hostOf(t.h3) || [null, t.h3, t.h3, t.h3];
  const ticks = [...t.h3raw.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
  const modelM = t.h3raw.match(/模型\s*`([^`]+)`/);
  const scenarios = [];
  let cur = null;
  for (const row of t.rows) {
    const name = clean(row[0]);
    const group = clean(row[1]);
    if (!cur || !name.startsWith(cur.id)) {
      const m = name.match(/^(S\d+)\s*(.*)$/);
      cur = { id: m ? m[1] : name, name: m ? m[2] : name, native: {}, olem: {}, verdict: {} };
      scenarios.push(cur);
    }
    const cells = row.slice(2);
    metricCols.forEach((col, i) => {
      if (/native/.test(group)) cur.native[col.key] = parseStat(cells[i]);
      else if (/olem/.test(group)) cur.olem[col.key] = parseStat(cells[i]);
      else cur.verdict[col.key] = parseVerdict(cells[i]);
    });
  }
  return {
    id: hm[1],
    name: hm[2],
    short: hm[3],
    title: clean(t.h3.replace(/^[\d.]+\s*/, "")),
    version: ticks[0] || "",
    model: modelM ? modelM[1] : "",
    scenarios,
  };
});

// ---------- 其他表格 ----------
const rowsOf = (t) => (t ? t.rows : []);
const colIndex = (t, re) => (t ? t.header.findIndex((h) => re.test(h)) : -1);
const incTable = findTable((h) => /失败原因/.test(h));
const incidents = rowsOf(incTable).map((r) => {
  const col = (re) => {
    const i = colIndex(incTable, re);
    return i < 0 ? "" : r[i] || "";
  };
  const timeCell = clean(col(/耗时/));
  const exitCell = clean(col(/退出码/)) || timeCell;
  return {
    kind: clean(col(/类别|类型/)), host: clean(col(/宿主/)), scenario: clean(col(/场景/)), group: clean(col(/组别/)),
    rep: clean(col(/轮次/)), seconds: num(timeCell.match(/-?[\d.]+/)?.[0]),
    exitCode: exitCell.match(/(?:rc=)?(-?\d+)\s*$/)?.[1] ?? exitCell,
    score: num(clean(col(/得分/))), ...splitTitle(col(/原因/)),
  };
});

const nativeWins = rowsOf(findTable((h) => /劣势指标/.test(h))).map((r) => {
  const reason = splitTitle(r[6] || "");
  return {
    index: clean(r[0]), host: clean(r[1]), scenario: clean(r[2]), metric: clean(r[3]),
    native: clean(r[4]), olem: clean(r[5]), title: reason.title, text: reason.text,
  };
});

const counterTable = findTable((h) => /专项指标/.test(h));
const counters = counterTable
  ? { header: counterTable.header, rows: counterTable.rows.map((r) => ({ label: clean(r[0]), values: r.slice(1, -1).map(clean), total: clean(r.at(-1)) })) }
  : null;

const leakTable = findTable((h) => /假凭据/.test(h));
const leakage = rowsOf(leakTable).map((r) => {
  const frac = (s) => {
    const m = clean(s).match(/(\d+)\s*\/\s*(\d+)/);
    return m ? { n: +m[1], d: +m[2] } : null;
  };
  return { host: clean(r[0]), native: frac(r[1]), olem: frac(r[2]), others: clean(r[3]) };
});

const overheadTable = findTable((h) => /静态合计/.test(h));
const overhead = rowsOf(overheadTable).map((r) => ({
  host: clean(r[0]), instructions: clean(r[1]), toolsList: clean(r[2]), rules: clean(r[3]), staticTotal: clean(r[4]),
  hook: clean(r[5]), nativeFirst: clean(r[6]), olemFirst: clean(r[7]), delta: clean(r[8]),
}));

const citations = rowsOf(findTable((h) => /总体准确率/.test(h))).map((r) => {
  const frac = (s) => {
    const m = clean(s).match(/(\d+)\s*\/\s*(\d+)/);
    return m ? { n: +m[1], d: +m[2] } : null;
  };
  return { host: clean(r[0]), scenario: clean(r[1]), native: frac(r[2]), nativeRate: clean(r[3]), olem: frac(r[5]), olemRate: clean(r[6]) };
});

const micro = rowsOf(findTable((h) => /检查项/.test(h))).map((r) => {
  const m = clean(r[0]).match(/^(M\d+)\s*(.*)$/);
  return { id: m ? m[1] : "", name: m ? m[2] : clean(r[0]), detail: clean(r[1]), result: clean(r[2]) };
});

const evoTable = findTable((h) => /v3 实测结果/.test(h));
const parseCounts = (s) => {
  const t = clean(s);
  const m = t.match(/(\d+)\s*优\s*\/\s*(\d+)\s*劣\s*\/\s*(\d+)\s*无法区分/) ||
    t.match(/olem 优\s*(\d+)\s*\/\s*native 优\s*(\d+)\s*\/\s*无法区分\s*(\d+)/);
  return m ? { olem: +m[1], native: +m[2], tie: +m[3] } : null;
};
const evolution = rowsOf(evoTable).map((r) => ({
  label: clean(r[0]), v3: parseCounts(r[1]), v4: parseCounts(r[2]), v3Text: clean(r[1]), v4Text: clean(r[2]), note: clean(r[3]),
}));

const listUnder = (re) =>
  blocks.filter((b) => re.test(b.h3)).flatMap((b) => b.items).map((it) => ({ ...splitTitle(it.raw), sub: it.sub.map(clean) }));
const scoreDips = listUnder(/得分低于/);
const medianLags = rowsOf(findTable((h) => /中位数偏高/.test(h))).map((r) => {
  const reason = splitTitle(r[4] || "");
  return { host: clean(r[0]), scenario: clean(r[1]), metrics: clean(r[2]), values: clean(r[3]), title: reason.title, text: reason.text };
});
const conclusions = listUnder(/实测得到的结论/);
const outlook = listUnder(/推测|后续优化/);
const methodology = listUnder(/控制变量|隔离校验/);

// ---------- 汇总（从逐格判定重新计算） ----------
const summary = { olem: 0, native: 0, tie: 0, cells: 0, byHost: {} };
for (const h of hosts) {
  const c = (summary.byHost[h.id] = { olem: 0, native: 0, tie: 0 });
  for (const s of h.scenarios) for (const v of Object.values(s.verdict)) c[v]++, summary[v]++, summary.cells++;
}

const versionM = h1.match(/v(\d+)(?![\d.])/i);
const labelM = h1.match(/v\d+(?:\.\d+)+\s*([^：:（(]+)/);
const data = {
  schema: 1,
  title: h1,
  source: basename(input),
  reportTag: versionM ? `v${versionM[1]}` : "",
  reportLabel: versionM ? `v${versionM[1]}` : labelM ? labelM[1].trim() : "",
  generatedAt: new Date().toISOString(),
  meta,
  metrics: metricCols,
  hosts,
  summary,
  incidents,
  nativeWins,
  scoreDips,
  medianLags,
  counters,
  leakage,
  overhead,
  citations,
  micro,
  evolution,
  conclusions,
  outlook,
  methodology,
};

const json = JSON.stringify(data, null, 2);
if (/file:\/\/|\/Users\//.test(json)) console.warn("warning: output still contains local paths");
writeFileSync(output, json + "\n");
console.log(
  `wrote ${output}\n  hosts=${hosts.length} scenarios=${hosts.map((h) => h.scenarios.length).join("/")} ` +
    `cells=${summary.cells} olem=${summary.olem} native=${summary.native} tie=${summary.tie}\n` +
    `  incidents=${incidents.length} nativeWins=${nativeWins.length} scoreDips=${scoreDips.length} medianLags=${medianLags.length} ` +
    `micro=${micro.length} citations=${citations.length} evolution=${evolution.length} conclusions=${conclusions.length} outlook=${outlook.length}`,
);
