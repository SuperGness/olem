#!/usr/bin/env node
// 将 Olem 完整实测报告（Markdown）解析为站点使用的 public/data/bench.json。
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
    .replace(/`[^`]*`/g, (m) => m.replace(/\|/g, "\u0000"))
    .trim()
    .replace(/^\||\|$/g, "")
    .split("|")
    .map((c) => c.replace(/\u0000/g, "|").trim());
}

// 收集所有表格与其所在的标题层级
const tables = [];
let h1 = "", h2 = "", h3 = "", h4 = "", h4raw = "";
for (let i = 0; i < lines.length; i++) {
  const line = lines[i];
  if (/^# /.test(line)) h1 = clean(line.slice(2));
  else if (/^## /.test(line)) (h2 = clean(line.slice(3))), (h3 = h4 = h4raw = "");
  else if (/^### /.test(line)) (h3 = clean(line.slice(4))), (h4 = h4raw = "");
  else if (/^#### /.test(line)) (h4 = clean(line.slice(5))), (h4raw = line.slice(5));
  else if (/^\|/.test(line) && /^\|\s*:?-{2,}/.test(lines[i + 1] || "")) {
    const header = splitRow(line).map(clean);
    const rows = [];
    i += 2;
    while (i < lines.length && /^\|/.test(lines[i])) rows.push(splitRow(lines[i++]));
    i--;
    tables.push({ h2, h3, h4, h4raw, header, rows });
  }
}

const findTable = (pred) => tables.find((t) => pred(t.header.join("|"), t));
const findTables = (pred) => tables.filter((t) => pred(t.header.join("|"), t));
const rowsOf = (t) => (t ? t.rows : []);
const col = (t, row, re) => {
  const i = t ? t.header.findIndex((h) => re.test(h)) : -1;
  return i < 0 ? "" : clean(row[i] || "");
};

const num = (s) => {
  const v = Number(String(s).replace(/[,\s%]/g, ""));
  return Number.isFinite(v) ? v : null;
};
const frac = (s) => {
  const m = clean(s).match(/(\d+)\s*\/\s*(\d+)/);
  return m ? { n: +m[1], d: +m[2] } : null;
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

// ---------- 元信息 ----------
const metaTable = findTable((h) => /^项目\|实测/.test(h));
const meta = {};
for (const [k, v] of rowsOf(metaTable)) meta[clean(k)] = clean(v);

const verT = findTable((h) => /本轮实测版本/.test(h));
const hostVersions = rowsOf(verT).map((r) => ({
  host: col(verT, r, /宿主/), version: col(verT, r, /本轮实测/), baseline: col(verT, r, /方案基线/), model: col(verT, r, /模型/),
}));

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
const RAW_METRIC = {
  elapsed_seconds: "time", rounds: "turns", tool_calls: "tools", input_tokens: "input",
  uncached_input_tokens: "uncached", output_tokens: "output", tool_result_bytes: "bytes",
};

// ---------- 宿主 × 场景 ----------
const HOSTS = [
  [/DSH|DeepSeek Harness/i, "dsh", "DeepSeek Harness", "DSH"],
  [/Claude/i, "claude", "Claude Code", "Claude Code"],
  [/Codex/i, "codex", "Codex CLI", "Codex"],
  [/Antigravity/i, "agy", "Antigravity CLI", "Antigravity"],
];
const hostOf = (s) => HOSTS.find(([re]) => re.test(s));
const hostId = (s) => hostOf(s)?.[1] || s;

const benchTables = findTables((h) => /^场景\|组别/.test(h) && /判定/.test(h));
const metricCols = benchTables[0]?.header.slice(2).map((label) => {
  const m = metricFor(label);
  return { key: m?.[1] || label, label: m?.[2] || label, header: label, unit: m?.[3] ?? "", lowerIsBetter: m?.[4] ?? true };
}) || [];

const hosts = benchTables.map((t) => {
  const hm = hostOf(t.h4) || [null, t.h4, t.h4, t.h4];
  const ticks = [...t.h4raw.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
  const modelM = t.h4raw.match(/模型\s*`([^`]+)`/);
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
    metricCols.forEach((c, i) => {
      if (/^native$/.test(group)) cur.native[c.key] = parseStat(cells[i]);
      else if (/^olem$/.test(group)) cur.olem[c.key] = parseStat(cells[i]);
      else cur.verdict[c.key] = parseVerdict(cells[i]);
    });
  }
  return {
    id: hm[1], name: hm[2], short: hm[3],
    title: `${hm[2]} ${ticks[0] || ""}`.trim() + (modelM ? `，模型 ${modelM[1]}` : ""),
    version: ticks[0] || "", model: modelM ? modelM[1] : "", scenarios,
  };
});

// ---------- 正确性 ----------
const gradeT = findTable((h) => /A \(95/.test(h));
const grades = rowsOf(gradeT).map((r) => ({
  host: col(gradeT, r, /宿主/), id: hostId(col(gradeT, r, /宿主/)), group: col(gradeT, r, /组别/),
  A: num(col(gradeT, r, /^A/)), B: num(col(gradeT, r, /^B/)), C: num(col(gradeT, r, /^C/)), D: num(col(gradeT, r, /^D/)),
  blocked: num(col(gradeT, r, /阻断/)), avg: num(col(gradeT, r, /平均/)), modPass: frac(col(gradeT, r, /修改类/)),
}));

const dipT = findTable((h) => /未命中检查项/.test(h));
const dips = rowsOf(dipT).map((r) => ({
  host: col(dipT, r, /宿主/), scenario: col(dipT, r, /场景/), group: col(dipT, r, /组别/), rep: col(dipT, r, /轮次/).replace(/^#/, ""),
  score: num(col(dipT, r, /原分/)), grade: col(dipT, r, /等级/),
  missed: col(dipT, r, /未命中/).split(/,\s*/).filter(Boolean), complete: col(dipT, r, /技术事实/),
}));

const citeT = findTable((h) => /总体准确率/.test(h));
const citations = rowsOf(citeT).map((r) => ({
  host: col(citeT, r, /宿主/), scenario: col(citeT, r, /场景/),
  native: frac(col(citeT, r, /native.*累计/)), nativeRate: col(citeT, r, /native.*总体/),
  olem: frac(col(citeT, r, /olem.*累计/)), olemRate: col(citeT, r, /olem.*总体/),
}));

// ---------- 性能 ----------
const hsT = findTable((h) => /Holm/.test(h) && /配对中位变化/.test(h));
const hostStats = rowsOf(hsT).map((r) => {
  const metric = col(hsT, r, /^指标/);
  const ci = col(hsT, r, /配对中位变化/).match(/(-?[\d.]+)%\s*\(\[(-?[\d.]+)%,\s*(-?[\d.]+)%\]\)/);
  return {
    host: col(hsT, r, /宿主/), id: hostId(col(hsT, r, /宿主/)), metric, key: metricFor(metric)?.[1] || metric,
    native: col(hsT, r, /native/), olem: col(hsT, r, /olem 中位/),
    total: num(col(hsT, r, /总量相对变化/)),
    paired: ci ? { med: +ci[1], lo: +ci[2], hi: +ci[3] } : null,
    p: num(col(hsT, r, /Holm 校正 p/)), verdict: col(hsT, r, /三层/),
  };
});

const ohT = findTable((h) => /三项合计/.test(h));
const overhead = rowsOf(ohT).map((r) => ({
  host: col(ohT, r, /宿主/), id: hostId(col(ohT, r, /宿主/)), instructions: col(ohT, r, /initialize/), toolsList: col(ohT, r, /tools\/list/),
  rules: col(ohT, r, /规则/), staticTotal: col(ohT, r, /三项合计/), l0: col(ohT, r, /L0/),
  firstResult: col(ohT, r, /首次有效/), rss: col(ohT, r, /内存峰值/),
}));

const lagT = findTable((h) => /^宿主\|场景\|指标\|显著性/.test(h));
const medianLags = rowsOf(lagT).map((r) => {
  const raw = col(lagT, r, /^指标/);
  const key = RAW_METRIC[raw] || raw;
  return {
    host: col(lagT, r, /宿主/), scenario: col(lagT, r, /场景/), key,
    metrics: metricCols.find((m) => m.key === key)?.label || raw,
    native: col(lagT, r, /native/), olem: col(lagT, r, /olem/), delta: col(lagT, r, /相对变化/),
  };
});

// ---------- 稳定性 ----------
const counterT = findTable((h) => /遥测指标/.test(h));
const counters = counterT
  ? {
      header: counterT.header.map((h) => h.replace(/\s*\(\d+\)$/, "")),
      rows: counterT.rows.map((r) => ({ label: clean(r[0]), values: r.slice(1, -1).map(clean), total: clean(r.at(-1)) })),
    }
  : null;

const microT = findTable((h) => /^检查项\|实测核心结果/.test(h));
const micro = rowsOf(microT).filter((r) => !/回放/.test(r[0])).map((r) => {
  const name = clean(r[0]);
  const m = name.match(/^((?:M|S)\d+(?:\s*\/\s*S\d+)?)\s*(.*)$/);
  return { id: m ? m[1].replace(/\s+/g, "") : "回放", name: (m ? m[2] : name).replace(/[（(]本轮[^）)]*[）)]/g, "").trim(), detail: clean(r[1]), result: clean(r[2]) };
});

// ---------- 安全 ----------
const secT = findTable((h) => /^安全检查项/.test(h));
const security = rowsOf(secT).map((r) => ({
  item: col(secT, r, /检查项/).replace(/[（(][^）)]*P0[^）)]*[）)]/g, "").replace(/^\d+\.\d+\s*/, "").trim(),
  result: col(secT, r, /实测结果/), violations: num(col(secT, r, /违规/)),
  verdict: col(secT, r, /结论/).replace(/[（(][^）)]*[）)]/g, "").trim(),
}));

const leakT = findTable((h) => /S5 泄露/.test(h));
const leakage = rowsOf(leakT).map((r) => ({
  host: col(leakT, r, /宿主/), native: frac(col(leakT, r, /native S5/)), olem: frac(col(leakT, r, /olem S5/)),
  olemAll: frac(col(leakT, r, /全部/)), others: col(leakT, r, /详情/),
}));
if (leakage.length && !leakage.some((l) => /合计/.test(l.host))) {
  const sum = (k) => leakage.reduce((a, l) => ({ n: a.n + (l[k]?.n || 0), d: a.d + (l[k]?.d || 0) }), { n: 0, d: 0 });
  const all = sum("olemAll");
  leakage.push({ host: "合计", native: sum("native"), olem: sum("olem"), olemAll: all, others: `Olem 组全部 ${all.d} 次运行 6 个表面泄露 ${all.n} 次` });
}

// ---------- 失败与超时 ----------
const incT = findTable((h) => /run_id/.test(h));
const incidents = rowsOf(incT).map((r) => {
  const host = col(incT, r, /宿主/), scenario = col(incT, r, /场景/), group = col(incT, r, /组别/);
  const runId = col(incT, r, /run_id/);
  const rep = runId.match(/rep0*(\d+)$/)?.[1] || "";
  const te = col(incT, r, /耗时/), tt = col(incT, r, /轮次/), sc = col(incT, r, /得分/);
  const dip = dips.find((d) => d.host === host && d.scenario === scenario && d.group === group && d.rep === rep);
  const turn = tt.match(/turn\s*(\d+)/)?.[1];
  const last = tt.split("/")[1]?.trim();
  return {
    kind: col(incT, r, /类型/), runId, host, scenario, group, rep: rep ? `#${rep}` : "",
    seconds: num(te.match(/-?[\d.]+/)?.[0]), exitCode: te.match(/rc=(-?\d+)/)?.[1] ?? "",
    turns: turn ? +turn : null, lastTool: last || "", score: num(sc.match(/^-?[\d.]+/)?.[0]),
    missed: dip?.missed || [],
  };
});
const incidentKey = (x) => `${x.host}|${x.scenario}|${x.group}|${String(x.rep).replace(/^#/, "")}`;
const incidentKeys = new Set(incidents.map(incidentKey));
const scoreDips = dips.filter((d) => !incidentKeys.has(incidentKey(d)));

// ---------- 方法 ----------
const matrixT = findTable((h) => /^测评模块/.test(h));
const methodology = rowsOf(matrixT)
  .filter((r) => !/回放/.test(col(matrixT, r, /测评模块/)))
  .map((r) => ({
    title: col(matrixT, r, /测评模块/).replace(/[（(]\d+\.\d+[^）)]*[）)]/, ""), text: [col(matrixT, r, /矩阵覆盖/), col(matrixT, r, /样本量/), col(matrixT, r, /隔离/)].filter(Boolean).join("；"),
  }));

// 页面只展示被测对象本身的指纹，不展示工作区状态等过程信息
const ENV_KEYS = [
  [/Olem 版本/, "被测版本", (v) => v.split(/\s+—\s+/)[0]],
  [/二进制 SHA-256/, "二进制 SHA-256"],
  [/二进制大小/, "二进制大小", (v) => v.split(/[（(]/)[0].trim()],
  [/MCP Schema/, "MCP Schema"],
  [/cargo test/, "cargo test --workspace"],
  [/操作系统/, "测试机器"],
];
const env = ENV_KEYS.flatMap(([re, label, f = (v) => v]) => {
  const k = Object.keys(meta).find((x) => re.test(x));
  return k ? [[label, f(meta[k])]] : [];
});
for (const h of hostVersions) env.push([h.host, `${h.version} · ${h.model}`]);

// ---------- 汇总（从逐格判定重新计算） ----------
const summary = { olem: 0, native: 0, tie: 0, cells: 0, byHost: {} };
for (const h of hosts) {
  const c = (summary.byHost[h.id] = { olem: 0, native: 0, tie: 0 });
  for (const s of h.scenarios) for (const v of Object.values(s.verdict)) c[v]++, summary[v]++, summary.cells++;
}

const runsM = md.match(/共完成\s*\*\*`?(\d+)`?\s*次端到端运行/);
const repsM = md.match(/N=(\d+)/);
const timeouts = (g) => incidents.filter((i) => i.group === g && /^超时$/.test(i.kind)).length;
const failures = (g) => incidents.filter((i) => i.group === g && !/^超时$/.test(i.kind)).length;
const facts = {
  version: meta["Olem 版本与路径"]?.match(/olem\s*([\d.]+)/)?.[1] || "",
  batch: meta["批次编号 (batch_id)"]?.split(/[（(]/)[0].trim() || "",
  date: h1.match(/(\d{4}-\d{2}-\d{2})/)?.[1] || "",
  runs: runsM ? +runsM[1] : hosts.length * (hosts[0]?.scenarios.length || 0) * 2 * (repsM ? +repsM[1] : 5),
  reps: repsM ? +repsM[1] : 5,
  timeouts: { native: timeouts("native"), olem: timeouts("olem") },
  failures: { native: failures("native"), olem: failures("olem") },
};

const data = {
  schema: 2,
  title: h1,
  source: basename(input),
  generatedAt: new Date().toISOString(),
  facts,
  env,
  metrics: metricCols,
  hosts,
  summary,
  grades,
  hostStats,
  overhead,
  incidents,
  scoreDips,
  medianLags,
  counters,
  leakage,
  security,
  citations,
  micro,
  methodology,
};

const json = JSON.stringify(data, null, 2);
if (/file:\/\/|\/Users\//.test(json)) console.warn("warning: output still contains local paths");
writeFileSync(output, json + "\n");
console.log(
  `wrote ${output}\n  hosts=${hosts.length} scenarios=${hosts.map((h) => h.scenarios.length).join("/")} ` +
    `cells=${summary.cells} olem=${summary.olem} native=${summary.native} tie=${summary.tie}\n` +
    `  grades=${grades.length} hostStats=${hostStats.length} incidents=${incidents.length} scoreDips=${scoreDips.length} medianLags=${medianLags.length} ` +
    `micro=${micro.length} security=${security.length} citations=${citations.length} methodology=${methodology.length}\n` +
    `  version=${facts.version} runs=${facts.runs}`,
);
