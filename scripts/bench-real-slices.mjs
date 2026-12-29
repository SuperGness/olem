#!/usr/bin/env node
// Run the existing paired MCP benchmark on a real repository and add
// response-size and required-source coverage summaries.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync, mkdirSync, writeFileSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {parseArgs} from 'node:util';

function positiveIntegerOption(value, name) {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) throw new Error(`--${name} 必须是正整数`);
  return parsed;
}
function nonNegativeIntegerOption(value, name) {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0) throw new Error(`--${name} 必须是非负整数`);
  return parsed;
}
function parseRequired(value) {
  const match = /^(.*):(\d+)$/.exec(value);
  if (!match || Number(match[2]) < 1) throw new Error(`无效的 --required: ${value}`);
  return {path: match[1], line: Number(match[2])};
}
function responseText(body) {
  try {
    const value = JSON.parse(body);
    return (value.content ?? []).filter(item => typeof item.text === 'string').map(item => item.text).join('\n');
  } catch {
    return body;
  }
}
export function analyzeResponse(body, requiredSites) {
  const text = responseText(body);
  const slices = [];
  const cacheHits = [];
  let callGraphEntries = 0;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const sliceHeader = /^=== Slice (.+?):L(\d+)-L?(\d+) \(([^)]*)\) ===$/.exec(line);
    if (sliceHeader) {
      const path = sliceHeader[1];
      const start = Number(sliceHeader[2]);
      const end = Number(sliceHeader[3]);
      const meta = sliceHeader[4];
      let firstBodyLine = '';
      for (let j = i + 1; j < lines.length; j += 1) {
        if (lines[j].startsWith('=== ')) break;
        if (lines[j].trim() !== '') {
          firstBodyLine = lines[j].trim();
          break;
        }
      }
      if (meta === 'unavailable' || (start === 0 && end === 0)) continue;
      const entry = {path, start, end};
      if (/\bcache_hit=true\b/.test(meta) || firstBodyLine.startsWith('[Cache Hit]')) {
        cacheHits.push(entry);
      } else {
        slices.push(entry);
      }
      continue;
    }
    if (/^=== (?:Callers|Callees|Impact|Calls|Exact|Inferred|Graph)\b/i.test(line)) {
      for (let j = i + 1; j < lines.length && !lines[j].startsWith('=== '); j += 1) {
        if (lines[j].trim() !== '' && /:\d+/.test(lines[j])) callGraphEntries += 1;
      }
    }
  }
  const covered = requiredSites.filter(site =>
    slices.some(slice => slice.path === site.path && site.line >= slice.start && site.line <= slice.end),
  );
  return {
    covered: covered.length,
    total: requiredSites.length,
    ratio: requiredSites.length > 0 ? covered.length / requiredSites.length : 0,
    slices,
    cache_hits: cacheHits,
    call_graph_entries: callGraphEntries,
  };
}
function percentile(values, p) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1)];
}
function summarize(rows) {
  const summary = {};
  for (const arm of ['old', 'new']) {
    const ok = rows.filter(row => row.arm === arm && row.ok);
    const ms = ok.map(row => row.ms);
    const bytes = ok.map(row => row.response_bytes);
    const ratios = ok.map(row => row.required_coverage?.ratio).filter(Number.isFinite);
    const sourceSlices = ok.map(row => row.required_coverage?.slices.length).filter(Number.isFinite);
    const cacheHits = ok.map(row => row.required_coverage?.cache_hits.length).filter(Number.isFinite);
    const callGraphEntries = ok.map(row => row.required_coverage?.call_graph_entries).filter(Number.isFinite);
    summary[arm] = {
      samples: rows.filter(row => row.arm === arm).length,
      successes: ok.length,
      median_ms: percentile(ms, 0.5),
      p95_ms: percentile(ms, 0.95),
      median_response_bytes: percentile(bytes, 0.5),
      median_required_coverage: percentile(ratios, 0.5),
      median_source_slices: percentile(sourceSlices, 0.5),
      median_cache_hits: percentile(cacheHits, 0.5),
      median_call_graph_entries: percentile(callGraphEntries, 0.5),
      failures: rows.filter(row => row.arm === arm && !row.ok).length,
    };
  }
  return summary;
}
function formatArm(value) {
  return `${value.samples} samples, ${value.successes} ok, p50=${value.median_ms ?? 'NA'} ms, p95=${value.p95_ms ?? 'NA'} ms, response=${value.median_response_bytes ?? 'NA'} B, coverage=${value.median_required_coverage ?? 'NA'}, slices=${value.median_source_slices ?? 'NA'}, cache_hits=${value.median_cache_hits ?? 'NA'}, graph=${value.median_call_graph_entries ?? 'NA'}, failures=${value.failures}`;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const {values} = parseArgs({
    options: {
      old: {type: 'string'},
      new: {type: 'string'},
      repo: {type: 'string'},
      'repo-b': {type: 'string'},
      call: {type: 'string'},
      required: {type: 'string', multiple: true},
      rounds: {type: 'string', default: '5'},
      reps: {type: 'string', default: '10'},
      seed: {type: 'string', default: String(Date.now() >>> 0)},
      report: {type: 'string'},
      mode: {type: 'string', default: 'both'},
      help: {type: 'boolean'},
    },
  });

  if (values.help) {
    console.log(`用法:
  node scripts/bench-real-slices.mjs --old=<旧二进制> --new=<新二进制> \\
    --repo=<副本A> --repo-b=<副本B> --call='olem_impact={...}' \\
    --required=<path>:<line> [--required=<path>:<line> ...] \\
    [--rounds=5] [--reps=10] [--seed=20261229] [--mode=both|cold|warm] \\
    --report=<报告路径>`);
    process.exit(0);
  }

  const requiredNames = ['old', 'new', 'repo', 'repo-b', 'call', 'report'];
  for (const name of requiredNames) {
    if (!values[name]) throw new Error(`缺少 --${name}`);
  }
  const oldBinary = resolve(values.old);
  const newBinary = resolve(values.new);
  const repo = resolve(values.repo);
  const repoB = resolve(values['repo-b']);
  const report = resolve(values.report);
  const rounds = positiveIntegerOption(values.rounds, 'rounds');
  const reps = positiveIntegerOption(values.reps, 'reps');
  const seed = nonNegativeIntegerOption(values.seed, 'seed');
  const modes = values.mode === 'both' ? ['cold', 'warm'] : [values.mode];
  if (modes.some(mode => !['cold', 'warm'].includes(mode))) throw new Error('--mode 只能是 both、cold 或 warm');
  for (const path of [oldBinary, newBinary, repo, repoB]) {
    if (!existsSync(path)) throw new Error(`路径不存在: ${path}`);
  }
  const required = (values.required ?? []).map(parseRequired);
  if (required.length === 0) throw new Error('至少提供一个 --required=<path>:<line>');

  const script = resolve(dirname(fileURLToPath(import.meta.url)), 'bench-mcp-ab.mjs');
  const rawReports = [];
  for (const mode of modes) {
    const rawReport = `${report}.${mode}.raw.json`;
    const args = [script, `--rounds=${rounds}`, `--seed=${seed}`, `--repo-b=${repoB}`, `--report=${rawReport}`];
    if (mode === 'cold') args.push('--cold');
    args.push(oldBinary, newBinary, repo, String(reps), values.call);
    const result = spawnSync(process.execPath, args, {cwd: resolve(dirname(script), '..'), encoding: 'utf8'});
    process.stdout.write(result.stdout ?? '');
    process.stderr.write(result.stderr ?? '');
    if (result.error || result.status !== 0) {
      throw new Error(
        `bench-mcp-ab 失败，mode=${mode}，exit=${result.status ?? 'null'}，signal=${result.signal ?? 'none'}，error=${result.error?.message ?? 'none'}`,
      );
    }
    rawReports.push({mode, path: rawReport, data: JSON.parse(readFileSync(rawReport, 'utf8'))});
  }

  const runs = rawReports.map(({mode, path, data}) => ({
    mode,
    raw_report: path,
    rows: data.rows.map(row => ({
      ...row,
      response_bytes: row.ok ? Buffer.byteLength(row.body ?? '') : null,
      required_coverage: row.ok ? analyzeResponse(row.body ?? '', required) : null,
    })),
  }))
    .map(run => ({...run, summary: summarize(run.rows)}));
  mkdirSync(dirname(report), {recursive: true});
  writeFileSync(report, `${JSON.stringify({seed, rounds, reps, call: values.call, required, runs}, null, 2)}\n`);
  for (const run of runs) {
    console.log(`${run.mode}: ${formatArm(run.summary.old)} | ${formatArm(run.summary.new)}`);
  }
  console.log(`报告已写入 ${report}`);
}
