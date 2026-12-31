#!/usr/bin/env node
// Run the existing paired MCP benchmark on a real repository and add
// response-size and required-source coverage summaries.
import {spawnSync} from 'node:child_process';
import {existsSync, lstatSync, readFileSync, realpathSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync} from 'node:fs';
import {dirname, isAbsolute, join, relative, resolve, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {parseArgs} from 'node:util';

export function positiveIntegerOption(value, name) {
  const parsed = Number(value);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(parsed) || parsed < 1) throw new Error(`${name} 必须是正整数`);
  return parsed;
}
function nonNegativeIntegerOption(value, name) {
  const parsed = Number(value);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(parsed)) throw new Error(`--${name} 必须是非负整数`);
  return parsed;
}
export function parseRequired(value) {
  const match = /^(.+):(\d+)$/.exec(value);
  if (!match || !match[1].trim() || isAbsolute(match[1]) || match[1].split(/[/\\]/).includes('..') ||
      !Number.isSafeInteger(Number(match[2])) || Number(match[2]) < 1) throw new Error(`无效的 --required: ${value}`);
  return {path: match[1], line: Number(match[2])};
}

// 先检查已有的父目录，避免经符号链接写进被测仓库。悬空链接也不能当作新文件。
export function assertOutsideRepos(file, repos) {
  let ancestor = resolve(file);
  while (!lstatSync(ancestor, {throwIfNoEntry: false})) {
    const parent = dirname(ancestor);
    if (parent === ancestor) throw new Error(`无法解析路径: ${file}`);
    ancestor = parent;
  }
  const candidate = join(realpathSync(ancestor), relative(ancestor, resolve(file)));
  for (const repo of repos) {
    const rel = relative(realpathSync(repo), candidate);
    if (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
      throw new Error(`报告、评分文件和临时目录必须位于被测仓库之外: ${file} ∈ ${repo}`);
    }
  }
}
export function checkReportPath(file, repos) {
  assertOutsideRepos(file, repos);
  const stat = lstatSync(file, {throwIfNoEntry: false});
  if (stat && (!stat.isFile() || stat.nlink !== 1)) throw new Error(`报告路径必须是独立的普通文件: ${file}`);
}

export function writeReport(path, data) {
  mkdirSync(dirname(path), {recursive: true});
  const staging = mkdtempSync(join(dirname(path), '.olem-report-'));
  try {
    const file = join(staging, 'report.json');
    writeFileSync(file, JSON.stringify(data, null, 2) + '\n');
    renameSync(file, path);
  } finally {
    rmSync(staging, {recursive: true, force: true});
  }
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
  const returned = new Set();
  let callGraphEntries = 0;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const sliceHeader = /^=== Slice (.+?):L(\d+)-L?(\d+) \((.*)\) ===$/.exec(line);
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
      if (meta === 'unavailable' || start < 1 || end < start || !Number.isSafeInteger(end)) continue;
      const entry = {path, start, end};
      if (/\bcache_hit=true\b/.test(meta) || firstBodyLine.startsWith('[Cache Hit]')) {
        cacheHits.push(entry);
      } else {
        let count = 0;
        for (let j = i + 1; j < lines.length && !lines[j].startsWith('=== '); j++) {
          const number = /^(\d+)\|/.exec(lines[j]);
          if (!number || +number[1] < start || +number[1] > end) continue;
          returned.add(path + ':' + Number(number[1]));
          count++;
        }
        if (count) slices.push(entry);
      }
      continue;
    }
    if (/^=== (?:Callers|Callees|Impact|Calls|Exact|Inferred|Graph)\b/i.test(line)) {
      for (let j = i + 1; j < lines.length && !lines[j].startsWith('=== '); j += 1) {
        if (lines[j].trim() !== '' && /:\d+/.test(lines[j])) callGraphEntries += 1;
      }
    }
  }
  const missing = requiredSites.filter(site => !returned.has(site.path + ':' + site.line));
  const covered = requiredSites.length - missing.length;
  return {
    covered,
    total: requiredSites.length,
    ratio: requiredSites.length > 0 ? covered / requiredSites.length : 0,
    missing,
    slices,
    cache_hits: cacheHits,
    cache_only: !slices.length && (cacheHits.length > 0 || /^\[Cache Hit\]/m.test(text)),
    call_graph_entries: callGraphEntries,
  };
}
export function percentile(values, p) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1)];
}
function cacheOnly(row) {
  const coverage = row.required_coverage;
  return row.cache_only || coverage?.cache_only || (coverage?.cache_hits?.length && !coverage.slices?.length);
}
function missingRequired(row) {
  const coverage = row.required_coverage;
  return coverage && coverage.covered !== coverage.total;
}
function wrongBackend(row) {
  return row.wrong_backend || row.backend === 'unknown' || row.backend === 'fallback' || row.daemon_record_mismatch;
}
export function isComplete(row) {
  return row.ok === true && row.complete !== false && !row.timeout && !row.host_truncated && !row.codemode_truncated &&
    !row.runtime_error && !cacheOnly(row) && !missingRequired(row) && !wrongBackend(row) &&
    !row.daemon_error && !row.process_error;
}

// 逐请求统计。没有发出测量请求的失败轮保留一条无耗时的记录。
export function measuredRows(rows) {
  return rows.flatMap(({samples, ok, error, body, ms, timeout, host_truncated, codemode_truncated, runtime_error,
    initialize_response, daemon_log_records, ...row}) => {
    const measured = samples.filter(s => s.phase === 'sample');
    const round = {...row, round_ok: ok, round_error: error};
    if (!measured.length) {
      return [{...round, timeout, host_truncated, codemode_truncated, runtime_error, phase: 'sample',
        ok: false, complete: false, attempted: false, ms: null, body: '',
        response_bytes: null, error: error || '本轮未产生 sample 样本', required_coverage: null}];
    }
    return measured.map(s => ({...round, ...s}));
  });
}
export function summarize(rows) {
  const summary = {};
  for (const arm of ['old', 'new']) {
    const all = rows.filter(row => row.arm === arm && (!row.phase || row.phase === 'sample'));
    const rpcOk = all.filter(row => row.ok === true);
    const complete = rpcOk.filter(isComplete);
    const coveredRows = rpcOk.filter(row => row.required_coverage != null);
    const ms = complete.map(row => row.ms).filter(Number.isFinite);
    const bytes = rpcOk.map(row => row.response_bytes).filter(Number.isFinite);
    const ratios = coveredRows.map(row => row.required_coverage.ratio).filter(Number.isFinite);
    const sourceSlices = coveredRows.map(row => row.required_coverage.slices?.length).filter(Number.isFinite);
    const cacheHits = coveredRows.map(row => row.required_coverage.cache_hits?.length).filter(Number.isFinite);
    const callGraphEntries = coveredRows.map(row => row.required_coverage.call_graph_entries).filter(Number.isFinite);
    const fullyCovered = coveredRows.filter(row => row.required_coverage.covered === row.required_coverage.total).length;
    const rounds = new Set(all.filter(row => row.round !== undefined).map(row => `${row.call ?? ''}\0${row.round}`));
    const failedRounds = new Set(all.filter(row => row.round !== undefined && row.round_ok === false).map(row => `${row.call ?? ''}\0${row.round}`));
    summary[arm] = {
      samples: all.length,
      successes: rpcOk.length,
      complete: complete.length,
      failures: all.length - complete.length,
      fully_covered: fullyCovered,
      incomplete: coveredRows.length - fullyCovered,
      median_ms: percentile(ms, 0.5),
      p50_ms: percentile(ms, 0.5),
      p95_ms: percentile(ms, 0.95),
      median_response_bytes: percentile(bytes, 0.5),
      median_required_coverage: percentile(ratios, 0.5),
      median_source_slices: percentile(sourceSlices, 0.5),
      median_cache_hits: percentile(cacheHits, 0.5),
      median_call_graph_entries: percentile(callGraphEntries, 0.5),
      rpc_failures: all.length - rpcOk.length,
      rounds: rounds.size,
      round_failures: failedRounds.size,
      timeouts: all.filter(row => row.timeout).length,
      cache_only: all.filter(cacheOnly).length,
      missing_required: all.filter(missingRequired).length,
      truncated: all.filter(row => row.host_truncated || row.codemode_truncated).length,
      host_truncated: all.filter(row => row.host_truncated).length,
      codemode_truncated: all.filter(row => row.codemode_truncated).length,
      runtime_errors: all.filter(row => row.runtime_error).length,
      wrong_backend: all.filter(wrongBackend).length,
      daemon_errors: all.filter(row => row.daemon_error).length,
      process_errors: all.filter(row => row.process_error).length,
    };
  }
  return summary;
}
function formatArm(value) {
  return `${value.samples} samples, rpc_ok=${value.successes}, complete=${value.complete}, full_cov=${value.fully_covered}, incomplete=${value.incomplete}, rpc_fail=${value.rpc_failures}, timeouts=${value.timeouts}, truncated=${value.truncated}, cache_only=${value.cache_only}, wrong_backend=${value.wrong_backend}, round_fail=${value.round_failures}/${value.rounds}, p50=${value.median_ms ?? 'NA'} ms, p95=${value.p95_ms ?? 'NA'} ms, response=${value.median_response_bytes ?? 'NA'} B, coverage=${value.median_required_coverage ?? 'NA'}, slices=${value.median_source_slices ?? 'NA'}, cache_hits=${value.median_cache_hits ?? 'NA'}, graph=${value.median_call_graph_entries ?? 'NA'}`;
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
      daemon: {type: 'boolean'},
      edit: {type: 'string'},
      rotate: {type: 'string'},
      required: {type: 'string', multiple: true},
      rounds: {type: 'string', default: '5'},
      reps: {type: 'string', default: '10'},
      'timeout-ms': {type: 'string'},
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
    [--rounds=5] [--reps=10] [--timeout-ms=120000] [--seed=20261229] [--mode=both|cold|warm|edit] [--daemon] [--edit=<JSON>] [--rotate=<调用>] \\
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
  const rounds = positiveIntegerOption(values.rounds, '--rounds');
  const reps = positiveIntegerOption(values.reps, '--reps');
  const seed = nonNegativeIntegerOption(values.seed, 'seed');
  const modes = values.mode === 'both' ? ['cold', 'warm'] : [values.mode];
  if (modes.some(mode => !['cold', 'warm', 'edit'].includes(mode))) throw new Error('--mode 只能是 both、cold、warm 或 edit');
  if (modes.includes('edit') !== (values.edit !== undefined)) throw new Error('--mode=edit 与 --edit 必须一起使用');
  for (const path of [oldBinary, newBinary, repo, repoB]) {
    if (!existsSync(path)) throw new Error(`路径不存在: ${path}`);
  }
  const required = (values.required ?? []).map(parseRequired);
  if (required.length === 0) throw new Error('至少提供一个 --required=<path>:<line>');

  const script = resolve(dirname(fileURLToPath(import.meta.url)), 'bench-mcp-ab.mjs');
  for (const path of [report, ...modes.map(mode => `${report}.${mode}.raw.json`)]) {
    checkReportPath(path, [repo, repoB]);
  }
  mkdirSync(dirname(report), {recursive: true});
  const runs = [];
  const modeErrors = [];
  const backend = values.daemon ? 'daemon' : 'direct';
  for (const mode of modes) {
    // 每次只读取本次子进程的产物，启动失败时保留此前的原始报告。
    const rawReport = `${report}.${mode}.raw.json`;
    const staging = mkdtempSync(join(dirname(report), '.olem-raw-'));
    const output = join(staging, 'raw.json');
    const args = [script, `--rounds=${rounds}`, `--seed=${seed}`, `--repo-b=${repoB}`, `--report=${output}`];
    if (mode === 'cold') args.push('--cold');
    if (values.daemon) args.push('--daemon');
    for (const name of ['edit', 'rotate', 'timeout-ms']) {
      if (values[name] !== undefined) args.push(`--${name}=${values[name]}`);
    }
    for (const site of values.required) args.push('--required=' + site);
    args.push(oldBinary, newBinary, repo, String(reps), values.call);
    let result;
    try {
      result = spawnSync(process.execPath, args, {
        cwd: resolve(dirname(script), '..'), encoding: 'utf8', maxBuffer: 64 << 20,
      });
      process.stdout.write(result.stdout ?? '');
      process.stderr.write(result.stderr ?? '');
      if (result.error) throw result.error;
      if (!existsSync(output)) throw new Error(result.stderr?.trim() || '未生成原始报告');
      const data = JSON.parse(readFileSync(output, 'utf8'));
      if (!Array.isArray(data.rows)) throw new Error('原始报告缺少 rows');
      renameSync(output, rawReport);
      const rows = measuredRows(data.rows);
      const backends = [...new Set(rows.map(row => row.backend))];
      runs.push({
        mode, raw_report: rawReport, rows, identical_output: data.summary[0]?.identical_output ?? false,
        summary: summarize(rows.filter(row => row.backend === backend)),
        all_backends: summarize(rows),
        by_backend: Object.fromEntries(backends.map(b => [b, summarize(rows.filter(row => row.backend === b))])),
      });
      if (result.status !== 0 || data.error) throw new Error(data.error ?? 'bench-mcp-ab 非零退出');
    } catch (error) {
      modeErrors.push({mode, exit: result?.status ?? null, signal: result?.signal ?? 'none', error: error.message});
      break;
    } finally {
      rmSync(staging, {recursive: true, force: true});
    }
  }
  writeReport(report, {
    seed, rounds, reps, call: values.call, required, runs,
    ...(modeErrors.length ? {mode_errors: modeErrors} : {}),
  });
  for (const run of runs) {
    console.log(`${run.mode}: ${formatArm(run.all_backends.old)} | ${formatArm(run.all_backends.new)}`);
  }
  console.log(`报告已写入 ${report}`);
  if (modeErrors.length) {
    const detail = modeErrors.map(e => `mode=${e.mode} exit=${e.exit} signal=${e.signal} ${e.error}`).join('; ');
    throw new Error(`bench-mcp-ab 失败：${detail}（已完成模式的结果已写入 ${report}）`);
  }
}
