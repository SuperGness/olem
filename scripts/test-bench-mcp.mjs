import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {analyzeResponse, measuredRows, summarize} from './bench-real-slices.mjs';

const bench = fileURLToPath(new URL('./bench-mcp-ab.mjs', import.meta.url));
const slices = fileURLToPath(new URL('./bench-real-slices.mjs', import.meta.url));
const required = [{path: 'a.rs', line: 2}];
const request = name => 'olem_explore=' + JSON.stringify({name});
const original = 'old\r\n';
const edit = '--edit=' + JSON.stringify({path: 'a.rs', from: 'old', to: 'new$&'});

// 由临时二进制执行。使用真正的 stdio 帧和 Git 副本，控制 MCP 响应及守护进程日志。
function fakeMcp() {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = fs.realpathSync(process.cwd());
  const arm = path.basename(process.argv[1]).split('.')[0];
  const text = text => ({type: 'text', text});
  const number = arm === 'old' ? 1 : 2;
  const source = '=== Slice a.rs:L1-L3 (partial 1-3/8L) ===\n2|output budget';
  if (process.argv[2] === 'stop') {
    fs.appendFileSync(process.env.OBSERVE, JSON.stringify(fs.readFileSync('a.rs', 'utf8')) + '\n');
    return;
  }
  let n = 0;
  require('node:readline').createInterface({input: process.stdin}).on('line', line => {
    const {id, method, params} = JSON.parse(line);
    if (method === 'notifications/initialized') return;
    const send = reply => console.log(JSON.stringify({jsonrpc: '2.0', id, ...reply}));
    if (method === 'initialize') {
      const reply = {result: {protocolVersion: params.protocolVersion}};
      const delay = Number(process.env.BENCH_INITIALIZE_DELAY_MS || 0);
      return delay ? setTimeout(() => send(reply), delay) : send(reply);
    }
    const kind = params.arguments.name;
    const i = n++ - 5;
    const result = {content: [text(source)], isError: false};
    if (!process.argv.includes('--direct')) {
      const dir = path.join(root, '.git', 'olem');
      const log = path.join(dir, 'daemon.jsonl');
      fs.mkdirSync(dir, {recursive: true});
      if (kind === 'cold' && fs.existsSync(log)) throw new Error('冷态复用了索引目录');
      if (kind === 'fallback' && n === 1) console.error('falling back to direct mode' + 'x'.repeat(5000));
      if (kind === 'rotate' && n === 3) fs.renameSync(log, log + '.1');
      if (kind !== 'partial' || n === 1) {
        const record = {tool: params.name, worktree: kind === 'foreign' ? '/' : root, pid: process.pid,
          req_id: kind === 'duplicate' ? 1 : n, status: kind === 'error' && i === 0 ? 'error' : 'ok'};
        fs.appendFileSync(log, JSON.stringify(record) + '\n');
      }
    }
    if (kind === 'edit' || kind === 'edit-fail') {
      result.content = [text(fs.readFileSync('a.rs', 'utf8'))];
      if (kind === 'edit-fail' && i === 0) return console.log('invalid JSON');
    }
    if (kind === 'warmup-fail') return send({error: {code: -1, message: 'warmup failed'}});
    if (kind === 'mixed') {
      if (i === 1) result.content.push(text('… [truncated (budget)]'));
      if (i === 2) result.content.push(text('{"truncated":true}'));
      if (i === 3) result.content = [text('=== Slice a.rs:L1-L3 (3L, cache_hit=true) ===\n[Cache Hit]')];
      if (i === 4) result.content = [text(source.replace('2|', '1|'))];
      if (i === 5) return send({error: {code: -42, message: 'rpc failed', data: 'x'.repeat(900)}});
      if (i === 6) return send({result: {isError: true, content: [text('runtime_error')]}});
      if (i === 8) return;
    }
    if (kind === 'metadata') result._meta = {warnings: [number]};
    if (kind === 'blocks') result.content[0].annotations = {priority: number};
    if (kind === 'business') result.content = [text('{"duration_ms":' + number + '}')];
    if (kind === 'timing') result.content = [text('timing_ms business ' + number)];
    if (kind === 'code' || kind === 'nested') {
      result.content = [text(JSON.stringify({status: 'ok', duration_ms: number,
        output: kind === 'nested' ? JSON.stringify({duration_ms: number}) : 'same'}))];
    }
    if (kind === 'exit-error') process.exitCode = 7;
    send({result});
  });
}

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'bench-tests-'));
  t.after(() => rmSync(root, {recursive: true, force: true, maxRetries: 5}));
  const repo = join(root, 'repo');
  const temp = join(root, 'tmp');
  mkdirSync(temp);
  const env = {...process.env, TMPDIR: temp, TEMP: temp, TMP: temp, OBSERVE: join(root, 'observed')};
  for (const key of Object.keys(env)) if (key.startsWith('GIT_')) delete env[key];
  const git = (...args) => execFileSync('git', args, {cwd: root, env});
  git('init', '-q', repo);
  writeFileSync(join(repo, 'a.rs'), original);
  git('-C', repo, 'config', 'core.autocrlf', 'false');
  git('-C', repo, 'add', 'a.rs');
  git('-C', repo, '-c', 'user.name=bench', '-c', 'user.email=test@example.invalid',
    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'test');
  const [old, newer] = ['old', 'new'].map(name => {
    const file = join(root, name + '.cjs');
    writeFileSync(file, '#!/usr/bin/env node\n(' + fakeMcp.toString() + ')();\n', {mode: 0o755});
    if (process.platform !== 'win32') return file;
    const batch = join(root, name + '.cmd');
    writeFileSync(batch, '@echo off\r\n"' + process.execPath + '" "' + file + '" %*\r\n');
    return batch;
  });
  const report = join(root, 'out.json');
  function run(args, success = true) {
    const result = spawnSync(process.execPath, args, {cwd: root, env, encoding: 'utf8', timeout: 30000});
    assert.ifError(result.error);
    assert.equal(result.status === 0, success, result.stdout + result.stderr);
    assert.deepEqual(readdirSync(temp).filter(name => name.startsWith('olem-')), []);
    if (success) return JSON.parse(readFileSync(report));
    return result.stderr;
  }
  const ab = (flags, reps, ...calls) =>
    [bench, '--rounds=1', '--seed=5', '--report=' + report, ...flags, old, newer, repo, String(reps), ...calls];
  const wrapper = ['--old=' + old, '--new=' + newer, '--repo=' + repo, '--repo-b=' + repo,
    '--required=a.rs:2', '--rounds=1', '--mode=warm', '--report=' + report];
  return {root, repo, env, report, ab, run, wrapper: [slices, ...wrapper]};
}

test('只统计切片中实际出现的行，不把缓存、标题范围和图结果当作源码', () => {
  const analysis = analyzeResponse([
    '=== Slice a.rs:L1-L4 (partial 1-4/7L) ===', '1|first', '4|last', '5|out of bounds',
    '=== Slice a.rs:L2-L2 (2L, cache_hit=true) ===', '2|cached',
    '=== Inferred Edges (1) ===', '  a.rs:2 (foo) -> L3',
  ].join('\n'), [...required, {path: 'a.rs', line: 1}, {path: 'a.rs', line: 5}]);
  assert.equal(analysis.covered, 1);
  assert.equal(analysis.cache_hits.length, 1);
  assert.equal(analysis.call_graph_entries, 1);
  assert.equal(analysis.cache_only, false);
  assert.deepEqual(analysis.missing, [...required, {path: 'a.rs', line: 5}]);
});

test('P95 直接使用每次请求耗时，预热、重置和不完整样本不参与', () => {
  const rows = [1, 2].map(round => ({arm: 'old', round, ok: true, ms: 1, samples: [
    {phase: 'warmup', ms: 500, ok: true}, {phase: 'reset', ms: 900, ok: true},
    ...Array.from({length: 10}, (_, i) => ({phase: 'sample', ok: true, ms: i === 9 ? 100 : 1})),
  ]}));
  const values = measuredRows(rows);
  const result = summarize([...values, {arm: 'old', ok: true, ms: 999, backend: 'fallback'}]).old;
  assert.equal(result.samples, 21);
  assert.equal(result.complete, 20);
  assert.equal(result.wrong_backend, 1);
  assert.equal(result.median_ms, 1);
  assert.equal(result.p95_ms, 100);
});

test('切片报告区分 RPC、超时、截断、仅缓存和缺行，并保留原始帧', t => {
  const {run, wrapper} = fixture(t);
  const report = run([...wrapper, '--call=' + request('mixed'), '--timeout-ms=1800', '--reps=9']);
  const {summary, rows, identical_output, raw_report} = report.runs[0];
  assert.equal(identical_output, false);
  const raw = JSON.parse(readFileSync(raw_report));
  for (const arm of ['old', 'new']) {
    const result = summary[arm];
    const samples = rows.filter(row => row.arm === arm);
    assert.equal(result.samples, 9, samples[0].round_error);
    assert.equal(result.successes, 6);
    assert.equal(result.complete, 2);
    assert.equal(result.rpc_failures, 3);
    assert.equal(result.timeouts, 1);
    assert.equal(result.host_truncated, 1);
    assert.equal(result.codemode_truncated, 1);
    assert.equal(result.runtime_errors, 1);
    assert.equal(result.cache_only, 1);
    assert.equal(result.missing_required, 2);
    assert.equal(result.p95_ms, Math.max(samples[0].ms, samples[7].ms));
    assert.equal(JSON.parse(samples[5].raw_response).error.data.length, 900);
    assert.equal(JSON.parse(samples[5].body).code, -42);
    assert.equal(samples[5].response_bytes, Buffer.byteLength(samples[5].raw_response));
    assert.equal(samples[8].raw_response, null);
    assert.deepEqual(raw.summary[0][arm], result);
    const row = raw.rows.find(row => row.arm === arm);
    assert.equal(row.samples.length, 14, row.error);
  }
});

test('初始化容忍慢启动，工具调用仍使用单次 RPC 超时', t => {
  const {run, ab, env} = fixture(t);
  env.BENCH_INITIALIZE_DELAY_MS = '2200';
  const {rows, summary} = run(ab(['--timeout-ms=1800'], 9, request('mixed')));
  assert.equal(rows.length, 2);
  for (const row of rows) {
    assert.ok(row.initialize_ms >= 1800, row.error);
    assert.equal(row.samples.length, 14, row.error);
    const sample = row.samples.at(-1);
    assert.equal(sample.phase, 'sample');
    assert.equal(sample.timeout, true);
    assert.match(sample.error, /olem_explore 超时 \(1800 ms\)/);
    assert.equal(summary[0][row.arm].timeouts, 1);
  }
});

test('逐项比较元数据和业务字段，只忽略已知工具的计时字段', t => {
  const {run, ab} = fixture(t);
  const calls = ['metadata', 'blocks', 'business', 'timing'].map(request);
  calls.push('olem_code_mode={"name":"code"}', 'olem_code_mode={"name":"nested"}');
  const {summary, rows} = run(ab([], 1, ...calls));
  assert.deepEqual(summary.map(row => row.identical_output), [false, false, false, false, true, false]);
  assert.ok(rows.every(row => row.ok));
  assert.notEqual(rows[8].body, rows[9].body);
});

test('守护进程必须逐请求匹配日志，轮转、回退及异常状态分别记录', t => {
  const {run, ab} = fixture(t);
  const kinds = ['rotate', 'partial', 'duplicate', 'foreign', 'fallback', 'error'];
  const {summary, rows} = run(ab(['--daemon'], 2, ...kinds.map(request)));
  assert.deepEqual(summary.map(s => s.old.complete), [2, 0, 0, 0, 0, 1]);
  assert.deepEqual(summary.map(s => s.old.wrong_backend), [0, 2, 2, 2, 2, 0]);
  assert.equal(summary.at(-1).old.daemon_errors, 1);
  assert.deepEqual(rows.filter(r => r.arm === 'new').map(r => r.backend),
    ['daemon', 'unknown', 'unknown', 'unknown', 'fallback', 'daemon']);
  assert.ok(rows[0].samples.every(s => s.daemon?.req_id && s.backend === 'daemon'));
  assert.equal(rows[2].daemon_records, 1);
  assert.equal(rows[2].daemon_record_mismatch, true);
});

test('切片报告单列回退后端，子进程启动失败时不读取旧报告', t => {
  const {run, wrapper, report} = fixture(t);
  const args = [...wrapper, '--daemon', '--reps=2', '--call=' + request('fallback')];
  const [result] = run(args).runs;
  assert.equal(result.summary.old.samples, 0);
  assert.equal(result.all_backends.old.wrong_backend, 2);
  assert.equal(result.by_backend.fallback.old.samples, 2);
  assert.equal(result.by_backend.fallback.old.complete, 0);
  const previous = readFileSync(result.raw_report);
  run([...args, '--rotate=invalid'], false);
  assert.deepEqual(readFileSync(result.raw_report), previous);
  const failed = JSON.parse(readFileSync(report));
  assert.deepEqual(failed.runs, []);
  assert.equal(failed.mode_errors.length, 1);
});

test('冷态清理独立副本的索引，忽略外部 Git 工作树设置', t => {
  const {run, ab, repo, env} = fixture(t);
  env.GIT_DIR = join(repo, '.git');
  env.GIT_WORK_TREE = repo;
  const dir = join(repo, '.git', 'olem');
  mkdirSync(dir);
  const sentinel = join(dir, 'untouched');
  writeFileSync(sentinel, 'keep');
  const {rows, summary} = run(ab(['--cold', '--daemon', '--rounds=2'], 3, request('cold')));
  assert.equal(summary[0].old.complete, 2);
  assert.ok(rows.every(row => row.samples.length === 1 && row.samples[0].phase === 'sample' &&
    row.spawn_ms >= 0 && row.initialize_ms >= 0 && row.ms === row.samples[0].ms));
  assert.equal(readFileSync(sentinel, 'utf8'), 'keep');
});

test('单文件修改后复原，重置请求读取初始版本，异常响应也保留现场信息', t => {
  const {run, ab, repo, env} = fixture(t);
  const rotate = '--rotate=olem_explore={"name":"edit","extra":true}';
  const {rows} = run(ab([edit, rotate, '--daemon'], 2, request('edit'), request('edit-fail')));
  for (const {samples, ok} of rows.slice(0, 2)) {
    assert.equal(ok, true);
    assert.deepEqual(samples.slice(5).map(s => s.phase), ['sample', 'reset', 'sample']);
    assert.deepEqual(samples.slice(5).map(s => JSON.parse(s.body).content[0].text), ['new$&\r\n', original, 'new$&\r\n']);
    assert.equal(samples.at(-1).input.arguments.extra, true);
  }
  assert.equal(rows[2].ok, false);
  assert.equal(rows[2].samples.at(-1).raw_response, 'invalid JSON');
  assert.deepEqual(readFileSync(env.OBSERVE, 'utf8').trim().split('\n').map(line => JSON.parse(line)), Array(4).fill(original));
  assert.equal(readFileSync(join(repo, 'a.rs'), 'utf8'), original);
});

test('预热失败和进程异常单列，均不计入成功耗时', t => {
  const {run, ab} = fixture(t);
  const {summary} = run(ab([], 2, request('warmup-fail'), request('exit-error')));
  assert.equal(summary[0].old.rpc_failures, 1);
  assert.equal(summary[0].old.p95_ms, null);
  assert.equal(summary[1].old.process_errors, 2);
  assert.equal(summary[1].old.round_failures, 1);
  assert.equal(summary[1].old.p95_ms, null);
});

test('无效选项、报告路径和编辑目标不会修改原始文件', t => {
  const {run, ab, repo, wrapper, root, report} = fixture(t);
  for (const flag of ['--edit=null', '--rotate=olem_explore=[]', '--timeout-ms=2147483648',
    '--required=a.rs:0', '--rounds=9007199254740992', '--repo-b=']) {
    run(ab([flag], 1, request('test')), false);
  }
  const protectedReport = join(repo, 'out.json');
  const raw = protectedReport + '.warm.raw.json';
  writeFileSync(raw, 'keep');
  run([...wrapper, '--report=' + protectedReport, '--call=' + request('test')], false);
  assert.equal(readFileSync(raw, 'utf8'), 'keep');
  assert.equal(existsSync(protectedReport), false);
  linkSync(raw, report);
  run(ab([], 1, request('test')), false);
  assert.equal(readFileSync(raw, 'utf8'), 'keep');
  if (process.platform === 'win32') return;
  rmSync(report);
  symlinkSync(repo, join(root, 'alias'));
  run(ab(['--report=' + join(root, 'alias', 'inside.json')], 1, request('test')), false);
  symlinkSync(join(repo, 'new.json'), report);
  run(ab([], 1, request('test')), false);
  assert.equal(existsSync(join(repo, 'new.json')), false);
  rmSync(report);
  symlinkSync(join(repo, 'a.rs'), join(repo, 'link.rs'));
  run(ab([edit.replace('a.rs', 'link.rs')], 1, request('edit')), false);
  assert.equal(readFileSync(join(repo, 'a.rs'), 'utf8'), original);
});
