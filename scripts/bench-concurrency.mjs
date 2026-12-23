#!/usr/bin/env node
// Run real MCP processes against disposable, independent Git repositories.
import { execFileSync, spawn } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  rmSync,
  readFileSync,
  readdirSync,
  statSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { once } from 'node:events';
import { testCacheEnv } from './test-cache.mjs';

const win = process.platform === 'win32';
const string = { type: 'string' },
  flag = { type: 'boolean' };
const { values: opts } = parseArgs({
  options: {
    binary: string,
    repo: string,
    workers: string,
    rounds: string,
    'timeout-ms': string,
    'hook-timeout-ms': string,
    'duration-seconds': string,
    'multi-repo': flag,
    long: flag,
    report: string,
    keep: flag,
    help: flag,
  },
});
if (opts.help) {
  console.log(
    'node scripts/bench-concurrency.mjs [--binary=path] [--workers=1,4,8] [--rounds=3] [--multi-repo] [--duration-seconds=7200 | --long] [--repo=fixture] [--timeout-ms=30000] [--hook-timeout-ms=1000] [--report=file] [--keep]',
  );
  process.exit(0);
}
const binary = resolve(opts.binary ?? 'target/debug/olem' + (win ? '.exe' : ''));
const counts = (opts.workers ?? '1,4,8').split(',').map(Number);
const rounds = Number(opts.rounds ?? 3),
  duration = Number(opts['duration-seconds'] ?? (opts.long ? 7200 : 0));
const timeout = Number(opts['timeout-ms'] ?? 30000),
  hookTimeout = Number(opts['hook-timeout-ms'] ?? 1000);
if (
  counts.some((n) => ![1, 4, 8].includes(n)) ||
  [rounds, timeout, hookTimeout].some((n) => !Number.isSafeInteger(n) || n < 1) ||
  !Number.isSafeInteger(duration) ||
  duration < 0
)
  throw new Error('Invalid worker count, duration, rounds or timeout');
if (!existsSync(binary)) throw new Error('Missing Olem binary: ' + binary);
const root = mkdtempSync(join(tmpdir(), 'olem-concurrency-'));
const env = { ...process.env, ...testCacheEnv(root), HOME: root, USERPROFILE: root };
const git = (...args) => execFileSync('git', args, { env, windowsHide: true });
function fixture(cwd) {
  if (opts.repo) git('clone', '-q', '--local', '--no-hardlinks', resolve(opts.repo), cwd);
  else {
    git('init', '-q', cwd);
    writeFileSync(
      join(cwd, 'package.json'),
      JSON.stringify({ name: 'benchmark', scripts: { test: 'node --test' } }),
    );
    writeFileSync(join(cwd, 'smoke.test.cjs'), "require('node:test')('smoke',()=>{});\n");
  }
  writeFileSync(
    join(cwd, 'olem-bench.rs'),
    Array.from(
      { length: 20 },
      (_, i) => '// unique worker source line ' + i + ' for concurrent discovery\n',
    ).join(''),
    { flag: 'wx' },
  );
}
function size(dir) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    // Atomic replacements and completed snapshots may disappear between samples.
    if (error.code === 'ENOENT') return 0;
    throw error;
  }
  return entries.reduce((n, e) => {
    const file = join(dir, e.name);
    return (
      n +
      (e.isDirectory() ? size(file) : e.isFile() ? (statSync(file, { throwIfNoEntry: false })?.size ?? 0) : 0)
    );
  }, 0);
}
function resources(pids) {
  // Sample outside the timed interval. CPU is cumulative, RSS is a point sample.
  if (win) {
    const command =
      'Get-Process -Id ' + pids.join(',') + ' | Select-Object Id,CPU,WorkingSet64 | ConvertTo-Json -Compress';
    return [
      JSON.parse(
        execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], {
          encoding: 'utf8',
          windowsHide: true,
        }),
      ),
    ]
      .flat()
      .map((p) => ({ pid: p.Id, cpu_seconds: p.CPU, rss_bytes: p.WorkingSet64 }));
  }
  const lines = execFileSync('ps', ['-p', pids.join(','), '-o', 'pid=,rss=,time='], { encoding: 'utf8' })
    .trim()
    .split('\n');
  return lines.map((line) => {
    const [pid, rss, time] = line.trim().split(/\s+/);
    const [seconds, minutes = 0, hours = 0, days = 0] = time.split(/[:-]/).reverse().map(Number);
    return {
      pid: Number(pid),
      rss_bytes: Number(rss) * 1024,
      cpu_seconds: seconds + 60 * minutes + 3600 * hours + 86400 * days,
    };
  });
}
async function run(cwd, args, input = '', limit = timeout) {
  const proc = spawn(binary, args, { cwd, env, windowsHide: true, timeout: limit, killSignal: 'SIGKILL' });
  const output = [],
    err = [];
  proc.stdout.on('data', (d) => output.push(d));
  proc.stderr.on('data', (d) => err.push(d));
  proc.stdin.on('error', () => {}); // Early exit is checked below.
  proc.stdin.end(input);
  const [code] = await once(proc, 'close');
  if (code !== 0)
    throw new Error(proc.killed ? 'timeout' : Buffer.concat(err).toString().slice(-600) || 'exit ' + code);
  return JSON.parse(Buffer.concat(output).toString());
}
function client(cwd, owner) {
  const proc = spawn(binary, ['mcp', '--host', 'pi', '--root', cwd, '--mode', 'lite'], {
    cwd,
    env: { ...env, OLEM_SESSION_ID: owner },
    windowsHide: true,
  });
  const closed = once(proc, 'close');
  let error;
  proc.on('error', (e) => (error = e));
  proc.stdin.on('error', (e) => (error = e));
  proc.stderr.on('data', (d) => (error = new Error(d.toString().slice(-600))));
  const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
  let seq = 0;
  async function rpc(method, params) {
    const id = ++seq;
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    const timer = setTimeout(() => proc.kill('SIGKILL'), timeout);
    try {
      const { value, done } = await lines.next();
      if (done) throw proc.killed ? new Error('timeout') : (error ?? new Error('MCP exited'));
      const reply = JSON.parse(value);
      if (reply.id !== id || reply.error || reply.result?.isError) throw new Error(value.slice(0, 600));
      return reply.result;
    } finally {
      clearTimeout(timer);
    }
  }
  return {
    cwd,
    pid: proc.pid,
    owner,
    async start() {
      await rpc('initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'concurrency', version: '1' },
      });
      proc.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    },
    async read(expectHit) {
      const res = await rpc('tools/call', {
        name: 'olem_explore',
        arguments: { read_files: ['olem-bench.rs:1-20'] },
      });
      const text = res.content[0].text;
      if (
        text.includes('[Cache Hit]') !== expectHit ||
        (!expectHit && !text.includes('unique worker source line 19'))
      )
        throw new Error('Incorrect source omission for ' + owner);
    },
    async close() {
      proc.stdin.end();
      const timer = setTimeout(() => proc.kill('SIGKILL'), timeout);
      try {
        await closed;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
const rows = [],
  snapshots = [],
  failures = [];
const start = new Date().toISOString();
async function phase(name, items, work, row) {
  const values = await Promise.all(
    items.map(async (item, index) => {
      const t = performance.now();
      try {
        await work(item, index);
        return { ms: performance.now() - t };
      } catch (e) {
        const failure = {
          workers: row.workers,
          round: row.round,
          phase: name,
          index,
          error: e.message,
          ms: performance.now() - t,
        };
        failures.push(failure);
        return failure;
      }
    }),
  );
  row[name] = values;
}
function stats(values) {
  const ms = values
    .filter((x) => !x.error)
    .map((v) => v.ms)
    .sort((a, b) => a - b);
  const q = (p) => ms[Math.ceil(ms.length * p) - 1] ?? null;
  return {
    passed: ms.length,
    failed: values.length - ms.length,
    timeouts: values.filter((v) => v.error === 'timeout').length,
    p50: q(0.5),
    p95: q(0.95),
    p99: q(0.99),
  };
}
try {
  for (const workers of counts) {
    const dirs = Array.from({ length: opts['multi-repo'] ? workers : 1 }, (_, i) =>
      join(root, 'level-' + workers + '-' + i),
    );
    dirs.forEach(fixture);
    const until = performance.now() + duration * 1000;
    try {
      for (let round = 1; round <= rounds || performance.now() < until; round++) {
        const row = { workers, round };
        rows.push(row);
        const clients = [];
        try {
          await phase(
            'startup',
            Array.from({ length: workers }),
            async (_, i) => {
              const c = client(dirs[i % dirs.length], 'client-' + i);
              clients.push(c);
              await c.start();
              await c.read(false);
            },
            row,
          );
          if (row.startup.some((v) => v.error)) break;
          const verify = phase(
            'verify',
            clients,
            async (c) => {
              const report = await run(c.cwd, ['verify', '--root', c.cwd, '--scope', 'full']);
              if (!report.passed) throw new Error('verification failed');
            },
            row,
          );
          await phase(
            'hook',
            clients,
            async (c) => {
              const data = await run(
                c.cwd,
                ['hook', 'session-start', '--host', 'pi'],
                JSON.stringify({ cwd: c.cwd, session_id: c.owner }),
                hookTimeout,
              );
              if (!data.hookSpecificOutput?.additionalContext) throw new Error('missing map');
            },
            row,
          );
          await phase(
            'reset',
            [clients[0]],
            async (c) =>
              run(
                c.cwd,
                ['hook', 'clear-reads', '--host', 'pi'],
                JSON.stringify({ cwd: c.cwd, session_id: c.owner }),
                hookTimeout,
              ),
            row,
          );
          await phase('reread', clients, (c, i) => c.read(i !== 0), row);
          await verify;
          if (round === 1 || round % 30 === 0) {
            const daemon = dirs.map(
              (cwd) => JSON.parse(readFileSync(join(cwd, '.git/olem/daemon.json'), 'utf8')).pid,
            );
            snapshots.push({
              workers,
              round,
              daemon,
              processes: resources([...daemon, ...clients.map((c) => c.pid)]),
              repo_state_bytes: dirs.map((cwd) => size(join(cwd, '.git/olem'))),
            });
          }
        } finally {
          await Promise.all(clients.map((c) => c.close()));
        }
        if (failures.length && duration) break;
      }
    } finally {
      await Promise.all(dirs.map((cwd) => run(cwd, ['stop', '--root', cwd])));
    }
  }
  const perLevel = counts.map((workers) => ({
    workers,
    ...Object.fromEntries(
      ['startup', 'verify', 'hook', 'reset', 'reread'].map((k) => [
        k,
        stats(rows.filter((r) => r.workers === workers).flatMap((r) => r[k] ?? [])),
      ]),
    ),
  }));
  const hookProcesses = rows.reduce((n, r) => n + (r.hook?.length ?? 0) + (r.reset?.length ?? 0), 0);
  const report = {
    hookProcesses,
    started_at: start,
    finished_at: new Date().toISOString(),
    platform: process.platform,
    mode: opts['multi-repo'] ? 'multi-repo' : 'same-repo',
    binary,
    perLevel,
    snapshots,
    failures,
    rows,
  };
  if (opts.keep) report.root = root;
  if (opts.report) {
    mkdirSync(dirname(resolve(opts.report)), { recursive: true });
    writeFileSync(opts.report, JSON.stringify(report, null, 2) + '\n');
  }
  console.log(JSON.stringify(opts.report ? { perLevel, failures } : report, null, 2));
  if (failures.length) process.exitCode = 1;
} finally {
  if (!opts.keep) rmSync(root, { recursive: true, force: true, maxRetries: 5 });
}
