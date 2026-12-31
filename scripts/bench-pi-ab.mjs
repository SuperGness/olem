#!/usr/bin/env node
// Runs real Pi CLI samples under isolated configuration. --fixture-cmd exercises only the runner offline.
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { testCacheEnv } from './test-cache.mjs';

const usage = `Usage: node scripts/bench-pi-ab.mjs [options]
  --pi=<path>              Pi executable (default pi on PATH)
  --olem=<path>            Olem executable, required for Olem-enabled groups
  --repo=<path>            clean source repository, copied to isolated run directories
  --fixture=<json>         array of {id,prompt,expected?,accept_cmd?,require_compaction?}
  --fixture-cmd=<path>     executable offline runner; reads one JSON line, emits JSON
  --model=<provider/id>    fixed Pi model ID (required in real mode)
  --groups=<list>          native,mcp,lifecycle,rules,rewrite[,native-compression,compression]
  --rules=prefer|strict    rules setting for rules/rewrite/compression (default prefer)
  --models=<path>          isolated Pi models.json (optional, e.g. local provider)
  --custom-extension=<p>   custom compaction extension for compression group
  --rounds=<n>             repeats per group (default 1)
  --timeout-ms=<n>         per sample timeout (default 120000)
  --accept-cmd=<cmd>       external acceptance command in each isolated copy
  --report=<json>          write report outside run directories
  --allow-failures         return zero while retaining failed samples
  --keep                   retain isolated run directories
  --help`;

const argv = process.argv.slice(2);
if (argv.includes('--help')) {
  console.log(usage);
  process.exit(0);
}
const opts = {
  pi: 'pi',
  groups: ['native', 'mcp', 'lifecycle', 'rules', 'rewrite'],
  rules: 'prefer',
  rounds: 1,
  timeoutMs: 120000,
  keep: false,
  allowFailures: false,
};
for (const arg of argv) {
  if (arg.startsWith('--pi=')) opts.pi = resolve(arg.slice(5));
  else if (arg.startsWith('--olem=')) opts.olem = resolve(arg.slice(7));
  else if (arg.startsWith('--repo=')) opts.repo = resolve(arg.slice(7));
  else if (arg.startsWith('--fixture=')) opts.fixture = resolve(arg.slice(10));
  else if (arg.startsWith('--fixture-cmd=')) opts.fixtureCmd = resolve(arg.slice(14));
  else if (arg.startsWith('--model=')) opts.model = arg.slice(8);
  else if (arg.startsWith('--groups=')) opts.groups = arg.slice(9).split(',').filter(Boolean);
  else if (arg.startsWith('--rules=')) opts.rules = arg.slice(8);
  else if (arg.startsWith('--models=')) opts.models = resolve(arg.slice(9));
  else if (arg.startsWith('--custom-extension=')) opts.customExtension = resolve(arg.slice(19));
  else if (arg.startsWith('--rounds=')) opts.rounds = Number(arg.slice(9));
  else if (arg.startsWith('--timeout-ms=')) opts.timeoutMs = Number(arg.slice(13));
  else if (arg.startsWith('--accept-cmd=')) opts.acceptCmd = arg.slice(13);
  else if (arg.startsWith('--report=')) opts.report = resolve(arg.slice(9));
  else if (arg === '--allow-failures') opts.allowFailures = true;
  else if (arg === '--keep') opts.keep = true;
  else throw new Error(`Unknown option ${arg}\n\n${usage}`);
}
const validGroups = new Set([
  'native',
  'mcp',
  'lifecycle',
  'rules',
  'rewrite',
  'compression',
  'native-compression',
]);
if (opts.groups.some((g) => g.endsWith('compression')) && !opts.customExtension && !opts.fixtureCmd)
  throw new Error('compression groups require --custom-extension');
if (!opts.groups.length || opts.groups.some((g) => !validGroups.has(g)))
  throw new Error(`--groups must use: ${[...validGroups].join(',')}`);
if (
  !Number.isInteger(opts.rounds) ||
  opts.rounds < 1 ||
  !Number.isInteger(opts.timeoutMs) ||
  opts.timeoutMs < 1
)
  throw new Error('rounds and timeout must be positive integers');
if (!opts.fixture && !opts.fixtureCmd) throw new Error('--fixture is required unless --fixture-cmd is used');
if (!opts.fixtureCmd && (!opts.model || !opts.repo || !opts.olem))
  throw new Error('real runs require --repo, --olem and a fixed --model');
if (opts.rules !== 'prefer' && opts.rules !== 'strict') throw new Error('--rules must be prefer or strict');
if (opts.fixture && !existsSync(opts.fixture)) throw new Error(`fixture does not exist: ${opts.fixture}`);
if (opts.repo && !existsSync(opts.repo)) throw new Error(`repository does not exist: ${opts.repo}`);
if (opts.olem && !existsSync(opts.olem)) throw new Error(`Olem binary does not exist: ${opts.olem}`);
if (opts.customExtension && !existsSync(opts.customExtension))
  throw new Error(`custom extension does not exist: ${opts.customExtension}`);
const cases = opts.fixture
  ? JSON.parse(readFileSync(opts.fixture, 'utf8'))
  : [{ id: 'offline-smoke', prompt: 'offline smoke' }];
if (
  !Array.isArray(cases) ||
  !cases.length ||
  cases.some((x) => typeof x?.id !== 'string' || !x.id || typeof x.prompt !== 'string')
)
  throw new Error('fixture items require id and prompt');

if (!opts.fixtureCmd && cases.some((x) => !x.accept_cmd && !opts.acceptCmd && x.expected === undefined))
  throw new Error('Each task needs an expected result or an independent acceptance command');
const runRoot = mkdtempSync(join(tmpdir(), 'olem-pi-ab-'));
const retainedRuns = [];
const started = new Date().toISOString();
const rows = [],
  failedSamples = [];
const enabledGroup = (group) => !group.startsWith('native');
function groupArgs(group, agentDir, prompt) {
  const args = [
    '--offline',
    '--agent-dir',
    agentDir,
    '--approve',
    '--no-session',
    '--mode',
    'json',
    '--print',
    '--model',
    opts.model,
  ];
  if (!enabledGroup(group)) args.push('--no-mcp');
  if (group.endsWith('compression')) args.push('--extension', opts.customExtension);
  args.push(prompt);
  return args;
}
function readEvents(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => line.trim())
    .map((line, i) => {
      try {
        return JSON.parse(line);
      } catch {
        throw new Error('Invalid JSON output at line ' + (i + 1));
      }
    });
}
// Query the selected binary once, outside the timed samples and their worktrees.
async function advertisedOlemTools() {
  const input = [
    { id: 1, method: 'initialize', params: {
      protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'pi-benchmark', version: '1' },
    } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list', params: {} },
  ].map(request => JSON.stringify({ jsonrpc: '2.0', ...request })).join('\n') + '\n';
  const result = await runProcess(
    opts.olem, ['mcp', '--direct', '--global', '--host', 'pi', '--mode', 'full'],
    runRoot, input, opts.timeoutMs,
    { ...testCacheEnv(runRoot), PI_CODING_AGENT_DIR: join(runRoot, 'agent') },
  );
  if (!result.ok) throw new Error('Olem tools/list failed: ' + (result.stderr || result.error));
  const reply = readEvents(result.stdout).find(message => message.id === 2);
  const tools = reply?.result?.tools;
  if (!Array.isArray(tools) || tools.some(tool => typeof tool?.name !== 'string' || !tool.name.startsWith('olem_')))
    throw new Error('Invalid Olem tools/list response: ' + JSON.stringify(reply));
  const names = new Set(tools.map(tool => tool.name));
  const required = ['olem_explore', 'olem_apply', 'olem_verify', 'olem_impact', 'olem_code_mode'];
  if (names.size !== tools.length || required.some(name => !names.has(name)))
    throw new Error('Incomplete or duplicate Olem full-mode tools: ' + tools.map(tool => tool.name).join(', '));
  return [...names].map(name => 'mcp__olem__' + name).sort();
}

let toolList;
function checkIntegration(events, features, expected) {
  const messages = events.filter((e) => e.type === 'message_end').map((e) => e.message);
  const initial = messages.find((m) => m.role === 'system');
  if (!initial) return 'Missing Pi system message';
  const tools = initial.toolsAdded.map(tool => tool.name).filter(name => name.startsWith('mcp__olem__')).sort();
  if (tools.length !== expected.length || tools.some((tool, i) => tool !== expected[i]))
    return `Unexpected Olem tools at startup: expected [${expected}], received [${tools}]`;
  if (Boolean(initial.sections.olem) !== (features.rules !== 'off'))
    return 'Incorrect workflow rule injection';
  if (messages.some((m) => m.customType === 'olem-context') !== features.lifecycle)
    return 'Incorrect lifecycle context injection';
}
function assistantMessages(events) {
  return events
    .filter((e) => e.type === 'message_end' && e.message.role === 'assistant')
    .map((e) => e.message);
}
function collectUsage(events) {
  // Pi repeats the same usage in stream deltas, turn_end and agent_end.
  const messages = opts.fixtureCmd ? events : assistantMessages(events);
  const counters = messages.map((m) => m.usage).filter(Boolean);
  if (!counters.length) return null;
  const total = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
  for (const usage of counters) {
    for (const key of Object.keys(total)) total[key] += usage[key] ?? 0;
  }
  return total;
}
function extractOutput(values) {
  if (opts.fixtureCmd) return values.at(-1)?.text;
  const last = assistantMessages(values).at(-1);
  if (!last || ['error', 'aborted'].includes(last.stopReason)) return;
  return last.content
    .filter((x) => x.type === 'text')
    .map((x) => x.text)
    .join('\n');
}
function killTree(child) {
  if (!child.pid || child.exitCode !== null) return;
  if (process.platform === 'win32') {
    const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
      stdio: 'ignore',
      windowsHide: true,
    });
    killer.unref();
  } else {
    try {
      process.kill(-child.pid, 'SIGTERM');
    } catch {
      try {
        child.kill('SIGTERM');
      } catch {}
    }
  }
}
function runProcess(command, args, cwd, input, timeoutMs, env = {}) {
  return new Promise((resolveResult) => {
    const child = spawn(command, args, {
      cwd,
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      detached: process.platform !== 'win32',
    });
    let stdout = '',
      stderr = '',
      settled = false;
    let timer;
    const start = process.hrtime.bigint();
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveResult({ ...result, stdout, stderr, elapsed_ms: Number(process.hrtime.bigint() - start) / 1e6 });
    };
    child.stdout.setEncoding('utf8').on('data', (b) => (stdout += b));
    child.stderr.setEncoding('utf8').on('data', (b) => (stderr += b));
    child.on('error', (e) => finish({ ok: false, error: String(e.message || e) }));
    child.on('close', (code, signal) =>
      finish({ ok: code === 0, code, signal, error: code === 0 ? '' : `exit ${code ?? signal}` }),
    );
    child.stdin.on('error', (e) => {
      if (e.code !== 'EPIPE') finish({ ok: false, error: e.message });
    });
    child.stdin.end(input);
    timer = setTimeout(() => {
      killTree(child);
      finish({ ok: false, timeout: true, error: `timeout after ${timeoutMs} ms` });
    }, timeoutMs);
  });
}
async function prepareGroup(group, sample) {
  const cwd = join(sample, 'repo');
  const agentDir = join(sample, 'agent');
  mkdirSync(agentDir);
  if (opts.models) cpSync(opts.models, join(agentDir, 'models.json'));
  if (opts.repo) {
    const clone = await runProcess(
      'git',
      ['clone', '--quiet', '--local', '--no-hardlinks', opts.repo, cwd],
      sample,
      '',
      opts.timeoutMs,
    );
    if (!clone.ok) throw new Error('Cannot clone fixture: ' + (clone.stderr || clone.error));
    if (existsSync(join(cwd, '.pi')))
      throw new Error('Use a clean fixture without preinstalled .pi resources');
  } else mkdirSync(cwd);
  if (enabledGroup(group) && !opts.fixtureCmd) {
    if (group === 'mcp') {
      mkdirSync(join(cwd, '.pi'), { recursive: true });
      writeFileSync(
        join(cwd, '.pi', 'mcp.json'),
        JSON.stringify(
          {
            mcpServers: {
              olem: {
                command: opts.olem,
                args: ['mcp', '--host', 'pi', '--mode', 'full', '--root', cwd],
                exposure: 'direct',
                cwd,
              },
            },
          },
          null,
          2,
        ) + '\n',
      );
    } else if (opts.olem) {
      const rewrite = ['rewrite', 'compression'].includes(group);
      const rules = ['rules', 'rewrite', 'compression'].includes(group) ? opts.rules : 'off';
      const flags = [
        '--host',
        'pi',
        '--target-dir',
        cwd,
        '--binary',
        opts.olem,
        '--mode',
        'full',
        '--rules',
        rules,
        rewrite ? '--rewrite' : '--no-rewrite',
      ];
      const install = await runProcess(opts.olem, ['install', ...flags], cwd, '', opts.timeoutMs, {
        ...testCacheEnv(sample),
        PI_CODING_AGENT_DIR: agentDir,
      });
      if (!install.ok)
        throw new Error(`olem install failed for ${group}: ${install.stderr || install.stdout}`);
    }
  }
  return { cwd, agentDir };
}
async function runSample(group, item, round) {
  const expected = !opts.fixtureCmd && enabledGroup(group) ? await (toolList ??= advertisedOlemTools()) : [];
  const sample = mkdtempSync(join(runRoot, group + '-'));
  const { cwd, agentDir } = await prepareGroup(group, sample);
  const env = {
    ...testCacheEnv(sample),
    PI_CODING_AGENT_DIR: agentDir,
    PI_OFFLINE: '1',
    PI_BENCH_GROUP: group,
    PI_BENCH_SAMPLE: item.id,
  };
  const request = {
    group,
    id: item.id,
    prompt: item.prompt,
    model: opts.model ?? null,
    cwd,
    features: {
      mcp: enabledGroup(group),
      lifecycle: ['lifecycle', 'rules', 'rewrite', 'compression'].includes(group),
      rules: ['rules', 'rewrite', 'compression'].includes(group) ? opts.rules : 'off',
      rewrite: ['rewrite', 'compression'].includes(group),
      compression: group.endsWith('compression'),
    },
  };
  const command = opts.fixtureCmd
    ? /\.(?:cjs|mjs|js)$/i.test(opts.fixtureCmd)
      ? process.execPath
      : opts.fixtureCmd
    : opts.pi;
  const args = opts.fixtureCmd
    ? /\.(?:cjs|mjs|js)$/i.test(opts.fixtureCmd)
      ? [opts.fixtureCmd]
      : []
    : groupArgs(group, agentDir, item.prompt);
  const result = await runProcess(
    command,
    args,
    cwd,
    opts.fixtureCmd ? JSON.stringify(request) + '\n' : '',
    opts.timeoutMs,
    env,
  );
  if (!opts.fixtureCmd && enabledGroup(group)) {
    const stop = await runProcess(opts.olem, ['stop', '--root', cwd], cwd, '', opts.timeoutMs, env);
    if (!stop.ok) throw new Error('Cannot stop fixture daemon: ' + (stop.stderr || stop.error));
  }
  const events = result.ok ? readEvents(result.stdout) : [];
  const output = extractOutput(events);
  const integrationError =
    result.ok && !opts.fixtureCmd ? checkIntegration(events, request.features, expected) : undefined;
  let accepted = result.ok && !integrationError && output !== undefined;
  const turns = assistantMessages(events).length;
  const calls = events.filter((v) => v.type === 'tool_execution_start').map((v) => v.toolName);
  const compactions = events.filter((v) => v.type === 'compaction_end' && v.result).length;
  if (item.require_compaction && compactions === 0) accepted = false;
  if (item.expected !== undefined)
    accepted &&=
      typeof item.expected === 'string'
        ? output.includes(item.expected)
        : new RegExp(item.expected.pattern, item.expected.flags).test(output);
  let acceptance = null;
  const accept = item.accept_cmd ?? opts.acceptCmd;
  if (accept) {
    const a = await runProcess(
      process.platform === 'win32' ? 'cmd.exe' : 'sh',
      process.platform === 'win32' ? ['/d', '/s', '/c', accept] : ['-c', accept],
      cwd,
      '',
      opts.timeoutMs,
      env,
    );
    acceptance = {
      ok: a.ok,
      elapsed_ms: a.elapsed_ms,
      exit_code: a.code,
      error: a.error,
      stdout: a.stdout.slice(-2000),
      stderr: a.stderr.slice(-2000),
    };
    accepted &&= a.ok;
  }
  if (opts.keep) retainedRuns.push(cwd);
  else rmSync(sample, { recursive: true, force: true, maxRetries: 4 });
  return {
    group,
    round,
    sample: item.id,
    model: opts.model ?? null,
    ok: accepted,
    process_ok: result.ok,
    accepted,
    exit_code: result.code,
    timeout: result.timeout ?? false,
    elapsed_ms: result.elapsed_ms,
    usage: collectUsage(events),
    turns,
    calls,
    compactions,
    output: output?.slice(0, 4000),
    acceptance,
    error: integrationError || result.error || (!accepted ? 'Task acceptance failed' : ''),
    stderr: result.stderr.slice(-2000),
  };
}
for (let round = 1; round <= opts.rounds; round++)
  for (const item of cases)
    for (const [index] of opts.groups.entries()) {
      const group = opts.groups[(index + round - 1) % opts.groups.length];
      try {
        const row = await runSample(group, item, round);
        rows.push(row);
        if (!row.ok) failedSamples.push(row);
      } catch (error) {
        const row = {
          group,
          round,
          sample: item.id,
          model: opts.model ?? null,
          ok: false,
          error: String(error.message || error),
          elapsed_ms: 0,
          usage: null,
        };
        rows.push(row);
        failedSamples.push(row);
      }
    }
const totalUsage = rows.reduce(
  (a, r) => {
    for (const k of Object.keys(a)) a[k] += r.usage?.[k] || 0;
    return a;
  },
  { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
);
const by_group = Object.fromEntries(
  opts.groups.map((group) => {
    const samples = rows.filter((r) => r.group === group);
    const sum = (fn) => samples.reduce((n, r) => n + fn(r), 0);
    return [
      group,
      {
        samples: samples.length,
        pass_rate: sum((r) => Number(r.ok)) / samples.length,
        mean_ms: sum((r) => r.elapsed_ms) / samples.length,
        mean_uncached_input: samples.every((r) => r.usage)
          ? sum((r) => r.usage.input) / samples.length
          : null,
        tool_calls: sum((r) => r.calls?.length ?? 0),
        compactions: sum((r) => r.compactions ?? 0),
      },
    ];
  }),
);
const report = {
  by_group,
  missing_usage: rows.filter((r) => !r.usage).length,
  offline: Boolean(opts.fixtureCmd),
  pi: opts.pi,
  olem: opts.olem ?? null,
  repo: opts.repo ?? null,
  model: opts.model ?? null,
  groups: opts.groups,
  rounds: opts.rounds,
  started_at: started,
  finished_at: new Date().toISOString(),
  total_elapsed_ms: rows.reduce((n, r) => n + (r.elapsed_ms || 0) + (r.acceptance?.elapsed_ms || 0), 0),
  usage: totalUsage,
  counts: { samples: rows.length, passed: rows.filter((r) => r.ok).length, failed: failedSamples.length },
  failed_samples: failedSamples,
  kept_directories: retainedRuns,
  rows,
};
console.log(JSON.stringify(report, null, 2));
if (opts.report) {
  mkdirSync(resolve(opts.report, '..'), { recursive: true });
  writeFileSync(opts.report, JSON.stringify(report, null, 2) + '\n');
}
if (!opts.keep) rmSync(runRoot, { recursive: true, force: true });
if (failedSamples.length && !opts.allowFailures) process.exitCode = 1;
