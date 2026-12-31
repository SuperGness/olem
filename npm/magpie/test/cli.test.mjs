import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createCli } from '../lib/cli.mjs';
import { createManager } from '../lib/manager.mjs';

const target = process.env.CARGO_TARGET_DIR || fileURLToPath(new URL('../../../target', import.meta.url));
const binary = resolve(process.env.OLEM_TEST_BINARY || join(target, 'debug', process.platform === 'win32' ? 'olem.exe' : 'olem'));

async function isolated(t) {
  const base = await realpath(await mkdtemp(join(tmpdir(), 'olem-mp-')));
  t.after(() => rm(base, { recursive: true, force: true, maxRetries: 5 }));
  const home = join(base, 'home');
  const root = join(base, '项目 with spaces');
  const directory = join(home, '.config', 'magpie');
  const env = {
    PATH: `${dirname(binary)}${delimiter}${process.env.PATH}`, SystemRoot: process.env.SystemRoot,
    HOME: home, USERPROFILE: home, APPDATA: join(home, 'roaming'), LOCALAPPDATA: join(home, 'local'),
    CODEX_HOME: join(home, '.codex'), CLAUDE_CONFIG_DIR: join(home, '.claude'), DSH_HOME: join(home, '.dsh'),
    PI_CODING_AGENT_DIR: join(home, '.pi', 'agent'), GEMINI_HOME: join(home, '.gemini'),
    XDG_CONFIG_HOME: join(home, '.config'), OLEM_INSTALL_DIR: join(home, 'bin'), OLEM_NO_PATH_UPDATE: '1',
    OLEM_CACHE_DIR: join(home, 'olem cache'), OLEM_WORKSPACE_DATA_DIR: join(home, 'workspaces'),
    TMPDIR: tmpdir(), TEMP: tmpdir(), TMP: tmpdir(), GIT_CONFIG_NOSYSTEM: '1',
  };
  for (const dir of [root, directory, env.CODEX_HOME]) await mkdir(dir, { recursive: true });
  execFileSync('git', ['init', '-q'], { cwd: root, env });
  const run = createManager(directory, {}, createCli(directory, { binary }, env));
  async function apply(input) {
    const plan = await run('preview', { root, ...input });
    assert.ok(plan.id);
    assert.ok(plan.report.reports[0].actions.every(file => !file.applied && !relative(home, file.path).startsWith('..')));
    return run('confirm', { id: plan.id });
  }
  return { env, home, root, directory, run, apply };
}

test('the five hook integrations keep global settings distinct from the project and uninstall cleanly', async t => {
  const { root, env, home, run, apply } = await isolated(t);
  const config = join(env.CODEX_HOME, 'config.toml');
  const user = 'model = "fixture"\n[mcp_servers.user]\ncommand = "user-command"\n';
  await writeFile(config, user);
  const claudeFile = join(env.CLAUDE_CONFIG_DIR, '.claude.json');
  await mkdir(env.CLAUDE_CONFIG_DIR, { recursive: true });
  await writeFile(claudeFile, JSON.stringify({ custom: true }));
  const defaultProfile = JSON.stringify({ mcpServers: { olem: { command: 'another-profile' } } });
  await writeFile(join(home, '.claude.json'), defaultProfile);
  const initial = await run('status', { root });
  assert.equal(initial.root, root);
  assert.equal(initial.doctor.hosts.filter(h => h.global_configured).length, 0);
  await run('preview', { action: 'setup', host: 'codex', mode: 'lite' });
  assert.equal(await readFile(config, 'utf8'), user);
  const ids = ['codex', 'claude', 'pi', 'dsh', 'agy'];
  for (const host of ids) {
    const options = ['pi', 'claude'].includes(host) ? { rewrite: true } : {};
    await apply({ action: 'setup', host, mode: 'full', rule: 'prefer', ...options });
  }
  const state = await run('status', {});
  const hosts = state.doctor.hosts;
  assert.deepEqual(hosts.map(h => h.host).sort(), [...ids, 'codebuddy', 'kimi', 'qoder'].sort());
  assert.deepEqual(hosts.filter(h => h.global_configured).map(h => h.host).sort(), [...ids].sort());
  assert.ok(hosts.every(h => !h.workspace_configured));
  for (const host of hosts.filter(h => h.global_configured)) {
    assert.equal(host.global_mode, 'full');
    assert.equal(host.global_policy.rewrite, ['pi', 'claude'].includes(host.host));
  }
  assert.match(await readFile(config, 'utf8'), /"mcp", "--global", "--host", "codex", "--mode", "full"/);
  const claude = JSON.parse(await readFile(claudeFile, 'utf8'));
  assert.equal(await readFile(join(home, '.claude.json'), 'utf8'), defaultProfile);
  assert.deepEqual(claude.mcpServers.olem.args, ['mcp', '--global', '--host', 'claude', '--mode', 'full']);
  assert.match(await readFile(join(env.PI_CODING_AGENT_DIR, 'extensions', 'olem.ts'), 'utf8'), /OLEM_MANAGED_EXTENSION/);
  await apply({ action: 'setup', host: 'codex', mode: 'lite', rule: 'off' });
  const codex = (await run('status', {})).doctor.hosts.find(h => h.host === 'codex');
  assert.equal(codex.global_mode, 'lite');
  assert.equal(codex.global_policy.rules, 'off');
  for (const host of ids) await apply({ action: 'uninstall', host });
  assert.equal((await run('status', {})).doctor.hosts.filter(h => h.global_configured).length, 0);
  assert.equal((await readFile(config, 'utf8')).trim(), user.trim());
  const after = JSON.parse(await readFile(claudeFile, 'utf8'));
  assert.equal(after.custom, true);
  assert.equal(after.mcpServers?.olem, undefined);
  assert.equal(await readFile(join(home, '.claude.json'), 'utf8'), defaultProfile);
});

// 写入前通过只读命令确认 Magpie 使用的是本次测试的临时资源库，避免操作便携版的用户数据。
if (process.env.MAGPIE_TEST_BINARY) {
  for (const shared of [false, true]) test(`Magpie CLI migration preserves other hosts, MCPs and projects after sync (shared=${shared})`, async t => {
    const { env, home, root, directory, run } = await isolated(t);
    env.MAGPIE_EXE = resolve(process.env.MAGPIE_TEST_BINARY);
    // Magpie 只给能找到命令的 Claude Code 分配项目服务，测试不启动真实编程助手。
    const windows = process.platform === 'win32';
    await writeFile(join(home, windows ? 'claude.cmd' : 'claude'), windows ? '@exit /b 0\r\n' : '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    env.PATH = `${home}${delimiter}${env.PATH}`;
    const library = (...argv) => execFileSync(env.MAGPIE_EXE, ['library', ...argv], { env, cwd: directory, encoding: 'utf8' });
    const read = async () => JSON.parse(await readFile(join(directory, 'library.json'), 'utf8'));
    const probe = { name: 'olem-test-profile', command: join(home, 'test-only'), transport: 'stdio', agents: [] };
    await writeFile(join(directory, 'library.json'), JSON.stringify({ mcp: [probe] }));
    assert.equal(JSON.parse(library('mcp', 'show', probe.name)).command, probe.command);
    if (shared) library('mcp', 'router', 'on');
    library('mcp', 'add', 'olem', binary, 'mcp', '--global', 'agents=claude,codex');
    library('mcp', 'add', 'extra', process.execPath, '--version', 'agents=codex');
    library('project', 'add', root);
    library('project', 'server', 'add', root, 'olem', 'agents=claude');
    const before = await read();
    const plan = await run('preview', { action: 'migrate', host: 'codex', mode: 'lite', rule: 'prefer', root });
    assert.deepEqual(plan.migration, [{ name: 'olem', shared, remaining: ['claude'] }]);
    assert.deepEqual((await read()).mcp, before.mcp);
    await run('confirm', { id: plan.id });
    library('sync');
    const config = await readFile(join(env.CODEX_HOME, 'config.toml'), 'utf8');
    assert.match(config, /"mcp", "--global", "--host", "codex", "--mode", "lite"/);
    assert.match(config, shared ? /\[mcp_servers\.magpie\]/ : /\[mcp_servers\.extra\]/);
    const after = await read();
    before.mcp.find(s => s.name === 'olem').agents = ['claude'];
    assert.deepEqual(after.mcp, before.mcp);
    assert.equal(after.mcpHub, before.mcpHub);
    assert.deepEqual(after.projects[0].servers, { olem: ['claude'] });
    const claude = await run('preview', { action: 'migrate', host: 'claude', mode: 'full', rule: 'prefer', rewrite: true });
    assert.deepEqual(claude.projects, [{ name: 'olem', project: root, host: 'claude', shared }]);
    await run('confirm', { id: claude.id });
    library('sync');
    const end = await read();
    assert.deepEqual(end.mcp.find(s => s.name === 'olem').agents, []);
    assert.deepEqual(end.projects[0].servers, { olem: ['claude'] });
    const state = await run('status', {});
    assert.equal(state.doctor.hosts.find(h => h.host === 'codex').global_mode, 'lite');
    assert.equal(state.doctor.hosts.find(h => h.host === 'claude').global_policy.rewrite, true);
  });
}

test('Codex thread identities reach Olem and a new reader receives the source', async t => {
  const { root, env, apply, run } = await isolated(t);
  await apply({ action: 'setup', host: 'codex', mode: 'full' });
  await writeFile(join(root, 'hello.py'), 'def twice(n):\n    return n * 2\n');
  const config = await readFile(join(env.CODEX_HOME, 'config.toml'), 'utf8');
  const args = JSON.parse(config.match(/^args = (\[.*\])$/m)[1]);
  // --direct 让测试结束时不留下守护进程，其他参数取自实际安装结果。
  const child = spawn(binary, [...args, '--direct'], { cwd: root, env, timeout: 30_000 });
  const done = once(child, 'close');
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const send = (method, params, id) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params, id })}\n`);
  async function ask(id, method, params) {
    send(method, params, id);
    const response = JSON.parse((await lines.next()).value);
    assert.equal(response.id, id);
    assert.equal(response.error, undefined);
    return response.result;
  }
  try {
    await ask(1, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'codex', version: 'test' } });
    send('notifications/initialized', {});
    const { tools } = await ask(2, 'tools/list', {});
    assert.equal(tools.length, 6);
    assert.ok(tools.some(tool => tool.name === 'olem_exec'));
    for (const [id, threadId, hit] of [[3, 'a', false], [4, 'b', false], [5, 'b', true]]) {
      const result = await ask(id, 'tools/call', { name: 'olem_explore', arguments: { read_files: ['hello.py'] }, _meta: { threadId, windowId: 'w' } });
      assert.match(result.content[0].text, hit ? /\[Cache Hit\]/ : /return n \* 2/);
    }
  } finally {
    child.stdin.end();
    await done;
  }
  const state = await run('status', {});
  assert.deepEqual(state.doctor.overview.projects.map(p => p.root), [root]);
  assert.equal(state.doctor.overview.running_daemons, 0);
  const report = await run('usage', {});
  assert.deepEqual(report.projects.map(p => p.root), [root]);
  assert.ok(report.event_count > 0);
  assert.equal(report.projects[0].event_count, report.event_count);
});

test('gain returns project coverage and measured totals without session paths or arguments', async t => {
  const { root, env, run, directory } = await isolated(t);
  const logs = join(env.CODEX_HOME, 'sessions');
  await mkdir(logs);
  execFileSync(binary, ['exec', '--root', root, '--', process.execPath, '-e',
    'console.log("repeated line\\n".repeat(2000))'], { cwd: root, env });
  const events = [
    { type: 'session_meta', payload: { cwd: root } },
    { type: 'response_item', timestamp: new Date().toISOString(), payload: {
      type: 'function_call', name: 'mcp__magpie__olem__olem_explore', call_id: 'private-id',
      arguments: JSON.stringify({ read_files: ['private-source'] }),
    } },
    { type: 'response_item', timestamp: new Date().toISOString(), payload: {
      type: 'function_call', name: 'mcp__magpie__olem__olem_exec', call_id: 'private-exec-id',
      arguments: JSON.stringify({ command: ['cargo', 'check'], workdir: '../outside' }),
    } },
    { type: 'response_item', timestamp: new Date().toISOString(), payload: {
      type: 'function_call', name: 'exec_command', call_id: 'shell-id',
      arguments: JSON.stringify({ cmd: 'olem exec -- cargo check' }),
    } },
    { type: 'token_count', usage: { input_tokens: 120, cached_input_tokens: 30, output_tokens: 40 } },
  ];
  await writeFile(join(logs, 'private-session.jsonl'), events.map(v => JSON.stringify(v)).join('\n'));
  const report = await run('usage', { root });
  assert.equal(report.coverage.codex.direct_olem_calls, 3);
  assert.equal(report.coverage.codex.direct_use_ratio, 1);
  assert.ok(report.net_saved_bytes > 0);
  assert.deepEqual(report.tools[0], {
    name: 'olem_exec', calls: 2, by_host: { codex: 2 },
    net_saved_bytes: report.net_saved_bytes, net_saved_tokens: Math.ceil(report.net_saved_bytes / 4),
  });
  assert.equal(report.tools[1].name, 'olem_explore');
  assert.equal(report.tools[1].calls, 1);
  assert.equal(report.tools[1].net_saved_tokens, null);
  assert.equal(report.tools.find(tool => tool.name === 'olem_apply').calls, 0);
  assert.equal(report.measured.find(item => item.host === 'codex').input_tokens, 90);
  assert.doesNotMatch(JSON.stringify(report), /private-(id|exec-id|source|session)/);
  const gone = join(root, 'gone');
  const second = join(directory, 'resource');
  await mkdir(second);
  await writeFile(join(directory, 'library.json'), JSON.stringify({ projects: [root, root, second, gone].map(dir => ({ dir })) }));
  const status = await run('status', {});
  assert.equal(status.root, '');
  assert.equal(status.doctor.repository, undefined);
  assert.deepEqual(status.doctor.overview.issues, [{ kind: 'directory', root: gone }]);
  const all = await run('usage', {});
  assert.equal(all.root, '');
  assert.deepEqual(all.issues, status.doctor.overview.issues);
  assert.equal(all.projects.length, 2);
  assert.equal(all.projects.find(p => p.root === root).coverage.codex.direct_olem_calls, 3);
  assert.equal(all.projects.find(p => p.root === second).event_count, 0);
  assert.equal(all.coverage.codex.direct_olem_calls, 3);
  assert.deepEqual(all.tools, report.tools);
  assert.deepEqual(all.projects.find(p => p.root === root).tools, report.tools);
  assert.ok(all.projects.find(p => p.root === second).tools.every(tool => tool.calls === null && tool.net_saved_tokens === null));
  assert.deepEqual((await run('usage', {})).tools, all.tools);
  assert.deepEqual(all.measured, report.measured);
  assert.doesNotMatch(JSON.stringify(all), /private-(id|exec-id|source|session)|db_path|sample_source_files|olem\.db|usage\.db/);
});

test('all five hosts distinguish repository reads and searches from shell-only setup', async t => {
  const { root, env, run, directory } = await isolated(t);
  const timestamp = new Date().toISOString();
  const commands = ['npm install', 'rg.exe --files src', 'Get-Content private-source'];
  async function log(dir, events, file = 'private-session.jsonl') {
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, file), events.map(event => JSON.stringify(event) + '\n').join(''));
  }
  await log(join(env.CLAUDE_CONFIG_DIR, 'projects'), [{ type: 'assistant', timestamp, cwd: root, message: { content: [
    { type: 'tool_use', name: 'mcp__olem__olem_explore', input: {} },
    ...commands.map(command => ({ type: 'tool_use', name: 'Bash', input: { command } })),
  ] } }]);
  await log(join(env.CODEX_HOME, 'sessions'), [
    { type: 'session_meta', payload: { cwd: root } },
    { type: 'response_item', timestamp, payload: { type: 'function_call', name: 'olem_explore', arguments: '{}' } },
    ...commands.map(cmd => ({ type: 'response_item', timestamp, payload: {
      type: 'function_call', name: 'exec_command', arguments: JSON.stringify({ cmd }),
    } })),
  ]);
  await log(join(env.PI_CODING_AGENT_DIR, 'sessions'), [
    { type: 'session', cwd: root },
    { type: 'message', message: { role: 'assistant', timestamp: Date.now(), content: [
      { type: 'toolCall', name: 'mcp__olem__olem_explore', arguments: {} },
      ...commands.map(command => ({ type: 'toolCall', name: 'bash', arguments: { command } })),
    ] } },
  ]);
  await log(join(env.DSH_HOME, 'sessions'), [
    { type: 'session', cwd: root },
    { type: 'tool/call', time: Date.now(), data: { name: 'mcp__olem__olem_explore', arguments: '{}' } },
    ...commands.map(command => ({ type: 'tool/call', time: Date.now(), data: { name: 'bash', arguments: { command } } })),
  ]);
  await log(join(env.GEMINI_HOME, 'antigravity-cli/brain/sample/.system_generated/logs'), [
    { source: 'MODEL', step_index: 1, created_at: timestamp, tool_calls: [
      { name: 'mcp_olem_olem_olem_explore', args: { cwd: root } },
      ...commands.map(cmd => ({ name: 'run_command', args: { Cwd: JSON.stringify(root), CommandLine: JSON.stringify(cmd) } })),
    ] },
  ], 'transcript.jsonl');
  await writeFile(join(directory, 'library.json'), JSON.stringify({ projects: [{ dir: root }] }));
  const project = await run('usage', { root });
  const all = await run('usage', {});
  for (const host of ['claude', 'codex', 'pi', 'dsh', 'agy']) {
    for (const stats of [project.coverage, all.coverage, all.projects[0].coverage]) {
      assert.equal(stats[host].direct_olem_calls, 1, host);
      assert.equal(stats[host].direct_use_ratio, 1 / 3, host);
      assert.deepEqual(stats[host].native_candidates, { search: 1, read: 1 }, host);
    }
  }
  assert.doesNotMatch(JSON.stringify([project, all]), /private-(source|session)/);
});

test('refreshing a non-Git parent keeps the same project boundaries as its overview row', async t => {
  const { directory, home, env, run } = await isolated(t);
  const parent = join(home, 'projects');
  const child = join(parent, 'nested');
  const sessions = join(env.CODEX_HOME, 'sessions');
  await mkdir(child, { recursive: true });
  await mkdir(sessions);
  const calls = [parent, child, child].map((cwd, i) => ({
    type: 'response_item', timestamp: new Date().toISOString(), payload: {
      type: 'function_call', name: i === 0 ? 'read_file' : 'mcp__olem__olem_explore', call_id: `call-${i}`,
      arguments: JSON.stringify({ cwd }),
    },
  }));
  await writeFile(join(sessions, 'nested.jsonl'), calls.map(v => JSON.stringify(v)).join('\n'));
  const library = (...paths) => writeFile(join(directory, 'library.json'), JSON.stringify({ projects: paths.map(dir => ({ dir })) }));
  await library(parent, child);
  const all = await run('usage', {});
  const filtered = await run('usage', { root: parent });
  const row = all.projects.find(p => p.root === parent);
  assert.equal(row.coverage.codex.direct_use_ratio, 0);
  assert.equal(filtered.coverage.codex.direct_use_ratio, 0);
  assert.equal(all.projects.find(p => p.root === child).coverage.codex.direct_olem_calls, 2);
  assert.equal(all.coverage.codex.direct_use_ratio, 2 / 3);
  await library(parent);
  assert.equal((await run('usage', { root: parent })).coverage.codex.direct_use_ratio, 2 / 3);
});
