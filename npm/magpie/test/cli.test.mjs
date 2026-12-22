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
  return { env, home, root, run, apply };
}

test('all five hosts keep global settings distinct from the project and uninstall cleanly', async t => {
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
  assert.equal(state.doctor.hosts.length, 5);
  for (const host of state.doctor.hosts) {
    assert.ok(host.global_configured && !host.workspace_configured, host.host);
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

test('Codex thread identities reach Olem and a new reader receives the source', async t => {
  const { root, env, apply } = await isolated(t);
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
    assert.equal((await ask(2, 'tools/list', {})).tools.length, 5);
    for (const [id, threadId, hit] of [[3, 'a', false], [4, 'b', false], [5, 'b', true]]) {
      const result = await ask(id, 'tools/call', { name: 'olem_explore', arguments: { read_files: ['hello.py'] }, _meta: { threadId, windowId: 'w' } });
      assert.match(result.content[0].text, hit ? /\[Cache Hit\]/ : /return n \* 2/);
    }
  } finally {
    child.stdin.end();
    await done;
  }
});

test('gain returns project coverage and measured totals without session paths or arguments', async t => {
  const { root, env, run } = await isolated(t);
  const logs = join(env.CODEX_HOME, 'sessions');
  await mkdir(logs);
  const events = [
    { type: 'session_meta', payload: { cwd: root } },
    { type: 'response_item', timestamp: new Date().toISOString(), payload: {
      type: 'function_call', name: 'mcp__magpie__olem__olem_explore', call_id: 'private-id',
      arguments: JSON.stringify({ read_files: ['private-source'] }),
    } },
    { type: 'token_count', usage: { input_tokens: 120, cached_input_tokens: 30, output_tokens: 40 } },
  ];
  await writeFile(join(logs, 'private-session.jsonl'), events.map(v => JSON.stringify(v)).join('\n'));
  const report = await run('usage', { root });
  assert.equal(report.coverage.codex.direct_olem_calls, 1);
  assert.equal(report.coverage.codex.direct_use_ratio, 1);
  assert.equal(report.measured.find(item => item.host === 'codex').input_tokens, 90);
  assert.doesNotMatch(JSON.stringify(report), /private-(id|source|session)/);
});
