import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  readdirSync,
  renameSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  rmSync,
  existsSync,
  realpathSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { testCacheEnv } from './test-cache.mjs';

function hostEnv(home) {
  return {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    GEMINI_HOME: join(home, '.gemini'),
    PI_CODING_AGENT_DIR: join(home, '.pi', 'agent'),
    CODEX_HOME: join(home, '.codex'),
    DSH_HOME: join(home, '.dsh'),
    CLAUDE_CONFIG_DIR: join(home, '.claude'),
  };
}

// The installed extension spawns hooks directly from Node, including startup migration.
const cache = testCacheEnv();
Object.assign(process.env, cache, hostEnv(cache.OLEM_CACHE_DIR));

const binary = resolve(
  process.env.OLEM_TEST_BINARY || 'target/debug/olem' + (process.platform === 'win32' ? '.exe' : ''),
);
function sandbox(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'olem-events-')));
  const home = join(base, 'home'),
    root = join(base, 'repo');
  // Installation and SessionStart reserve a lock before spawning prewarm.
  // Wait before changing indexed files or removing the repository.
  async function waitForPrewarm() {
    const data = join(root, '.git', 'olem');
    const deadline = Date.now() + 15000;
    while (existsSync(data)) {
      const lock = readdirSync(data).find((file) => /^prewarm-.*\.lock$/.test(file));
      if (!lock) return;
      if (Date.now() >= deadline) {
        let state;
        try {
          state = readFileSync(join(data, lock), 'utf8').trim();
        } catch (error) {
          if (error.code === 'ENOENT') continue;
          throw error;
        }
        assert.fail(`prewarm did not finish in ${data}: ${state}`);
      }
      await delay(20);
    }
  }
  t.after(async () => {
    try {
      await waitForPrewarm();
    } finally {
      rmSync(base, { recursive: true, force: true, maxRetries: 5 });
    }
  });
  mkdirSync(root);
  mkdirSync(home);
  const env = { ...process.env, ...hostEnv(home) };
  function command(exe, args, options = {}) {
    const run = spawnSync(exe, args, { cwd: root, env, encoding: 'utf8', timeout: 20000, ...options });
    assert.ifError(run.error);
    assert.equal(run.status, 0, run.stderr + '\n' + run.stdout);
    return run.stdout;
  }
  command('git', ['init', '-q']);
  const install = (host, ...args) =>
    command(binary, ['install', '--host', host, '--target-dir', root, '--binary', binary, ...args]);
  const extension = async () => {
    const source = readFileSync(join(root, '.pi/extensions/olem.ts'));
    return (await import('data:text/javascript;base64,' + source.toString('base64'))).default;
  };
  return { root, agent: env.PI_CODING_AGENT_DIR, env, command, install, extension, waitForPrewarm };
}

// Exercise the generated extension against Pi's ordered, short-circuiting event contract.
function runtime(load, root, id, thirdPartyFirst = false) {
  const handlers = new Map(),
    sections = {},
    messages = [],
    commands = [],
    tools = ['mcp__olem__olem_explore'];
  let server, registrations = 0;
  const pi = {
    getActiveTools: () => tools,
    getCommands: () => commands,
    on(name, cb) {
      if (!handlers.has(name)) handlers.set(name, []);
      handlers.get(name).push(cb);
    },
    registerMcpServer(name, config) {
      assert.equal(name, 'olem');
      server = config;
      registrations++;
    },
    unregisterMcpServer(name) {
      assert.equal(name, 'olem');
      server = undefined;
    },
  };
  const ctx = {
    cwd: root,
    isProjectTrusted: () => true,
    sessionManager: { getSessionId: () => id, buildSessionProjection: () => ({ messages }) },
  };
  const thirdParty = () => pi.on('session_before_compact', (e) => e.response);
  if (thirdPartyFirst) thirdParty();
  load(pi);
  if (!thirdPartyFirst) thirdParty();
  async function emit(name, event = {}) {
    let result;
    for (const handler of handlers.get(name) ?? []) {
      const value = await handler(event, ctx);
      if (value?.cancel) return value;
      if (value) result = value;
    }
    return result;
  }
  const next = async () => (await emit('before_agent_start', { systemPromptOptions: { sections } }))?.message;
  return {
    handlers,
    emit,
    next,
    tools,
    commands,
    sections,
    messages,
    get server() {
      return server;
    },
    get registrations() {
      return registrations;
    },
  };
}

async function edit(s, server, path) {
  await s.waitForPrewarm();
  writeFileSync(join(s.root, path), 'fn original() {}\n');
  const input =
    [
      {
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'pi', version: '1.9.0' },
        },
      },
      { method: 'notifications/initialized' },
      {
        id: 2,
        method: 'tools/call',
        params: {
          name: 'olem_apply',
          arguments: { edits: [{ path, target: 'fn original() {}', replacement: 'fn changed() {}' }] },
        },
      },
    ]
      .map((r) => JSON.stringify({ jsonrpc: '2.0', ...r }))
      .join('\n') + '\n';
  const output = s.command(server.command, [...server.args, '--direct'], {
    input,
    env: { ...s.env, ...server.env },
  });
  assert.equal(readFileSync(join(s.root, path), 'utf8'), 'fn changed() {}\n', output);
}

for (const first of [true, false])
  test('Pi compression and session isolation, custom extension first = ' + first, async (t) => {
    const s = sandbox(t);
    s.install('pi');
    const load = await s.extension();
    const a = runtime(load, s.root, 'A', first),
      b = runtime(load, s.root, 'B', first);
    for (const client of [a, b]) {
      assert(!client.handlers.has('tool_call'));
      assert(!client.handlers.has('session_switch'));
      await client.emit('session_start', { reason: 'startup' });
      const map = await client.next();
      assert.match(map.content, /olem L0 map/);
      client.messages.push(map);
      assert.match(client.sections.olem, /Prefer Olem/);
      assert.equal(await client.next(), undefined);
    }
    assert.equal(a.server.env.OLEM_SESSION_ID, 'A');
    assert.equal(b.server.env.OLEM_SESSION_ID, 'B');
    await edit(s, a.server, 'a.rs');
    await edit(s, b.server, 'b.rs');
    const cancel = { cancel: true };
    assert.deepEqual(await a.emit('session_before_compact', { response: cancel }), cancel);
    await a.emit('session_compact_failed', { aborted: true });
    await a.emit('session_shutdown');
    assert.equal(a.server, undefined);
    await a.emit('session_start', { reason: 'reload' });
    assert.doesNotMatch((await a.next())?.content ?? '', /continuity digest/);
    const response = {
      compaction: { summary: 'third party summary', firstKeptEntryId: 'anchor', tokensBefore: 1000 },
    };
    assert.deepEqual(await a.emit('session_before_compact', { response }), response);
    await a.emit('session_compact', { compactionEntry: response.compaction });
    const digest = await a.next();
    assert.match(digest.content, /files=\[a\.rs/);
    assert.doesNotMatch(digest.content, /files=\[b\.rs/);
    assert.equal(await a.next(), undefined);
    const keep = { role: 'user', content: 'continue' };
    await b.emit('session_compact', {});
    const retry = await b.emit('context', { messages: [keep, digest] });
    assert.equal(retry.messages.length, 2);
    assert.equal(retry.messages[0], keep);
    assert.match(retry.messages[1].content, /files=\[b\.rs/);
    assert.doesNotMatch(retry.messages[1].content, /files=\[a\.rs/);
    assert.equal(await b.next(), undefined);
    await a.emit('session_compact');
    await a.emit('session_tree');
    const branch = await a.next();
    assert.match(branch.content, /olem L0 map/);
    assert.doesNotMatch(branch.content, /continuity digest|files=\[a\.rs/);
    assert.equal(await a.next(), undefined);
    assert.deepEqual((await a.emit('context', { messages: [keep, digest] })).messages, [keep]);
    assert.deepEqual(
      (await a.emit('context', { messages: [keep, digest, branch] })).messages,
      [keep, branch],
    );
    assert.equal(await a.emit('context', { messages: [keep, branch] }), undefined);
    await a.emit('session_tree');
    const branchRetry = await a.emit('context', { messages: [keep, digest, branch] });
    assert.equal(branchRetry.messages.length, 2);
    assert.equal(branchRetry.messages[0], keep);
    assert.match(branchRetry.messages[1].content, /olem L0 map/);
    assert.doesNotMatch(branchRetry.messages[1].content, /continuity digest/);
    assert.equal(await a.next(), undefined);
    a.messages.length = 0;
    await a.emit('session_compact');
    assert.doesNotMatch((await a.next()).content, /continuity digest/);
    await b.emit('session_start', { reason: 'resume' });
    assert.match((await b.next()).content, /files=\[b\.rs/);
    const fork = runtime(load, s.root, 'fork', first);
    fork.messages.push(digest);
    await fork.emit('session_start', { reason: 'fork' });
    const fresh = await fork.next();
    assert.doesNotMatch(fresh.content, /continuity digest/);
    assert.deepEqual((await fork.emit('context', { messages: [digest, fresh] })).messages, [fresh]);
    fork.messages.push(fresh);
    await fork.emit('session_start', { reason: 'reload' });
    assert.equal(await fork.next(), undefined);
  });

test('Pi retries a failed tree reset before restoring progress', async (t) => {
  const s = sandbox(t);
  s.install('pi');
  const client = runtime(await s.extension(), s.root, 'branch');
  await client.emit('session_start', { reason: 'startup' });
  client.messages.push(await client.next());
  await edit(s, client.server, 'old-branch.rs');
  const sessions = join(s.root, '.git/olem/sessions');
  const saved = sessions + '-saved';
  renameSync(sessions, saved);
  writeFileSync(sessions, 'blocked');
  try {
    await client.emit('session_tree');
    assert.equal(client.registrations, 2);
    const map = await client.next();
    assert.match(map.content, /olem L0 map/);
    assert.doesNotMatch(map.content, /continuity digest/);
  } finally {
    rmSync(sessions);
    renameSync(saved, sessions);
  }
  await client.emit('session_compact');
  const next = await client.next();
  assert.match(next.content, /olem L0 map/);
  assert.doesNotMatch(next.content, /continuity digest/);
  await edit(s, client.server, 'new-branch.rs');
  await client.emit('session_compact');
  const restored = await client.next();
  assert.match(restored.content, /files=\[new-branch\.rs/);
  assert.doesNotMatch(restored.content, /files=\[old-branch\.rs/);
});

test('opt-in rewrite preserves shell semantics and the nested test target', async (t) => {
  const s = sandbox(t);
  s.install('pi', '--rewrite', '--no-rules', '--mode', 'lite');
  s.install('pi');
  const a = runtime(await s.extension(), s.root, 'A');
  await a.emit('session_start', { reason: 'startup' });
  await a.next();
  assert.equal(a.sections.olem, undefined);
  assert.equal(a.server.args.at(-1), 'lite');
  async function rewrite(command) {
    const input = { command, timeout: 80 };
    await a.emit('tool_call', { toolName: 'bash', input });
    assert.equal(input.timeout, 80);
    return input.command;
  }
  for (const cmd of [
    'cd frontend && npm test',
    'npm test | tail -10',
    'npm test > log',
    'cargo test 2>&1 | tail -60',
    'git diff',
  ])
    assert.equal(await rewrite(cmd), cmd);
  const wrapped = await rewrite('npm test');
  assert.match(wrapped, /--cwd ['"]?\.['"]? -- npm test/);
  await s.waitForPrewarm();
  const cwd = join(s.root, 'frontend');
  mkdirSync(cwd);
  for (const code of [1, 0]) {
    for (const [dir, exit, marker] of [
      [s.root, 1 - code, 'root'],
      [cwd, code, 'frontend'],
    ]) {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ scripts: { test: 'node test.cjs' } }));
      writeFileSync(
        join(dir, 'test.cjs'),
        'console.log("running-' + marker + '");process.exit(' + exit + ');',
      );
    }
    const test =
      process.platform === 'win32'
        ? spawnSync(binary, ['exec', '--root', s.root, '--cwd', '.', '--', 'npm', 'test'], {
            cwd,
            env: s.env,
            encoding: 'utf8',
          })
        : spawnSync(wrapped, { cwd, env: s.env, encoding: 'utf8', shell: true });
    assert.equal(test.status, code, test.stdout + test.stderr);
    assert.match(test.stdout + test.stderr, /running-frontend/);
    assert.doesNotMatch(test.stdout + test.stderr, /running-root/);
  }
});

test('migration and upgrades preserve scope-specific choices and user files', async (t) => {
  const s = sandbox(t);
  const local = join(s.root, '.pi'),
    rules = join(local, 'APPEND_SYSTEM.md');
  mkdirSync(local);
  const previous =
    '<!-- OLEM_MANAGED_START -->\n## Olem Workflow (Pi, mode=lite, v0.1.12)\n\nlegacy\n<!-- OLEM_MANAGED_END -->\n';
  writeFileSync(rules, previous);
  s.install('pi', '--dry-run', '--no-rules');
  assert.equal(readFileSync(rules, 'utf8'), previous);
  assert(!existsSync(join(local, 'olem-install.json')));
  s.install('pi', '--no-rules', '--no-rewrite');
  assert(!existsSync(rules));
  const setup = (...args) => s.command(binary, ['setup', '--host', 'pi', '--binary', binary, ...args]);
  setup('--rules', 'strict', '--mode', 'full', '--rewrite');
  const prefs = join(s.agent, 'olem-install.json');
  writeFileSync(prefs, JSON.stringify({ version: '0.1.15', mode: 'ultra', rules: 'strict', rewrite: true }));
  const doctor = JSON.parse(s.command(binary, ['doctor', '--root', s.root, '--json']));
  assert.equal(doctor.hosts.find((h) => h.host === 'pi').global_mode, 'full');
  // The v0.1.15 updater passes the previous name to the newly installed binary.
  const refresh = JSON.parse(setup('--mode', 'ultra', '--json'));
  assert.equal(refresh.reports[0].mode, 'full');
  assert.equal(JSON.parse(readFileSync(prefs, 'utf8')).mode, 'full');
  setup();
  const global = JSON.parse(readFileSync(prefs, 'utf8'));
  assert.equal(global.rules, 'strict');
  assert.equal(global.mode, 'full');
  assert.equal(global.rewrite, true);
  s.install('pi');
  const workspace = JSON.parse(readFileSync(join(local, 'olem-install.json'), 'utf8'));
  assert.equal(workspace.rules, 'off');
  assert.equal(workspace.rewrite, false);
  const custom = { mcpServers: { olem: { command: 'user-managed', args: ['--custom'] } } };
  const mcp = join(local, 'mcp.json');
  writeFileSync(mcp, JSON.stringify(custom));
  const user = '# My rules\r\nKeep this.\r\n';
  writeFileSync(rules, user);
  await s.waitForPrewarm();
  writeFileSync(join(s.root, 'AGENTS.md'), user);
  for (const host of ['codex', 'dsh', 'pi', 'claude', 'agy']) {
    s.install(host, '--rules', 'off', '--no-rewrite');
    s.command(binary, ['uninstall', '--host', host, '--target-dir', s.root]);
    assert.equal(readFileSync(join(s.root, 'AGENTS.md'), 'utf8'), user);
  }
  assert.equal(readFileSync(rules, 'utf8'), user);
  assert.deepEqual(JSON.parse(readFileSync(mcp, 'utf8')), custom);
});

test('project Pi installation accounts for a global static Olem server', async (t) => {
  for (const staticServer of [false, true]) {
    const s = sandbox(t);
    mkdirSync(s.agent, { recursive: true });
    writeFileSync(join(s.agent, 'settings.json'), JSON.stringify({ packages: ['npm:pi-mcp-adapter'] }));
    if (staticServer) {
      writeFileSync(
        join(s.agent, 'mcp.json'),
        JSON.stringify({ mcpServers: { olem: { command: 'custom-olem', args: [], exposure: 'direct' } } }),
      );
    }
    const report = JSON.parse(s.install('pi', '--json'));
    const warnings = JSON.stringify(report);
    assert.equal(warnings.includes('Detected pi-mcp-adapter'), !staticServer, warnings);
  }
});

test('legacy Pi upgrades distinguish generated MCP entries from an edited command', async (t) => {
  for (const [mode, customized] of [['lite', true], ['lite', false], ['ultra', false]]) {
    const s = sandbox(t);
    const dir = join(s.root, '.pi');
    mkdirSync(join(dir, 'extensions'), { recursive: true });
    const old = {
      command: customized ? 'patched-olem' : 'olem',
      args: ['mcp', '--root', '.', '--host', 'pi', '--mode', mode],
      description:
        'Olem AST/lexical code exploration, impact analysis, syntax-gated edits, and isolated verification',
      enabled: true,
      exposure: 'direct',
    };
    const mcp = join(dir, 'mcp.json');
    writeFileSync(mcp, JSON.stringify({ mcpServers: { olem: old, other: { command: 'keep' } } }));
    writeFileSync(
      join(dir, 'extensions/olem.ts'),
      '// OLEM_MANAGED_EXTENSION (v0.1.12)\nconst OLEM_BIN: string = "olem";\nconst FIXED_ROOT: string | null = ".";\n',
    );
    s.install('pi');
    const config = JSON.parse(readFileSync(mcp, 'utf8'));
    assert.deepEqual(config.mcpServers.other, { command: 'keep' });
    assert.deepEqual(config.mcpServers.olem, customized ? old : undefined);
    const prefs = JSON.parse(readFileSync(join(dir, 'olem-install.json'), 'utf8'));
    assert.equal(prefs.mode, mode === 'ultra' ? 'full' : mode);
    assert.equal(prefs.rules, 'strict');
    assert.equal(prefs.rewrite, true);
    s.command(binary, ['uninstall', '--host', 'pi', '--target-dir', s.root]);
    assert.deepEqual(JSON.parse(readFileSync(mcp, 'utf8')).mcpServers.olem, customized ? old : undefined);
  }
});

function checkPiAndDshWorkflow(text, fileSearch) {
  assert.match(text, /after shell/);
  for (const [operation, tool, field] of [
    ['`read`', 'explore', 'read_files'],
    ['`read`', 'explore', 'outline_paths'],
    ['`grep`', 'explore', 'kind:"regex"'],
    [fileSearch, 'explore', 'kind:"files"'],
    ['`rg`', 'explore', 'kind:"lexical"'],
    ['`rg --files`', 'explore', 'kind:"files"'],
    ['`Get-Content`', 'explore', 'read_files'],
    ['git diff', 'explore', 'kind:"git"'],
    ['`edit`', 'apply', 'edits'],
    ['`write`', 'apply', '{path,create}'],
    ['`bash`', 'verify', 'pytest'],
  ]) {
    assert.ok(text.split('\n').some(line =>
      line.includes(operation) && line.includes(`mcp__olem__olem_${tool}`) && line.includes(field)), text);
  }
  assert.match(text, /Do not repeat rule commands/);
}

test('Pi maps native operations to the tools registered for this session', async (t) => {
  const s = sandbox(t);
  for (const mode of ['lite', 'full']) {
    for (const rules of ['prefer', 'strict', 'off']) {
      s.install('pi', '--mode', mode, '--rules', rules);
      const client = runtime(await s.extension(), s.root, 'pi-tools');
      await client.emit('session_start', { reason: 'startup' });
      await client.next();
      assert.equal(client.server.exposure, 'direct');
      assert.equal(client.server.args.at(-1), mode);
      const text = client.sections.olem;
      if (rules === 'off') {
        assert.equal(text, undefined);
        client.commands.push({ source: 'extension', name: 'mcp-adapter' });
        client.tools.push('mcp');
        await client.next();
        assert.equal(client.sections.olem, undefined);
      } else {
        assert.match(text, /tool_search/);
        assert.doesNotMatch(text, /ToolSearch|mcp__olem__load_tools/);
        assert.equal(text.includes('Prefer Olem'), rules === 'prefer');
        assert.equal(text.includes('mcp__olem__olem_impact'), mode === 'full');
        assert.equal(text.includes('mcp__olem__olem_code_mode'), mode === 'full');
        checkPiAndDshWorkflow(text, '`find`');
      }
      await client.emit('session_shutdown');
    }
  }
});

test('Pi uses available MCP routes without changing selected tools or session binding', async (t) => {
  const s = sandbox(t);
  s.install('pi', '--mode', 'full', '--rules', 'prefer');
  const client = runtime(await s.extension(), s.root, 'pi-proxy');
  await client.emit('session_start', { reason: 'startup' });
  const original = client.server;
  const rules = async (...entries) => {
    const tools = ['read', 'edit', ...entries];
    client.tools.splice(0, client.tools.length, ...tools);
    const sections = {};
    await client.emit('before_agent_start', { systemPromptOptions: { sections } });
    assert.deepEqual(client.tools, tools);
    assert.equal(client.server, original);
    return sections.olem;
  };
  // A tool named mcp alone does not identify this adapter.
  assert.match(await rules('mcp'), /mcp__olem__olem_impact/);
  client.commands.push({ source: 'extension', name: 'mcp-adapter' });
  const gateway = await rules('mcp');
  assert.match(gateway, /Prefer Olem/);
  assert.ok(gateway.includes('mcp({server:"olem",tool:"olem_impact",args:{...}})'));
  assert.doesNotMatch(gateway, /mcp__olem__/);
  const namespace = await rules('mcp', 'mcp__olem');
  assert.ok(namespace.includes('mcp__olem({tool:"olem_explore",args:{...}})'));
  assert.doesNotMatch(namespace, /mcp\(\{/);
  const mixed = await rules('mcp', 'olem_explore', 'mcp__olem__olem_apply', 'mcp__olem_olem_verify', 'olem_olem_impact');
  assert.match(mixed, /`olem_explore`/);
  assert.match(mixed, /`mcp__olem__olem_apply`/);
  assert.match(mixed, /`mcp__olem_olem_verify`/);
  assert.match(mixed, /`olem_olem_impact`/);
  // Pi can finish connecting direct tools in a later before_agent_start handler.
  assert.match(await rules(), /mcp__olem__olem_impact/);
  for (const route of ['tool_search', 'codemode']) {
    assert.match(await rules(route), /mcp__olem__olem_impact/);
  }
  assert.equal(original.env.OLEM_SESSION_ID, 'pi-proxy');
  await client.emit('session_shutdown');
  assert.equal(client.server, original, 'the adapter owns the shutdown of its connection');
  assert.equal(await client.next(), undefined);
});

test('DSH initialization uses the worktree policy and the connected server tool set', (t) => {
  const s = sandbox(t);
  const cwd = join(s.root, 'src');
  mkdirSync(cwd);
  writeFileSync(join(cwd, 'demo.rs'), 'fn demo() {}\n');
  const input = [
    {
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'dsh', version: 'test' } },
    },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list', params: {} },
  ].map(r => JSON.stringify({ jsonrpc: '2.0', ...r }) + '\n').join('');
  function start(global, mode) {
    const scope = global ? ['--global'] : ['--root', s.root];
    const output = s.command(binary, ['mcp', '--direct', '--host', 'dsh', '--mode', mode, ...scope], { cwd, input });
    const [init, list] = output.trim().split('\n').map(line => JSON.parse(line).result);
    assert.match(init.instructions, /olem L0 map/);
    assert.equal(list.tools.length, mode === 'lite' ? 3 : 6);
    for (const tool of list.tools) assert.equal('cwd' in tool.inputSchema.properties, global);
    return init.instructions;
  }
  s.command(binary, ['install', '--global', '--host', 'dsh', '--mode', 'lite', '--rules', 'strict', '--binary', binary]);
  const strict = start(true, 'lite');
  assert.match(strict, /Olem Workflow/);
  const skill = readFileSync(join(s.env.DSH_HOME, 'skills/olem/SKILL.md'), 'utf8');
  assert.match(skill, /mcp__olem__load_tools/);
  assert.doesNotMatch(skill, /AGENTS\.md|olem_impact|olem_code_mode/);
  s.install('dsh', '--mode', 'full', '--rules', 'off');
  assert.doesNotMatch(start(true, 'lite'), /Olem Workflow|Prefer Olem|mcp__olem__/);
  s.install('dsh', '--mode', 'full', '--rules', 'prefer');
  const routed = start(true, 'lite');
  assert.match(routed, /Prefer Olem/);
  assert.match(routed, /cwd/);
  assert.doesNotMatch(routed, /olem_impact|olem_code_mode/);
  const fixed = start(false, 'full');
  assert.doesNotMatch(fixed, /`cwd`/);
  assert.match(fixed, /mcp__olem__olem_impact/);
  assert.match(fixed, /mcp__olem__olem_code_mode/);
  assert.match(fixed, /mcp__olem__olem_exec/);
  for (const text of [strict, routed, fixed]) {
    checkPiAndDshWorkflow(text, '`glob`');
    assert.match(text, /mcp__olem__load_tools/);
    assert.match(text, /7\.7 KB response limit/);
    assert.match(text, /tools.*\["olem_explore"\]/);
    assert.doesNotMatch(text, /ToolSearch|tool_search/);
  }
});

test('overlapping host rules, Claude switches and legacy modes remain independent', async (t) => {
  const s = sandbox(t);
  const agents = join(s.root, 'AGENTS.md');
  const body =
    'User header.\r\n\r\n<!-- OLEM_MANAGED_START -->\r\n## Olem (Codex, mode=lite, v0.1.12)\r\nlegacy\r\n<!-- OLEM_MANAGED_END -->\r\n';
  writeFileSync(agents, body);
  s.install('dsh', '--no-rules');
  assert.equal(readFileSync(agents, 'utf8'), body);
  s.command(binary, ['uninstall', '--host', 'dsh', '--target-dir', s.root]);
  assert.equal(readFileSync(agents, 'utf8'), body);
  mkdirSync(join(s.root, '.codex'), { recursive: true });
  writeFileSync(
    join(s.root, '.codex/config.toml'),
    '[mcp_servers.olem]\ncommand="olem"\nargs=["mcp","--root",".","--host","codex","--mode","ultra"]\n',
  );
  // Codex removes the legacy block from AGENTS.md, which DSH's prewarm may still be reading.
  await s.waitForPrewarm();
  s.install('codex', '--rules', 'prefer');
  assert.equal(readFileSync(agents, 'utf8'), 'User header.\r\n');
  assert.equal(JSON.parse(readFileSync(join(s.root, '.codex/olem-install.json'), 'utf8')).mode, 'full');
  assert.doesNotMatch(readFileSync(join(s.root, '.codex/config.toml'), 'utf8'), /ultra/);
  const start = (host) =>
    JSON.parse(
      s.command(binary, ['hook', 'session-start', '--host', host], {
        input: JSON.stringify({ cwd: s.root, session_id: 'one' }),
      }),
    ).hookSpecificOutput.additionalContext;
  s.install('claude', '--rewrite', '--rules', 'strict');
  const settings = join(s.root, '.claude/settings.local.json');
  assert.match(readFileSync(settings, 'utf8'), /hook pre-tool-use/);
  assert.match(start('claude'), /Olem Workflow/);
  s.install('claude', '--no-rewrite', '--no-rules');
  assert.doesNotMatch(readFileSync(settings, 'utf8'), /hook pre-tool-use/);
  assert.doesNotMatch(start('claude'), /Olem Workflow|Prefer Olem/);
  assert.match(start('codex'), /Prefer Olem/);
});

test('doctor distinguishes missing workflow files from intentionally disabled rules', (t) => {
  const s = sandbox(t);
  const files = {
    claude: '.claude/olem-install.json',
    codex: '.codex/olem-install.json',
    dsh: '.dsh/olem-install.json',
    agy: '.agents/plugins/olem/rules/AGENTS.md',
    pi: '.pi/extensions/olem.ts',
  };
  const doctor = () => JSON.parse(s.command(binary, ['doctor', '--root', s.root, '--json']));
  for (const host of Object.keys(files)) s.install(host, '--rules', 'off');
  const off = doctor();
  for (const host of Object.keys(files)) {
    const entry = off.hosts.find(h => h.host === host);
    assert.equal(entry.policy.rules, 'off');
    assert.equal(entry.rules_up_to_date, true, host);
    if (host === 'pi') assert.match(entry.advisories.join(' '), /Project Trust/);
    else assert.equal(entry.advisories, undefined, host);
    s.install(host, '--rules', 'prefer');
    rmSync(join(s.root, files[host]));
  }
  const broken = doctor();
  assert.equal(broken.healthy, false);
  for (const [host, path] of Object.entries(files)) {
    const entry = broken.hosts.find(h => h.host === host);
    assert.equal(entry.rules_up_to_date, false, host);
    assert.ok(entry.advisories.some(a => a.includes(path.split('/').at(-1)) && a.includes(`olem install --host ${host}`)), host);
    s.install(host, '--rules', 'prefer');
  }
  assert.equal(doctor().healthy, true);
});

test('Antigravity rule changes preserve user instructions and plugin siblings', (t) => {
  const s = sandbox(t);
  const dir = join(s.root, '.agents/plugins/olem');
  mkdirSync(join(dir, 'rules'), { recursive: true });
  const rules = join(dir, 'rules/AGENTS.md');
  const custom = '---\nname: my-project\n---\n# Team instructions\n';
  writeFileSync(rules, custom);
  writeFileSync(join(dir, 'note.txt'), 'keep');
  s.install('agy', '--rules', 'prefer');
  assert.match(readFileSync(rules, 'utf8'), /Prefer Olem/);
  s.install('agy', '--no-rules');
  assert.equal(readFileSync(rules, 'utf8'), custom);
  s.install('agy', '--rules', 'strict');
  s.command(binary, ['uninstall', '--host', 'agy', '--target-dir', s.root]);
  assert.equal(readFileSync(rules, 'utf8'), custom);
  assert.equal(readFileSync(join(dir, 'note.txt'), 'utf8'), 'keep');
  assert(!existsSync(join(dir, 'plugin.json')));
});

test('Claude keeps a standalone MCP registration distinct from a legacy Bash hook', (t) => {
  const s = sandbox(t);
  const custom = join(s.env.HOME, 'Claude profile');
  s.env.CLAUDE_CONFIG_DIR = custom;
  mkdirSync(custom);
  const globalFile = join(custom, '.claude.json');
  const original = JSON.stringify({ mcpServers: { olem: { command: 'other-olem' } } });
  const defaultFile = join(s.env.HOME, '.claude.json');
  writeFileSync(defaultFile, original);
  const server = { command: 'olem', args: ['mcp', '--global', '--host', 'claude', '--mode', 'lite'] };
  writeFileSync(globalFile, JSON.stringify({ mcpServers: { olem: server } }));
  s.command(binary, ['setup', '--host', 'claude', '--binary', binary]);
  const global = JSON.parse(readFileSync(join(custom, 'olem-install.json'), 'utf8'));
  assert.equal(global.rules, 'prefer');
  assert.equal(global.rewrite, false);
  assert.equal(global.mode, 'lite');
  assert.equal(JSON.parse(readFileSync(globalFile, 'utf8')).mcpServers.olem.alwaysLoad, true);
  assert.doesNotMatch(readFileSync(join(custom, 'settings.json'), 'utf8'), /hook pre-tool-use/);
  assert.equal(readFileSync(defaultFile, 'utf8'), original);

  const project = join(s.root, '.claude');
  mkdirSync(project);
  const local = join(project, 'settings.local.json');
  writeFileSync(join(s.root, '.mcp.json'), JSON.stringify({ mcpServers: { olem: server } }));
  const hook = { type: 'command', command: 'olem hook pre-tool-use --host claude' };
  writeFileSync(local, JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [hook] }] } }));
  s.install('claude');
  const migrated = JSON.parse(readFileSync(join(project, 'olem-install.json'), 'utf8'));
  assert.equal(migrated.rules, 'strict');
  assert.equal(migrated.rewrite, true);
  s.install('claude', '--no-rewrite');
  assert.doesNotMatch(readFileSync(local, 'utf8'), /hook pre-tool-use/);
});

test('standalone Pi MCP does not opt users into Bash rewriting', async (t) => {
  const s = sandbox(t);
  const local = join(s.root, '.pi');
  mkdirSync(local);
  const mcp = join(local, 'mcp.json');
  const custom = { mcpServers: { olem: { command: 'user-managed', args: ['--custom'] } } };
  writeFileSync(mcp, JSON.stringify(custom));
  s.install('pi');
  const client = runtime(await s.extension(), s.root, 'A');
  assert(!client.handlers.has('tool_call'));
  assert.deepEqual(JSON.parse(readFileSync(mcp, 'utf8')), custom);
});
