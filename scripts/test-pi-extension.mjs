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

const binary = resolve(
  process.env.OLEM_TEST_BINARY || 'target/debug/olem' + (process.platform === 'win32' ? '.exe' : ''),
);
function sandbox(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'olem-events-')));
  const home = join(base, 'home'),
    root = join(base, 'repo'),
    agent = join(home, '.pi', 'agent');
  t.after(async () => {
    // Installation and SessionStart reserve a lock before spawning prewarm.
    // Keep the Git directory intact until that child has finished indexing.
    const data = join(root, '.git', 'olem');
    const deadline = Date.now() + 15000;
    try {
      while (existsSync(data)) {
        const lock = readdirSync(data).find((file) => /^prewarm-.*\.lock$/.test(file));
        if (!lock) break;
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
    } finally {
      rmSync(base, { recursive: true, force: true, maxRetries: 5 });
    }
  });
  mkdirSync(root);
  mkdirSync(home);
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    PI_CODING_AGENT_DIR: agent,
    CODEX_HOME: join(home, '.codex'),
    DSH_HOME: join(home, '.dsh'),
    CLAUDE_CONFIG_DIR: join(home, '.claude'),
  };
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
  return { root, agent, env, command, install, extension };
}

// Exercise the generated extension against Pi's ordered, short-circuiting event contract.
function runtime(load, root, id, thirdPartyFirst = false) {
  const handlers = new Map(),
    sections = {},
    messages = [];
  let server, registrations = 0;
  const pi = {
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

function edit(s, server, path) {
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
    edit(s, a.server, 'a.rs');
    edit(s, b.server, 'b.rs');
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
  edit(s, client.server, 'old-branch.rs');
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
  edit(s, client.server, 'new-branch.rs');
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
  setup('--rules', 'strict', '--mode', 'ultra', '--rewrite');
  setup();
  const global = JSON.parse(readFileSync(join(s.agent, 'olem-install.json'), 'utf8'));
  assert.equal(global.rules, 'strict');
  assert.equal(global.mode, 'ultra');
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
  writeFileSync(join(s.root, 'AGENTS.md'), user);
  for (const host of ['codex', 'dsh', 'pi', 'claude', 'agy']) {
    s.install(host, '--rules', 'off', '--no-rewrite');
    s.command(binary, ['uninstall', '--host', host, '--target-dir', s.root]);
    assert.equal(readFileSync(join(s.root, 'AGENTS.md'), 'utf8'), user);
  }
  assert.equal(readFileSync(rules, 'utf8'), user);
  assert.deepEqual(JSON.parse(readFileSync(mcp, 'utf8')), custom);
});

test('legacy Pi upgrades distinguish generated MCP entries from an edited command', async (t) => {
  for (const customized of [true, false]) {
    const s = sandbox(t);
    const dir = join(s.root, '.pi');
    mkdirSync(join(dir, 'extensions'), { recursive: true });
    const old = {
      command: customized ? 'patched-olem' : 'olem',
      args: ['mcp', '--root', '.', '--host', 'pi', '--mode', 'lite'],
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
    assert.equal(prefs.mode, 'lite');
    assert.equal(prefs.rules, 'strict');
    assert.equal(prefs.rewrite, true);
    s.command(binary, ['uninstall', '--host', 'pi', '--target-dir', s.root]);
    assert.deepEqual(JSON.parse(readFileSync(mcp, 'utf8')).mcpServers.olem, customized ? old : undefined);
  }
});

test('overlapping host rules, Claude switches and legacy modes remain independent', (t) => {
  const s = sandbox(t);
  const agents = join(s.root, 'AGENTS.md');
  const body =
    'User header.\r\n\r\n<!-- OLEM_MANAGED_START -->\r\n## Olem (Codex, mode=full, v0.1.12)\r\nlegacy\r\n<!-- OLEM_MANAGED_END -->\r\n';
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
  s.install('codex', '--rules', 'prefer');
  assert.equal(readFileSync(agents, 'utf8'), 'User header.\r\n');
  assert.equal(JSON.parse(readFileSync(join(s.root, '.codex/olem-install.json'), 'utf8')).mode, 'ultra');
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
