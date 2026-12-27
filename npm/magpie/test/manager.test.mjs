import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createManager } from '../lib/manager.mjs';
import { findBinary, workspace } from '../lib/cli.mjs';

async function fixture(t, overrides = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'olem page '));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const calls = [];
  const cli = {
    locate: async () => 'olem',
    doctor: async () => ({ hosts: [] }),
    async change(exe, args, root, dryRun) {
      calls.push({ exe, args: [...args], root, dryRun });
      return { dry_run: dryRun, scope: 'global', reports: [{ host: args[2], actions: [{ path: '/tmp/settings.json', action: 'configure', applied: !dryRun }] }] };
    },
    ...overrides,
  };
  const library = data => writeFile(join(dir, 'library.json'), JSON.stringify(data));
  return { dir, cli, calls, library, run: createManager(dir, {}, cli) };
}

const setup = { action: 'setup', host: 'claude', mode: 'full', rule: 'prefer', rewrite: false };

test('only the previewed, host-specific argv can run, exactly once', async t => {
  const { run, calls } = await fixture(t);
  const plan = await run('preview', { ...setup, binary: '/usr/bin/other', args: ['--disable-conflicts'] });
  assert.deepEqual(calls, [{ exe: 'olem', args: ['setup', '--host', 'claude', '--mode', 'full', '--rules', 'prefer', '--no-rewrite'], root: '', dryRun: true }]);
  await run('confirm', { id: plan.id, host: 'codex', action: 'uninstall' });
  assert.deepEqual(calls[2], { ...calls[0], dryRun: false });
  await assert.rejects(run('confirm', { id: plan.id }), /失效/);
  assert.equal(calls.filter(c => !c.dryRun).length, 1);
});

test('older CLI reports use a single read-only preview for missing modes and keep each page independent', async t => {
  const { dir, run, calls } = await fixture(t, {
    doctor: async () => ({ hosts: [
      { host: 'codex', global_configured: true },
      { host: 'pi', global_configured: true },
      { host: 'claude', global_configured: true, global_mode: 'ultra' },
    ] }),
    async change(exe, args, root, dryRun) {
      calls.push({ args, dryRun });
      return { reports: [{ host: 'pi', mode: 'ultra' }, { host: 'codex', mode: 'lite' }] };
    },
  });
  const snapshot = await run('status', { root: dir });
  assert.deepEqual(calls, [{ args: ['setup', '--host', 'codex,pi'], dryRun: true }]);
  assert.deepEqual(snapshot.doctor.hosts.map(h => h.global_mode), ['lite', 'full', 'full']);
  assert.equal((await run('status', {})).root, '');
});

test('legacy previews display Full and confirmation still checks the original mode', async t => {
  let mode = 'ultra';
  const { run } = await fixture(t, {
    async change(exe, args, root, dryRun) {
      assert.ok(dryRun);
      return { dry_run: true, scope: 'global', reports: [{ host: 'claude', mode, actions: [{ path: '/tmp/settings.json', action: 'configure', applied: false }] }] };
    },
  });
  const plan = await run('preview', { action: 'setup', host: 'claude' });
  assert.equal(plan.report.reports[0].mode, 'full');
  mode = 'full';
  await assert.rejects(run('confirm', { id: plan.id }), /计划/);
});

test('invalid inputs never reach an executable', async t => {
  const { run, calls } = await fixture(t);
  for (const change of [{ host: 'codex,pi' }, { host: 'codex' }, { action: 'exec' }, { mode: '--all' }, { mode: 'ultra' }, { rule: 'unknown' }, { rewrite: 1 }, { root: 'relative/path' }]) {
    await assert.rejects(run('preview', { ...setup, ...change }), { status: 400 });
  }
  await assert.rejects(run('usage', { root: 'relative/path' }), /绝对路径/);
  await assert.rejects(run('run', { command: 'status' }), { status: 404 });
  await assert.rejects(findBinary('relative-olem'), /绝对路径/);
  await assert.rejects(workspace(process.execPath), /文件夹/);
  assert.deepEqual(calls, []);
});

test('concurrent status requests share one read-only scan', async t => {
  let release;
  const ready = new Promise(resolve => { release = resolve; });
  let scans = 0;
  const { run } = await fixture(t, {
    doctor: async () => {
      scans++;
      await ready;
      return { hosts: [] };
    },
  });
  const first = run('status', {});
  const second = run('status', {});
  while (!scans) await new Promise(resolve => setImmediate(resolve));
  assert.equal(scans, 1);
  release();
  const values = await Promise.all([first, second]);
  assert.equal(scans, 1);
  assert.strictEqual(values[0], values[1]);
});

test('malformed installer actions fail at the CLI boundary', async t => {
  const { run } = await fixture(t, {
    async change() {
      return { dry_run: true, scope: 'global', reports: [{ host: 'claude', actions: [null] }] };
    },
  });
  await assert.rejects(run('preview', setup), { status: 409 });
});

test('a confirmed change invalidates an in-flight status snapshot', async t => {
  let release;
  const firstScan = new Promise(resolve => { release = resolve; });
  let scans = 0;
  const { run } = await fixture(t, {
    doctor: async () => {
      scans++;
      if (scans === 1) await firstScan;
      return { hosts: [] };
    },
  });
  const stale = run('status', {});
  while (scans < 1) await new Promise(resolve => setImmediate(resolve));
  const plan = await run('preview', setup);
  await run('confirm', { id: plan.id });
  const fresh = run('status', {});
  while (scans < 2) await new Promise(resolve => setImmediate(resolve));
  release();
  await Promise.all([stale, fresh]);
  assert.equal(scans, 2);
});

test('global queries take project hints from the library, never the browser', async t => {
  const { dir, cli, library, run } = await fixture(t, {
    doctor: async (exe, root, projects) => ({ hosts: [], root, projects }),
    usage: async (exe, root, projects) => ({ root, projects }),
  });
  const root = await workspace(dir);
  await library({ projects: [{ dir: root }] });
  const input = { projects: ['/somewhere/else'] };
  assert.deepEqual((await run('status', input)).doctor, { root: '', hosts: [], projects: [root] });
  assert.deepEqual(await run('usage', input), { root: '', projects: [root] });
  assert.deepEqual(await run('usage', { root }), { root, projects: [root] });
  const preset = createManager(dir, { workspace: root }, cli);
  assert.equal((await preset('status', {})).root, root);
  assert.equal((await preset('status', { root: '' })).root, '');
  const moved = createManager(dir, { workspace: join(root, 'gone') }, cli);
  const fallback = await moved('status', {});
  assert.equal(fallback.root, '');
  assert.match(fallback.workspaceWarning, /默认项目不可用/);
  await assert.rejects(moved('status', { root: join(root, 'gone') }), /无法打开/);
  await library({ projects: [] });
  assert.deepEqual(await run('usage', {}), { root: '', projects: [] });
});

test('opening the page never downloads a binary and first install uses the prepared native CLI', async t => {
  let downloads = 0;
  const { run, calls } = await fixture(t, { locate: async () => null, download: async () => { downloads++; return 'prepared'; } });
  assert.equal((await run('status', {})).doctor, null);
  await assert.rejects(run('preview', setup), /未找到/);
  await assert.rejects(run('preview', { action: 'update', download: true }), /未找到/);
  assert.equal(downloads, 0);
  const { id } = await run('preview', { ...setup, download: true });
  await run('confirm', { id });
  assert.equal(downloads, 1);
  assert.equal(calls.at(-1).exe, 'prepared');
});

test('Magpie assignments prevent duplicate installation and removal, including after preview', async t => {
  const { run, library, calls, dir } = await fixture(t);
  const { id } = await run('preview', setup);
  await library({ mcpHub: true, projects: [{ dir, servers: { local: ['pi'] } }], mcp: [
    { name: 'olem', agents: ['claude'], headers: { Authorization: 'private' } },
    { name: 'local', command: '/custom/olem', args: ['mcp', '--global'], agents: ['antigravity'], hub: 'direct', env: { KEY: 'private' } },
    { name: 'hidden', hidden: true, command: 'olem', args: ['mcp'], agents: ['codex'] },
    { name: 'alias', command: 'npx', args: ['-y', '@olemer/cli@latest', 'mcp'], agents: ['dsh'] },
  ] });
  const state = await run('status', {});
  assert.deepEqual(state.library.assignments.map(x => [x.host, x.shared, x.project]), [
    ['claude', true, undefined], ['agy', false, undefined], ['pi', false, dir], ['dsh', true, undefined],
  ]);
  assert.ok(!JSON.stringify(state).includes('private"'));
  await assert.rejects(run('confirm', { id }), /资源库/);
  await assert.rejects(run('preview', { action: 'uninstall', host: 'agy' }), /资源库/);
  await assert.rejects(run('preview', setup), /资源库/);
  assert.equal(calls.length, 1);
  await writeFile(join(dir, 'library.json'), '{');
  await assert.rejects(run('preview', setup), /library.json/);
  assert.ok(calls.every(call => call.dryRun));
});

test('a project assignment is shown in the global plan and checked again before saving', async t => {
  const { dir, library, run, calls } = await fixture(t);
  await library({ mcpHub: true, mcp: [{ name: 'olem', agents: [] }], projects: [{ dir, servers: { olem: ['claude'] } }] });
  const preview = await run('preview', setup);
  assert.deepEqual(preview.projects, [{ project: dir, name: 'olem', host: 'claude', shared: true }]);
  await library({ mcp: [], projects: [] });
  await assert.rejects(run('confirm', preview), /项目分配已变化/);
  assert.ok(calls.every(call => call.dryRun));
});

test('a stale preview, changed program or new file plan cannot be committed', async t => {
  const { run, cli, calls } = await fixture(t);
  const first = await run('preview', setup);
  const second = await run('preview', setup);
  await assert.rejects(run('confirm', first), /失效/);
  cli.locate = async () => 'other';
  await assert.rejects(run('confirm', second), /计划/);
  const third = await run('preview', setup);
  cli.change = async () => ({ dry_run: true, reports: [] });
  await assert.rejects(run('confirm', third), /计划/);
  assert.ok(calls.every(call => call.dryRun));
});

test('a running change is exclusive and a failed confirmation drops its ticket', async t => {
  const { run, cli } = await fixture(t);
  const { id } = await run('preview', setup);
  let release;
  const ready = new Promise(resolve => { release = resolve; });
  const change = cli.change;
  cli.change = async (...args) => {
    if (args.at(-1)) return change(...args);
    await ready;
    throw new Error('test failure');
  };
  const pending = run('confirm', { id });
  await assert.rejects(run('preview', setup), /另一项变更/);
  await assert.rejects(run('confirm', { id }), /另一项变更/);
  release();
  await assert.rejects(pending, /test failure/);
  await assert.rejects(run('confirm', { id }), /失效/);
  assert.ok((await run('preview', setup)).id);
});

test('external upgrades are advisory and standalone upgrades pin the reviewed release', async t => {
  const calls = [];
  const { run, cli } = await fixture(t, { change: async () => ({ status: 'managed_externally', upgrade_command: 'use package manager' }) });
  const update = { action: 'update', version: '0.0.1' };
  assert.equal((await run('preview', update)).id, undefined);
  cli.change = async (exe, args, root, dryRun) => {
    calls.push([...args]);
    return { status: dryRun ? 'dry_run' : 'updated', target_version: '1.2.3' };
  };
  const plan = await run('preview', update);
  await run('confirm', { id: plan.id });
  assert.deepEqual(calls[0], ['update', '--no-refresh']);
  assert.deepEqual(calls[2], ['update', '--no-refresh', '--version', '1.2.3']);
});
