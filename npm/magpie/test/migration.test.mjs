import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createCli, RequestError } from '../lib/cli.mjs';
import { createManager } from '../lib/manager.mjs';

const input = { action: 'migrate', host: 'codex', mode: 'full', rule: 'prefer' };
const secret = 'private-fixture-value';
const server = (name, agents) => ({
  name, agents, transport: 'stdio', command: '/bin/olem', args: ['mcp', '--global'], env: { KEY: secret },
});

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'olem migration '));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const main = server('olem', ['claude', 'codex']);
  const doc = { mcpHub: true, projects: [{ dir, servers: { olem: ['codex'] } }], mcp: [
    main, { name: 'other', agents: ['codex'], headers: { Authorization: secret } },
    { ...server('disabled', ['codex']), hidden: true },
  ] };
  const save = () => writeFile(join(dir, 'library.json'), JSON.stringify(doc));
  await save();
  const config = join(dir, 'config.toml');
  await writeFile(config, 'prior user settings');
  const assignments = [];
  const commands = [];
  const cli = {
    locate: async () => '/trusted/olem',
    magpie: {
      unavailable: async () => [],
      show: async name => structuredClone(doc.mcp.find(s => s.name === name)),
      async assign(name, agents) {
        assignments.push([name, agents]);
        doc.mcp.find(s => s.name === name).agents = [...agents];
        await save();
      },
    },
    async change(exe, args, root, dryRun, options) {
      commands.push({ exe, args, root, dryRun, migrating: options?.migration });
      if (!dryRun) {
        await writeFile(`${config}.olem.bak`, await readFile(config));
        await writeFile(config, 'native');
      }
      return { dry_run: dryRun, scope: 'global', reports: [{ host: args[2], mode: 'full',
        actions: [{ path: config, action: 'configure', applied: !dryRun }] }] };
    },
    doctor: async () => ({ healthy: false, hosts: [
      { host: 'codex', global_configured: true, global_mode: 'full', rules_up_to_date: true },
      { host: 'agy', global_configured: true, global_mode: 'full', rules_up_to_date: true },
    ] }),
  };
  const run = createManager(dir, {}, cli);
  return { dir, config, cli, assignments, commands, main, doc, save, run };
}

test('one confirmed migration covers all aliases and only the selected host, without disclosing service settings', async t => {
  const { dir, run, commands, assignments, doc, save } = await fixture(t);
  doc.mcp.push({ ...server('alternate', ['codex']), command: 'npx.cmd', args: ['-y', '@olemer/cli@latest', 'mcp'], hub: 'direct' });
  await save();
  const before = structuredClone(doc);
  const preview = await run('preview', { ...input, root: 'ignored', agents: ['pi'], binary: '/bad', command: 'bad' });
  assert.deepEqual(preview.migration, [
    { name: 'olem', shared: true, remaining: ['claude'] },
    { name: 'alternate', shared: false, remaining: [] },
  ]);
  assert.deepEqual(preview.projects, [{ host: 'codex', project: dir, name: 'olem', shared: true }]);
  assert.ok(!JSON.stringify(preview).includes(secret));
  assert.deepEqual(assignments, []);
  assert.deepEqual(doc, before);
  assert.ok(!(await readdir(dir)).includes('olem-migrations'));
  const result = await run('confirm', { id: preview.id, host: 'pi', action: 'uninstall', name: 'other', args: ['off'] });
  assert.deepEqual(assignments, [['olem', ['claude']], ['alternate', []]]);
  assert.deepEqual(commands.map(c => c.dryRun), [true, true, true, false]);
  for (const { exe, args, root, migrating } of commands) {
    assert.equal(exe, '/trusted/olem');
    assert.equal(root, '');
    assert.equal(migrating, true);
    assert.deepEqual(args, ['setup', '--host', 'codex', '--mode', 'full', '--rules', 'prefer']);
  }
  before.mcp[0].agents = ['claude'];
  before.mcp[3].agents = [];
  assert.deepEqual(doc, before);
  const backup = await readFile(result.backup, 'utf8');
  assert.ok(!backup.includes(secret) && !backup.includes('/bin/olem'));
  assert.deepEqual(JSON.parse(backup).assignments[0], { name: 'olem', before: ['claude', 'codex'], after: ['claude'] });
  if (process.platform !== 'win32') assert.equal((await stat(result.backup)).mode & 0o777, 0o600);
  await assert.rejects(run('confirm', preview), /失效/);
  await assert.rejects(run('preview', input), /没有可迁移/);
});

test('Antigravity aliases are one assignment and both are removed together', async t => {
  const { run, assignments, main, save } = await fixture(t);
  main.agents = ['agy', 'antigravity', 'codex'];
  await save();
  const state = await run('status', {});
  assert.equal(state.library.assignments.filter(a => a.host === 'agy').length, 1);
  const plan = await run('preview', { ...input, host: 'agy' });
  await run('confirm', plan);
  assert.deepEqual(assignments, [['olem', ['codex']]]);
});

test('project-only ownership, ambiguous services, unsupported Magpie and incorrect CLI profiles cannot be migrated', async t => {
  const { dir, run, cli, assignments, commands, main, doc, save } = await fixture(t);
  for (const host of ['codex,pi', 'all', 'unknown']) await assert.rejects(run('preview', { ...input, host }), { status: 400 });
  for (const entry of [server('olem', []), { ...server('olem', ['codex']), transport: 'http' },
    { ...server('olem', ['codex']), command: 'other' }, server('olem', ['codex', 'claude,pi']), server('olem', ['codex', 'none'])]) {
    doc.mcp[0] = entry;
    await save();
    await assert.rejects(run('preview', input), { status: 409 });
  }
  doc.mcp[0] = main;
  const projects = doc.projects;
  doc.projects = [{ servers: { olem: ['codex'] } }];
  await save();
  await assert.rejects(run('preview', input), /library.json/);
  doc.projects = projects;
  await save();
  cli.magpie = createCli(dir, {}, {}).magpie;
  await assert.rejects(run('preview', { ...input, MAGPIE_EXE: process.execPath }), /更新 Magpie/);
  cli.magpie.show = async () => server('olem', ['pi']);
  await assert.rejects(run('preview', input), /资源库/);
  assert.deepEqual([assignments, commands], [[], []]);
});

test('confirmation rejects changed agents, routing, service settings, projects and new owners before saving', async t => {
  for (const edit of [doc => doc.mcp[0].agents.push('pi'), doc => { doc.mcpHub = false; },
    doc => { doc.mcp[0].env.KEY = 'changed'; }, doc => { doc.projects = []; }, doc => doc.mcp.push(server('new', ['codex']))]) {
    const { run, assignments, commands, doc, save } = await fixture(t);
    const plan = await run('preview', input);
    edit(doc);
    await save();
    await assert.rejects(run('confirm', plan), /资源库/);
    assert.deepEqual(assignments, []);
    assert.ok(commands.every(c => c.dryRun));
  }
});

test('a removed agent or a changed Magpie profile is detected before reassigning', async t => {
  const { cli, run, assignments } = await fixture(t);
  const plan = await run('preview', input);
  cli.magpie.unavailable = async () => ['claude'];
  await assert.rejects(run('confirm', plan), /claude 已卸载/);
  await assert.rejects(run('preview', input), /claude 已卸载/);
  assert.deepEqual(assignments, []);
});

test('Magpie command errors and exit-zero sync warnings cannot leak service secrets', { skip: process.platform === 'win32' }, async t => {
  const { dir } = await fixture(t);
  const binary = join(dir, 'Magpie CLI');
  await writeFile(binary, `#!/bin/sh
case "$1 $2 $3" in
  'library  ') echo '  olem /bin/olem mcp → claude (not installed here), codex';;
  'library mcp show') echo '${secret}' >&2; exit 1;;
  'library mcp agents') printf '✓ saved\\n\\033[33m!\\033[0m codex mcp: ${secret}\\n';;
  *) exit 2;;
esac\n`, { mode: 0o755 });
  const { magpie } = createCli(dir, {}, { MAGPIE_EXE: binary });
  assert.deepEqual(await magpie.unavailable(), ['claude']);
  await assert.rejects(magpie.show('olem'), err => err.status === 502 && !err.message.includes(secret));
  await assert.rejects(magpie.assign('olem', []), err => err.status === 409 && !err.message.includes(secret));
});

test('a Magpie sync error after saving the second entry restores both in reverse order', async t => {
  const { cli, run, doc, assignments, commands, save } = await fixture(t);
  doc.mcp.push(server('second', ['codex']));
  await save();
  const original = structuredClone(doc);
  const assign = cli.magpie.assign;
  cli.magpie.assign = async (...args) => {
    await assign(...args);
    if (assignments.length === 2) throw new RequestError('同步失败。');
  };
  const preview = await run('preview', input);
  await assert.rejects(run('confirm', preview), /同步失败。\n已撤销/);
  assert.deepEqual(assignments.map(([name]) => name), ['olem', 'second', 'second', 'olem']);
  assert.deepEqual(doc, original);
  assert.ok(commands.every(c => c.dryRun));
});

test('a failed setup or an expanded plan after detaching restores Magpie without applying unapproved changes', async t => {
  for (const expand of [true, false]) {
    const { cli, run, commands, main, assignments } = await fixture(t);
    const change = cli.change;
    cli.change = async (...args) => {
      if (!args[3]) throw new RequestError('安装失败。');
      const report = await change(...args);
      if (expand && assignments.length) report.reports[0].actions.push({ path: join(tmpdir(), 'extra'), action: 'extra', applied: false });
      return report;
    };
    const plan = await run('preview', input);
    await assert.rejects(run('confirm', plan), expand ? /计划与预览不同.*\n已撤销/ : /安装失败。\n已撤销/);
    assert.deepEqual(main.agents, ['claude', 'codex']);
    assert.equal(assignments.length, 2);
    assert.ok(commands.every(c => c.dryRun));
  }
});

test('a first install failing after staging only undoes the verified CLI copy and restores assignments', async t => {
  for (const concurrent of [false, true]) {
    const { cli, run, main, dir, config } = await fixture(t);
    const exe = join(dir, 'cached-olem');
    const staged = join(dir, 'permanent-olem');
    await writeFile(exe, 'verified CLI');
    cli.locate = async () => null;
    cli.download = async () => exe;
    const change = cli.change;
    cli.change = async (...args) => {
      if (!args[3]) {
        await writeFile(staged, concurrent ? 'some other program' : await readFile(exe));
        throw new RequestError('宿主配置无法写入。');
      }
      const report = await change(...args);
      report.reports[0].actions.unshift({ path: staged, action: 'stage permanent self-contained olem binary (v0.1.16)', applied: false });
      return report;
    };
    const plan = await run('preview', { ...input, download: true });
    await assert.rejects(run('confirm', plan), concurrent ? /无法自动恢复.*permanent-olem/ : /已撤销/);
    assert.deepEqual(main.agents, ['claude', 'codex']);
    assert.equal(await readFile(config, 'utf8'), 'prior user settings');
    if (concurrent) assert.equal(await readFile(staged, 'utf8'), 'some other program');
    else await assert.rejects(stat(staged), { code: 'ENOENT' });
  }
});

test('a failed post-install hook check restores the file, previous backup and library assignment', async t => {
  const { cli, run, config, main } = await fixture(t);
  await writeFile(`${config}.olem.bak`, 'older backup');
  cli.doctor = async () => ({ hosts: [{ host: 'codex', global_configured: true, rules_up_to_date: true,
    advisories: ['Codex global Olem hooks are missing or restricted'] }] });
  const plan = await run('preview', input);
  await assert.rejects(run('confirm', plan), /钩子未通过检查。\n已撤销/);
  assert.equal(await readFile(config, 'utf8'), 'prior user settings');
  assert.equal(await readFile(`${config}.olem.bak`, 'utf8'), 'older backup');
  assert.deepEqual(main.agents, ['claude', 'codex']);
});

test('a mismatched policy or an unsuccessful installer result cannot be reported as a successful migration', async t => {
  for (const invalidReport of [false, true]) {
    const { cli, run, main, config } = await fixture(t);
    const change = cli.change;
    cli.change = async (...args) => {
      const report = await change(...args);
      if (invalidReport && !args[3]) report.reports[0].actions[0].applied = false;
      return report;
    };
    cli.doctor = async () => ({ hosts: [{ host: 'codex', global_configured: true, global_mode: 'full',
      rules_up_to_date: true, global_policy: { rules: 'strict' } }] });
    const plan = await run('preview', input);
    await assert.rejects(run('confirm', plan), invalidReport ? /有效全局安装结果/ : /未通过检查/);
    assert.deepEqual(main.agents, ['claude', 'codex']);
    assert.equal(await readFile(config, 'utf8'), 'prior user settings');
  }
});

test('recovery preserves intervening user changes and reports where the assignment backup is', async t => {
  const { cli, run, config, main, save } = await fixture(t);
  cli.doctor = async () => {
    await writeFile(config, 'concurrent edit');
    main.agents.push('pi');
    await save();
    return { hosts: [] };
  };
  const plan = await run('preview', input);
  await assert.rejects(run('confirm', plan), /无法自动恢复.*config.toml.*olem[\s\S]*olem-migrations/);
  assert.equal(await readFile(config, 'utf8'), 'concurrent edit');
  assert.deepEqual(main.agents, ['claude', 'pi']);
  await assert.rejects(stat(`${config}.olem.bak`), { code: 'ENOENT' });
});
