import { randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, readFile, readlink, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { RequestError } from './cli.mjs';
import { hostId, libraryView, nativeOlem, readDocument } from './library.mjs';

const changed = () => new RequestError('资源库的服务、路由或分配已变化，请刷新后重新预览。', 409);

// 核对之前已取消分配的服务，同时检测预览之后新增的全局分配。
async function state(directory, host, tracked = []) {
  const doc = await readDocument(directory);
  const assigned = libraryView(doc).assignments.filter(a => a.host === host);
  const names = new Set([...tracked, ...assigned.filter(a => !a.project).map(a => a.name)]);
  return {
    hub: Boolean(doc.mcpHub),
    servers: (doc.mcp ?? []).filter(s => names.has(s.name)),
    projects: assigned.filter(a => a.project),
  };
}

function checkServer(server) {
  const { name, agents } = server;
  if (!nativeOlem(server) || server.hidden || !name || /^-|[\0\r\n]/.test(name)) {
    throw new RequestError('无法确认资源库条目使用 Olem 本地服务。请先核对启动命令，或在资源库中手动取消分配后接入。', 409);
  }
  // agents 命令接收完整的逗号分隔列表，none 表示不分配给任何宿主。
  if (!Array.isArray(agents) || agents.some(id => !id || id.trim() !== id || /[,\0\r\n]/.test(id) || id === 'none')) {
    throw new RequestError(`${name} 的宿主列表无法安全迁移，请先在资源库中检查分配。`, 409);
  }
}

async function checkAvailability(magpie, servers) {
  const unavailable = new Set(await magpie.unavailable());
  for (const { agents } of servers) {
    const missing = agents.find(id => unavailable.has(id));
    if (missing) throw new RequestError(`Magpie 检测到 ${missing} 已卸载，无法保证恢复原分配。请先安装该宿主或在资源库核对它的分配。`, 409);
  }
}

export async function planMigration(directory, { host, rule, rewrite }, magpie) {
  const before = await state(directory, host);
  const { servers, hub, projects } = before;
  if (!servers.length) throw new RequestError('该宿主没有可迁移的全局分配，请刷新后查看。', 409);
  if (new Set(servers.map(s => s.name)).size !== servers.length) {
    throw new RequestError('资源库中有重名服务，请先在 Magpie 中核对。', 409);
  }
  const entries = [];
  for (const server of servers) {
    checkServer(server);
    if (!isDeepStrictEqual(server, await magpie.show(server.name))) throw changed();
    const agents = server.agents.filter(id => hostId(id) !== host);
    entries.push({ original: server, detached: { ...server, agents } });
  }
  await checkAvailability(magpie, servers);
  const changes = entries.map(({ detached }) => ({
    name: detached.name, shared: hub && detached.hub !== 'direct', remaining: [...new Set(detached.agents.map(hostId))],
  }));
  return { entries, hub, projects, changes, rule, rewrite };
}

export function checkSetup(report, host, dryRun = true) {
  const valid = report && typeof report === 'object' && !Array.isArray(report) &&
    report.dry_run === dryRun && report.scope === 'global' && Array.isArray(report.reports) &&
    report.reports.length === 1 && report.reports[0] && typeof report.reports[0] === 'object';
  const one = valid ? report.reports[0] : undefined;
  if (!valid || one.host !== host || !Array.isArray(one.actions) ||
      (report.conflict_actions !== undefined && !Array.isArray(report.conflict_actions)) || report.conflict_actions?.length ||
      one.actions.some(a => !a || typeof a !== 'object' || typeof a.action !== 'string' ||
        typeof a.path !== 'string' || !isAbsolute(a.path) || a.applied !== !dryRun)) {
    throw new RequestError(`未收到 ${host} 的有效全局安装${dryRun ? '预览' : '结果'}，请检查 Olem 版本和配置。`, 409);
  }
  if (one.warnings !== undefined && (!Array.isArray(one.warnings) || one.warnings.some(w => typeof w !== 'string'))) {
    throw new RequestError(`未收到 ${host} 的有效全局安装${dryRun ? '预览' : '结果'}，请检查 Olem 版本和配置。`, 409);
  }
  if (one.warnings?.some(w => w.includes('Preserved unmanaged Pi extension'))) {
    throw new RequestError('检测到自定义 Pi 扩展，请先在 Pi 中核对 extensions/olem.ts。', 409);
  }
}

async function checkLibrary(directory, plan, count) {
  const { host, migration: { entries, hub, projects } } = plan;
  const servers = entries.map(({ original, detached }, i) => i < count ? detached : original);
  const current = await state(directory, host, servers.map(s => s.name));
  if (!isDeepStrictEqual(current, { servers, hub, projects })) throw changed();
}

// 只持久化恢复分配所需的信息。资源库仍由 Magpie 写入和备份。
async function saveAssignments(directory, { host, migration, id }) {
  const dir = join(directory, 'olem-migrations');
  const path = join(dir, `${id}.json`);
  const assignments = migration.entries.map(({ original, detached }) => ({
    name: original.name, before: original.agents, after: detached.agents,
  }));
  try {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await writeFile(path, JSON.stringify({ host, created: new Date().toISOString(), assignments }, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  } catch (error) {
    throw new RequestError(`无法保存资源库分配备份（${error.code}）。请检查 ${dir} 的写入权限。`, 409);
  }
  return path;
}

// Magpie 已解除分配后再记录安装前的内容。配置可能包含密钥，只在本次操作的内存中保留。
async function snapshot(path) {
  let stat;
  try { stat = await lstat(path); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (stat.isSymbolicLink()) return { link: await readlink(path) };
  if (!stat.isFile()) throw new RequestError(`无法备份非普通文件 ${path}。`, 409);
  return { bytes: await readFile(path), mode: stat.mode & 0o777 };
}

async function restoreFile({ path, before, after, source }) {
  const current = await snapshot(path);
  if (isDeepStrictEqual(current, before)) return;
  // 程序复制早于宿主配置事务，setup 中途报错也可能已经写入。仅撤销与所选程序一致的副本。
  if (source) {
    if (!current?.bytes?.equals(await readFile(source))) throw changed();
  } else if (!isDeepStrictEqual(current, after)) throw changed();
  if (!before) return rm(path);
  const temp = `${path}.${randomUUID()}.tmp`;
  try {
    if (before.link) await symlink(before.link, temp, 'file');
    else {
      await writeFile(temp, before.bytes, { flag: 'wx', mode: 0o600 });
      await chmod(temp, before.mode);
    }
    await rename(temp, path);
  } finally { await rm(temp, { force: true }); }
}

async function recover(directory, cli, attempted, files) {
  const failed = [];
  let conflict = false;
  for (const file of files.reverse()) {
    try { await restoreFile(file); }
    catch {
      failed.push(file.path);
      if (file.config) conflict = true;
    }
  }
  // 若宿主配置在检查期间被手动编辑，重新分配可能覆盖编辑或造成重复注册。
  if (conflict) return [...failed, ...attempted.map(entry => entry.original.name)];
  for (const { original, detached } of attempted.reverse()) {
    try {
      const current = await cli.magpie.show(original.name);
      const stored = (await readDocument(directory)).mcp?.find(s => s.name === original.name);
      if (!isDeepStrictEqual(current, stored)) throw changed();
      if (isDeepStrictEqual(current, original)) continue;
      if (!isDeepStrictEqual(current, detached)) throw changed();
      await cli.magpie.assign(original.name, original.agents);
      if (!isDeepStrictEqual(await cli.magpie.show(original.name), original)) throw changed();
    } catch { failed.push(original.name); }
  }
  return failed;
}

async function verifyHost(cli, { exe, host, report, migration: { rule, rewrite } }) {
  const doctor = await cli.doctor(exe, '');
  const info = doctor.hosts?.find(item => item.host === host);
  const policy = info?.global_policy;
  if (!info?.global_configured || !info.rules_up_to_date ||
      (info.global_mode && info.global_mode !== report.reports[0].mode) ||
      (policy && rule !== undefined && policy.rules !== rule) ||
      (policy && rewrite !== undefined && policy.rewrite !== rewrite) ||
      info.advisories?.some(w => /global (?:Olem )?hooks|static (?:mcpServers\.olem|Olem server)/i.test(w))) {
    throw new RequestError(`${host} 的 Olem 全局配置或钩子未通过检查。`, 409);
  }
}

export async function migrate(directory, cli, plan) {
  const { host, change, report, migration: { entries } } = plan;
  await checkAvailability(cli.magpie, entries.map(entry => entry.original));
  await checkLibrary(directory, plan, 0);
  const backup = await saveAssignments(directory, plan);
  const attempted = [];
  const files = [];
  try {
    for (const entry of entries) {
      const { original, detached } = entry;
      if (!isDeepStrictEqual(await cli.magpie.show(original.name), original)) throw changed();
      attempted.push(entry);
      await cli.magpie.assign(original.name, detached.agents);
      await checkLibrary(directory, plan, attempted.length);
    }
    // 取消直连分配可能改变宿主配置。安装前再次预览，拒绝未确认的文件和操作。
    const next = await change(true);
    checkSetup(next, host);
    if (!isDeepStrictEqual(next.reports[0].actions, report.reports[0].actions) || next.reports[0].mode !== report.reports[0].mode) {
      throw new RequestError('取消分配后的安装计划与预览不同，请检查宿主配置。', 409);
    }
    for (const { path, action } of next.reports[0].actions) {
      const before = await snapshot(path);
      if (action.startsWith('stage permanent self-contained olem binary')) {
        files.push({ path, before, source: plan.exe });
      } else {
        files.push({ path, before, config: true });
        const backupPath = `${path}.olem.bak`;
        files.push({ path: backupPath, before: await snapshot(backupPath) });
      }
    }
    await checkLibrary(directory, plan, entries.length);
    const applied = await change(false);
    for (const file of files) {
      if (!file.source) file.after = await snapshot(file.path);
    }
    checkSetup(applied, host, false);
    await verifyHost(cli, plan);
    await checkLibrary(directory, plan, entries.length);
    return { action: 'migrate', host, report: applied, backup };
  } catch (error) {
    const failures = await recover(directory, cli, attempted, files);
    const reason = error instanceof RequestError ? error.message : `迁移失败（${error.code || error.name}）。`;
    const result = failures.length ? `有变更无法自动恢复，请对照分配备份检查 ${failures.join('、')}。` : '已撤销本次变更。';
    throw new RequestError(`${reason}\n${result}\n分配备份位于 ${backup}`, 409);
  }
}
