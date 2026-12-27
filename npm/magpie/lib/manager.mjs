import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { createCli, RequestError, workspace } from './cli.mjs';
import { readLibrary } from './library.mjs';
import { HOSTS, HOST_IDS, supportsRewrite } from './hosts.mjs';
import { checkSetup, migrate, planMigration } from './migration.mjs';

const modes = ['lite', 'full'];
const rules = ['prefer', 'strict', 'off'];
const displayMode = mode => mode === 'ultra' ? 'full' : mode;

function command({ action, host, mode, rule, rewrite }) {
  // 升级只替换程序，不隐式重写其他宿主或 Magpie 管理的条目。
  if (action === 'update') return ['update', '--no-refresh'];
  if (!['setup', 'migrate', 'uninstall'].includes(action) || !HOST_IDS.includes(host)) {
    throw new RequestError('请选择支持的宿主和操作。');
  }
  const args = [action === 'migrate' ? 'setup' : action, '--host', host];
  if (action === 'uninstall') return args;
  if (mode !== undefined) {
    if (!modes.includes(mode)) throw new RequestError('工具模式无效。');
    args.push('--mode', mode);
  }
  if (rule !== undefined) {
    if (!rules.includes(rule)) throw new RequestError('工作流规则无效。');
    args.push('--rules', rule);
  }
  if (rewrite !== undefined) {
    if (typeof rewrite !== 'boolean' || !supportsRewrite(host)) {
      throw new RequestError('只有 Claude Code 和 Pi 支持命令改写。');
    }
    args.push(rewrite ? '--rewrite' : '--no-rewrite');
  }
  return args;
}

function requireBinary(exe) {
  if (!exe) throw new RequestError('未找到 Olem，请先选择一个宿主安装。', 409);
  return exe;
}

export function createManager(directory, options = {}, cli = createCli(directory, options)) {
  let pending;
  let busy = false;
  let libraryInFlight;
  const statusInFlight = new Map();

  function loadLibrary() {
    if (!libraryInFlight) {
      libraryInFlight = readLibrary(directory).finally(() => { libraryInFlight = undefined; });
    }
    return libraryInFlight;
  }

  async function checkOwner(host) {
    const { assignments } = await loadLibrary();
    const assigned = assignments.filter(entry => entry.host === host);
    const owner = assigned.find(entry => !entry.project);
    if (owner) {
      throw new RequestError(`Magpie 资源库正在为 ${host} 管理 ${owner.name}。请在宿主接入中预览迁移，或先在资源库取消该宿主的分配。`, 409);
    }
    return assigned;
  }

  async function status(input) {
    let root;
    let workspaceWarning;
    try {
      root = await workspace(input.root ?? options.workspace);
    } catch (error) {
      if (input.root !== undefined || !(error instanceof RequestError)) throw error;
      workspaceWarning = `默认项目不可用，已切换到全局概览。${error.message}`;
      root = '';
    }
    const [library, exe] = await Promise.all([loadLibrary(), cli.locate()]);
    const doctor = exe ? await cli.doctor(exe, root, library.projects) : null;
    if (doctor && !Array.isArray(doctor.hosts)) throw new RequestError('Olem 诊断结果缺少宿主信息，请检查版本。', 502);
    // 已发布的 CLI 在 doctor 中省略全局模式。仅对已接入的宿主做一次批量预览，
    // 使用安装器解析出的实际设置，避免从项目规则推断全局配置。
    if (doctor) {
      const unknown = doctor.hosts.filter(h => h.global_configured && !h.global_mode &&
        HOST_IDS.includes(h.host) && !library.assignments.some(a => a.host === h.host && !a.project));
      if (unknown.length) {
        const ids = unknown.map(h => h.host).join(',');
        try {
          const preview = await cli.change(exe, ['setup', '--host', ids], '', true);
          for (const host of unknown) host.global_mode = preview.reports.find(r => r.host === host.host)?.mode;
        } catch (error) {
          if (!(error instanceof RequestError)) throw error;
          (doctor.recommendations ??= []).push(`无法读取 ${ids} 的全局模式。${error.message}`);
        }
      }
      for (const host of doctor.hosts) {
        if (host.global_mode) host.global_mode = displayMode(host.global_mode);
      }
    }
    // 选择的项目只属于发起请求的页面，其他窗口仍从各自的默认目录开始。
    const selected = root ? (doctor?.repository?.worktree_root || root) : '';
    return { root: selected, library, exe, doctor, workspaceWarning, hosts: HOSTS };
  }

  function statusRequest(input) {
    const key = input.root === undefined ? 'default' : `root:${String(input.root)}`;
    const existing = statusInFlight.get(key);
    if (existing) return existing;
    const request = status(input).finally(() => {
      if (statusInFlight.get(key) === request) statusInFlight.delete(key);
    });
    statusInFlight.set(key, request);
    return request;
  }

  async function preview(input) {
    const args = command(input);
    const { action, host } = input;
    const root = action === 'setup' ? await workspace(input.root) : '';
    const migration = action === 'migrate' ? await planMigration(directory, input, cli.magpie) : null;
    const projects = migration ? migration.projects : action === 'update' ? [] : await checkOwner(host);
    const installed = await cli.locate();
    const download = !installed && args[0] === 'setup' && input.download === true;
    const exe = download ? await cli.download() : requireBinary(installed);
    const change = migration ? dryRun => cli.change(exe, args, root, dryRun, { migration: true }) :
      dryRun => cli.change(exe, args, root, dryRun);
    const report = await change(true);
    const result = { action, host, projects, report };
    if (action !== 'update') checkSetup(report, host);
    if (migration) result.migration = migration.changes;
    if (action === 'update') {
      if (report.status !== 'dry_run') return result;
      if (!/^\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(report.target_version)) throw new RequestError('升级目标版本无效。', 502);
      args.push('--version', report.target_version);
    } else {
      if (!report.dry_run || report.scope !== 'global') throw new RequestError('未收到全局变更预览。', 502);
      if (args[0] === 'setup') {
        const reports = report.reports.map(r => ({ ...r, mode: displayMode(r.mode) }));
        result.report = { ...report, reports };
      }
      if (!migration && !report.reports.some(r => r.host === host && r.actions.length > 0)) return result;
    }
    const id = randomUUID();
    // 页面按当前模式显示，确认时仍逐项核对 CLI 的原始预览。
    pending = { action, host, projects, report, migration, id, change, installed, exe, expires: Date.now() + 300_000 };
    return { ...result, id };
  }

  async function confirm(id) {
    // 仅提交刚才展示的操作。浏览器不能再次传入命令、路径或升级版本。
    const plan = pending;
    if (!plan || plan.id !== id || plan.expires <= Date.now()) {
      throw new RequestError('预览已失效，请重新预览。', 409);
    }
    pending = undefined;
    const { action, host, change, installed, report } = plan;
    if (!plan.migration && action !== 'update' && !isDeepStrictEqual(plan.projects, await checkOwner(host))) {
      throw new RequestError('资源库的项目分配已变化，请重新预览。', 409);
    }
    if (installed !== await cli.locate() || !isDeepStrictEqual(report, await change(true))) {
      throw new RequestError('安装路径或变更计划已更新，请重新预览。', 409);
    }
    if (plan.migration) {
      try {
        return await migrate(directory, cli, plan);
      } finally {
        statusInFlight.clear();
      }
    }
    let applied;
    try {
      applied = await change(false);
    } finally {
      statusInFlight.clear();
    }
    cli.invalidate?.(plan.exe);
    if (action === 'update' && applied.status !== 'updated') {
      throw new RequestError(`升级未完成（${applied.status}），请刷新后检查版本。`, 409);
    }
    return { action, host, report: applied };
  }

  return async function dispatch(route, input) {
    if (!input || Array.isArray(input) || typeof input !== 'object') throw new RequestError('请求需要 JSON 对象。');
    if (route === 'status') return statusRequest(input);
    if (route === 'usage') {
      const root = await workspace(input.root);
      const exe = requireBinary(await cli.locate());
      const { projects } = await loadLibrary();
      return cli.usage(exe, root, projects);
    }
    if (route !== 'preview' && route !== 'confirm') throw new RequestError('接口不存在。', 404);
    if (busy) throw new RequestError('正在处理另一项变更，请稍后重试。', 409);
    busy = true;
    try {
      if (route === 'confirm') return await confirm(input.id);
      pending = undefined;
      return await preview(input);
    } finally {
      busy = false;
    }
  };
}
