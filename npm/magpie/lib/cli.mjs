import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import { access, realpath, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { delimiter, isAbsolute, join } from 'node:path';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const windows = process.platform === 'win32';
const filename = windows ? 'olem.exe' : 'olem';

export class RequestError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

export async function workspace(value) {
  if (value === undefined || value === '') return '';
  if (typeof value !== 'string' || value.includes('\0')) throw new RequestError('项目路径无效。');
  const path = value.replace(/^~(?=[/\\]|$)/, () => homedir());
  if (!isAbsolute(path)) throw new RequestError('请填写 Magpie 所在电脑上的项目绝对路径。');
  try {
    const root = await realpath(path);
    if ((await stat(root)).isDirectory()) return root;
  } catch (error) {
    throw new RequestError(`无法打开项目 ${path}（${error.code}）。`);
  }
  throw new RequestError(`${path} 不是文件夹。`);
}

// 只从插件选项和宿主环境中选取程序。项目路径和页面请求不能指定可执行文件。
export async function findBinary(binary, env = process.env) {
  if (binary) {
    if (typeof binary !== 'string' || !isAbsolute(binary)) throw new RequestError('插件的 binary 选项需要 Olem 可执行文件的绝对路径。');
    try {
      await access(binary, constants.X_OK);
      if ((await stat(binary)).isFile()) return binary;
    } catch (error) {
      throw new RequestError(`无法使用插件指定的 Olem 程序（${error.code}）。请检查 binary 选项。`);
    }
    throw new RequestError('插件的 binary 选项需要指向可执行文件。');
  }
  const home = (windows ? env.USERPROFILE : env.HOME) || homedir();
  const defaults = windows
    ? [join(env.LOCALAPPDATA || join(home, 'AppData', 'Local'), 'olem', 'bin')]
    : [join(home, '.local', 'bin'), join(home, '.cargo', 'bin'), '/opt/homebrew/bin', '/usr/local/bin'];
  const dirs = [...(env.PATH || '').split(delimiter), env.OLEM_INSTALL_DIR, ...defaults];
  for (const dir of new Set(dirs)) {
    if (!dir || !isAbsolute(dir)) continue;
    const path = join(dir, filename);
    try {
      await access(path, constants.X_OK);
      if ((await stat(path)).isFile()) return path;
    } catch (error) {
      if (!['ENOENT', 'ENOTDIR', 'EACCES'].includes(error.code)) throw error;
    }
  }
  return null;
}

// execFile 分开传递所有参数。Bun 和 Node 均直接运行程序，无需 shell。
async function run(program, args, cwd, env, timeout, input) {
  try {
    const operation = execute(program, args, { cwd, env, timeout, maxBuffer: 32 * 1024 * 1024, windowsHide: true });
    const stdin = operation.child.stdin;
    if (input === undefined) {
      stdin?.end();
      return (await operation).stdout;
    }
    // 用标准输入传递项目列表，避免 Windows 的命令行长度限制。
    const sent = new Promise((resolve, reject) => {
      stdin.once('error', reject);
      stdin.end(input, resolve);
    });
    const [result] = await Promise.all([operation, sent]);
    return result.stdout;
  } catch (error) {
    const hint = error.killed ? '命令执行超时' : error.stderr?.trim() || error.code || error.message;
    throw new RequestError(`${args[0]} 执行失败。${String(hint).slice(-2000)}`, 502);
  }
}

async function json(program, args, cwd, env, timeout = 60_000, input) {
  const text = await run(program, [...args, '--json'], cwd, env, timeout, input);
  try {
    return JSON.parse(text);
  } catch {
    throw new RequestError(`${args[0]} 没有返回有效的 JSON，请检查 Olem 版本和路径。`, 502);
  }
}

const supportsOverview = help => help.includes('--global') && help.includes('--projects-stdin');

function object(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new RequestError(`Olem 返回的${label}格式无效，请检查 CLI 版本。`, 502);
  }
  return value;
}

function array(value, label) {
  if (!Array.isArray(value)) throw new RequestError(`Olem 返回的${label}格式无效，请检查 CLI 版本。`, 502);
  return value;
}

function reportObject(value, label) {
  const report = object(value, label);
  if (label === '诊断结果' && !Array.isArray(report.hosts)) {
    throw new RequestError('Olem 诊断结果缺少宿主信息，请检查 CLI 版本。', 502);
  }
  return report;
}

// 项目路径来自 Magpie 资源库。统计只返回汇总字段，不转发样本、日志路径或数据库信息。
function metrics(local) {
  const data = object(local, '本地统计');
  const { event_count, duplicate_read_saved_bytes, log_saved_bytes, expanded_log_bytes,
    spill_read_bytes, net_saved_bytes, redaction_count } = data;
  return { event_count, duplicate_read_saved_bytes, log_saved_bytes, expanded_log_bytes,
    spill_read_bytes, net_saved_bytes, redaction_count };
}

function toolUsage(tools) {
  if (tools === undefined) return undefined;
  return array(tools, '工具使用情况').map(row => {
    const { name, calls, net_saved_tokens, net_saved_bytes, by_host } = object(row, '工具统计');
    return { name, calls, net_saved_tokens, net_saved_bytes, by_host: object(by_host, '工具调用来源') };
  });
}

function projectIssues(overview) {
  const data = object(overview, '全局概览');
  if (!Array.isArray(data.projects) || !Array.isArray(data.issues)) {
    throw new RequestError('Olem 未返回完整的全局概览，请检查 CLI 版本。', 502);
  }
  return data.issues.map(issue => {
    const item = object(issue, '全局问题');
    if (typeof item.kind !== 'string' || (item.worktree_root !== undefined && item.worktree_root !== null && typeof item.worktree_root !== 'string')) {
      throw new RequestError('Olem 返回的全局问题格式无效，请检查 CLI 版本。', 502);
    }
    return { kind: item.kind, root: item.worktree_root };
  });
}

// 只调用启动本插件的 Magpie。show 的输出和命令错误可能带有服务凭据，均不转发给页面。
function createMagpie(directory, env) {
  async function library(args, timeout) {
    const exe = env.MAGPIE_EXE;
    if (!exe || !isAbsolute(exe)) {
      throw new RequestError('未找到当前 Magpie 的命令行程序。请更新 Magpie，或在资源库中手动取消此宿主的分配后再接入。', 409);
    }
    try {
      return await run(exe, ['library', ...args], directory, env, timeout);
    } catch (error) {
      if (!(error instanceof RequestError)) throw error;
      const operation = args[1] === 'agents' ? `更新 ${args[2]} 的分配` : '读取资源库';
      throw new RequestError(`Magpie 无法${operation}。请检查宿主是否已安装、资源库配置和 Magpie 版本。`, 502);
    }
  }
  return {
    async unavailable() {
      // 资源库会保留已卸载宿主的分配，但 agents 命令拒绝为这类宿主恢复分配。
      const status = (await library([], 20_000)).replace(/\x1b\[[\d;]*m/g, '');
      return [...status.matchAll(/(?:→ |, )([^\s,]+) \(not installed here\)/g)].map(match => match[1]);
    },
    async show(name) {
      const output = await library(['mcp', 'show', name], 20_000);
      try { return JSON.parse(output); }
      catch { throw new RequestError('无法核对资源库条目，请更新 Magpie 或手动取消此宿主的分配。', 409); }
    },
    async assign(name, agents) {
      const result = await library(['mcp', 'agents', name, agents.join(',') || 'none'], 0);
      // Magpie 先保存分配再同步宿主。同步出错时也可能返回退出码 0。
      if (/^\s*!/m.test(result.replace(/\x1b\[[\d;]*m/g, ''))) {
        throw new RequestError(`Magpie 同步 ${name} 时报告错误，请检查资源库中的同步状态。`, 409);
      }
    },
  };
}

export function createCli(directory, options, env = process.env) {
  const helpCache = new Map();
  const help = async (exe, command) => {
    // 外部包管理器可能原地替换 CLI。把文件元数据纳入键，避免沿用旧能力说明。
    let info;
    try {
      info = await stat(exe);
    } catch (error) {
      throw new RequestError(`无法读取 Olem 程序状态（${error.code || error.message}）。请刷新后重试。`, 502);
    }
    const signature = `${info.size}:${info.mtimeMs}`;
    const key = `${exe}\0${command}\0${signature}`;
    for (const old of helpCache.keys()) {
      if (old.startsWith(`${exe}\0${command}\0`) && old !== key) helpCache.delete(old);
    }
    if (!helpCache.has(key)) {
      const request = run(exe, [command, '--help'], directory, env, 10_000).catch(error => {
        helpCache.delete(key);
        throw error;
      });
      helpCache.set(key, request);
    }
    return helpCache.get(key);
  };
  return {
    magpie: createMagpie(directory, env),
    locate: () => findBinary(options.binary, env),
    async download() {
      if (!process.versions.bun) throw new RequestError('请从 Magpie 的 Bun 宿主中安装 Olem。');
      // 只在用户选择首次安装后下载。随后直接调用原生程序，避免 bunx 临时的 PATH
      // 让 setup 误把缓存目录当成永久的安装目录。
      const args = ['x', '--bun', '--package', '@olemer/cli@latest', 'olem', 'doctor', '--root', directory];
      const report = object(await json(process.execPath, args, directory, env, 120_000), '下载结果');
      if (!report.current_exe || !isAbsolute(report.current_exe)) throw new RequestError('下载后未找到 Olem 可执行文件。', 502);
      return report.current_exe;
    },
    async doctor(exe, root, projects = []) {
      if (root) return reportObject(await json(exe, ['doctor', '--root', root], directory, env), '诊断结果');
      const text = await help(exe, 'doctor');
      if (!supportsOverview(text)) return reportObject(await json(exe, ['doctor', '--root', directory], directory, env), '诊断结果');
      const report = reportObject(await json(exe, ['doctor', '--global', '--projects-stdin'], directory, env, 60_000, JSON.stringify(projects)), '诊断结果');
      const issues = projectIssues(report.overview);
      report.overview = {
        running_daemons: report.overview.running_daemons,
        projects: report.overview.projects.map(({ worktree_root, daemon_running, daemon_version, daemon_pid, daemon_up_to_date, daemon_error }) =>
          ({ root: worktree_root, daemon_running, daemon_version, daemon_pid, daemon_up_to_date, daemon_error: Boolean(daemon_error) })),
        issues,
      };
      return report;
    },
    async usage(exe, root, projects = []) {
      const text = await help(exe, 'gain');
      const global = supportsOverview(text);
      if (!root && !global) {
        throw new RequestError('当前 CLI 尚不支持全局统计。请检查更新，或筛选单个项目查看。', 409);
      }
      const args = root ? ['gain', '--root', root] : ['gain', '--global'];
      if (text.includes('--discover')) args.push('--discover');
      if (global) args.push('--projects-stdin');
      const data = reportObject(await json(exe, args, directory, env, 180_000, global ? JSON.stringify(projects) : undefined), '用量报告');
      const estimated = object(data.estimated, '估算结果');
      const measured = array(data.measured, '实测结果');
      const missing = array(data.missing, '缺失宿主列表');
      const { bytes_per_token, net_saved_tokens } = estimated;
      const result = {
        root: data.worktree_root || '', ...metrics(data.local_olem), bytes_per_token, net_saved_tokens,
        tools: toolUsage(data.tools), coverage: data.discovery?.hosts, supportsOverview: global,
        measured: measured.map(item => {
          const value = object(item, '实测结果');
          return (({ host, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, entries_measured }) =>
            ({ host, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, entries_measured }))(value);
        }),
        missing: missing.map(item => {
          const value = object(item, '缺失宿主');
          if (typeof value.host !== 'string') throw new RequestError('Olem 返回的缺失宿主格式无效，请检查 CLI 版本。', 502);
          return value.host;
        }),
      };
      if (!root) {
        result.issues = projectIssues(data.overview);
        const overview = object(data.overview, '全局概览');
        const projectsData = array(overview.projects, '项目列表');
        result.projects = projectsData.map(item => {
          const project = object(item, '项目统计');
          const local = project.local_olem;
          return {
            root: project.worktree_root,
            ...(local ? metrics(local) : {}),
            net_saved_tokens: project.net_saved_tokens,
            bytes_per_token,
            tools: toolUsage(project.tools), coverage: project.coverage,
            missing: local ? [] : ['olem'],
          };
        });
      }
      return result;
    },
    change(exe, args, root, dryRun, { migration = false } = {}) {
      const argv = dryRun ? [...args, '--dry-run'] : args;
      // 不因页面关闭或等待超时而中断正在提交的配置事务。
      const settings = migration ? { ...env, OLEM_NO_PATH_UPDATE: '1' } : env;
      return json(exe, argv, args[0] === 'setup' && root ? root : directory, settings, dryRun ? 90_000 : 0);
    },
    invalidate(exe) {
      for (const key of helpCache.keys()) if (key.startsWith(`${exe}\0`)) helpCache.delete(key);
    },
  };
}
