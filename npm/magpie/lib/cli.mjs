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
async function run(program, args, cwd, env, timeout) {
  try {
    const operation = execute(program, args, { cwd, env, timeout, maxBuffer: 32 * 1024 * 1024, windowsHide: true });
    operation.child.stdin?.end();
    return (await operation).stdout;
  } catch (error) {
    const hint = error.killed ? '命令执行超时' : error.stderr?.trim() || error.code || error.message;
    throw new RequestError(`${args[0]} 执行失败。${String(hint).slice(-2000)}`, 502);
  }
}

async function json(program, args, cwd, env, timeout = 60_000) {
  const text = await run(program, [...args, '--json'], cwd, env, timeout);
  try {
    return JSON.parse(text);
  } catch {
    throw new RequestError(`${args[0]} 没有返回有效的 JSON，请检查 Olem 版本和路径。`, 502);
  }
}

export function createCli(directory, options, env = process.env) {
  return {
    locate: () => findBinary(options.binary, env),
    async download() {
      if (!process.versions.bun) throw new RequestError('请从 Magpie 的 Bun 宿主中安装 Olem。');
      // 只在用户选择首次安装后下载。随后直接调用原生程序，避免 bunx 临时的 PATH
      // 让 setup 误把缓存目录当成永久的安装目录。
      const args = ['x', '--bun', '--package', '@olemer/cli@latest', 'olem', 'doctor', '--root', directory];
      const report = await json(process.execPath, args, directory, env, 120_000);
      if (!report.current_exe || !isAbsolute(report.current_exe)) throw new RequestError('下载后未找到 Olem 可执行文件。', 502);
      return report.current_exe;
    },
    doctor: (exe, root) => json(exe, ['doctor', '--root', root || directory], directory, env),
    async usage(exe, root) {
      const help = await run(exe, ['gain', '--help'], directory, env, 10_000);
      const args = ['gain', '--root', root];
      if (help.includes('--discover')) args.push('--discover');
      const data = await json(exe, args, directory, env, 180_000);
      // 不向页面提供会话样本、模型调用明细、日志路径和数据库位置。
      const { event_count, duplicate_read_saved_bytes, log_saved_bytes, expanded_log_bytes,
        spill_read_bytes, net_saved_bytes, redaction_count } = data.local_olem;
      const { bytes_per_token, net_saved_tokens } = data.estimated;
      return {
        root: data.worktree_root, event_count, duplicate_read_saved_bytes, log_saved_bytes,
        expanded_log_bytes, spill_read_bytes, net_saved_bytes, redaction_count, bytes_per_token, net_saved_tokens,
        coverage: data.discovery?.hosts,
        measured: data.measured.map(({ host, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, entries_measured }) =>
          ({ host, input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, entries_measured })),
        missing: data.missing.map(({ host }) => host),
      };
    },
    change(exe, args, root, dryRun) {
      const argv = dryRun ? [...args, '--dry-run'] : args;
      // 不因页面关闭或等待超时而中断正在提交的配置事务。
      return json(exe, argv, args[0] === 'setup' && root ? root : directory, env, dryRun ? 90_000 : 0);
    },
  };
}
