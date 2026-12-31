// 两个 olem 二进制在同一仓库上的 MCP 延迟对照，不调用宿主或模型。
// 失败运行仍保留在 JSON 报告，顺序由 --seed 随机决定且可复现。
import {spawn, execFileSync} from 'node:child_process';
import {cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync} from 'node:fs';
import {isAbsolute, join, relative, resolve, sep} from 'node:path';
import {tmpdir} from 'node:os';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual} from 'node:util';
import {testCacheEnv} from './test-cache.mjs';
import {analyzeResponse, assertOutsideRepos, checkReportPath, isComplete, measuredRows, parseRequired,
  percentile, positiveIntegerOption, summarize, writeReport} from './bench-real-slices.mjs';

const usage = `用法:
  node scripts/bench-mcp-ab.mjs [选项] <旧 olem> <新 olem> <仓库> <次数> 'olem_explore={...}' ...

选项:
  --cold                 在无索引的临时副本上只测首次调用（仅 Git 仓库）
  --daemon               在临时副本上走默认守护进程，默认直连（仅 Git 仓库）
  --edit=<JSON>          预热后改动临时副本的一个文件，指定 path、from、to
  --rotate=<调用>        与同一个工具的等价请求轮换
  --repo-b=<副本>        新版使用另一份仓库副本
  --rounds=<次数>        交错轮数，默认 3
  --seed=<整数>          先后顺序的可复现随机种子，默认使用当前时间
  --timeout-ms=<毫秒>    单次工具 RPC 超时，默认 120000；初始化超时至少 5000
  --required=<路径>:<行>  每次测量必须实际返回的源码行，可重复指定
  --score=<文件>         可选评分输入路径，必须位于所有被测仓库之外
  --report=<文件>        把逐轮结果写入 JSON。文件必须位于所有被测仓库之外
  --help                 显示帮助`;

const argv = process.argv.slice(2);
const required = [];
let daemon = false, edit, rotate, cold = false, repoB, rounds = 3, timeoutMs = 120_000, seed = Date.now() >>> 0, scorePath, reportPath;
while (argv[0]?.startsWith('--')) {
  const flag = argv.shift();
  if (flag === '--help') { console.log(usage); process.exit(0); }
  if (/^--[^=]+=$/.test(flag)) throw new Error(`选项缺少值: ${flag}`);
  if (flag === '--cold') cold = true;
  else if (flag === '--daemon') daemon = true;
  else if (flag.startsWith('--edit=')) edit = JSON.parse(flag.slice(7));
  else if (flag.startsWith('--rotate=')) rotate = flag.slice(9);
  else if (flag.startsWith('--repo-b=')) repoB = flag.slice('--repo-b='.length);
  else if (flag.startsWith('--rounds=')) rounds = positiveIntegerOption(flag.slice('--rounds='.length), '--rounds');
  else if (flag.startsWith('--seed=')) seed = parseSeed(flag.slice('--seed='.length));
  else if (flag.startsWith('--timeout-ms=')) timeoutMs = positiveIntegerOption(flag.slice('--timeout-ms='.length), '--timeout-ms');
  else if (flag.startsWith('--required=')) required.push(parseRequired(flag.slice('--required='.length)));
  else if (flag.startsWith('--score=')) scorePath = resolve(flag.slice('--score='.length));
  else if (flag.startsWith('--report=')) reportPath = resolve(flag.slice('--report='.length));
  else throw new Error(`未知选项 ${flag}\n\n${usage}`);
}
const [binAArg, binBArg, repoAArg, repsArg, ...calls] = argv;
const repoA = repoAArg && resolve(repoAArg);
const reps = positiveIntegerOption(repsArg, '次数');
if (!binAArg || !binBArg || !repoA || timeoutMs > 2_147_483_647 || calls.length === 0) {
  throw new Error(`${usage}\n\n参数无效`);
}
const binA = resolveBinary(binAArg), binB = resolveBinary(binBArg);
if (!statSync(repoA).isDirectory()) throw new Error(`仓库必须是目录: ${repoA}`);
repoB = repoB ? resolve(repoB) : undefined;
if (repoB && !statSync(repoB).isDirectory()) throw new Error(`副本必须是目录: ${repoB}`);
if ((cold || daemon) && (!isGitFixture(repoA) || (repoB && !isGitFixture(repoB)))) {
  throw new Error('--cold 和 --daemon 仅支持 Git 仓库；非 Git 工作区的索引与守护进程状态在外部缓存目录，无法按 .git 隔离清理');
}
const protectedPaths = [repoA, ...(repoB ? [repoB] : [])];
if (scorePath) assertOutsideRepos(scorePath, protectedPaths);
if (reportPath) checkReportPath(reportPath, protectedPaths);
assertOutsideRepos(tmpdir(), protectedPaths);
if (edit !== undefined && (cold || typeof edit?.path !== 'string' || !edit.path || isAbsolute(edit.path) ||
    edit.path.split(/[/\\]/).some(part => part === '..' || part.toLowerCase() === '.git') || typeof edit.from !== 'string' ||
    !edit.from || typeof edit.to !== 'string' || edit.from === edit.to)) {
  throw new Error('--edit 要求 path、非空 from、不同的 to，不能与 --cold 同用');
}
function parseCall(call) {
  const eq = call.indexOf('=');
  if (eq < 0 || !/^olem_[\w-]+$/.test(call.slice(0, eq))) throw new Error(`无效的 MCP 调用: ${call}`);
  const args = JSON.parse(call.slice(eq + 1));
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw new Error('MCP 工具参数必须是 JSON 对象');
  return {name: call.slice(0, eq), arguments: args};
}
const alternate = rotate && parseCall(rotate);
for (const call of calls) {
  const params = parseCall(call);
  if (alternate && params.name !== alternate.name)
    throw new Error('--rotate 必须调用同一个工具');
}
const initialSeed = seed;
const env = {...process.env, ...testCacheEnv()};
// Git 钩子可能把原仓库的索引或 common-dir 传给子进程。
for (const key of Object.keys(env)) if (key.startsWith('GIT_')) delete env[key];

function parseSeed(value) {
  if (!/^\d+$/.test(value)) throw new Error(`--seed 必须是非负整数: ${value}`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new Error(`--seed 超出安全整数范围: ${value}`);
  return parsed >>> 0;
}
// spawn/stop 以被测副本为 cwd，带路径分隔符的相对二进制必须先按调用目录解析。
function resolveBinary(value) {
  if (!/[/\\]/.test(value)) return value;
  const abs = resolve(value);
  if (!existsSync(abs)) throw new Error(`二进制不存在: ${abs}`);
  return realpathSync(abs);
}
function isGitFixture(source) {
  return existsSync(join(source, '.git'));
}
function csv(value) {
  const text = String(value ?? '');
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}
function nextRandom() { seed = (Math.imul(1664525, seed) + 1013904223) >>> 0; return seed / 2 ** 32; }
function jsonContent(text) {
  if (!text.trimStart().startsWith('{')) return;
  try { return JSON.parse(text); } catch { return undefined; } // MCP 文本也可能是一段源码。
}
function truncationNotice(line) {
  // 源码行中的提示字样不参与判定。
  if (/^\s*\d+(?:\||:)/.test(line)) return false;
  const notice = line.trimStart().replace(/^(?:…|\.\.\.)\s*/, '');
  return /^\[(?:exec log |verify log |git output |svn output )?truncated\b/i.test(notice) ||
    /^\[(?:Results shortened for budget|deferred \(budget\)|outlines trimmed \(budget\)|Some cache notices omitted)/.test(notice) ||
    /^\[(?:q#\d+:[^\]]*\(budget\)|Indexed calls:.*?, truncated\])/.test(notice) ||
    /^(?:\+\d+ more lines \(budget\)|\(\+\d+ more .* omitted to fit )/.test(notice) ||
    /^=== Matches .* total=\d+\+\] ===$/.test(notice) ||
    /^(?:host.{0,40}truncat|truncated to|output budget|response cap)/i.test(notice);
}
function classify(resp) {
  const result = resp.result;
  const items = Array.isArray(result?.content) ? result.content : [];
  const error = JSON.stringify(resp.error ?? result?.error ?? (result?.isError && result) ?? '');
  let runtime = /runtime_error|code mode|promise/i.test(error);
  let timeout = /timed[_ ]out|timeout|超时/i.test(error);
  let host = result?.truncated === true || result?._meta?.truncated === true || result?.structuredContent?.truncated === true ||
    /truncated to|host.{0,40}truncat|output budget|response cap/i.test(error);
  let codemode = false;
  for (const item of items) {
    if (typeof item?.text !== 'string') continue;
    const value = jsonContent(item.text);
    if (value) {
      codemode ||= value.truncated === true;
      runtime ||= value.status === 'runtime_error';
      timeout ||= /^timed_out_/.test(value.status);
      continue;
    }
    host ||= item.text.split(/\r?\n/).some(truncationNotice);
  }
  return {host_truncated: host, codemode_truncated: codemode, runtime_error: runtime, timeout};
}
function sampleError(sample, backendError) {
  if (sample.daemon_error) return sample.daemon_error;
  if (sample.process_error) return sample.process_error;
  if (sample.wrong_backend) return backendError;
  if (sample.cache_only) return '仅有缓存提示';
  if (sample.required_coverage?.missing.length) return '缺失必需源码行';
  if (sample.timeout) return '工具超时';
  if (sample.runtime_error) return '工具运行失败';
  return '输出被截断';
}
function comparableResponse(sample) {
  // 只处理已知工具的计时输出。保留完整信封、内容块边界、警告以及源码中的同名字段。
  const response = JSON.parse(sample.raw_response);
  for (const item of response.result.content) {
    if (typeof item.text !== 'string') continue;
    if (sample.input.name === 'olem_code_mode') {
      const value = jsonContent(item.text);
      if (typeof value?.output === 'string' && typeof value.status === 'string' && typeof value.duration_ms === 'number') {
        value.duration_ms = 0;
        item.text = JSON.stringify(value);
      }
    } else if (['olem_verify', 'olem_exec', 'olem_apply'].includes(sample.input.name)) {
      item.text = item.text.replace(/^timing_ms queue=\d+ scan=\d+ snapshot=\d+ dependency_check=\d+ dependency_sync=\d+ command=\d+ logs=\d+$/gm, 'timing_ms');
    }
  }
  return response;
}
function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error(`${label} 超时 (${ms} ms)`), {code: 'ETIMEDOUT'})), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
function runBinSync(bin, args, options) {
  if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(bin)) {
    return execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', bin, ...args], options);
  }
  return execFileSync(bin, args, options);
}

// All destructive setup stays in a disposable copy, even for a self-comparison.
const COPY_SKIP_TOP = new Set(['node_modules', 'target', 'dist', 'build', '.venv', 'venv', '__pycache__', '.next']);
function fixture(source, target) {
  const git = (...args) => execFileSync('git', ['-C', source, ...args], {env, encoding: 'utf8', maxBuffer: 128 << 20});
  if (!isGitFixture(source)) {
    cpSync(source, target, {
      recursive: true,
      verbatimSymlinks: true,
      filter: src => {
        const rel = relative(source, src);
        return rel === '' || rel.includes(sep) || !COPY_SKIP_TOP.has(rel);
      },
    });
    return target;
  }
  git('clone', '--local', '--quiet', '--no-checkout', source, target);
  execFileSync('git', ['-C', target, 'reset', '--mixed', '--quiet'], {env});
  for (const name of git('ls-files', '--cached', '--others', '--exclude-standard', '-z').split('\0')) {
    if (!name) continue;
    const file = join(source, name);
    const st = lstatSync(file, {throwIfNoEntry: false});
    if (st && !st.isDirectory()) cpSync(file, join(target, name), {verbatimSymlinks: true});
  }
  return target;
}
// 与 olem_proto::git::RepoIdentity::olem_data_dir 对齐：common_dir/olem，兼容 linked worktree。
const dataDirCache = new Map();
function olemDataDir(repo) {
  const cached = dataDirCache.get(repo);
  if (cached) return cached;
  const raw = execFileSync('git', ['-C', repo, 'rev-parse', '--git-common-dir'], {env, encoding: 'utf8'}).trim();
  const commonDir = realpathSync(isAbsolute(raw) ? raw : resolve(repo, raw));
  if (commonDir !== join(realpathSync(repo), '.git')) throw new Error('临时副本的 Git 数据目录不在副本内');
  const dir = join(commonDir, 'olem');
  dataDirCache.set(repo, dir);
  return dir;
}
function readDaemonLogSince(logs, previous) {
  const slices = [];
  const current = lstatSync(logs, {throwIfNoEntry: false});
  const rotated = lstatSync(logs + '.1', {throwIfNoEntry: false});
  // 轮转后新文件可能比旧文件还大，需要同时检查文件标识和偏移。
  const sameFile = stat => stat && previous && stat.dev === previous.dev && stat.ino === previous.ino;
  if (rotated && (sameFile(rotated) || !previous)) {
    slices.push({path: logs + '.1', from: previous?.size ?? 0});
  }
  if (current) {
    const from = sameFile(current) && current.size >= previous.size ? previous.size : 0;
    slices.push({path: logs, from});
  }
  const lines = [];
  for (const {path, from} of slices) {
    const buf = readFileSync(path);
    lines.push(...buf.subarray(Math.min(from, buf.length)).toString('utf8').split('\n'));
  }
  const records = [];
  let skipped = 0;
  for (const line of lines) {
    if (!line.trim()) continue;
    try {
      const value = JSON.parse(line);
      if (value && typeof value === 'object') records.push(value);
      else skipped++;
    } catch {
      skipped++;
    }
  }
  return {records, skipped};
}
function prepareEdit(repo) {
  const path = realpathSync(resolve(repo, edit.path));
  const rel = relative(realpathSync(repo), path);
  if (!rel || rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel) || rel.toLowerCase().split(sep).includes('.git') ||
      !lstatSync(path).isFile())
    throw new Error('改动文件必须在临时工作树内');
  const bytes = readFileSync(path);
  const before = bytes.toString('utf8');
  if (!bytes.equals(Buffer.from(before))) throw new Error('改动文件必须是 UTF-8 文本');
  if (!before.includes(edit.from) || before.indexOf(edit.from) !== before.lastIndexOf(edit.from)) throw new Error('from 必须在文件中恰好出现一次');
  const after = before.replace(edit.from, () => edit.to);
  return change => writeFileSync(path, change ? after : bytes);
}
const elapsed = start => Number(process.hrtime.bigint() - start) / 1e6;
const pendingDaemonRepos = new Set();

async function measure(bin, repo, call) {
  const dataDir = daemon || cold ? olemDataDir(repo) : null;
  const logs = dataDir ? join(dataDir, 'daemon.jsonl') : null;
  const daemonJson = dataDir ? join(dataDir, 'daemon.json') : null;
  const previous = daemon && lstatSync(logs, {throwIfNoEntry: false});
  const change = edit && prepareEdit(repo);
  if (daemon) pendingDaemonRepos.add(repo);
  const mcpArgs = ['mcp', ...(daemon ? [] : ['--direct']), '--host', 'claude', '--root', repo];
  const isWinBatch = process.platform === 'win32' && /\.(cmd|bat)$/i.test(bin);
  const options = {cwd: repo, env, stdio: ['pipe', 'pipe', 'pipe']};
  const start = process.hrtime.bigint();
  const child = isWinBatch
    ? spawn(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', bin, ...mcpArgs], options)
    : spawn(bin, mcpArgs, options);
  let processError, stderr = '', fallback = false;
  child.stderr.on('data', chunk => {
    const text = stderr + chunk;
    fallback ||= /falling back to direct mode|mcp_daemon_fallback_direct/i.test(text);
    stderr = text.slice(-2000);
  });
  child.stdin.on('error', error => { processError = error; });
  child.on('error', error => { processError = error; });
  const exited = new Promise(resolveExit => child.on('close', (code, signal) => resolveExit({code, signal})));
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  let nextId = 0;
  const rpc = async (method, params) => {
    const id = nextId++;
    const frame = JSON.stringify({jsonrpc: '2.0', id, method, params}) + '\n';
    const sent = process.hrtime.bigint();
    child.stdin.write(frame);
    for (;;) {
      const {value, done} = await lines.next();
      const ms = elapsed(sent);
      if (done) throw processError ?? new Error(`${bin} 提前退出 ${stderr}`);
      let msg;
      try {
        msg = JSON.parse(value);
        if (msg?.method && msg.id === undefined) continue;
        if (msg?.id !== id || msg.jsonrpc !== '2.0') throw new Error(`无效 RPC 响应，预期 id=${id}`);
      } catch (error) {
        throw Object.assign(error, {raw_response: value, ms});
      }
      return {msg, ms, raw_response: value, response_bytes: Buffer.byteLength(value)};
    }
  };
  const params = parseCall(call);
  const expectedSamples = cold ? 1 : reps;
  const samples = [];
  const result = {ok: false, ms: null, body: '', error: '', samples,
    host_truncated: false, codemode_truncated: false, runtime_error: false, timeout: false};
  try {
    await new Promise((ready, fail) => child.once('spawn', ready).once('error', fail));
    result.spawn_ms = elapsed(start);
    const init = await withTimeout(rpc('initialize', {protocolVersion: '2025-03-26', capabilities: {}, clientInfo: {name: 'bench', version: '0'}}), Math.max(timeoutMs, 5000), 'initialize');
    result.initialize_ms = init.ms;
    result.initialize_response = init.raw_response;
    if (init.msg.error || !init.msg.result) throw new Error(`initialize 失败: ${init.raw_response.slice(0, 500)}`);
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    const invoke = async (input, phase) => {
      const started = process.hrtime.bigint();
      let reply;
      try {
        reply = await withTimeout(rpc('tools/call', input), timeoutMs, input.name);
      } catch (error) {
        samples.push({phase, input, ok: false, ms: error.ms ?? elapsed(started), body: '',
          raw_response: error.raw_response ?? null, response_bytes: error.raw_response == null ? null : Buffer.byteLength(error.raw_response),
          error: error.message, timeout: error.code === 'ETIMEDOUT'});
        throw error;
      }
      const {msg, ...wire} = reply;
      const body = JSON.stringify(msg.result ?? msg.error ?? msg);
      const content = msg.result?.content;
      const ok = !msg.error && !msg.result?.error && !msg.result?.isError &&
        Array.isArray(content) && content.length > 0 && content.every(item => item && typeof item === 'object' &&
          (item.type !== 'text' || typeof item.text === 'string'));
      const classification = classify(msg);
      const sample = {phase, input, ok, ...wire, body, error: ok ? '' : body.slice(0, 500), ...classification};
      samples.push(sample);
      if (ok && (required.length || body.includes('cache_hit=true') || body.includes('[Cache Hit]'))) {
        const analysis = analyzeResponse(body, required);
        sample.cache_only = analysis.cache_only;
        if (required.length && phase === 'sample') sample.required_coverage = analysis;
      }
      if (!ok && phase !== 'sample') throw new Error(`${phase} 失败: ${sample.error}`);
      return sample;
    };
    if (!cold) for (let i = 0; i < 5; i++) await invoke(params, 'warmup');
    for (let i = 0; i < expectedSamples; i++) {
      if (change && i) await invoke(params, 'reset');
      try {
        if (change) change(true);
        const sample = await invoke(i % 2 && alternate ? alternate : params, 'sample');
        if (sample.ok) result.body = sample.body;
      } finally {
        if (change) change(false);
      }
    }
  } catch (error) {
    result.error = String(error.message ?? error);
    result.timeout = error.code === 'ETIMEDOUT';
    if (error.raw_response && !result.initialize_response) result.initialize_response = error.raw_response;
  } finally {
    child.stdin.end();
    const timer = setTimeout(() => child.kill('SIGKILL'), 2500);
    const exit = await exited;
    clearTimeout(timer);
    if (exit.code !== 0 || processError) {
      result.process_error = `MCP 退出异常 ${processError?.message ?? exit.signal ?? exit.code} ${stderr}`;
      result.error ||= result.process_error;
    }
  }
  result.backend = 'direct';
  if (daemon) {
    // 先停守护进程再读日志，保证日志刷盘且不会在读取期间继续追加。
    let stopError = '';
    try {
      runBinSync(bin, ['stop', '--root', repo], {
        cwd: repo, env, timeout: Math.min(timeoutMs, 20_000),
        stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', maxBuffer: 16 << 20,
      });
    } catch (error) {
      stopError = String(error.message ?? error);
    }
    if (!stopError && !existsSync(daemonJson)) {
      pendingDaemonRepos.delete(repo);
    } else {
      result.process_error = `守护进程未确认停止: ${stopError || 'daemon.json 仍存在'}`;
      result.error = [result.error, result.process_error].filter(Boolean).join('; ');
    }
    const {records: allRecords, skipped} = readDaemonLogSince(logs, previous);
    const records = allRecords.filter(r => r.tool === params.name);
    const worktree = realpathSync(repo);
    const matched = records.length > 0 && records.length === samples.length &&
      records.every(r => r.worktree === worktree && Number.isSafeInteger(r.req_id) && typeof r.status === 'string') &&
      new Set(records.map(r => `${r.pid}:${r.req_id}`)).size === records.length;
    result.backend = fallback ? 'fallback' : matched ? 'daemon' : 'unknown';
    result.daemon_records = records.length;
    if (skipped) result.daemon_log_skipped_lines = skipped;
    if (result.backend === 'daemon') {
      samples.forEach((s, i) => {
        s.daemon = records[i];
        if (records[i].status !== 'ok') s.daemon_error = records[i].error_code || records[i].status;
      });
    } else {
      result.wrong_backend = true;
      result.daemon_record_mismatch = !matched;
      result.daemon_log_records = records;
      result.error ||= `预期守护进程，实际后端 ${result.backend}，日志 ${records.length}/${samples.length}`;
    }
  }
  for (const sample of samples) {
    sample.backend = result.backend;
    sample.wrong_backend = Boolean(result.wrong_backend);
    if (result.process_error) sample.process_error = result.process_error;
    sample.complete = isComplete(sample);
    if (sample.phase === 'sample' && !sample.complete) sample.error ||= sampleError(sample, result.error);
  }
  const measured = samples.filter(s => s.phase === 'sample');
  for (const flag of ['host_truncated', 'codemode_truncated', 'runtime_error', 'timeout']) {
    result[flag] ||= (measured.length ? measured : samples).some(s => s[flag]);
  }
  const ms = measured.filter(s => s.complete).map(s => s.ms);
  result.ms = percentile(ms, 0.5);
  result.p95_ms = percentile(ms, 0.95);
  result.ok = !result.error && ms.length === expectedSamples;
  if (!result.ok) result.error ||= measured.find(s => !s.complete)?.error || `样本数不足: ${ms.length}/${expectedSamples}`;
  return result;
}

const root = (cold || edit || daemon) && mkdtempSync(join(tmpdir(), 'olem-bench-'));
const repos = {old: repoA, new: repoB ?? repoA};
const rows = [], summary = [];
let fatalError;
try {
  if (root) {
    for (const arm of Object.keys(repos)) repos[arm] = fixture(repos[arm], join(root, arm));
  }
  console.log('call,old_ms,new_ms,speedup,identical_output,old_failures,new_failures,host_truncated,codemode_truncated,runtime_error,old_error,new_error,old_p95_ms,new_p95_ms,old_sample_failures,new_sample_failures');
  const expectedSamples = cold ? 1 : reps;
  for (const call of calls) {
    const callRows = [];
    let identical = true;
    for (let round = 1; round <= rounds; round++) {
      const firstNew = nextRandom() < 0.5;
      const order = firstNew ? [[binB, 'new'], [binA, 'old']] : [[binA, 'old'], [binB, 'new']];
      const roundResults = new Map();
      for (const [bin, arm] of order) {
        const repo = repos[arm];
        if (cold) rmSync(olemDataDir(repo), {recursive: true, force: true, maxRetries: 5, retryDelay: 50});
        const result = {call, round, arm, ...await measure(bin, repo, call)};
        rows.push(result);
        callRows.push(result);
        roundResults.set(arm, result);
        if (pendingDaemonRepos.has(repo)) throw new Error(result.error);
      }
      const oldResult = roundResults.get('old'), newResult = roundResults.get('new');
      const oldSamples = oldResult.samples.filter(s => s.phase === 'sample');
      const newSamples = newResult.samples.filter(s => s.phase === 'sample');
      const same = oldResult.ok && newResult.ok &&
        oldSamples.length === expectedSamples && newSamples.length === expectedSamples &&
        oldSamples.every((sample, i) => isDeepStrictEqual(sample.input, newSamples[i].input) &&
          isDeepStrictEqual(comparableResponse(sample), comparableResponse(newSamples[i])));
      oldResult.identical_output = newResult.identical_output = same;
      if (!same) identical = false;
    }
    const {old, new: newer} = summarize(measuredRows(callRows));
    summary.push({call, identical_output: identical, old, new: newer});
    const oldFailure = callRows.find(x => x.arm === 'old' && !x.ok);
    const newFailure = callRows.find(x => x.arm === 'new' && !x.ok);
    const speedup = identical && newer.median_ms > 0 ? (old.median_ms / newer.median_ms).toFixed(2) : '';
    console.log([csv(call), old.median_ms?.toFixed(2) ?? '', newer.median_ms?.toFixed(2) ?? '', speedup, identical,
      old.round_failures, newer.round_failures, callRows.some(x => x.host_truncated), callRows.some(x => x.codemode_truncated),
      callRows.some(x => x.runtime_error), csv(oldFailure?.error), csv(newFailure?.error),
      old.p95_ms?.toFixed(2) ?? '', newer.p95_ms?.toFixed(2) ?? '', old.failures, newer.failures].join(','));
  }
} catch (error) {
  fatalError = error;
} finally {
  let keepRoot = false;
  for (const repo of pendingDaemonRepos) {
    for (const bin of [...new Set([binA, binB])]) {
      try {
        runBinSync(bin, ['stop', '--root', repo], {cwd: repo, env, timeout: 15_000, stdio: 'ignore'});
      } catch { /* best effort cleanup */ }
      if (!existsSync(join(olemDataDir(repo), 'daemon.json'))) break;
    }
    if (existsSync(join(olemDataDir(repo), 'daemon.json'))) keepRoot = true;
  }
  try {
    if (reportPath) writeReport(reportPath, {
      seed: initialSeed, cold, daemon, edit: edit ?? null, rotate: rotate ?? null, rounds, reps, required,
      repo_a: repoA, repo_b: repoB ?? null, score_path: scorePath ?? null,
      ...(fatalError ? {error: String(fatalError.message ?? fatalError)} : {}),
      rows, summary,
    });
  } finally {
    if (keepRoot) console.error(`警告：临时副本的守护进程未能停止，保留目录以便排查: ${root}`);
    else if (root) rmSync(root, {recursive: true, force: true, maxRetries: 5, retryDelay: 50});
  }
}
if (fatalError) throw fatalError;
