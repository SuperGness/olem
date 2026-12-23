// 两个 olem 二进制在同一仓库上的 MCP 直连延迟对照，不调用宿主或模型。
// 失败运行仍保留在 JSON 报告，顺序由 --seed 随机决定且可复现。
import {spawn} from 'node:child_process';
import {existsSync, mkdirSync, realpathSync, rmSync, writeFileSync} from 'node:fs';
import {isAbsolute, join, relative, resolve, sep} from 'node:path';
import {createInterface} from 'node:readline';
import {testCacheEnv} from './test-cache.mjs';

const usage = `用法:
  node scripts/bench-mcp-ab.mjs [选项] <旧 olem> <新 olem> <仓库> <次数> 'olem_explore={...}' ...

选项:
  --cold                 每次调用前删除仓库索引，只测首次调用
  --repo-b=<副本>        新版使用另一份仓库副本
  --rounds=<次数>        交错轮数，默认 3
  --seed=<整数>          先后顺序的可复现随机种子，默认使用当前时间
  --timeout-ms=<毫秒>    单次 RPC 超时，默认 120000
  --score=<文件>         可选评分输入路径，必须位于所有被测仓库之外
  --report=<文件>        把逐轮结果写入 JSON。文件必须位于所有被测仓库之外
  --help                 显示帮助`;

const argv = process.argv.slice(2);
let cold = false, repoB, rounds = 3, timeoutMs = 120_000, seed = Date.now() >>> 0, scorePath, reportPath;
while (argv[0]?.startsWith('--')) {
  const flag = argv.shift();
  if (flag === '--help') { console.log(usage); process.exit(0); }
  if (flag === '--cold') cold = true;
  else if (flag.startsWith('--repo-b=')) repoB = flag.slice('--repo-b='.length);
  else if (flag.startsWith('--rounds=')) rounds = Number(flag.slice('--rounds='.length));
  else if (flag.startsWith('--seed=')) seed = parseSeed(flag.slice('--seed='.length));
  else if (flag.startsWith('--timeout-ms=')) timeoutMs = Number(flag.slice('--timeout-ms='.length));
  else if (flag.startsWith('--score=')) scorePath = resolve(flag.slice('--score='.length));
  else if (flag.startsWith('--report=')) reportPath = resolve(flag.slice('--report='.length));
  else throw new Error(`未知选项 ${flag}\n\n${usage}`);
}
const [binA, binB, repoAArg, repsArg, ...calls] = argv;
const repoA = repoAArg && resolve(repoAArg);
const reps = Number(repsArg);
if (!binA || !binB || !repoA || !Number.isInteger(reps) || reps < 1 || !Number.isInteger(rounds) || rounds < 1 ||
    !Number.isFinite(timeoutMs) || timeoutMs < 1 || calls.length === 0 || calls.some(c => !/^olem_[\w-]+=\{/.test(c))) {
  throw new Error(`${usage}\n\n参数无效`);
}
repoB = repoB ? resolve(repoB) : undefined;
if (repoB && !existsSync(repoB)) throw new Error(`副本不存在: ${repoB}`);
const protectedPaths = [repoA, ...(repoB ? [repoB] : [])];
if (scorePath) assertOutsideRepos(scorePath, protectedPaths);
if (reportPath) assertOutsideRepos(reportPath, protectedPaths);
const initialSeed = seed;
const env = {...process.env, ...testCacheEnv()};

function parseSeed(value) {
  if (!/^\d+$/.test(value)) throw new Error(`--seed 必须是非负整数: ${value}`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new Error(`--seed 超出安全整数范围: ${value}`);
  return parsed >>> 0;
}
function assertOutsideRepos(file, repos) {
  const original = resolve(file);
  let ancestor = original;
  while (!existsSync(ancestor)) {
    const parent = resolve(ancestor, '..');
    if (parent === ancestor) throw new Error(`报告路径无法解析: ${file}`);
    ancestor = parent;
  }
  const candidate = existsSync(original)
    ? realpathSync(original)
    : join(realpathSync(ancestor), relative(ancestor, original));
  for (const repo of repos) {
    const repoRoot = realpathSync(repo);
    const rel = relative(repoRoot, candidate);
    const outside = rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel);
    if (rel === '' || !outside) throw new Error(`报告或评分文件必须位于被测仓库之外: ${file} ∈ ${repo}`);
  }
}
function csv(value) {
  const text = String(value ?? '');
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}
const median = xs => xs.length ? [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] : null;
function nextRandom() { seed = (Math.imul(1664525, seed) + 1013904223) >>> 0; return seed / 2 ** 32; }
function classify(resp) {
  const result = resp?.result;
  const contentText = Array.isArray(result?.content) && typeof result.content[0]?.text === 'string'
    ? result.content[0].text
    : '';
  let contentValue;
  if (contentText) {
    try { contentValue = JSON.parse(contentText); } catch { /* host text is not JSON */ }
  }
  const codemode = contentValue?.truncated === true;
  const resultWithoutContent = result && typeof result === 'object'
    ? Object.fromEntries(Object.entries(result).filter(([key]) => key !== 'content'))
    : result;
  const hostBody = JSON.stringify({error: resp?.error, result: resultWithoutContent}) ?? '';
  const hostText = contentValue === undefined ? `${hostBody}\n${contentText}` : hostBody;
  const host = /(?:truncated to|host.{0,40}truncat|output budget|response cap)/i.test(hostText);
  const errorText = JSON.stringify(resp?.error ?? resp?.result?.error ?? (resp?.result?.isError ? resp?.result : '') ?? '');
  return {host_truncated: host, codemode_truncated: codemode, runtime_error: /runtime_error|code mode|promise/i.test(errorText)};
}
function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} 超时 (${ms} ms)`)), ms); });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function measure(bin, call) {
  const repo = bin === binB && repoB ? repoB : repoA;
  if (cold) rmSync(join(repo, '.git', 'olem'), {recursive: true, force: true, maxRetries: 5, retryDelay: 50});
  const mcpArgs = ['mcp', '--direct', '--host', 'claude', '--root', repo];
  const isWinBatch = process.platform === 'win32' && /\.(cmd|bat)$/i.test(bin);
  const options = {cwd: repo, env, stdio: ['pipe', 'pipe', 'ignore']};
  const child = isWinBatch
    ? spawn(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', bin, ...mcpArgs], options)
    : spawn(bin, mcpArgs, options);
  let spawnError;
  child.on('error', error => { spawnError = error; });
  const exited = new Promise(resolveExit => child.on('close', (code, signal) => resolveExit({code, signal})));
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  let nextId = 0;
  const rpc = async (method, params) => {
    const id = nextId++;
    child.stdin.write(`${JSON.stringify({jsonrpc: '2.0', id, method, params})}\n`);
    for (;;) {
      const {value, done} = await lines.next();
      if (done) throw new Error(`${bin} 提前退出`);
      let msg; try { msg = JSON.parse(value); } catch { continue; }
      if (msg.id === id) return msg;
    }
  };
  const eq = call.indexOf('=');
  const params = {name: call.slice(0, eq), arguments: JSON.parse(call.slice(eq + 1))};
  const times = [];
  let body = '', classification = {host_truncated: false, codemode_truncated: false, runtime_error: false};
  try {
    await new Promise(resolveReady => setImmediate(resolveReady));
    if (spawnError) throw spawnError;
    await withTimeout(rpc('initialize', {protocolVersion: '2025-03-26', capabilities: {}, clientInfo: {name: 'bench', version: '0'}}), timeoutMs, `${bin} initialize`);
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    for (let i = 0; i < (cold ? 1 : reps + 2); i++) {
      const start = process.hrtime.bigint();
      const resp = await withTimeout(rpc('tools/call', params), timeoutMs, `${bin} ${params.name}`);
      if (cold || i >= 2) times.push(Number(process.hrtime.bigint() - start) / 1e6);
      const current = classify(resp);
      classification = Object.fromEntries(Object.keys(classification).map(key => [key, classification[key] || current[key]]));
      if (resp.error || resp.result?.isError) return {ok: false, ms: median(times), body, error: JSON.stringify(resp).slice(0, 500), ...classification};
      body = JSON.stringify(resp.result);
    }
    return {ok: true, ms: median(times), body, error: '', ...classification};
  } catch (error) {
    return {ok: false, ms: median(times), body, error: String(error.message ?? error), ...classification};
  } finally {
    child.stdin.end();
    await Promise.race([exited, new Promise(resolveExit => setTimeout(resolveExit, 1000))]);
    if (!child.killed && child.exitCode === null) {
      child.kill(process.platform === 'win32' ? undefined : 'SIGTERM');
      await Promise.race([exited, new Promise(resolveExit => setTimeout(resolveExit, 1500))]);
    }
  }
}

const rows = [];
console.log('call,old_ms,new_ms,speedup,identical_output,old_failures,new_failures,host_truncated,codemode_truncated,runtime_error,old_error,new_error');
for (const call of calls) {
  const results = {old: [], new: []};
  let identical;
  for (let round = 1; round <= rounds; round++) {
    const firstNew = nextRandom() < 0.5;
    const order = firstNew ? [[binB, 'new'], [binA, 'old']] : [[binA, 'old'], [binB, 'new']];
    const roundResults = new Map();
    for (const [bin, arm] of order) {
      const result = await measure(bin, call);
      results[arm].push(result); rows.push({call, round, arm, ...result}); roundResults.set(arm, result);
    }
    const oldResult = roundResults.get('old'), newResult = roundResults.get('new');
    if (oldResult?.ok && newResult?.ok) {
      identical = (identical ?? true) && oldResult.body === newResult.body;
    }
  }
  const old = results.old.filter(x => x.ok && x.ms !== null), newer = results.new.filter(x => x.ok && x.ms !== null);
  const oldMs = median(old.map(x => x.ms)), newMs = median(newer.map(x => x.ms));
  const oldFailure = results.old.find(x => !x.ok), newFailure = results.new.find(x => !x.ok);
  const all = [...results.old, ...results.new];
  console.log([csv(call), oldMs?.toFixed(2) ?? '', newMs?.toFixed(2) ?? '', oldMs !== null && newMs !== null ? (oldMs / newMs).toFixed(2) : '', identical ?? '',
    results.old.filter(x => !x.ok).length, results.new.filter(x => !x.ok).length, all.some(x => x.host_truncated), all.some(x => x.codemode_truncated), all.some(x => x.runtime_error),
    csv(oldFailure?.error), csv(newFailure?.error)].join(','));
}
if (reportPath) {
  mkdirSync(resolve(reportPath, '..'), {recursive: true});
  writeFileSync(reportPath, JSON.stringify({seed: initialSeed, cold, rounds, reps, repo_a: repoA, repo_b: repoB ?? null, score_path: scorePath ?? null, rows}, null, 2) + '\n');
}
