// 两个 olem 二进制在同一仓库上的 MCP 直连延迟对照，不调用宿主或模型。
// 每轮各启动一个 `olem mcp --direct` 进程，预热 2 次后取 reps 次中位数；A/B 顺序逐轮交替，共 3 轮，取各轮中位数的中位数。
// 同时比较两个版本最后一次响应是否逐字节一致。加 --cold 时每个进程先删除 <repo>/.git/olem，只计首次调用。
// 两个版本的持久化索引格式不同时，用 --repo-b=<同一仓库的另一份副本> 让新版使用独立副本，避免互相丢弃对方的索引。
import {spawn} from 'node:child_process';
import {rmSync} from 'node:fs';
import {join} from 'node:path';
import {createInterface} from 'node:readline';

const argv = process.argv.slice(2);
let cold = false, repoB;
while (argv[0]?.startsWith('--')) {
  const flag = argv.shift();
  if (flag === '--cold') cold = true;
  else if (flag.startsWith('--repo-b=')) repoB = flag.slice('--repo-b='.length);
  else throw new Error(`未知选项 ${flag}`);
}
const [binA, binB, repoA, repsArg, ...calls] = argv;
const reps = Number(repsArg);
if (!binA || !binB || !repoA || !(reps >= 1) || calls.length === 0 || calls.some(c => !/^olem_\w+=\{/.test(c))) {
  throw new Error(`用法: node scripts/bench-mcp-ab.mjs [--cold] [--repo-b=<副本>] <旧 olem> <新 olem> <仓库> <次数> 'olem_explore={"queries":[...]}' ...`);
}
const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

async function measure(bin, call) {
  const repo = bin === binB && repoB ? repoB : repoA;
  if (cold) rmSync(join(repo, '.git', 'olem'), {recursive: true, force: true});
  const child = spawn(bin, ['mcp', '--direct', '--host', 'claude', '--root', repo], {cwd: repo, stdio: ['pipe', 'pipe', 'ignore']});
  const exited = new Promise(resolve => child.on('close', resolve));
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  let nextId = 0;
  const rpc = async (method, params) => {
    const id = nextId++;
    child.stdin.write(JSON.stringify({jsonrpc: '2.0', id, method, params}) + '\n');
    for (;;) {
      const {value, done} = await lines.next();
      if (done) throw new Error(`${bin} 提前退出`);
      const msg = JSON.parse(value);
      if (msg.id === id) return msg;
    }
  };
  await rpc('initialize', {protocolVersion: '2025-03-26', capabilities: {}, clientInfo: {name: 'bench', version: '0'}});
  child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
  const eq = call.indexOf('=');
  const params = {name: call.slice(0, eq), arguments: JSON.parse(call.slice(eq + 1))};
  const times = [];
  let body = '';
  for (let i = 0; i < (cold ? 1 : reps + 2); i++) {
    const start = process.hrtime.bigint();
    const resp = await rpc('tools/call', params);
    if (cold || i >= 2) times.push(Number(process.hrtime.bigint() - start) / 1e6);
    if (resp.error || resp.result?.isError) throw new Error(`${bin} 返回错误: ${JSON.stringify(resp).slice(0, 300)}`);
    body = JSON.stringify(resp.result);
  }
  child.stdin.end();
  await exited;
  return {ms: median(times), body};
}

console.log('call,old_ms,new_ms,speedup,identical_output');
for (const call of calls) {
  const a = [], b = [];
  let identical = true;
  for (let round = 0; round < 3; round++) {
    const order = round % 2 === 0 ? [[binA, a], [binB, b]] : [[binB, b], [binA, a]];
    const bodies = new Map();
    for (const [bin, acc] of order) {
      const {ms, body} = await measure(bin, call);
      acc.push(ms);
      bodies.set(bin, body);
    }
    identical &&= bodies.get(binA) === bodies.get(binB);
  }
  const [ma, mb] = [median(a), median(b)];
  console.log(`${JSON.stringify(call)},${ma.toFixed(2)},${mb.toFixed(2)},${(ma / mb).toFixed(2)},${identical}`);
}
