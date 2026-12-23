// Compare complete responses for eight disjoint sets of Rust or TypeScript services.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { accessSync, constants, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { testCacheEnv } from './test-cache.mjs';

const { positionals: binaries, values } = parseArgs({
  allowPositionals: true,
  options: {
    pairs: { type: 'string', default: '1' },
    history: { type: 'boolean' },
    typescript: { type: 'boolean' },
  },
});
const pairs = Number(values.pairs);
if (binaries.length !== 2 || !Number.isSafeInteger(pairs) || pairs < 1) {
  throw new Error('Usage: node scripts/bench-impact.mjs <old-olem> <new-olem> [--pairs N] [--history] [--typescript]');
}
for (const binary of binaries) accessSync(binary, constants.X_OK);
const part = i => String(i - (i % 256)).padStart(4, '0');
const batch = round => Array.from({ length: 512 }, (_, i) => (round % 8) * 512 + i);

function fixture(dir, env) {
  execFileSync('git', ['init', '-q', dir], { env });
  const src = join(dir, 'src');
  mkdirSync(src);
  let modules = '';
  for (let first = 0; first < 4096; first += 256) {
    const suffix = part(first);
    if (values.typescript) {
      let source = '';
      for (let i = first; i < first + 256; i++) {
        source += `export class Service${i} { run(){return ${i};} }\n`;
        source += `export function caller${i}(service:Service${i}){return service.run();}\n`;
      }
      writeFileSync(join(src, `service${suffix}.ts`), source);
      continue;
    }
    modules += `pub mod service${suffix};\npub mod calls${suffix};\n`;
    let services = '', calls = '';
    for (let i = first; i < first + 256; i++) {
      services += `pub struct Service${i};\nimpl Service${i} { pub fn run() -> usize { ${i} } }\n`;
      calls += `pub fn caller${i}() -> usize { crate::service${suffix}::Service${i}::run() }\n`;
    }
    writeFileSync(join(src, `service${suffix}.rs`), services);
    writeFileSync(join(src, `calls${suffix}.rs`), calls);
  }
  if (!values.typescript) writeFileSync(join(src, 'lib.rs'), modules);
  execFileSync('git', ['-C', dir, 'add', 'src'], { env });
  if (values.history) {
    execFileSync('git', ['-C', dir, '-c', 'user.name=benchmark', '-c', 'user.email=bench@example.invalid',
      'commit', '-qm', 'Initial snapshot'], { env });
  }
}

function median(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

async function measure(binary, home) {
  const repo = join(home, 'repo');
  const env = { ...process.env, ...testCacheEnv(home), HOME: home, USERPROFILE: home, OLEM_SIDECAR_DISABLE: '1' };
  // A Git hook can pass its own index and working tree to child processes.
  for (const key of Object.keys(env)) if (key.startsWith('GIT_')) delete env[key];
  delete env.OLEM_SCIP_PATH;
  fixture(repo, env);
  const child = spawn(resolve(binary), ['mcp', '--direct', '--mode', 'full', '--root', repo], {
    cwd: repo, env, stdio: ['pipe', 'pipe', 'inherit'], timeout: 120_000,
  });
  const closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const times = [], answers = [];
  try {
    let id = 0;
    async function request(method, params) {
      const frame = JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) + '\n';
      const start = performance.now();
      child.stdin.write(frame);
      const { done, value } = await lines.next();
      const elapsed = performance.now() - start;
      assert(!done, `${binary} stopped during ${method} request ${id}`);
      const reply = JSON.parse(value);
      assert.equal(reply.id, id);
      assert(!reply.error && !reply.result?.isError, value.slice(0, 400));
      return [reply.result, elapsed];
    }
    await request('initialize', {
      protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'bench', version: '1' },
    });
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    for (let round = 0; round < 16; round++) {
      const ids = batch(round);
      const symbols = ids.map(i => values.typescript ? `Service${i}.run` : `Service${i}::run`);
      const [result, ms] = await request('tools/call', { name: 'olem_impact', arguments: { symbols } });
      const callers = result.content[0].text.split('\n').filter(line => line.includes('(caller'));
      assert.equal(callers.length, ids.length, `round ${round} missing or extra callers`);
      for (const [index, i] of ids.entries()) {
        const line = i % 256 + 1;
        const from = values.typescript
          ? `src/service${part(i)}.ts:${2 * line} (caller${i})`
          : `src/calls${part(i)}.rs:${line} (caller${i} [0 indexed callers])`;
        const to = values.typescript
          ? `L${2 * line - 1} (Service${i}.run)`
          : `src/service${part(i)}.rs:${2 * line} (Service${i}::run)`;
        assert.equal(callers[index].trim(), `${from} -> ${to}`);
      }
      times.push(ms);
      answers.push(JSON.stringify(result));
    }
    child.stdin.end();
    assert.deepEqual(await closed, [0, null]);
  } finally {
    if (child.exitCode === null) {
      child.kill();
      await closed;
    }
  }
  const metrics = { first_ms: times[0], median_ms: median(times.slice(1)) };
  // The second pass repeats exactly the first eight target sets.
  if (values.history) {
    metrics.distinct_ms = median(times.slice(1, 8));
    metrics.repeat_ms = median(times.slice(8));
  }
  return { metrics, answers };
}

const root = mkdtempSync(join(tmpdir(), 'olem-impact-'));
try {
  const samples = [];
  for (let pair = 0; pair < pairs; pair++) {
    const results = [];
    for (const index of pair % 2 ? [1, 0] : [0, 1]) {
      results[index] = await measure(binaries[index], mkdtempSync(join(root, index ? 'new-' : 'old-')));
    }
    const [before, after] = results;
    for (let i = 0; i < before.answers.length; i++) {
      assert(before.answers[i] === after.answers[i], `pair ${pair} round ${i} changed the complete MCP result`);
    }
    samples.push([before.metrics, after.metrics]);
  }
  console.log(`${pairs * 16} identical responses, 512 verified callers per request`);
  for (const key of Object.keys(samples[0][0])) {
    const a = median(samples.map(([before]) => before[key]));
    const b = median(samples.map(([, after]) => after[key]));
    const diff = samples.map(([before, after]) => after[key] - before[key]);
    const paired = pairs === 1 ? '' : ` paired_delta_ms=${median(diff).toFixed(3)} slower=${diff.filter(d => d > 0).length}/${pairs}`;
    console.log(`${key} old=${a.toFixed(3)} new=${b.toFixed(3)} speedup=${(a / b).toFixed(2)}x${paired}`);
  }
} finally {
  rmSync(root, { recursive: true, force: true });
}
