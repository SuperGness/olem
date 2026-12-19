// Compare complete impact responses for eight disjoint sets of generated Rust services.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { accessSync, constants, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

const binaries = process.argv.slice(2);
if (binaries.length !== 2) throw new Error('Usage: node scripts/bench-impact.mjs <old-olem> <new-olem>');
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
    modules += `pub mod service${suffix};\npub mod calls${suffix};\n`;
    let services = '', calls = '';
    for (let i = first; i < first + 256; i++) {
      services += `pub struct Service${i};\nimpl Service${i} { pub fn run() -> usize { ${i} } }\n`;
      calls += `pub fn caller${i}() -> usize { crate::service${suffix}::Service${i}::run() }\n`;
    }
    writeFileSync(join(src, `service${suffix}.rs`), services);
    writeFileSync(join(src, `calls${suffix}.rs`), calls);
  }
  writeFileSync(join(src, 'lib.rs'), modules);
  execFileSync('git', ['-C', dir, 'add', 'src'], { env });
}

async function measure(binary, home) {
  const repo = join(home, 'repo');
  const env = { ...process.env, HOME: home, USERPROFILE: home, OLEM_SIDECAR_DISABLE: '1' };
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
      const symbols = ids.map(i => `Service${i}::run`);
      const [result, ms] = await request('tools/call', { name: 'olem_impact', arguments: { symbols } });
      const callers = result.content[0].text.split('\n').filter(line => line.includes('(caller'));
      assert.equal(callers.length, ids.length, `round ${round} missing or extra callers`);
      for (const [index, i] of ids.entries()) {
        const line = i % 256 + 1;
        const from = `src/calls${part(i)}.rs:${line} (caller${i} [0 downstream callers])`;
        const to = `src/service${part(i)}.rs:${2 * line} (Service${i}::run)`;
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
  return { first_ms: times[0], median_ms: times.slice(1).sort((a, b) => a - b)[7], answers };
}

const root = mkdtempSync(join(tmpdir(), 'olem-impact-'));
try {
  const before = await measure(binaries[0], mkdtempSync(join(root, 'old-')));
  const after = await measure(binaries[1], mkdtempSync(join(root, 'new-')));
  for (let i = 0; i < before.answers.length; i++) {
    assert(before.answers[i] === after.answers[i], `round ${i} changed the complete MCP result`);
  }
  console.log('16 identical responses, 512 verified callers per request');
  for (const key of ['first_ms', 'median_ms']) {
    const a = before[key], b = after[key];
    console.log(`${key} old=${a.toFixed(3)} new=${b.toFixed(3)} speedup=${(a / b).toFixed(2)}x`);
  }
} finally {
  rmSync(root, { recursive: true, force: true });
}
