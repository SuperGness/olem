// 用真实请求和等长响应测量 stdio 往返。进程只回写预先收到的一行，
// 不解析 JSON，也不访问守护进程。这个对照不能代替完整的 MCP 耗时。
import {execFileSync, spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {isComplete, percentile} from './bench-real-slices.mjs';

const reports = process.argv.slice(2);
if (!reports.length) throw new Error('用法 node scripts/bench-mcp-transport.mjs <bench-mcp-ab 报告> ...');
const samples = new Map();
for (const path of reports) {
  for (const {samples: measurements} of JSON.parse(readFileSync(path, 'utf8')).rows) {
    for (const sample of measurements) {
      if (sample.phase !== 'sample' || !isComplete(sample)) continue;
      const request = JSON.stringify({jsonrpc:'2.0', id:1, method:'tools/call', params:sample.input});
      const response = JSON.stringify({jsonrpc:'2.0', id:1, result:JSON.parse(sample.body)});
      const key = [sample.input.name, Buffer.byteLength(request), Buffer.byteLength(response)].join('/');
      if (!samples.has(key)) samples.set(key, {request, response});
    }
  }
}
if (!samples.size) throw new Error('没有可用于对照的完整样本');

const dir = mkdtempSync(join(tmpdir(), 'olem-transport-'));
const binary = join(dir, process.platform === 'win32' ? 'repeat.exe' : 'repeat');
try {
  execFileSync('rustc', ['--edition=2024', '-O', '-', '-o', binary], {input:
    'use std::io::{self, BufRead, Write};\n' +
    'fn main() -> io::Result<()> {\n' +
    '    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());\n' +
    '    let (mut reply, mut request) = (Vec::new(), Vec::new());\n' +
    '    input.read_until(10, &mut reply)?;\n' +
    '    while input.read_until(10, &mut request)? > 0 {\n' +
    '        output.write_all(&reply)?;\n' +
    '        output.flush()?;\n' +
    '        request.clear();\n' +
    '    }\n' +
    '    Ok(())\n' +
    '}\n'});
  const results = [];
  for (const [key, {request, response}] of samples) {
    const proc = spawn(binary, {stdio:['pipe', 'pipe', 'inherit'], timeout:30_000});
    const exit = once(proc, 'close');
    const lines = createInterface({input: proc.stdout})[Symbol.asyncIterator]();
    const frame = request + '\n';
    const us = [];
    try {
      proc.stdin.write(response + '\n');
      for (let n = -100; n < 1000; n++) {
        const start = process.hrtime.bigint();
        proc.stdin.write(frame);
        const {value} = await lines.next();
        const elapsed = Number(process.hrtime.bigint() - start) / 1000;
        if (value !== response) throw new Error('收到的响应与预置内容不符');
        if (n >= 0) us.push(elapsed);
      }
    } finally {
      proc.stdin.end();
      const [code] = await exit;
      if (code !== 0) throw new Error('回写进程异常退出');
    }
    const [tool, requestBytes, responseBytes] = key.split('/');
    results.push({tool, requestBytes:+requestBytes, responseBytes:+responseBytes, n:us.length,
      p50_us:percentile(us, 0.5), p95_us:percentile(us, 0.95), samples_us:us});
  }
  console.log(JSON.stringify(results));
} finally {
  rmSync(dir, {recursive:true, force:true});
}
