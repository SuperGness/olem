// 检查评分输入是否位于被测仓库之外。脚本只读取路径，不启动宿主或评分器。
import {existsSync, lstatSync, realpathSync} from 'node:fs';
import {isAbsolute, relative, resolve, sep} from 'node:path';

const usage = `用法:
  node scripts/benchmark-isolation.mjs --repo=<被测副本> --score=<评分文件或目录> [--score=<路径>] ... [--process-cwd=<目录>]
  node scripts/benchmark-isolation.mjs --help

评分文件必须存在于每个被测副本之外。可重复传入 --score 检查多个文件。`;
const args = process.argv.slice(2);
if (args.includes('--help')) {
  console.log(usage);
  process.exit(0);
}
let repo;
let processCwd;
const scores = [];
for (const arg of args) {
  if (arg.startsWith('--repo=')) repo = resolve(arg.slice('--repo='.length));
  else if (arg.startsWith('--score=')) scores.push(resolve(arg.slice('--score='.length)));
  else if (arg.startsWith('--process-cwd=')) processCwd = resolve(arg.slice('--process-cwd='.length));
  else throw new Error(`未知选项 ${arg}\n\n${usage}`);
}
if (!repo || scores.length === 0) throw new Error(`缺少 --repo 或 --score\n\n${usage}`);
if (!existsSync(repo) || !lstatSync(repo).isDirectory()) throw new Error(`仓库目录不存在: ${repo}`);

const repoRoot = realpathSync(repo);
const isOutside = rel => rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel);
const violations = [];
if (processCwd) {
  if (!existsSync(processCwd) || !lstatSync(processCwd).isDirectory()) throw new Error(`被测进程工作目录不存在: ${processCwd}`);
  const cwdRel = relative(repoRoot, realpathSync(processCwd));
  if (isOutside(cwdRel)) violations.push({process_cwd: processCwd, reason: 'process_cwd_outside_repo'});
}
for (const score of scores) {
  if (!existsSync(score)) throw new Error(`评分文件不存在: ${score}`);
  const rel = relative(repoRoot, realpathSync(score));
  const inside = rel === '' || !isOutside(rel);
  if (inside) violations.push({score, reason: 'score_path_inside_repo'});
}
const result = {ok: violations.length === 0, repo, process_cwd: processCwd ?? null, scores, violations};
console.log(JSON.stringify(result, null, 2));
if (violations.length) process.exitCode = 1;
