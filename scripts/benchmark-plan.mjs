// 仅输出排期，不调用宿主。相同种子可复现相同顺序。
const usage = '用法: node scripts/benchmark-plan.mjs pilot|main 20261212';
const argv = process.argv.slice(2);
if (argv.includes('--help')) {
  console.log(`${usage}\n输出包含固定模型、随机交错顺序和失败保留策略。`);
  process.exit(0);
}
const [phase, seed] = argv;
if (argv.length !== 2 || !['pilot', 'main'].includes(phase) || !/^\d{1,9}$/.test(seed ?? '')) {
  throw new Error(usage);
}
let state = Number(seed);
function shuffle(items) {
  for (let i = items.length - 1; i > 0; i--) {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    const j = Math.floor((state / 2 ** 32) * (i + 1));
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}
const hosts = ['claude', 'codex', 'dsh', 'agy'];
const models = {
  claude: '按预跑冻结的完整模型 ID',
  codex: 'gpt-6.1-terra',
  dsh: '按预跑冻结的完整模型 ID',
  agy: 'gemini-4-hydrogen-medium',
};
const tasks = phase === 'pilot' ? ['P1', 'P2'] :
  [...'ABCDEF'].flatMap(group => [1, 2, 3, 4].map(n => group + n));
const pairs = hosts.flatMap(host => {
  const order = shuffle([...tasks]);
  return order.map((task, i) => ({host, task, first: i % 2}));
});
console.log('phase,seed,run,pair,round,host,model,task,arm,first_arm,failure_policy');
let run = 0;
for (let round = 1; round <= (phase === 'pilot' ? 1 : 2); round++) {
  for (const {host, task, first} of shuffle([...pairs])) {
    const pair = [phase, seed, host, task, round].join('-');
    const firstArm = ['native', 'full'][(first + round - 1) % 2];
    for (const arm of [firstArm, firstArm === 'native' ? 'full' : 'native']) {
      console.log([phase, seed, ++run, pair, round, host, models[host], task,
        arm, firstArm, 'retain'].join(','));
    }
  }
}
