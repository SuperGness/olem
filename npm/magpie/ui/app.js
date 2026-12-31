'use strict';

const $ = selector => document.querySelector(selector);
const view = $('#view');
const dialog = $('dialog');
const sheet = $('#sheet');
let hosts = { claude: 'Claude Code', codex: 'Codex', agy: 'Antigravity', dsh: 'DeepSeek Harness', pi: 'Pi' };
let hostCapabilities = {
  claude: { rewrite: true }, codex: { rewrite: false }, agy: { rewrite: false },
  dsh: { rewrite: false }, pi: { rewrite: true },
};
const marks = {
  unknown: '<circle cx="12" cy="12" r="8"/><path d="M12 8v8m-4-4h8"/>',
  claude: '<path d="M12 2v20M2 12h20M5 5l14 14m0-14L5 19M8 3l8 18M3 8l18 8M16 3 8 21M3 16l18-8"/>',
  codex: '<rect x="2" y="4" width="20" height="16" rx="4"/><path d="m7 9 3 3-3 3m6 0h4"/>',
  agy: '<path d="M2 19C9 19 8 5 12 5s3 14 10 14M8 18l4-7 4 7"/>',
  dsh: '<path d="M3 11c0-6 7-6 12 1 4 5 7 0 7 0-1 6-7 9-13 6-4-2-6-4-6-7Zm13 1c2-1 2-5 2-5l2 2 3-1-2 4M8 11h.1"/>',
  pi: '<path d="M3 9q0-3 4-3h14M10 6l-3 13m9-13-1 10q0 4 5 2"/>',
};
const names = { lite: 'Lite', full: 'Full', prefer: '优先使用', strict: '严格执行', off: '关闭规则' };
const modeHelp = {
  lite: '提供检索、编辑和验证三个工具。',
  full: '包含影响分析、Code Mode 和隔离执行（olem_exec），共六个工具。是否自动运行变异测试取决于 Olem 版本和验证设置。',
  '': '沿用原有模式。预览时会显示实际配置。',
};
const key = location.hash.slice(1);
if (key) location.replace('#');
if (new URLSearchParams(location.search).get('theme') === 'dark') document.documentElement.dataset.theme = 'dark';
let current;
let tab = 'usage';
let knownProjects;
const usageByRoot = new Map();
let statusRequest = 0;
let usageRequest = 0;
let waiting = false;
let submit;

async function api(route, input = {}) {
  const response = await fetch(`./api/${route}`, {
    method: 'POST', credentials: 'omit', redirect: 'error',
    headers: { 'Content-Type': 'application/json', 'X-Olem-Key': key },
    body: JSON.stringify(input),
  });
  if (!response.headers.get('content-type')?.includes('application/json')) {
    throw new Error(`本地服务返回 HTTP ${response.status}，请从 Magpie 重新打开插件。`);
  }
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data?.error === 'string' && data.error ? data.error : `本地服务返回 HTTP ${response.status}。`);
  return data;
}

const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
const icon = name => `<svg aria-hidden="true"><use href="#${name}"/></svg>`;
const number = n => Number.isFinite(n) ? n.toLocaleString('zh-CN') : '—';
const percent = n => Number.isFinite(n) ? `${(n * 100).toLocaleString('zh-CN', { maximumFractionDigits: 1 })}%` : '暂无样本';
function bytes(n) {
  if (!Number.isFinite(n)) return '—';
  const i = Math.min(3, Math.floor(Math.log2(Math.max(1, Math.abs(n))) / 10));
  return `${(n / 1024 ** i).toLocaleString('zh-CN', { maximumFractionDigits: 1 })} ${['B', 'KiB', 'MiB', 'GiB'][i]}`;
}
const badge = (text, tone = '') => `<span class="tag dot ${tone}">${esc(text)}</span>`;
const pair = (label, text) => `<div class="two"><dt>${esc(label)}</dt><dd>${text}</dd></div>`;
const list = lines => `<ul>${lines.map(line => `<li>${esc(line)}</li>`).join('')}</ul>`;
const owner = id => current.library.assignments.find(item => item.host === id && !item.project);
const health = id => current.doctor?.hosts.find(h => h.host === id);
const policy = info => info?.global_policy ?? (info?.workspace_configured ? null : info?.policy);
const legacy = () => current.doctor && /^0\.1\.(?:[0-9]|1[012])$/.test(current.doctor.version);

function explain(text) {
  if (text.startsWith('No host has Olem configured')) return '尚未接入编程助手，请在宿主接入中选择。';
  const path = text.match(/^(?:Staged permanent binary to '.*?'\. )?Add '(.+?)' to your shell PATH /);
  if (path) return `全局接入使用程序的绝对路径。如需在终端运行 olem，请将 ${path[1]} 加入 PATH。`;
  if (text.startsWith('Olem Bash rewriting is disabled.')) return '命令改写已关闭，原生命令的输出不会自动脱敏。';
  return text;
}

function notice(message = '', warning = false) {
  $('#notice').textContent = message;
  $('#notice').className = warning ? 'warning' : '';
  $('#notice').hidden = !message;
}

function drawHosts() {
  const count = Object.keys(hosts).filter(id => health(id)?.global_configured && !owner(id)).length;
  const rows = Object.entries(hosts).map(([id, label]) => {
    const info = health(id);
    const managed = owner(id);
    const connected = info?.global_configured;
    const action = legacy() ? '说明' : managed ? '迁移' : connected ? '管理' : '接入';
    const notes = [];
    if (managed) notes.push(managed.shared ? 'Magpie 共享路由' : 'Magpie 资源库管理');
    else if (connected) {
      notes.push(names[info.global_mode] || '全局配置');
      const saved = policy(info);
      if (saved) notes.push(names[saved.rules], saved.rewrite ? '命令改写已开启' : '');
    } else notes.push(!current.exe ? '安装时一并配置' : info?.detected ? '已检测到宿主' : '未检测到宿主');
    const project = current.library.assignments.find(item => item.host === id && item.project === current.root);
    if (project) notes.push(project.shared ? '此项目另有共享路由' : '此项目另有资源库接入');
    else if (info?.workspace_configured) notes.push('项目有独立配置');
    if (info?.conflicts?.length) notes.push(`${info.conflicts.length} 项工具重叠`);
    const state = managed ? badge('资源库', 'warning') : connected ? badge('已接入', 'good') : badge(current.exe ? '未接入' : '待检测');
    return `<div class="row"><div class="identity"><span class="brand ${id}"><svg viewBox="0 0 24 24" aria-hidden="true">${marks[id] || marks.unknown}</svg></span>
      <div><b>${label}</b><small>${esc(notes.filter(Boolean).join(' · '))}</small></div></div>${state}
      <button data-host="${id}" class="${legacy() || (connected && !managed) ? '' : 'connect'}" aria-label="${label} ${action}">${action}</button></div>`;
  }).join('');
  let info = '';
  if (!current.exe) info = '<p class="warning">未找到 Olem。选择宿主后可从 npm 下载官方 CLI 并预览安装，确认后才会写入宿主配置。</p>';
  if (legacy()) info = '<p class="warning">此版本尚不支持完整的宿主规则管理。请先检查更新，或在 Magpie 插件选项中指定新版 Olem 的绝对路径。</p>';
  view.innerHTML = `${info}<div class="heading"><div><h2>编程助手</h2><p>由 Olem 安装 MCP 和宿主钩子，各会话独立连接。</p></div><span class="muted">全局接入 ${count} / ${Object.keys(hosts).length}</span></div>
    <section class="host-list">${rows}</section>
    <p class="hint">这里的变更对当前用户的所有项目生效。已配置的项目级规则保持不变。</p>`;
}

const projectName = path => path.split(/[/\\]/).filter(Boolean).pop() || path;
const daemonLabel = p => p.daemon_error ? '连接失败' : !p.daemon_running ? '按需启动' : p.daemon_up_to_date === false ? '版本不一致' : '运行中';
const daemonSummary = overview => `${number(overview.projects.length)} 个项目 · ${number(overview.running_daemons)} 个守护进程运行中`;

function projectWarnings(issues) {
  if (!issues.length) return '';
  const messages = {
    directory: '无法访问目录，已跳过', index: '无法读取部分项目记录',
    telemetry: '无法读取本地统计库，已从节省量中排除', log_cache: '本次无法缓存宿主日志统计',
  };
  const lines = issues.map(({ kind, root }) => `${root ? `${root} · ` : ''}${messages[kind] || '无法读取项目数据'}`);
  return `<details class="warning project-warnings"><summary>有 ${number(lines.length)} 项数据需要检查</summary>${list(lines)}</details>`;
}

function projectList(overview, usage) {
  if (!overview) return '';
  const states = new Map(overview.projects.map(p => [p.root, p]));
  const rows = usage ? [...usage.projects].sort((a, b) => (b.net_saved_tokens ?? -Infinity) - (a.net_saved_tokens ?? -Infinity)) : overview.projects;
  const shared = overview.projects.filter(p => p.daemon_running).length > overview.running_daemons;
  const html = rows.map(row => {
    const state = states.get(row.root);
    const tone = state?.daemon_error || state?.daemon_up_to_date === false ? 'warning' : state?.daemon_running ? 'good' : '';
    const calls = row.coverage && Object.values(row.coverage).reduce((sum, h) => sum + h.direct_olem_calls, 0);
    const detail = state?.daemon_running ? `v${state.daemon_version} · PID ${state.daemon_pid}` : '';
    return `<button type="button" class="project-row" data-root="${esc(row.root)}" title="${esc(row.root)}">
      <span class="project-title"><b>${esc(projectName(row.root))}</b><small>${esc(row.root)}</small></span>
      ${usage ? `<span class="figures"><b>${number(row.net_saved_tokens)}</b> Token<small>近 7 天直连 ${number(calls)} 次</small></span>` : ''}
      <span class="daemon">${badge(state ? daemonLabel(state) : '待刷新', tone)}${!usage && detail ? `<small>${esc(detail)}</small>` : ''}</span>${icon('chevron')}
    </button>`;
  }).join('');
  return `<section class="card projects"><div class="heading"><div><h2>${usage ? '项目明细' : '项目状态'}</h2>
    <p>${usage ? '按净节省 Token 排序，点击项目查看详情。' : '点击项目查看配置和诊断建议。'}${shared ? '同一仓库的多个工作树共用一个守护进程。' : ''}</p></div><span class="muted">${number(rows.length)} 个项目</span></div>
    ${html ? `<div class="project-rows">${html}</div>` : '<p>还没有已知项目。使用 Olem 后会自动记录项目，也可以筛选已有项目查看历史统计。</p>'}
    ${projectWarnings(usage ? usage.issues : overview.issues)}</section>`;
}

function drawHealth() {
  const { doctor, library, root } = current;
  const issues = library.assignments.filter(entry => !root || !entry.project || entry.project === root).map(entry => {
    const where = entry.project ? `（${entry.project}）` : '';
    const how = entry.shared ? '正在共享 MCP 连接，不同会话可能误用已读记录。' : '正在由资源库分配。';
    const advice = !entry.project && hosts[entry.host] ? '可在宿主接入中迁移至 Olem 插件管理。' : '请在资源库核对分配，避免重复接入。';
    return `${hosts[entry.host] || entry.host}${where} 的 ${entry.name} ${how}${advice}`;
  });
  let cards = '';
  if (doctor) {
    const { repository: repo, overview } = doctor;
    const daemon = root ? `${daemonLabel(repo)}${repo.daemon_running ? ` · v${repo.daemon_version} · PID ${repo.daemon_pid}` : ''}` :
      overview ? daemonSummary(overview) : '当前 CLI 仅支持查看单个项目';
    cards = `<section class="card"><div class="heading"><h2>运行环境</h2>${doctor.healthy ? badge('检查通过', 'good') : badge('需要处理', 'warning')}</div><dl>
      ${pair('Olem 程序', `<code>${esc(doctor.current_exe || current.exe)}</code>`)}
      ${pair('宿主环境', esc(`${doctor.target_os} · ${doctor.target_arch}`))}
      ${pair('系统 PATH', doctor.in_path ? `<code>${esc(doctor.path_exe)}</code>` : '未找到 Olem')}
      ${pair('MCP 工具定义', `${number(doctor.schema.full_bytes)} / ${number(doctor.schema.max_budget_bytes)} B · ${doctor.schema.passed ? '正常' : '检查失败'}`)}
      ${pair(root ? '项目守护进程' : '全局运行状态', esc(daemon))}
    </dl></section>${projectList(overview)}`;
    for (const host of doctor.hosts) {
      for (const item of host.advisories || []) issues.push(`${hosts[host.host] || host.host} · ${item}`);
    }
    issues.push(...(doctor.recommendations || []).map(explain));
  } else {
    issues.push('未检测到 Olem。可在宿主接入中安装，或在插件选项中设置 binary 绝对路径。');
  }
  view.innerHTML = `${cards}<section class="card"><h2>检查建议</h2>${issues.length ? list(issues) : '<p>未发现需要处理的问题。</p>'}</section>`;
}

function meter(label, amount, max, negative = false) {
  return `<div class="metric-label"><span>${esc(label)}</span><b>${bytes(amount)}</b></div>
    <progress class="${negative ? 'cost' : ''}" aria-label="${esc(label)}" max="${max}" value="${Number(amount)}"></progress>`;
}
const toolLabels = {
  olem_explore: '代码检索', olem_apply: '应用修改', olem_verify: '运行验证',
  olem_code_mode: '代码模式', olem_impact: '影响分析', olem_exec: '命令执行',
  olem_exec_slice: '分段执行', unknown: '历史记录',
};

function toolUsage(tools) {
  if (!tools) return '<section class="card"><h2>工具使用情况</h2><p>当前 CLI 未提供工具明细，请升级 Olem。</p></section>';
  const total = tools.reduce((sum, tool) => sum + (tool.calls ?? 0), 0);
  const rows = tools.map(({ name, calls, net_saved_tokens: tokens, net_saved_bytes: saved, by_host }) => {
    const sources = Object.entries(by_host).map(([id, n]) => `${hosts[id] || id} ${number(n)} 次`).join(' · ');
    const bar = total && calls != null
      ? `<progress aria-label="${esc(name)} 调用占比" max="${Number(total)}" value="${Number(calls)}"></progress>` : '';
    return `<tr>
      <th scope="row">${esc(toolLabels[name] || '其他工具')}<small>${esc(name)}</small></th>
      <td><div class="tool-count">${bar}<b>${number(calls)}</b></div>${sources ? `<small>${esc(sources)}</small>` : ''}</td>
      <td><b class="${tokens < 0 ? 'loss' : tokens > 0 ? 'saving' : ''}">${number(tokens)}</b><small>${bytes(saved)}</small></td>
    </tr>`;
  }).join('');
  return `<section class="card"><h2>工具使用情况</h2>
    <p>调用次数来自近 7 天的宿主会话。净节省按每个工作树最近最多 50,000 条本地事件估算，补读开销计入代码检索。横线表示缺少数据。</p>
    <table class="tool-usage"><thead><tr><th>工具</th><th>调用次数</th><th>净节省 Token</th></tr></thead>
    <tbody>${rows}</tbody></table></section>`;
}

function drawUsage(d) {
  const global = !current.root;
  const stats = [
    ['重复读取节省', d.duplicate_read_saved_bytes], ['日志折叠节省', d.log_saved_bytes],
    ['日志变长增加', d.expanded_log_bytes, true], ['补读日志增加', d.spill_read_bytes, true],
  ].filter(([, n]) => Number.isFinite(n));
  const max = Math.max(1, ...stats.map(([, n]) => n));
  const counts = obj => Object.values(obj).reduce((a, b) => a + b, 0);
  const coverage = Object.entries(d.coverage || {}).map(([host, h]) => {
    const rewrites = counts(h.possible_hook_rewrites);
    const categories = { read: '读取文件', search: '搜索', 'git inspection': 'Git 查询' };
    const candidates = Object.entries(h.native_candidates).sort((a, b) => b[1] - a[1])
      .map(([name, count]) => `${categories[name] || name} ${number(count)} 次`).join(' · ');
    const skipped = h.missing_timestamp + h.missing_workspace;
    return pair(hosts[host] || host, `<b>${percent(h.direct_use_ratio)}</b>
      <small>Olem ${number(h.direct_olem_calls)} 次 · 原生候选 ${number(counts(h.native_candidates))} 次${rewrites ? ` · 可能改写 ${number(rewrites)} 次` : ''}</small>
      ${candidates ? `<small>可改用 Olem 的操作包括 ${esc(candidates)}</small>` : ''}
      ${skipped ? `<small>另有 ${number(skipped)} 条记录缺少时间或目录，未纳入统计</small>` : ''}
      ${h.unmatched_workspace ? `<small>另有 ${number(h.unmatched_workspace)} 条记录不属于已知项目，未纳入统计</small>` : ''}`);
  }).join('');
  const measured = (d.measured || []).filter(h => h.entries_measured).map(h => pair(hosts[h.host] || h.host,
    `未缓存输入 ${number(h.input_tokens)} · 输出 ${number(h.output_tokens)}<small>缓存读取 ${number(h.cache_read_tokens)} · 写入 ${number(h.cache_creation_tokens)}</small>`)).join('');
  const missing = d.missing.includes('olem');
  const unavailable = missing || (global && !d.projects.some(p => !p.missing.includes('olem')));
  const incomplete = d.missing.filter(host => host !== 'olem').map(host => hosts[host] || host);
  view.innerHTML = `<div class="heading"><div><h2>${global ? '全局净节省' : '项目净节省'}</h2><p>${global ? '汇总已知项目，每个工作树最多取最近 50,000 条事件。' : '按当前工作树最近最多 50,000 条事件计算。'}</p></div></div>
    ${missing ? '<p class="warning">本地统计库不可用，无法计算项目节省量。请检查文件权限和 Olem 日志。</p>' : ''}
    ${d.net_saved_tokens == null && !missing ? '<p class="warning">当前 CLI 不提供净节省数据，升级至 v0.1.15 或更新版本即可查看。</p>' : ''}
    ${d.net_saved_tokens < 0 && !missing ? '<p class="warning">补读和日志变长产生的开销超过了节省量，因此净节省为负。</p>' : ''}
    <div class="metrics">
      <div class="card metric">净节省 Token<b>${unavailable ? '—' : number(d.net_saved_tokens)}</b><small>每 ${number(d.bytes_per_token)} 字节估算 1 Token</small></div>
      <div class="card metric">净节省字节<b>${unavailable ? '—' : bytes(d.net_saved_bytes)}</b><small>含补读及日志变长开销</small></div>
      <div class="card metric">本地事件<b>${unavailable ? '—' : number(d.event_count)}</b><small>脱敏 ${unavailable ? '—' : number(d.redaction_count)} 次</small></div>
    </div>
    ${global ? projectList(current.doctor.overview, d) : ''}
    ${toolUsage(d.tools)}
    ${unavailable ? '' : `<section class="card"><h3>节省与开销</h3>${stats.map(([label, n, cost]) => meter(label, n, max, cost)).join('')}</section>`}
    <section class="card"><h2>近 7 天直接调用占比</h2><p>${global ? '按已知项目的总调用次数计算。' : '仅统计当前项目。'}可能由钩子改写的调用不计入占比。</p>
      <dl>${coverage}</dl>${coverage ? '' : `<p>${d.coverage ? '未找到可统计的宿主会话。' : '此版本不支持调用分析，请升级 Olem。'}</p>`}</section>
    ${global || d.supportsOverview === false ? `<section class="card"><h2>宿主报告的用量</h2><p>来自本机可读取的宿主日志，可能跨项目和时间段。单位为 Token。</p>
      <dl>${measured}</dl>${measured ? '' : '<p>没有可用的实测记录。</p>'}
      ${incomplete.length ? `<p>部分 ${esc(incomplete.join('、'))} 记录缺少用量或缓存字段，未计入上表。</p>` : ''}</section>` : '<p class="hint">宿主报告的 Token 总用量请在全局概览中查看。</p>'}`;
}

// 项目列表先于统计返回。即使在加载中切换项目，也只扫描一遍宿主日志。
function loadUsage(root) {
  const overview = usageByRoot.get('');
  if (root && overview && knownProjects.includes(root)) {
    return overview.then(report => {
      const project = report.projects.find(p => p.root === root);
      if (!project) throw new Error('项目列表已变化，请刷新后查看。');
      return project;
    });
  }
  if (usageByRoot.has(root)) return usageByRoot.get(root);
  const request = api('usage', { root }).catch(error => {
    if (usageByRoot.get(root) === request) usageByRoot.delete(root);
    throw error;
  });
  usageByRoot.set(root, request);
  return request;
}

async function render() {
  const ticket = ++usageRequest;
  for (const button of document.querySelectorAll('nav button')) {
    if (button.dataset.tab === tab) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  if (!current) return;
  if (tab === 'hosts') return drawHosts();
  if (tab === 'health') return drawHealth();
  if (!current.exe || (!current.root && !current.doctor.overview)) {
    view.innerHTML = `<section class="card empty">${icon('bars')}<p>${current.exe ? '当前 CLI 尚不支持全局统计。请检查更新，或筛选单个项目查看。' : '接入 Olem 后即可查看用量。'}</p>
      <button class="primary" id="start">${current.exe ? '筛选项目' : '接入宿主'}</button></section>`;
    $('#start').onclick = () => current.exe ? projectPicker() : switchTab('hosts');
    return;
  }
  view.innerHTML = `<p class="empty">正在汇总本机的会话记录…</p>${projectList(current.doctor.overview)}`;
  try {
    const result = await loadUsage(current.root);
    if (ticket === usageRequest) drawUsage(result);
  } catch (error) {
    if (ticket === usageRequest) view.innerHTML = `<p class="warning">${esc(error.message)}</p>${projectList(current.doctor.overview)}`;
  }
}

async function refresh(root = current?.root, filtering = false) {
  const button = $('#reload');
  button.disabled = true;
  const ticket = ++statusRequest;
  try {
    const next = await api('status', { root });
    if (ticket !== statusRequest) return;
    if (!current && !next.exe) tab = 'hosts';
    if (next.hosts !== undefined) {
      const ids = new Set(Array.isArray(next.hosts) ? next.hosts.map(host => host?.id) : []);
      if (!Array.isArray(next.hosts) || !next.hosts.length || ids.size !== next.hosts.length || next.hosts.some(host => !host || typeof host.id !== 'string' || !host.id || typeof host.name !== 'string' || typeof host.rewrite !== 'boolean')) {
        throw new Error('Olem 返回的宿主能力目录格式无效，请刷新插件。');
      }
      hosts = Object.fromEntries(next.hosts.map(host => [host.id, host.name]));
      hostCapabilities = Object.fromEntries(next.hosts.map(host => [host.id, { rewrite: host.rewrite }]));
    }
    const { doctor, library } = next;
    const overview = doctor?.overview;
    const roots = overview?.projects.map(p => p.root);
    const binaryChanged = current?.exe !== next.exe || current?.doctor?.version !== doctor?.version;
    if (binaryChanged) knownProjects = undefined;
    if (!filtering || binaryChanged || (roots && (roots.length !== knownProjects?.length || roots.some((p, i) => p !== knownProjects[i])))) {
      usageByRoot.clear();
    }
    if (roots) knownProjects = roots;
    current = next;
    $('#version').textContent = doctor ? `v${doctor.version}` : '未安装';
    $('#upgrade').hidden = !doctor;
    $('#project-name').textContent = current.root ? projectName(current.root) : '全局概览';
    $('#project-dir').textContent = current.root || (overview ? daemonSummary(overview) : '所有项目');
    $('#project').title = current.root || '筛选项目';
    $('#project').classList.toggle('global', Boolean(overview));
    $('#project-label').textContent = current.root ? '切换项目' : '筛选项目';
    $('#all-projects').hidden = !current.root;
    $('#issues').hidden = !library.assignments.some(a => !current.root || !a.project || a.project === current.root) && doctor?.healthy && !doctor.hosts.some(h => h.advisories?.length);
    notice(current.workspaceWarning, Boolean(current.workspaceWarning));
    render();
  } finally {
    if (ticket === statusRequest) button.disabled = false;
  }
}

function switchTab(name) {
  if (name === tab) return;
  tab = name;
  notice();
  render();
}

function sheetError(error) {
  $('#error').hidden = !error;
  $('#error').textContent = error?.message || '';
}

function openSheet(title, content, controls, action) {
  $('#dialog-title').textContent = title;
  $('#details').innerHTML = content;
  $('#controls').innerHTML = controls;
  sheetError();
  submit = action;
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
const cancel = '<button type="button" data-cancel>取消</button>';
const ok = title => `<button type="button" data-next class="primary">${title}</button>`;
async function perform(button, task, progress = '处理中…') {
  if (waiting) return;
  waiting = true;
  sheetError();
  const text = button.textContent;
  const controls = dialog.querySelectorAll('button, input, select');
  controls.forEach(control => { control.disabled = true; });
  button.textContent = progress;
  try { await task(); }
  catch (error) { if (dialog.open) sheetError(error); else notice(error.message, true); }
  finally {
    waiting = false;
    controls.forEach(control => { control.disabled = false; });
    button.textContent = text;
  }
}

function projectPicker() {
  const projects = new Set(knownProjects ?? current?.library.projects);
  if (current?.root) projects.add(current.root);
  const suggestions = [...projects].map(path => `<option value="${esc(path)}" ${path === current?.root ? 'selected' : ''}>${esc(path)}</option>`).join('');
  openSheet('筛选项目', `<p>筛选只影响统计和健康检查，不会更改宿主接入范围。</p>
    ${suggestions ? `<label>已知项目<select id="folders"><option value="">全部项目</option>${suggestions}</select></label>` : ''}
    <label>项目路径<input name="path" type="text" spellcheck="false" autocomplete="off" placeholder="~/projects/example" value="${esc(current?.root)}"></label>
    <p class="fine">也可以输入 Magpie 所在电脑上的绝对路径或 ~/ 开头的路径。留空可返回全局概览。</p>`,
    cancel + ok('确定'), async values => {
      await refresh(values.get('path').trim(), true);
      dialog.close();
    });
  if (suggestions) {
    $('#folders').onchange = event => { sheet.elements.path.value = event.target.value; };
    sheet.elements.path.oninput = event => { $('#folders').value = event.target.value; };
  }
  sheet.elements.path.select();
}

function choices(items, selected) {
  return items.map(([id, label]) => `<option value="${id}" ${id === selected ? 'selected' : ''}>${label}</option>`).join('');
}
function configure(id, previous) {
  const managed = owner(id);
  const info = health(id);
  const connected = info?.global_configured;
  const title = `${hosts[id]} · ${managed ? '迁移至 Olem 插件' : connected ? '管理接入' : '全局接入'}`;
  if (legacy()) {
    const reason = '<p>请先检查 Olem 更新，以使用新版的安装规则。也可以在 Magpie 的插件选项中将 binary 设为新版可执行文件的绝对路径。</p>';
    return openSheet(title, reason, '<button type="button" data-cancel>知道了</button>');
  }
  const saved = policy(info);
  const mode = previous?.mode ?? info?.global_mode ?? (connected ? '' : 'full');
  const rule = previous?.rule ?? saved?.rules ?? (connected ? '' : 'prefer');
  const rewrite = previous?.rewrite ?? saved?.rewrite ?? (connected ? '' : false);
  const modes = [...(connected && !info.global_mode ? [''] : []), 'lite', 'full'];
  const rules = [['prefer', '优先使用 Olem，允许原生工具'], ['strict', '严格执行 Olem 工作流'], ['off', '关闭工作流规则']];
  if (connected && !saved) rules.unshift(['', '沿用原有规则']);
  const rewrites = [['false', '关闭命令改写'], ['true', '改写独立的测试和检查命令']];
  if (connected && !saved) rewrites.unshift(['', '沿用原有设置']);
  const supportsRewrite = hostCapabilities[id]?.rewrite === true;
  const notes = [];
  if (!current.exe) notes.push('将使用 Magpie 自带的 Bun 从 npm 下载 @olemer/cli，确认后再安装到本机并配置宿主。');
  if (info && !info.detected) notes.push('未检测到宿主。仍可提前创建全局配置。');
  if (info?.workspace_configured) notes.push('当前项目有独立配置，修改全局设置不会覆盖它。');
  if (connected && !saved && !managed) notes.push('未能确认全局接入的原有规则。若手动改过同名配置，请核对变更预览，更新或移除可能替换整个 Olem 条目。');
  if (info?.advisories?.length) notes.push(...info.advisories);
  if (id === 'dsh') notes.push('按 Olem 默认设置管理检测到的 DSH 配置文件，具体范围见预览。');
  const introduction = managed ? `<p>Magpie 资源库正在为 ${hosts[id]} 分配 ${esc(managed.name)}。${managed.shared ? '共享路由可能让新会话拿不到源码。' : ''}</p>
    <p>迁移后，可在此插件中管理 ${hosts[id]} 的全局直连和原生钩子。仅在运行 Magpie 的电脑上安装，其他宿主和项目分配保持不变。</p>` :
    '<p>适用于当前用户的所有项目。通过 Olem 直连，无需在资源库重复添加 MCP。</p>';
  const secondary = managed ? '<button type="button" data-cancel>保留资源库管理</button>' :
    `${connected ? '<button type="button" class="danger" id="unlink">移除接入</button>' : ''}${cancel}`;
  openSheet(title, `${introduction}
    <fieldset><legend>工具模式</legend><div class="segments">${modes.map(m => `<label><input type="radio" name="mode" value="${m}" ${m === mode ? 'checked' : ''}><span>${names[m] || '沿用'}</span></label>`).join('')}</div><small id="mode-help">${modeHelp[mode]}</small></fieldset>
    <label>工作流规则<select name="rule">${choices(rules, rule)}</select></label>
    ${supportsRewrite ? `<label>命令改写<select name="rewrite">${choices(rewrites, String(rewrite))}</select></label>` : ''}
    ${notes.map(note => `<p class="warning">${esc(note)}</p>`).join('')}`,
    secondary + ok(!current.exe ? '下载并预览' : managed ? '预览迁移' : '预览变更'),
    values => {
      const input = { action: managed ? 'migrate' : 'setup', host: id, download: !current.exe };
      if (values.get('mode')) input.mode = values.get('mode');
      if (values.get('rule')) input.rule = values.get('rule');
      if (values.get('rewrite')) input.rewrite = values.get('rewrite') === 'true';
      return preview(input);
    });
  sheet.onchange = () => { if ($('#mode-help')) $('#mode-help').textContent = modeHelp[sheet.elements.mode.value]; };
  if (connected && !managed) $('#unlink').onclick = event => perform(event.currentTarget, () => preview({ action: 'uninstall', host: id }));
}

function migrationSummary(host, changes) {
  const services = changes.map(({ name, shared, remaining }) => {
    const kept = remaining.map(id => hosts[id] || id).join('、');
    return `<li><b>${esc(name)}</b> · ${shared ? '共享路由' : '资源库直连'}<small>${kept ? `保留 ${esc(kept)} 的全局分配` : '保留服务条目，取消最后一个全局分配'}</small></li>`;
  }).join('');
  return `<section class="migration"><h3>仅取消 ${hosts[host]} 的全局分配</h3><ul>${services}</ul></section>
    <p>保留项目分配、其他 MCP 服务和路由设置。原服务的自定义参数和环境变量不会复制到新配置。</p>
    <p>确认后先备份分配，再配置直连和钩子。检查失败时会尝试恢复。迁移期间请勿同时编辑资源库。</p>
    <p class="fine">若已开启资源库同步，分配变更可能同步到其他电脑。</p>`;
}

async function preview(input) {
  const { action, host, projects, report, id, migration } = await api('preview', { ...input, root: current.root });
  const updating = action === 'update';
  const removing = action === 'uninstall';
  const title = updating ? '更新 Olem' : `${hosts[host]} · ${migration ? '迁移预览' : removing ? '移除全局接入' : '变更预览'}`;
  let content;
  if (updating) {
    const statuses = { dry_run: '有可用更新。确认后将下载并校验官方发布包，仅更新程序，保留现有宿主配置。',
      up_to_date: '已是最新版本。', managed_externally: '此安装由外部包管理器维护，请用原安装渠道更新。',
      newer_than_release: '当前版本高于公开发布版本，无需更新。' };
    content = `<p>${esc(statuses[report.status] || report.status)}</p><dl>${pair('当前版本', esc(report.current_version))}${pair('发布版本', esc(report.target_version || '未知'))}
      ${pair('程序路径', `<code>${esc(report.binary_path)}</code>`)}</dl>
      ${report.upgrade_command ? `<p><code>${esc(report.upgrade_command)}</code></p>` : ''}`;
  } else {
    const change = report.reports[0];
    const files = change?.actions || [];
    const warnings = [...(change?.warnings || []).map(explain), ...(report.detected_hard_conflicts || []).map(c => `检测到 ${c.plugin_id} 功能重叠。此操作不会停用第三方工具。`)];
    for (const assignment of projects) {
      const risk = assignment.shared ? '其中的共享路由可能让新会话拿不到源码。' : '项目配置仍会保留。';
      warnings.push(`Magpie 还在 ${assignment.project} 分配了 ${assignment.name}。${risk}请在资源库核对该项目，避免重复接入。`);
    }
    content = `${migration ? migrationSummary(host, migration) : ''}<p>${!id ? '没有待处理的配置。' : removing ? '将移除该宿主的全局 Olem 配置和受管钩子，保留程序、项目配置及索引。' : `将配置 ${esc(names[change.mode])} 模式。请核对以下文件和操作。`}</p>
      ${warnings.map(text => `<p class="warning">${esc(text)}</p>`).join('')}
      <ul class="details-list">${files.map(f => `<li><code>${esc(f.path)}</code><small>${esc(f.action)}</small></li>`).join('')}</ul>`;
  }
  const back = updating ? cancel : '<button type="button" id="back">上一步</button>';
  const proceed = removing ? '<button class="remove" type="button" data-next>确认移除</button>' : ok(updating ? '确认更新' : migration ? '确认迁移' : '确认应用');
  openSheet(title, content, id ? back + proceed : '<button type="button" data-cancel>关闭</button>', async () => {
    let outcome;
    try {
      outcome = await api('confirm', { id });
    } catch (error) {
      // 确认凭证只用一次。失败后重新预览，避免重复提交已经生效的变更。
      if (migration) {
        $('#controls').innerHTML = '<button type="button" data-cancel>关闭</button>' + ok('刷新状态');
        submit = async () => { await refresh(); dialog.close(); };
      } else {
        $('#controls').innerHTML = cancel + ok('重新预览');
        submit = () => preview(input);
      }
      throw error;
    }
    const message = updating ? `Olem 已更新至 v${outcome.report.target_version}。请在健康检查中查看是否需要刷新宿主规则。` :
      `${hosts[host]} ${migration ? '已迁移至 Olem 插件管理，接入检查通过' : removing ? '已移除全局接入' : '配置已保存'}。请重启宿主。${host === 'codex' && !removing ? '在 Codex 中用 /hooks 审核新增或变更的钩子。' : ''}${migration ? `\n分配备份位于 ${outcome.backup}` : ''}`;
    const warnings = outcome.report.reports?.flatMap(r => r.warnings || []).map(explain) || [];
    try { await refresh(); }
    catch (error) { warnings.push(`刷新状态失败。${error.message}`); }
    notice([message, ...warnings].join('\n'), warnings.length > 0);
    dialog.close();
  });
  if ($('#back')) $('#back').onclick = () => configure(host, input);
}

$('#dismiss').onclick = () => dialog.close();
dialog.addEventListener('cancel', event => { if (waiting) event.preventDefault(); });
// Magpie 的框架禁止原生表单提交，浏览器会在触发 submit 事件前拦截它。
sheet.addEventListener('click', event => {
  if (event.target.closest('[data-cancel]')) dialog.close();
  const next = event.target.closest('[data-next]');
  if (next && submit) {
    const values = new FormData(sheet);
    perform(next, () => submit(values));
  }
});
sheet.addEventListener('keydown', event => {
  if (!event.isComposing && event.key === 'Enter' && event.target.matches('input[type=text]')) {
    event.preventDefault();
    sheet.querySelector('[data-next]')?.click();
  }
});
// 服务页面由本地进程提供，不会自动加载入口的 bridge.js。让 Magpie 在用户点击时打开外链。
const linkHelp = $('#link-help');
let opening;
function finishLink(opened) {
  clearTimeout(opening.timer);
  if (!opened) {
    linkHelp.textContent = `未能自动打开，请复制网址到浏览器访问 ${opening.url}`;
    linkHelp.hidden = false;
  }
  opening = undefined;
}
window.addEventListener('message', event => {
  const reply = event.data;
  if (!opening || event.source !== parent || reply?.magpie !== 1 || reply.id !== opening.id) return;
  finishLink(reply.result?.ok === true);
});
document.addEventListener('click', event => {
  const link = event.target.closest('a[target=_blank]');
  if (!link || parent === window) return;
  event.preventDefault();
  linkHelp.hidden = true;
  if (opening) clearTimeout(opening.timer);
  const url = link.href;
  const id = `olem-link-${Date.now()}`;
  opening = { id, url, timer: setTimeout(() => finishLink(false), 3500) };
  parent.postMessage({ magpie: 1, method: 'url.open', id, params: { url } }, '*');
});
async function filterProject(root) {
  try {
    await refresh(root, true);
    $('#project').focus({ preventScroll: true });
    window.scrollTo(0, 0);
  } catch (error) { notice(error.message, true); }
}
$('#project').onclick = projectPicker;
$('#all-projects').onclick = () => filterProject('');
$('#upgrade').onclick = async () => {
  openSheet('检查更新', '<p>正在从 GitHub 查询 Olem 发布版本…</p>', cancel);
  await perform($('#controls button'), () => preview({ action: 'update' }), '查询中…');
};
$('nav').onclick = event => {
  const button = event.target.closest('button');
  if (button && current) switchTab(button.dataset.tab);
};
view.addEventListener('click', event => {
  const project = event.target.closest('[data-root]');
  if (project) return filterProject(project.dataset.root);
  const host = event.target.closest('[data-host]')?.dataset.host;
  if (host) configure(host);
});
function reload() {
  refresh().catch(error => {
    if (!current) view.replaceChildren();
    notice(error.message, true);
  });
}
$('#reload').onclick = reload;
reload();
