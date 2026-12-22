'use strict';

const $ = selector => document.querySelector(selector);
const view = $('#view');
const dialog = $('dialog');
const sheet = $('#sheet');
const hosts = { claude: 'Claude Code', codex: 'Codex', agy: 'Antigravity', dsh: 'DeepSeek Harness', pi: 'Pi' };
const marks = {
  claude: '<path d="M12 2v20M2 12h20M5 5l14 14m0-14L5 19M8 3l8 18M3 8l18 8M16 3 8 21M3 16l18-8"/>',
  codex: '<rect x="2" y="4" width="20" height="16" rx="4"/><path d="m7 9 3 3-3 3m6 0h4"/>',
  agy: '<path d="M2 19C9 19 8 5 12 5s3 14 10 14M8 18l4-7 4 7"/>',
  dsh: '<path d="M3 11c0-6 7-6 12 1 4 5 7 0 7 0-1 6-7 9-13 6-4-2-6-4-6-7Zm13 1c2-1 2-5 2-5l2 2 3-1-2 4M8 11h.1"/>',
  pi: '<path d="M3 9q0-3 4-3h14M10 6l-3 13m9-13-1 10q0 4 5 2"/>',
};
const names = { lite: 'Lite', full: 'Full', prefer: '优先使用', strict: '严格执行', off: '关闭规则' };
const modeHelp = {
  lite: '提供检索、编辑和验证三个工具。',
  full: '包含影响分析和 Code Mode，共五个工具。是否自动运行变异测试取决于 Olem 版本和验证设置。',
  '': '沿用原有模式。预览时会显示实际配置。',
};
const key = location.hash.slice(1);
if (key) location.replace('#');
if (new URLSearchParams(location.search).get('theme') === 'dark') document.documentElement.dataset.theme = 'dark';
let current;
let tab = 'hosts';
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
  if (!response.ok) throw new Error(data.error);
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
    const blocked = managed || legacy();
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
    return `<div class="row"><div class="identity"><span class="brand ${id}"><svg viewBox="0 0 24 24" aria-hidden="true">${marks[id]}</svg></span>
      <div><b>${label}</b><small>${esc(notes.filter(Boolean).join(' · '))}</small></div></div>${state}
      <button data-host="${id}" class="${connected || blocked ? '' : 'connect'}" aria-label="${label} ${blocked ? '查看说明' : connected ? '管理' : '接入'}">${blocked ? '说明' : connected ? '管理' : '接入'}</button></div>`;
  }).join('');
  let info = '';
  if (!current.exe) info = '<p class="warning">未找到 Olem。选择宿主后可从 npm 下载官方 CLI 并预览安装，确认后才会写入宿主配置。</p>';
  if (legacy()) info = '<p class="warning">此版本尚不支持完整的宿主规则管理。请先检查更新，或在 Magpie 插件选项中指定新版 Olem 的绝对路径。</p>';
  view.innerHTML = `${info}<div class="heading"><div><h2>编程助手</h2><p>由 Olem 安装 MCP 和宿主钩子，各会话独立连接。</p></div><span class="muted">全局接入 ${count} / 5</span></div>
    <section class="host-list">${rows}</section>
    <p class="hint">这里的变更对当前用户的所有项目生效。已配置的项目级规则保持不变。</p>`;
}

function drawHealth() {
  const { doctor, library, root } = current;
  const issues = library.assignments.map(entry => {
    const where = entry.project ? `（${entry.project}）` : '';
    const how = entry.shared ? '正在共享 MCP 连接，不同会话可能误用已读记录。' : '正在由资源库分配。';
    return `${hosts[entry.host] || entry.host}${where} 的 ${entry.name} ${how}请只保留一处管理。`;
  });
  let cards = '';
  if (doctor) {
    const repo = doctor.repository;
    const daemon = repo.daemon_running ? `运行中 · v${repo.daemon_version} · PID ${repo.daemon_pid}` : '未运行，首次调用时启动';
    cards = `<section class="card"><div class="heading"><h2>运行环境</h2>${doctor.healthy ? badge('检查通过', 'good') : badge('需要处理', 'warning')}</div><dl>
      ${pair('Olem 程序', `<code>${esc(doctor.current_exe || current.exe)}</code>`)}
      ${pair('宿主环境', esc(`${doctor.target_os} · ${doctor.target_arch}`))}
      ${pair('系统 PATH', doctor.in_path ? `<code>${esc(doctor.path_exe)}</code>` : '未找到 Olem')}
      ${pair('MCP 工具定义', `${number(doctor.schema.full_bytes)} / ${number(doctor.schema.max_budget_bytes)} B · ${doctor.schema.passed ? '正常' : '检查失败'}`)}
      ${pair('项目守护进程', root ? esc(daemon) : '选择项目后查看')}
    </dl></section>`;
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
function drawUsage(d) {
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
      ${skipped ? `<small>另有 ${number(skipped)} 条记录缺少时间或目录，未纳入统计</small>` : ''}`);
  }).join('');
  const measured = d.measured.filter(h => h.entries_measured).map(h => pair(hosts[h.host] || h.host,
    `未缓存输入 ${number(h.input_tokens)} · 输出 ${number(h.output_tokens)}<small>缓存读取 ${number(h.cache_read_tokens)} · 写入 ${number(h.cache_creation_tokens)}</small>`)).join('');
  const missing = d.missing.includes('olem');
  const incomplete = d.missing.filter(host => host !== 'olem').map(host => hosts[host] || host);
  view.innerHTML = `<div class="heading"><div><h2>项目净节省</h2><p>按当前工作树最近最多 50,000 条事件计算。</p></div></div>
    ${missing ? '<p class="warning">本地统计库不可用，无法计算项目节省量。请检查文件权限和 Olem 日志。</p>' : ''}
    ${d.net_saved_tokens == null ? '<p class="warning">当前 CLI 不提供净节省数据，升级至 v0.1.15 或更新版本即可查看。</p>' : ''}
    ${d.net_saved_tokens < 0 && !missing ? '<p class="warning">补读和日志变长产生的开销超过了节省量，因此净节省为负。</p>' : ''}
    <div class="metrics">
      <div class="card metric">净节省 Token<b>${missing ? '—' : number(d.net_saved_tokens)}</b><small>每 ${number(d.bytes_per_token)} 字节估算 1 Token</small></div>
      <div class="card metric">净节省字节<b>${missing ? '—' : bytes(d.net_saved_bytes)}</b><small>含补读及日志变长开销</small></div>
      <div class="card metric">本地事件<b>${missing ? '—' : number(d.event_count)}</b><small>脱敏 ${missing ? '—' : number(d.redaction_count)} 次</small></div>
    </div>
    ${missing ? '' : `<section class="card"><h3>节省与开销</h3>${stats.map(([label, n, cost]) => meter(label, n, max, cost)).join('')}</section>`}
    <section class="card"><h2>近 7 天直接调用占比</h2><p>仅统计当前项目。可能由钩子改写的调用不计入占比。</p>
      <dl>${coverage}</dl>${coverage ? '' : `<p>${d.coverage ? '未找到可统计的 Claude Code、Codex 或 Pi 会话。' : '此版本不支持调用分析，请升级 Olem。'}</p>`}</section>
    <section class="card"><h2>宿主报告的用量</h2><p>来自扫描到的宿主日志，可能包含其他项目和更早的会话。单位为 Token。</p>
      <dl>${measured}</dl>${measured ? '' : '<p>没有可用的实测记录。</p>'}
      ${incomplete.length ? `<p>部分 ${esc(incomplete.join('、'))} 记录缺少用量或缓存字段，未计入上表。</p>` : ''}</section>`;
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
  if (!current.root || !current.exe) {
    view.innerHTML = `<section class="card empty">${icon('bars')}<p>${current.exe ? '选择一个项目，查看节省量和调用记录。' : '接入 Olem 后即可查看用量。'}</p>
      <button class="primary" id="start">${current.exe ? '选择项目' : '接入宿主'}</button></section>`;
    $('#start').onclick = () => current.exe ? projectPicker() : switchTab('hosts');
    return;
  }
  view.innerHTML = '<p class="empty">正在汇总本机的会话记录…</p>';
  try {
    const result = await api('usage', { root: current.root });
    if (ticket === usageRequest) drawUsage(result);
  } catch (error) {
    if (ticket === usageRequest) view.innerHTML = `<p class="warning">${esc(error.message)}</p>`;
  }
}

async function refresh(root = current?.root) {
  const button = $('#reload');
  button.disabled = true;
  const ticket = ++statusRequest;
  try {
    const next = await api('status', { root });
    if (ticket !== statusRequest) return;
    current = next;
    const { doctor, library } = current;
    $('#version').textContent = doctor ? `v${doctor.version}` : '未安装';
    $('#upgrade').hidden = !doctor;
    $('#project-name').textContent = current.root.split(/[/\\]/).filter(Boolean).pop() || current.root || '选择项目';
    $('#project-dir').textContent = current.root || '查看项目统计与运行状态';
    $('#project').title = current.root;
    $('#project-label').textContent = current.root ? '切换项目' : '选择文件夹';
    $('#issues').hidden = !library.assignments.length && doctor?.healthy && !doctor.hosts.some(h => h.advisories?.length);
    notice();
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
  const projects = current?.library.projects || [];
  const suggestions = projects.map(path => `<option value="${esc(path)}">${esc(path)}</option>`).join('');
  openSheet('选择项目', `<p>输入 Magpie 所在电脑上的文件夹路径。切换项目只改变统计和诊断范围。</p>
    ${suggestions ? `<label>资源库中的项目<select id="folders"><option value="">选择已有项目</option>${suggestions}</select></label>` : ''}
    <label>项目路径<input name="path" type="text" spellcheck="false" autocomplete="off" placeholder="~/projects/example" value="${esc(current?.root)}"></label>
    <p class="fine">支持绝对路径和 ~/ 开头的路径。留空可仅管理全局接入。</p>`,
    cancel + ok('确定'), async values => {
      await refresh(values.get('path').trim());
      dialog.close();
    });
  if (suggestions) $('#folders').onchange = event => { sheet.elements.path.value = event.target.value; };
  sheet.elements.path.select();
}

function choices(items, selected) {
  return items.map(([id, label]) => `<option value="${id}" ${id === selected ? 'selected' : ''}>${label}</option>`).join('');
}
function configure(id, previous) {
  const managed = owner(id);
  const info = health(id);
  const connected = info?.global_configured;
  const title = `${hosts[id]} · ${connected ? '管理接入' : '全局接入'}`;
  if (managed || legacy()) {
    const reason = managed ? `<p>Magpie 资源库已向该宿主分配 ${esc(managed.name)}。${managed.shared ? '共享路由可能让新会话拿不到源码。' : '同一配置不宜由两个安装器管理。'}</p>
      <p>如需使用 Olem 的原生钩子，请在资源库的 MCP 页面取消此宿主的分配，刷新后再接入。其他服务可以继续使用共享路由。</p>` :
      '<p>请先检查 Olem 更新，以使用新版的安装规则。也可以在 Magpie 的插件选项中将 binary 设为新版可执行文件的绝对路径。</p>';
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
  const supportsRewrite = ['claude', 'pi'].includes(id);
  const notes = [];
  if (!current.exe) notes.push('将使用 Magpie 自带的 Bun 从 npm 下载 @olemer/cli，确认后再安装到本机并配置宿主。');
  if (info && !info.detected) notes.push('未检测到宿主。仍可提前创建全局配置。');
  if (info?.workspace_configured) notes.push('当前项目有独立配置，修改全局设置不会覆盖它。');
  if (connected && !saved) notes.push('未能确认全局接入的原有规则。若手动改过同名配置，请核对变更预览，更新或移除可能替换整个 Olem 条目。');
  if (info?.advisories?.length) notes.push(...info.advisories);
  if (id === 'dsh') notes.push('按 Olem 默认设置管理检测到的 DSH 配置文件，具体范围见预览。');
  openSheet(title, `<p>适用于当前用户的所有项目。通过 Olem 直连，无需在资源库重复添加 MCP。</p>
    <fieldset><legend>工具模式</legend><div class="segments">${modes.map(m => `<label><input type="radio" name="mode" value="${m}" ${m === mode ? 'checked' : ''}><span>${names[m] || '沿用'}</span></label>`).join('')}</div><small id="mode-help">${modeHelp[mode]}</small></fieldset>
    <label>工作流规则<select name="rule">${choices(rules, rule)}</select></label>
    ${supportsRewrite ? `<label>命令改写<select name="rewrite">${choices(rewrites, String(rewrite))}</select></label>` : ''}
    ${notes.map(note => `<p class="warning">${esc(note)}</p>`).join('')}`,
    `${connected ? '<button type="button" class="danger" id="unlink">移除接入</button>' : ''}${cancel}${ok(current.exe ? '预览变更' : '下载并预览')}`,
    values => {
      const input = { action: 'setup', host: id, download: !current.exe };
      if (values.get('mode')) input.mode = values.get('mode');
      if (values.get('rule')) input.rule = values.get('rule');
      if (values.get('rewrite')) input.rewrite = values.get('rewrite') === 'true';
      return preview(input);
    });
  sheet.onchange = () => { if ($('#mode-help')) $('#mode-help').textContent = modeHelp[sheet.elements.mode.value]; };
  if (connected) $('#unlink').onclick = event => perform(event.currentTarget, () => preview({ action: 'uninstall', host: id }));
}

async function preview(input) {
  const { action, host, projects, report, id } = await api('preview', { ...input, root: current.root });
  const updating = action === 'update';
  const removing = action === 'uninstall';
  const title = updating ? '更新 Olem' : `${hosts[host]} · ${removing ? '移除全局接入' : '变更预览'}`;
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
    content = `<p>${!id ? '没有待处理的配置。' : removing ? '将移除该宿主的全局 Olem 配置和受管钩子，保留程序、项目配置及索引。' : `将配置 ${esc(names[change.mode])} 模式。请核对以下文件和操作。`}</p>
      ${warnings.map(text => `<p class="warning">${esc(text)}</p>`).join('')}
      <ul class="details-list">${files.map(f => `<li><code>${esc(f.path)}</code><small>${esc(f.action)}</small></li>`).join('')}</ul>`;
  }
  const back = updating ? cancel : '<button type="button" id="back">上一步</button>';
  const proceed = removing ? '<button class="remove" type="button" data-next>确认移除</button>' : ok(updating ? '确认更新' : '确认应用');
  openSheet(title, content, id ? back + proceed : '<button type="button" data-cancel>关闭</button>', async () => {
    let outcome;
    try {
      outcome = await api('confirm', { id });
    } catch (error) {
      // 确认凭证只用一次。失败后重新预览，避免重复提交已经生效的变更。
      $('#controls').innerHTML = cancel + ok('重新预览');
      submit = () => preview(input);
      throw error;
    }
    const message = updating ? `Olem 已更新至 v${outcome.report.target_version}。请在健康检查中查看是否需要刷新宿主规则。` :
      `${hosts[host]} ${removing ? '已移除全局接入' : '配置已保存'}。请重启宿主。${host === 'codex' && !removing ? '在 Codex 中用 /hooks 审核新增或变更的钩子。' : ''}`;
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
$('.resources').addEventListener('click', event => {
  const link = event.target.closest('a');
  if (!link || parent === window) return;
  event.preventDefault();
  linkHelp.hidden = true;
  if (opening) clearTimeout(opening.timer);
  const url = link.href;
  const id = `olem-link-${Date.now()}`;
  opening = { id, url, timer: setTimeout(() => finishLink(false), 3500) };
  parent.postMessage({ magpie: 1, method: 'url.open', id, params: { url } }, '*');
});
$('#project').onclick = projectPicker;
$('#upgrade').onclick = async () => {
  openSheet('检查更新', '<p>正在从 GitHub 查询 Olem 发布版本…</p>', cancel);
  await perform($('#controls button'), () => preview({ action: 'update' }), '查询中…');
};
$('nav').onclick = event => {
  const button = event.target.closest('button');
  if (button && current) switchTab(button.dataset.tab);
};
view.addEventListener('click', event => {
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
