// 在和 Magpie 相同的 allow-scripts 沙箱中测试入口与服务。浏览器测试不访问用户配置。
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium, webkit } from 'playwright-core';
import { RequestError } from '../lib/cli.mjs';
import { startServer } from '../lib/server.mjs';

const launch = () => process.env.MAGPIE_TEST_BROWSER === 'webkit'
  ? webkit.launch()
  : chromium.launch({ channel: 'chrome' });

const close = server => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });

const first = '/work/project <test>';
const second = '/work/storefront';
const availability = [
  { root: first, daemon_running: false, daemon_up_to_date: true },
  { root: second, daemon_running: true, daemon_pid: 123, daemon_version: '0.1.16', daemon_up_to_date: true },
];
const projectUsage = {
  root: first, net_saved_tokens: -1, net_saved_bytes: -4, bytes_per_token: 4, missing: [],
  event_count: 7, duplicate_read_saved_bytes: 10, log_saved_bytes: 0, spill_read_bytes: 14, expanded_log_bytes: 0, redaction_count: 0,
  coverage: { codex: { direct_olem_calls: 0, direct_use_ratio: null, native_candidates: {}, possible_hook_rewrites: {} } },
};
const positive = {
  tools: [
    { name: 'olem_exec', calls: 5, by_host: { codex: 4, agy: 1 }, net_saved_tokens: 1443, net_saved_bytes: 5772 },
    { name: 'olem_explore', calls: 1, by_host: { dsh: 1 }, net_saved_tokens: -1, net_saved_bytes: -4 },
    { name: 'olem_verify', calls: 0, by_host: {}, net_saved_tokens: null, net_saved_bytes: null },
  ],
  ...projectUsage, root: second, net_saved_tokens: 1442, net_saved_bytes: 5768, event_count: 12, duplicate_read_saved_bytes: 5782,
  coverage: {
    codex: { direct_olem_calls: 4, direct_use_ratio: 0.8, native_candidates: { read: 1 }, possible_hook_rewrites: {} },
    agy: { direct_olem_calls: 1, direct_use_ratio: 0.5, native_candidates: { search: 1 }, possible_hook_rewrites: {} },
    dsh: { direct_olem_calls: 1, direct_use_ratio: 1 / 3, native_candidates: { read: 2 }, possible_hook_rewrites: {} },
  },
};

async function open(t, { occupied = false, web = false, initial = {}, mode = 'global', holdUsage } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'olem-page-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const browser = await launch();
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 820, height: 900 } });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  const calls = [];
  let paired;
  let applied = false;
  let migrated = false;
  let pendingAction;
  let retry = true;
  async function dispatch(route, input) {
    calls.push({ route, input });
    switch (route) {
      case 'status': return {
        root: input.root || '', exe: mode === 'missing' ? null : '/fixture/olem',
        library: { projects: mode === 'empty' ? [] : [first, `${first}/src`], assignments: migrated ? [] : [{ name: 'olem', host: 'pi', shared: true }] },
        doctor: mode === 'missing' ? null : {
          version: '0.1.16', healthy: true, schema: { passed: true, full_bytes: 2921, max_budget_bytes: 6144 },
          current_exe: '/fixture/olem', target_os: 'macos', target_arch: 'aarch64', in_path: true, path_exe: '/fixture/olem',
          ...(input.root || mode === 'legacy' ? { repository: { daemon_running: false, worktree_root: input.root } } : {
            overview: { projects: mode === 'empty' ? [] : availability, running_daemons: mode === 'empty' ? 0 : 1, issues: [] },
          }),
          hosts: [{ host: 'codex', detected: true, global_configured: applied, global_mode: applied ? 'lite' : undefined },
            { host: 'pi', detected: true, global_configured: true, global_mode: 'full', global_policy: { rules: 'prefer', rewrite: false } }],
        },
      };
      case 'preview':
        pendingAction = input.action;
        return { id: 'preview', ...input, projects: [{ project: '/work/cart', name: 'olem', shared: true }],
          ...(input.action === 'migrate' ? { migration: [
            { name: 'olem', shared: true, remaining: ['claude'] },
            { name: 'local <test>', shared: false, remaining: [] },
          ] } : {}), report: {
          reports: [{ mode: input.mode, actions: [{ path: '/home/<sample>/config.toml', action: 'MCP' }] }],
        } };
      case 'confirm':
        if (retry) { retry = false; throw new RequestError('预览已失效，请重新预览。', 409); }
        if (pendingAction === 'migrate') {
          migrated = true;
          return { report: { reports: [] }, backup: '/profile/olem-migrations/example.json' };
        }
        applied = pendingAction === 'setup';
        return { report: { reports: applied ? [{ warnings: ["Staged permanent binary to '/home/bin/olem'. Add '/home/bin' to your shell PATH (e.g. …)"] }] : [] } };
      case 'usage': {
        if (input.root) return input.root === second ? positive : projectUsage;
        assert.notEqual(mode, 'legacy');
        if (holdUsage) await holdUsage;
        return {
          ...positive, root: '', net_saved_tokens: 1441, net_saved_bytes: 5764, event_count: 19, duplicate_read_saved_bytes: 5792, spill_read_bytes: 28,
          tools: mode === 'empty' ? [] : positive.tools.map(tool => tool.name === 'olem_explore'
            ? { ...tool, net_saved_tokens: -2, net_saved_bytes: -8 } : tool),
          coverage: mode === 'empty' ? {} : positive.coverage,
          projects: mode === 'empty' ? [] : [projectUsage, positive],
          issues: mode === 'empty' ? [{ kind: 'directory', root: '/work/moved <test>' }] : [],
          measured: [{ host: 'codex', entries_measured: 1, input_tokens: 90, output_tokens: 40, cache_read_tokens: 30, cache_creation_tokens: 0 }],
        };
      }
      default: throw new Error(`unexpected route ${route}`);
    }
  }
  let other;
  let otherRequests = 0;
  async function start(options) {
    const service = await startServer('.', options, dispatch, dir);
    t.after(() => close(service));
    return service.address().port;
  }
  await page.exposeFunction('optionsGet', () => paired || initial);
  await page.exposeFunction('optionsSet', async options => {
    assert.equal(paired, undefined);
    assert.match(options.pageId, /^[\da-f]{32}$/);
    assert.equal(options.pageKey, undefined);
    assert.equal(options.workspace, initial.workspace);
    assert.equal(options.binary, initial.binary);
    if (occupied) {
      other = createServer((req, res) => { otherRequests++; res.end('unrelated service'); });
      await new Promise(resolve => other.listen(0, '127.0.0.1', resolve));
      t.after(() => other.listening && close(other));
      paired = { ...options, port: other.address().port };
      await assert.rejects(start(paired), { code: 'EADDRINUSE' });
    } else {
      paired = { ...options, port: await start({ ...options, port: 0 }) };
    }
  });
  page.on('requestfailed', req => errors.push(`${new URL(req.url()).pathname} ${req.failure().errorText}`));
  // 真实的本地 HTTP 来源可复现桌面窗口跳转到另一个回环端口的行为。
  const files = new Map([
    ['/', '<body style="margin:0"><iframe style="width:100%;height:100vh;border:0" sandbox="allow-scripts" src="index.html"></iframe>'],
    ['/_magpie/bridge.js', `window.magpie={ready:Promise.resolve({dark:true}),options:{get:window.optionsGet,set:window.optionsSet},
      service:${web ? "new URL('/_magpie/service/', location.href).href" : "''"}}`],
    ['/index.html', await readFile(new URL('../page/index.html', import.meta.url))],
    ['/boot.js', await readFile(new URL('../page/boot.js', import.meta.url))],
  ]);
  const shell = createServer(async (req, res) => {
    const path = req.url.split('?')[0];
    if (web && path.startsWith('/_magpie/service/')) {
      const host = `127.0.0.1:${paired.port}`;
      const proxy = request(`http://${host}${req.url.slice('/_magpie/service'.length)}`,
        { method: req.method, headers: { ...req.headers, host } }, reply => {
          const csp = reply.headers['content-security-policy'];
          if (csp) reply.headers['content-security-policy'] = csp.replaceAll(`http://${host}`, `http://${req.headers.host}/_magpie/service/`);
          res.writeHead(reply.statusCode, reply.headers);
          reply.pipe(res);
        });
      req.pipe(proxy);
      return;
    }
    let body = files.get(path);
    if (paired && path === `/.olem-${paired.pageId}-${paired.port}.js`) {
      try { body = await readFile(join(dir, path.slice(1))); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    if (!body) return res.writeHead(404).end();
    if (path === '/index.html') res.setHeader('Content-Security-Policy', `default-src 'none'; script-src http://${req.headers.host}/; style-src 'unsafe-inline'; connect-src 'none'; frame-src 'none'`);
    res.setHeader('Content-Type', path.endsWith('.js') ? 'text/javascript' : 'text/html');
    res.end(body);
  });
  await new Promise(resolve => shell.listen(0, '127.0.0.1', resolve));
  t.after(() => close(shell));
  await page.goto(`http://127.0.0.1:${shell.address().port}/`);
  const frame = page.frameLocator('iframe');
  if (occupied) {
    await frame.locator('#retry').waitFor();
    assert.match(await frame.locator('#status').innerText(), new RegExp(`端口 ${paired.port}`));
    assert.equal(otherRequests, 0);
    assert.deepEqual(calls, []);
    await close(other);
    await start(paired);
    await frame.locator('#retry').click();
  }
  try {
    const ready = { missing: '[data-host=codex]', legacy: '#start' };
    await frame.locator(holdUsage ? '.project-rows' : (ready[mode] || '.metrics')).waitFor();
  } catch (error) {
    t.diagnostic(`页面加载失败，配对状态 ${Boolean(paired)}。${errors.join(' ')} ${await frame.locator('body').innerText()}`);
    throw error;
  }
  return { page, frame, calls, errors };
}

test('an upgrade removes the old page key and external links use the Magpie window', async t => {
  const { page, frame, errors } = await open(t, {
    web: true, initial: { pageKey: 'a'.repeat(64), workspace: '/projects/cart', binary: '/usr/local/bin/olem' },
  });
  await page.evaluate(() => {
    window.opened = [];
    window.addEventListener('message', ({ source, data }) => {
      if (data?.magpie !== 1 || data.method !== 'url.open') return;
      window.opened.push(data.params);
      const answer = window.opened.length === 1 ? { result: { ok: true } } : { error: 'denied' };
      source.postMessage({ magpie: 1, id: data.id, ...answer }, '*');
    });
  });
  await frame.getByRole('link', { name: /Olem 官网/ }).click();
  await page.waitForFunction(() => window.opened.length === 1);
  assert.equal(await frame.locator('#link-help').isVisible(), false);
  await frame.getByRole('link', { name: /GitHub 仓库/ }).click();
  await frame.locator('#link-help').waitFor();
  assert.match(await frame.locator('#link-help').innerText(), /https:\/\/github.com\/SuperGness\/olem/);
  assert.deepEqual(await page.evaluate(() => window.opened), [
    { url: 'https://olemer.com/' }, { url: 'https://github.com/SuperGness/olem' },
  ]);
  await frame.locator('[data-tab=hosts]').click();
  assert.equal(await frame.locator('[data-host]').count(), 5);
  assert.deepEqual(errors, []);
});

test('an occupied port keeps the frame on the trusted entry until Olem starts', async t => {
  const { calls } = await open(t, { occupied: true });
  assert.deepEqual(calls.map(c => c.route), ['status', 'usage']);
});

test('Magpie Web loads the management page and its API through the proxy', async t => {
  const { page, calls, errors } = await open(t, { web: true });
  const url = new URL(page.frames()[1].url());
  assert.equal(url.pathname, '/_magpie/service/');
  assert.equal(url.hash, '');
  assert.deepEqual(calls.map(c => c.route), ['status', 'usage']);
  assert.deepEqual(errors, []);
});

test('sandboxed management, explicit preview, retry, project selection and compact dark layout', async t => {
  const { page, frame, calls, errors } = await open(t);
  assert.equal(await frame.locator('html').getAttribute('data-theme'), 'dark');
  const click = selector => frame.locator(selector).click();
  await click('[data-tab=hosts]');
  await click('[data-host=pi]');
  await frame.getByText(/共享路由可能/).waitFor();
  await click('#dismiss');
  await click('[data-host=codex]');
  assert.deepEqual(await frame.locator('label:has([name=mode]) span').allTextContents(), ['Lite', 'Full']);
  assert.equal(await frame.locator('[name=mode]:checked').inputValue(), 'full');
  assert.match(await frame.locator('#mode-help').innerText(), /六个工具.*变异测试/);
  await click('label:has([value=lite])');
  assert.match(await frame.locator('#mode-help').innerText(), /三个工具/);
  await frame.locator('[name=rule]').selectOption('strict');
  await click('[data-next]');
  await frame.getByText('确认应用').waitFor();
  await frame.getByText(/Magpie 还在 \/work\/cart 分配了 olem/).waitFor();
  assert.equal(await frame.locator('.details-list code').innerText(), '/home/<sample>/config.toml');
  assert.deepEqual(calls.at(-1).input, { action: 'setup', host: 'codex', root: '', download: false, mode: 'lite', rule: 'strict' });
  assert.ok(calls.every(call => call.route !== 'confirm'));
  await click('[data-next]');
  await frame.getByRole('button', { name: '重新预览' }).click();
  await frame.getByText('确认应用').click();
  await frame.locator('dialog').waitFor({ state: 'hidden' });
  assert.match(await frame.locator('#notice').innerText(), /配置已保存[\s\S]*将 \/home\/bin 加入 PATH/);
  await frame.getByText('已接入', { exact: true }).waitFor();
  assert.deepEqual(calls.filter(c => c.route === 'confirm').at(-1).input, { id: 'preview' });
  await click('[data-host=codex]');
  assert.equal(await frame.locator('[name=mode]:checked').inputValue(), 'lite');
  await click('#unlink');
  await frame.getByText('确认移除', { exact: true }).click();
  await frame.locator('dialog').waitFor({ state: 'hidden' });
  assert.match(await frame.locator('#notice').innerText(), /已移除全局接入/);
  assert.equal(await frame.getByText('已接入', { exact: true }).count(), 0);
  await page.setViewportSize({ width: 370, height: 800 });
  await click('[data-tab=usage]');
  await click('#project');
  assert.deepEqual(await frame.locator('#folders option').allTextContents(), ['全部项目', first, second]);
  await frame.locator('#folders').selectOption({ index: 1 });
  await frame.locator('[name=path]').press('Enter');
  await frame.getByText('暂无样本').waitFor();
  assert.equal(calls.at(-1).input.root, '/work/project <test>');
  assert.equal(await frame.locator('.metric b').first().innerText(), '-1');
  for (const tab of ['usage', 'health', 'hosts']) {
    await click(`[data-tab=${tab}]`);
    assert.equal(await frame.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth), true, tab);
  }
  assert.deepEqual(errors, []);
});

test('migration in Magpie Web can be declined, previewed, refreshed after failure, and confirmed once', async t => {
  const { page, frame, calls, errors } = await open(t, { web: true });
  await page.setViewportSize({ width: 360, height: 760 });
  await frame.locator('[data-tab=hosts]').click();
  const click = name => frame.getByRole('button', { name, exact: true }).click();
  await click('Pi 迁移');
  assert.equal(await frame.locator('#unlink').count(), 0);
  await click('保留资源库管理');
  assert.deepEqual(calls.map(c => c.route), ['status', 'usage']);
  await click('Pi 迁移');
  await frame.locator('[name=rewrite]').selectOption('true');
  await click('预览迁移');
  await frame.locator('.migration').waitFor();
  assert.match(await frame.locator('.migration').innerText(), /保留 Claude Code 的全局分配[\s\S]*local <test>[\s\S]*最后一个全局分配/);
  assert.equal(await frame.locator('.migration test').count(), 0);
  assert.match(await frame.locator('dialog').innerText(), /Magpie 还在 \/work\/cart 分配了 olem/);
  assert.equal(await frame.locator('dialog').evaluate(el => el.scrollWidth <= el.clientWidth), true);
  assert.deepEqual(calls.at(-1).input, { action: 'migrate', host: 'pi', mode: 'full', rule: 'prefer', rewrite: true, download: false, root: '' });
  await click('上一步');
  assert.equal(await frame.locator('[name=rewrite]').inputValue(), 'true');
  await click('预览迁移');
  assert.ok(calls.every(c => c.route !== 'confirm'));
  await click('确认迁移');
  await frame.getByText('预览已失效，请重新预览。').waitFor();
  await frame.locator('dialog').getByRole('button', { name: '刷新状态' }).click();
  await click('Pi 迁移');
  await click('预览迁移');
  await click('确认迁移');
  await frame.locator('dialog').waitFor({ state: 'hidden' });
  assert.deepEqual(calls.filter(c => c.route === 'confirm').map(c => c.input), [{ id: 'preview' }, { id: 'preview' }]);
  assert.match(await frame.locator('#notice').innerText(), /已迁移至 Olem 插件管理[\s\S]*olem-migrations\/example.json/);
  await click('Pi 管理');
  assert.equal(await frame.locator('#unlink').count(), 1);
  assert.deepEqual(errors, []);
});

test('global overview opens without a folder and filters the current snapshot without rescanning', async t => {
  const { page, frame, calls, errors } = await open(t);
  assert.deepEqual(calls, [{ route: 'status', input: {} }, { route: 'usage', input: { root: '' } }]);
  assert.equal(await frame.locator('#project-name').innerText(), '全局概览');
  assert.match(await frame.locator('#project-dir').innerText(), /2 个项目 · 1 个守护进程运行中/);
  assert.equal(await frame.locator('.metric b').first().innerText(), '1,441');
  assert.deepEqual(await frame.locator('.project-title b').allTextContents(), ['storefront', 'project <test>']);
  assert.equal(await frame.locator('.project-row test').count(), 0);
  assert.match(await frame.locator('#view').innerText(), /未缓存输入 90/);
  const tools = frame.locator('.tool-usage tbody tr');
  assert.match(await tools.first().innerText(), /命令执行[\s\S]*olem_exec[\s\S]*Codex 4 次 · Antigravity 1 次[\s\S]*1,443/);
  assert.equal(await tools.first().locator('progress').getAttribute('value'), '5');
  assert.equal(await tools.nth(1).locator('.loss').innerText(), '-2');
  assert.equal(await tools.last().locator('td b').last().innerText(), '—');
  const coverage = frame.locator('section').filter({ hasText: '近 7 天直接调用占比' });
  assert.match(await coverage.locator('.two').filter({ hasText: 'Antigravity' }).innerText(), /50%[\s\S]*搜索 1 次/);
  assert.match(await coverage.locator('.two').filter({ hasText: 'DeepSeek Harness' }).innerText(), /33\.3%[\s\S]*读取文件 2 次/);
  for (const width of [820, 610, 375, 320]) {
    await page.setViewportSize({ width, height: 800 });
    assert.equal(await frame.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth), true, `${width}px`);
  }
  await frame.locator('.project-row').first().press('Enter');
  await frame.getByText('项目净节省').waitFor();
  assert.equal(await frame.locator('#project-name').innerText(), 'storefront');
  assert.equal(await frame.locator('.metric b').first().innerText(), '1,442');
  assert.equal(await tools.nth(1).locator('.loss').innerText(), '-1');
  assert.doesNotMatch(await frame.locator('#view').innerText(), /未缓存输入/);
  await frame.locator('#all-projects').click();
  await frame.getByText('全局净节省').waitFor();
  assert.equal(calls.filter(c => c.route === 'usage').length, 1);
  await frame.locator('[data-tab=health]').click();
  await frame.getByText('项目状态', { exact: true }).waitFor();
  assert.match(await frame.locator('.project-rows').innerText(), /PID 123/);
  await frame.locator('[data-tab=usage]').click();
  await frame.locator('#reload').click();
  await frame.locator('#reload:not(:disabled)').waitFor();
  await frame.getByText('全局净节省').waitFor();
  assert.equal(calls.filter(c => c.route === 'usage').length, 2);
  assert.deepEqual(errors, []);
});

test('switching project while the initial scan runs reuses that scan and keeps the selected view', async t => {
  let release;
  const holdUsage = new Promise(resolve => { release = resolve; });
  const { frame, calls, errors } = await open(t, { holdUsage });
  try {
    await frame.locator('.project-row').first().click();
    await frame.locator('#all-projects').waitFor();
    assert.equal(await frame.locator('#project-name').innerText(), 'project <test>');
  } finally { release(); }
  await frame.getByText('项目净节省').waitFor();
  assert.equal(await frame.locator('.metric b').first().innerText(), '-1');
  assert.deepEqual(calls.filter(c => c.route === 'usage'), [{ route: 'usage', input: { root: '' } }]);
  assert.deepEqual(errors, []);
});

test('an empty overview retains host totals and explains skipped projects', async t => {
  const { frame, errors } = await open(t, { mode: 'empty' });
  await frame.getByText(/还没有已知项目/).waitFor();
  assert.equal(await frame.locator('.metric b').first().innerText(), '—');
  await frame.locator('summary').click();
  assert.match(await frame.locator('.project-warnings').innerText(), /moved <test>.*无法访问/);
  assert.match(await frame.locator('#view').innerText(), /未缓存输入 90/);
  assert.match(await frame.locator('#view').innerText(), /未找到可统计的宿主会话/);
  assert.deepEqual(errors, []);
});

test('old binaries offer project statistics without inventing a global total', async t => {
  const { frame, calls, errors } = await open(t, { mode: 'legacy' });
  assert.deepEqual(calls.map(c => c.route), ['status']);
  await frame.getByText(/尚不支持全局统计/).waitFor();
  await frame.locator('#start').click();
  await frame.locator('#folders').selectOption({ index: 1 });
  await frame.locator('[name=path]').press('Enter');
  await frame.getByText('项目净节省').waitFor();
  assert.deepEqual(calls.at(-1), { route: 'usage', input: { root: first } });
  assert.match(await frame.locator('#view').innerText(), /当前 CLI 未提供工具明细/);
  await frame.locator('#all-projects').click();
  await frame.getByText(/尚不支持全局统计/).waitFor();
  assert.deepEqual(errors, []);
});

test('first install remains reachable without starting a usage scan or a download', async t => {
  const { frame, calls, errors } = await open(t, { mode: 'missing' });
  assert.deepEqual(calls.map(c => c.route), ['status']);
  assert.equal(await frame.locator('[data-host]').count(), 5);
  assert.deepEqual(errors, []);
});
