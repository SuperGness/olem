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

async function open(t, { occupied = false, web = false, initial = {} } = {}) {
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
  let pendingAction;
  let retry = true;
  async function dispatch(route, input) {
    calls.push({ route, input });
    switch (route) {
      case 'status': return {
        root: input.root || '', exe: '/fixture/olem',
        library: { projects: ['/work/project <test>'], assignments: [{ name: 'olem', host: 'pi', shared: true }] },
        doctor: {
          version: '0.1.15', healthy: true, repository: { daemon_running: false }, schema: { passed: true },
          hosts: [{ host: 'codex', detected: true, global_configured: applied, global_mode: applied ? 'lite' : undefined }],
        },
      };
      case 'preview':
        pendingAction = input.action;
        return { id: 'preview', ...input, projects: [{ project: '/work/cart', name: 'olem', shared: true }], report: {
          reports: [{ mode: input.mode, actions: [{ path: '/home/<sample>/config.toml', action: 'MCP' }] }],
        } };
      case 'confirm':
        if (retry) { retry = false; throw new RequestError('预览已失效，请重新预览。', 409); }
        applied = pendingAction === 'setup';
        return { report: { reports: applied ? [{ warnings: ["Staged permanent binary to '/home/bin/olem'. Add '/home/bin' to your shell PATH (e.g. …)"] }] : [] } };
      case 'usage': return { net_saved_tokens: -1, net_saved_bytes: -4, bytes_per_token: 4, missing: [], measured: [],
        event_count: 7, duplicate_read_saved_bytes: 10, log_saved_bytes: 0, spill_read_bytes: 14, expanded_log_bytes: 0,
        coverage: { codex: { direct_olem_calls: 0, direct_use_ratio: null, native_candidates: {}, possible_hook_rewrites: {} } },
      };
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
    await frame.locator('[data-host=codex]').waitFor();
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
  assert.equal(await frame.locator('[data-host]').count(), 5);
  assert.deepEqual(errors, []);
});

test('an occupied port keeps the frame on the trusted entry until Olem starts', async t => {
  const { calls } = await open(t, { occupied: true });
  assert.deepEqual(calls.map(c => c.route), ['status']);
});

test('Magpie Web loads the management page and its API through the proxy', async t => {
  const { page, calls, errors } = await open(t, { web: true });
  const url = new URL(page.frames()[1].url());
  assert.equal(url.pathname, '/_magpie/service/');
  assert.equal(url.hash, '');
  assert.deepEqual(calls.map(c => c.route), ['status']);
  assert.deepEqual(errors, []);
});

test('sandboxed management, explicit preview, retry, project selection and compact dark layout', async t => {
  const { page, frame, calls, errors } = await open(t);
  assert.equal(await frame.locator('html').getAttribute('data-theme'), 'dark');
  const click = selector => frame.locator(selector).click();
  await click('[data-host=pi]');
  await frame.getByText(/共享路由可能/).waitFor();
  await click('#dismiss');
  await click('[data-host=codex]');
  assert.deepEqual(await frame.locator('label:has([name=mode]) span').allTextContents(), ['Lite', 'Full']);
  assert.equal(await frame.locator('[name=mode]:checked').inputValue(), 'full');
  assert.match(await frame.locator('#mode-help').innerText(), /五个工具.*变异测试/);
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
  await click('#start');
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
