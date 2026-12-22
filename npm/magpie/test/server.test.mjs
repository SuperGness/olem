import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { startServer } from '../lib/server.mjs';

const close = server => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });

async function pageFolder(t) {
  const dir = await mkdtemp(join(tmpdir(), 'olem-page-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function fixture(t) {
  const dir = await pageFolder(t);
  const pageId = randomBytes(16).toString('hex');
  const calls = [];
  const dispatch = (route, data) => {
    calls.push(route);
    return data;
  };
  const service = await startServer('.', { port: 0, pageId }, dispatch, dir);
  t.after(() => service.listening && close(service));
  const { address, port } = service.address();
  const asset = join(dir, `.olem-${pageId}-${port}.js`);
  const key = (await readFile(asset, 'utf8')).match(/[\da-f]{64}/)[0];
  if (process.platform !== 'win32') assert.equal((await stat(asset)).mode & 0o077, 0);
  assert.equal(address, '127.0.0.1');
  const url = `http://${address}:${port}`;
  const post = (body, headers) => fetch(`${url}/api/status`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Olem-Key': key, ...headers }, body,
  });
  return { key, calls, post, url, asset, service, dir, port, pageId };
}

test('only the current listener accepts a session, even on the same port', async t => {
  const { post, service, asset, dir, port, pageId } = await fixture(t);
  assert.equal((await post('{}')).status, 200);
  await close(service);
  await assert.rejects(readFile(asset), { code: 'ENOENT' });
  const next = await startServer('.', { port, pageId }, () => ({}), dir);
  t.after(() => close(next));
  assert.equal((await post('{}')).status, 403);
});

test('a second Magpie host cannot unpublish the current listener', async t => {
  const { post, asset, dir, port, pageId } = await fixture(t);
  const original = await readFile(asset);
  await assert.rejects(startServer('.', { port, pageId }, () => ({}), dir), { code: 'EADDRINUSE' });
  assert.deepEqual(await readFile(asset), original);
  assert.equal((await post('{}')).status, 200);
});

test('a stale launch asset is removed without sending credentials to another listener', async t => {
  const { key, service, asset, dir, port, pageId } = await fixture(t);
  const stale = await readFile(asset);
  await close(service);
  await writeFile(asset, stale);
  const requests = [];
  const other = createServer((req, res) => {
    requests.push([req.method, req.url, req.headers]);
    res.writeHead(204).end();
  });
  await new Promise(resolve => other.listen(port, '127.0.0.1', resolve));
  t.after(() => close(other));
  await assert.rejects(startServer('.', { port, pageId }, () => ({}), dir), { code: 'EADDRINUSE' });
  await assert.rejects(readFile(asset), { code: 'ENOENT' });
  assert.equal(requests.length, 1);
  assert.equal(requests[0][0], 'HEAD');
  assert.match(requests[0][2]['x-olem-nonce'], /^[\da-f]{32}$/);
  assert.ok(!JSON.stringify(requests).includes(key));
});

test('only the Magpie page has the key, even with sandboxed Origin null', async t => {
  const { key, calls, url, post } = await fixture(t);
  const page = await fetch(url);
  assert.match(page.headers.get('content-security-policy'), /default-src 'none'/);
  assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
  assert.ok(!(await page.text()).includes(key));
  for (const file of ['app.js', 'style.css', 'icon.svg']) {
    const asset = await fetch(`${url}/${file}`);
    assert.equal(asset.status, 200);
    assert.ok(!(await asset.text()).includes(key));
  }
  assert.equal((await fetch(`${url}/lib/cli.mjs`)).status, 404);
  assert.equal((await fetch(`${url}/api/status`)).status, 405);
  const preflight = await fetch(`${url}/api/status`, { method: 'OPTIONS', headers: { Origin: 'null' } });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('access-control-allow-origin'), 'null');
  assert.match(preflight.headers.get('access-control-allow-headers'), /X-Olem-Key/);
  assert.equal((await post('{}', { Origin: 'null', 'X-Olem-Key': '' })).status, 403);
  assert.equal((await post('{}', { 'X-Olem-Key': 'x'.repeat(64) })).status, 403);
  assert.equal((await post('{}', { Origin: 'https://other.invalid' })).status, 403);
  const badHost = await new Promise((resolve, reject) => {
    request(`${url}/`, { headers: { Host: 'other.invalid' } }, res => { resolve(res.statusCode); res.resume(); })
      .on('error', reject).end();
  });
  assert.equal(badHost, 403);
  assert.deepEqual(calls, []);
  const ok = await post('{"root":"工程"}', { Origin: 'null' });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('access-control-allow-origin'), 'null');
  assert.deepEqual(await ok.json(), { root: '工程' });
  assert.deepEqual(calls, ['status']);
});

test('malformed, oversized and non-JSON requests never reach the controller', async t => {
  const { post, calls } = await fixture(t);
  assert.equal((await post('{')).status, 400);
  assert.equal((await post(JSON.stringify({ value: '中'.repeat(6000) }))).status, 413);
  assert.equal((await post('{}', { 'Content-Type': 'text/plain' })).status, 415);
  assert.deepEqual(calls, []);
});
