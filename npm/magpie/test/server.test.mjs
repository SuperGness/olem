import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { request } from 'node:http';
import { test } from 'node:test';
import { startServer } from '../lib/server.mjs';

async function fixture(t) {
  const key = randomBytes(32).toString('hex');
  const calls = [];
  const service = await startServer('.', { port: 0, pageKey: key }, (route, data) => {
    calls.push(route);
    return data;
  });
  t.after(() => new Promise(resolve => { service.close(resolve); service.closeAllConnections(); }));
  const { address, port } = service.address();
  assert.equal(address, '127.0.0.1');
  const url = `http://${address}:${port}`;
  const post = (body, headers) => fetch(`${url}/api/status`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Olem-Key': key, ...headers }, body,
  });
  return { key, calls, post, url };
}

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
