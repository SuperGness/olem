import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, unlinkSync } from 'node:fs';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RequestError } from './cli.mjs';
import { createManager } from './manager.mjs';

const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.js', ['app.js', 'text/javascript']],
  ['/style.css', ['style.css', 'text/css']],
  ['/icon.svg', ['../page/icon.svg', 'image/svg+xml']],
]);

async function body(req) {
  if (req.headers['content-type']?.split(';')[0] !== 'application/json') throw new RequestError('需要 JSON 请求。', 415);
  const chunks = [];
  let length = 0;
  for await (const chunk of req) {
    length += chunk.length;
    if (length > 16_384) throw new RequestError('请求过长。', 413);
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new RequestError('JSON 格式错误。');
  }
}

const proof = (key, nonce) => createHmac('sha256', key).update(nonce).digest('hex');

// 旧宿主退出或检查端口期间，新宿主可能已经发布了新会话。
function removeSession(path, script) {
  try {
    if (readFileSync(path, 'utf8') === script) unlinkSync(path);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

// 桌面端和 Web 端可能共用同一服务。只在端口冲突且有旧文件时确认监听者的身份。
// 发给未知端口的只有随机数，旧凭据始终留在本机。
async function checkExistingSession(path, port) {
  let script;
  try {
    script = await readFile(path, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  const key = script.match(/'([\da-f]{64})'/)?.[1];
  if (key) {
    const nonce = randomBytes(16).toString('hex');
    try {
      const response = await fetch(`http://127.0.0.1:${port}/`, {
        method: 'HEAD', redirect: 'error', signal: AbortSignal.timeout(1000), headers: { 'X-Olem-Nonce': nonce },
      });
      if (response.status === 204 && response.headers.get('X-Olem-Proof') === proof(key, nonce)) return;
    } catch (error) {
      console.warn('[Olem] 无法确认旧服务的身份', error.message);
    }
  }
  removeSession(path, script);
}

// 启动页只能加载 Magpie 提供的插件文件。端口绑定成功后才发布本次服务的凭据。
async function publishSession(server, path, key) {
  const script = `document.currentScript.dataset.session = '${key}';\n`;
  const temp = `${path}.${process.pid}.tmp`;
  try {
    await writeFile(temp, script, { mode: 0o600, flag: 'wx' });
    await rename(temp, path);
  } catch (error) {
    server.close();
    await rm(temp, { force: true });
    throw error;
  }
  function cleanup() {
    process.off('exit', cleanup);
    try {
      removeSession(path, script);
    } catch (error) {
      console.error('[Olem] 无法清理页面凭据', error.message);
    }
  }
  process.once('exit', cleanup);
  server.once('close', cleanup);
}

export async function startServer(directory, options, dispatch = createManager(directory, options),
  pageDir = fileURLToPath(new URL('../page/', import.meta.url))) {
  if (!/^[\da-f]{32}$/.test(options.pageId)) throw new Error('Olem 页面尚未配对。');
  const asset = port => join(pageDir, `.olem-${options.pageId}-${port}.js`);
  const key = Buffer.from(randomBytes(32).toString('hex'));
  const assetCache = new Map();
  const loadAsset = file => {
    if (!assetCache.has(file)) assetCache.set(file, readFile(new URL(`../ui/${file}`, import.meta.url)));
    return assetCache.get(file);
  };
  let host;
  const server = createServer(async (req, res) => {
    const reply = (code, data, mime = 'application/json') => {
      res.writeHead(code, { 'Content-Type': `${mime}; charset=utf-8`, 'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
      res.end(mime === 'application/json' ? JSON.stringify(data) : data);
    };
    try {
      const origin = req.headers.origin;
      if (req.headers.host !== host || (origin && origin !== 'null' && origin !== `http://${host}`)) {
        return reply(403, { error: '请求来源无效。' });
      }
      const path = req.url.split('?')[0];
      if (req.method === 'HEAD' && path === '/') {
        const nonce = req.headers['x-olem-nonce'];
        if (!/^[\da-f]{32}$/.test(nonce)) return reply(400, { error: '无效的服务检查请求。' });
        res.writeHead(204, { 'X-Olem-Proof': proof(key, nonce), 'Cache-Control': 'no-store' });
        return res.end();
      }
      if (files.has(path) && req.method === 'GET') {
        const [file, type] = files.get(path);
        // WebKit 的沙箱页面需要完整来源。Magpie Web 代理会将 self 扩展成代理路径。
        const self = `'self' http://${host}`;
        res.setHeader('Content-Security-Policy', `default-src 'none'; script-src ${self}; style-src ${self}; img-src ${self}; connect-src ${self}; base-uri 'none'; form-action 'none'`);
        return reply(200, await loadAsset(file), type);
      }
      if (!path.startsWith('/api/')) return reply(404, { error: '页面不存在。' });
      // Magpie 的 sandbox="allow-scripts" 框架使用不透明来源，不能把 Origin 当作身份凭证。
      if (origin) res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      if (req.method === 'OPTIONS') {
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Olem-Key');
        res.setHeader('Access-Control-Allow-Methods', 'POST');
        res.writeHead(204);
        return res.end();
      }
      if (req.method !== 'POST') return reply(405, { error: '请求方法不支持。' });
      const given = Buffer.from(req.headers['x-olem-key'] || '');
      if (given.length !== key.length || !timingSafeEqual(given, key)) {
        return reply(403, { error: '请从 Magpie 重新打开 Olem 页面。' });
      }
      return reply(200, await dispatch(path.slice(5), await body(req)));
    } catch (error) {
      if (error instanceof RequestError) return reply(error.status, { error: error.message });
      console.error('[Olem]', error.message);
      return reply(500, { error: `本地服务出错（${error.code || error.name}），请检查插件日志。` });
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, '127.0.0.1', () => {
      server.off('error', reject);
      host = `127.0.0.1:${server.address().port}`;
      resolve();
    });
  }).catch(async error => {
    if (error.code === 'EADDRINUSE') await checkExistingSession(asset(options.port), options.port);
    throw error;
  });
  await publishSession(server, asset(server.address().port), key);
  server.unref();
  return server;
}
