import { timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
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

export async function startServer(directory, options, dispatch = createManager(directory, options)) {
  if (!/^[\da-f]{64}$/.test(options.pageKey)) throw new Error('Olem 页面尚未配对。');
  const key = Buffer.from(options.pageKey);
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
      if (files.has(path) && req.method === 'GET') {
        const [file, type] = files.get(path);
        // WebKit 的沙箱页面需要完整来源。Magpie Web 代理会将 self 扩展成代理路径。
        const self = `'self' http://${host}`;
        res.setHeader('Content-Security-Policy', `default-src 'none'; script-src ${self}; style-src ${self}; img-src ${self}; connect-src ${self}; base-uri 'none'; form-action 'none'`);
        return reply(200, await readFile(new URL(`../ui/${file}`, import.meta.url)), type);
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
  });
  server.unref();
  return server;
}
