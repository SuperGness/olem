import { startServer } from './lib/server.mjs';

let active;

// Magpie 更新任一插件时会让旧宿主完成正在执行的调用。旧进程释放端口后再绑定，
// 等待期间不阻塞同一宿主中的其他插件，也不阻止短命的 CLI 进程退出。
async function listen(directory, options, attempt = 0) {
  try {
    active = await startServer(directory, options);
  } catch (error) {
    if (error.code !== 'EADDRINUSE' || attempt >= 132) throw error;
    if (!attempt) console.warn(`[Olem] 端口 ${options.port} 正在使用，等待旧宿主退出。如有冲突可修改插件的 port 选项。`);
    active = setTimeout(() => listen(directory, options, attempt + 1).catch(e => console.error('[Olem]', e.message)), 5000);
    active.unref();
  }
}

export default {
  id: 'olem',
  async server(input, options = {}) {
    if (!input?.directory) throw new Error('需要 Magpie 插件宿主。');
    if (!options?.pageKey || active) return {};
    const port = Number(options.port ?? 17392);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Olem 的 port 选项无效。');
    await listen(input.directory, { ...options, port });
    return {};
  },
};
