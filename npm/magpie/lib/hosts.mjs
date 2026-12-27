// Magpie 与桌面端使用同一组宿主能力约定。页面通过 status 响应取得这份目录。
export const HOSTS = Object.freeze([
  Object.freeze({ id: 'claude', name: 'Claude Code', rewrite: true }),
  Object.freeze({ id: 'codex', name: 'Codex', rewrite: false }),
  Object.freeze({ id: 'agy', name: 'Antigravity', rewrite: false }),
  Object.freeze({ id: 'dsh', name: 'DeepSeek Harness', rewrite: false }),
  Object.freeze({ id: 'pi', name: 'Pi', rewrite: true }),
]);

export const HOST_IDS = Object.freeze(HOSTS.map(host => host.id));
export const HOST_NAMES = Object.freeze(Object.fromEntries(HOSTS.map(host => [host.id, host.name])));
export const supportsRewrite = id => HOSTS.some(host => host.id === id && host.rewrite);
