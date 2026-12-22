// 启动页禁止网络请求，只能通过 Magpie 读取本插件的选项和页面文件。
const retry = document.querySelector('#retry');
retry.addEventListener('click', () => location.reload());
function failed(message) {
  document.querySelector('#status').textContent = message;
  retry.hidden = false;
}

function readSession(pageId, port) {
  return new Promise(resolve => {
    const script = document.createElement('script');
    // 手动重试也要读取当前宿主发布的文件，不沿用同一端口上次的会话。
    script.src = `.olem-${pageId}-${port}.js?${Date.now()}`;
    script.onload = script.onerror = () => {
      script.remove();
      resolve(script.dataset.session);
    };
    document.head.appendChild(script);
  });
}

async function openPage() {
  const theme = await magpie.ready;
  const options = await magpie.options.get();
  const port = Number(options.port ?? 17392);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('请检查插件的 port 选项。');
  const local = /^(?:localhost|[\w.-]+\.localhost|127\.0\.0\.1|\[::1\]|)$/.test(location.hostname);
  if (!local && !magpie.service) throw new Error('远程访问需要支持页面服务代理的 Magpie 版本。');
  if (!options.pageId) {
    // 选项只保存页面标识，用来区分共用一个插件目录的不同安装。
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    const pageId = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    // 0.1.0 的长期配对密钥不再使用。升级时只移除该字段，保留用户配置。
    const { pageKey, ...settings } = options;
    await magpie.options.set({ ...settings, pageId });
    location.reload();
    return;
  }
  if (!/^[\da-f]{32}$/.test(options.pageId)) throw new Error('插件选项中的 pageId 无效，请删除该选项后重新打开页面。');
  const timeout = setTimeout(() => failed(`无法连接本地服务，请检查插件日志和端口 ${port}。`), 8000);
  const session = await readSession(options.pageId, port);
  if (!/^[\da-f]{64}$/.test(session)) {
    clearTimeout(timeout);
    throw new Error(`Olem 尚未在端口 ${port} 启动。请稍后重试，若端口已被占用，请修改插件的 port 选项。`);
  }
  const target = new URL(magpie.service || `http://127.0.0.1:${port}/`);
  target.searchParams.set('theme', theme.dark ? 'dark' : 'light');
  // 片段仅含本次监听有效的凭据，不会进入 HTTP 请求、代理日志或 Referer。
  target.hash = session;
  location.replace(target.href);
}
openPage().catch(error => failed(error.message));
