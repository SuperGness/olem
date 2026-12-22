// Magpie 的初始页面不能发网络请求，只能通过 bridge 读取本插件的选项并跳转。
const retry = document.querySelector('#retry');
retry.addEventListener('click', () => location.reload());
function failed(message) {
  document.querySelector('#status').textContent = message;
  retry.hidden = false;
}

async function openPage() {
  const theme = await magpie.ready;
  const options = await magpie.options.get();
  const port = Number(options.port ?? 17392);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('请检查插件的 port 选项。');
  const local = /^(?:localhost|[\w.-]+\.localhost|127\.0\.0\.1|\[::1\]|)$/.test(location.hostname);
  if (!local && !magpie.service) throw new Error('远程访问需要支持页面服务代理的 Magpie 版本。');
  if (!options.pageKey) {
    // 首次打开时配对。保存选项会让 Magpie 重载插件宿主，重新打开入口以等待启动。
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const pageKey = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    await magpie.options.set({ ...options, pageKey });
    location.reload();
    return;
  }
  if (!/^[\da-f]{64}$/.test(options.pageKey)) throw new Error('插件选项中的 pageKey 无效，请删除该选项后重新打开页面。');
  const target = new URL(magpie.service || `http://127.0.0.1:${port}/`);
  target.searchParams.set('theme', theme.dark ? 'dark' : 'light');
  // 片段不会进入 HTTP 请求、代理日志或 Referer。
  target.hash = options.pageKey;
  setTimeout(() => failed(`无法连接本地服务，请检查插件日志和端口 ${port}。`), 8000);
  location.replace(target.href);
}
openPage().catch(error => failed(error.message));
