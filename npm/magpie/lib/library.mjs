import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { RequestError } from './cli.mjs';

export const hostId = id => id === 'antigravity' ? 'agy' : id;

const binary = /(^|[/\\])olem(?:\.exe|\.cmd)?$/i;
const launcher = /(^|[/\\])(?:npx|npm|bunx|bun|pnpm|yarn)(?:\.exe|\.cmd)?$/i;
const packageName = /^@olemer\/cli(?:@|$)/;

function usesOlem({ command, args }) {
  return Array.isArray(args) && args.includes('mcp') && (binary.test(command) || args.some(arg => packageName.test(arg)));
}

// 同名服务和自定义包装命令也会占用配置位置，自动迁移仅接受可识别的本地启动方式。
export function nativeOlem(server) {
  return (!server.transport || server.transport === 'stdio') && usesOlem(server) &&
    (binary.test(server.command) || launcher.test(server.command));
}

// 原始条目可能包含凭据，只在插件服务端用于核对变更。
export async function readDocument(directory) {
  let library;
  try {
    library = JSON.parse(await readFile(join(directory, 'library.json'), 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return {};
    throw new RequestError(`无法读取 Magpie 的 library.json（${error.code || 'JSON 格式错误'}）。请先在资源库中检查配置。`, 409);
  }
  if (!library || typeof library !== 'object' || Array.isArray(library) ||
      !Array.isArray(library.mcp ?? []) || library.mcp?.some(s => typeof s?.name !== 'string' || !s.name) ||
      !Array.isArray(library.projects ?? []) || library.projects?.some(p => typeof p?.dir !== 'string' || !p.dir)) {
    throw new RequestError('无法识别 Magpie 的 library.json，请先在资源库中检查配置。', 409);
  }
  return library;
}

export function libraryView(library) {
  const projects = library.projects ?? [];
  const assignments = [];
  for (const server of library.mcp ?? []) {
    if (server.hidden || !(server.name === 'olem' || usesOlem(server))) continue;
    const add = (agents, project) => {
      if (agents == null) return;
      if (!Array.isArray(agents) || agents.some(id => typeof id !== 'string')) {
        throw new RequestError('资源库的 Olem 宿主列表格式无效，请在 Magpie 中检查分配。', 409);
      }
      for (const host of new Set(agents.map(hostId))) {
        assignments.push({ name: server.name, host, project, shared: Boolean(library.mcpHub && server.hub !== 'direct') });
      }
    };
    add(server.agents);
    for (const project of projects) add(project.servers?.[server.name], project.dir);
  }
  return { projects: projects.map(p => p.dir), assignments };
}

export async function readLibrary(directory) {
  return libraryView(await readDocument(directory));
}
