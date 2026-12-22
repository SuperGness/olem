import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { RequestError } from './cli.mjs';

function isOlem(server) {
  if (server.name === 'olem') return true;
  const args = server.args || [];
  return args.includes('mcp') && (
    /(^|[/\\])olem(?:\.exe|\.cmd)?$/i.test(server.command) ||
    args.some(arg => /^@olemer\/cli(?:@|$)/.test(arg))
  );
}

// 只读 Library 的分配关系。绝不返回或改写服务器的命令、环境变量和请求头。
export async function readLibrary(directory) {
  let library;
  try {
    library = JSON.parse(await readFile(join(directory, 'library.json'), 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return { projects: [], assignments: [] };
    throw new RequestError(`无法读取 Magpie 的 library.json（${error.code || 'JSON 格式错误'}）。请先在资源库中检查配置。`, 409);
  }
  const projects = library.projects || [];
  const assignments = [];
  for (const server of library.mcp || []) {
    if (server.hidden || !isOlem(server)) continue;
    const add = (agents, project) => {
      for (const id of agents || []) {
        assignments.push({
          name: server.name, host: id === 'antigravity' ? 'agy' : id, project,
          shared: Boolean(library.mcpHub && server.hub !== 'direct'),
        });
      }
    };
    add(server.agents);
    for (const project of projects) add(project.servers?.[server.name], project.dir);
  }
  return { projects: projects.map(p => p.dir), assignments };
}
