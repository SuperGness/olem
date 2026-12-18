import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";

const execute = promisify(execFile);

function projectOwnsHooks(ctx) {
  if (CONFIG.root !== null || !ctx.isProjectTrusted()) return false;
  try {
    return readFileSync(join(ctx.cwd, ".pi", "extensions", "olem.ts"), "utf8")
      .startsWith("// OLEM_MANAGED_EXTENSION");
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

export default function olemExtension(pi) {
  let active;
  let pending;
  let failures = 0;

  function reconnect(owner) {
    pi.unregisterMcpServer("olem");
    pi.registerMcpServer("olem", owner.server);
  }

  async function hook(ctx, event, extra = {}) {
    const owner = active;
    const cwd = CONFIG.root && CONFIG.root !== "." ? CONFIG.root : ctx.cwd;
    const child = execute(CONFIG.server.command, ["hook", event, "--host", "pi"], {
      cwd: ctx.cwd, windowsHide: true, timeout: event === "pre-tool-use" ? 200 : 1000,
    });
    child.child.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") console.error("[olem] " + error.message);
    });
    child.child.stdin.end(JSON.stringify({ cwd, session_id: owner.id, ...extra }));
    try {
      const { stdout, stderr } = await child;
      if (stderr) console.error(stderr.trimEnd());
      const result = JSON.parse(stdout).hookSpecificOutput;
      if (owner === active && result?.restartMcp) reconnect(owner);
      return result;
    } catch (error) {
      failures++;
      const detail = error.killed ? "timeout" : error.message;
      console.error("[olem] " + event + " failed (" + failures + "): " + detail);
      if (owner === active && event === "session-start") reconnect(owner);
    }
  }

  async function prepare(ctx, source) {
    const owner = active;
    pending = undefined;
    if (owner.needsClear) source = "tree";
    const result = await hook(ctx, "session-start", { source });
    if (owner !== active || !result?.additionalContext) return;
    if (source === "tree" && !result.restartMcp) owner.needsClear = false;
    const content = result.additionalContext;
    owner.content = content;
    const messages = ctx.sessionManager.buildSessionProjection().messages;
    const last = messages.findLast(m => m.customType === "olem-context");
    if (source !== "tree" && last?.details?.sessionId === owner.id && last.content === content) return;
    pending = { customType: "olem-context", content, display: false, details: { sessionId: owner.id } };
  }

  pi.on("session_start", async (event, ctx) => {
    if (projectOwnsHooks(ctx)) return;
    const id = ctx.sessionManager.getSessionId();
    // Pi resolves shell commands and environment templates in MCP env values.
    const literal = id.replaceAll("$", () => "$$").replace(/^!/, () => "$!");
    const server = { ...CONFIG.server, env: { OLEM_SESSION_ID: literal } };
    pi.registerMcpServer("olem", server);
    active = { id, server };
    await prepare(ctx, event.reason);
  });

  pi.on("before_agent_start", (event) => {
    if (!active) return;
    if (CONFIG.rules) event.systemPromptOptions.sections.olem = CONFIG.rules;
    if (pending) {
      const message = pending;
      pending = undefined;
      return { message };
    }
  });

  // Overflow retries call agent.continue() without another before_agent_start.
  pi.on("context", (event) => {
    if (!active) return;
    const last = pending ? -1 : event.messages.findLastIndex(
      m => m.customType === "olem-context" && m.details?.sessionId === active.id && m.content === active.content
    );
    const messages = event.messages.filter((m, i) => m.customType !== "olem-context" || i === last);
    if (pending) {
      messages.push({ role: "custom", ...pending, timestamp: Date.now() });
      pending = undefined;
    } else if (messages.length === event.messages.length) return;
    return { messages };
  });

  // No session_before_compact handler: a cancelled attempt cannot alter read state.
  pi.on("session_compact", async (_event, ctx) => {
    if (active) await prepare(ctx, "compact");
  });
  pi.on("session_compact_failed", (event) => {
    if (active && !event.aborted) console.error("[olem] Pi compaction failed, keeping current reads");
  });
  pi.on("session_tree", async (_event, ctx) => {
    if (!active) return;
    // Discard any result still in flight for the previous branch. The hook
    // clears its progress and prepares a map in the same session update.
    active = { id: active.id, server: active.server, needsClear: true };
    await prepare(ctx, "tree");
  });
  pi.on("session_shutdown", () => {
    if (active) pi.unregisterMcpServer("olem");
    active = pending = undefined;
  });
  // REWRITE_HANDLER
}
