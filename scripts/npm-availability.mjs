import { setTimeout as delay } from "node:timers/promises";

// npm can list a version several minutes before clients can download its tarball.
export async function waitForNpmTarball(name, version, { intervalMs = 15_000, timeoutMs = 900_000 } = {}) {
  const file = `${name.split("/").at(-1)}-${version}.tgz`;
  const url = `https://registry.npmjs.org/${name}/-/${file}`;
  const deadline = Date.now() + timeoutMs;
  const interval = Math.max(1, intervalMs);
  for (let attempt = 0; ; attempt++) {
    const remaining = Math.max(1, deadline - Date.now());
    const signal = AbortSignal.timeout(Math.min(10_000, remaining));
    let response;
    try {
      response = await fetch(url, { method: "HEAD", signal });
    } catch (cause) {
      if (Date.now() + interval >= deadline) {
        throw new Error(`Failed to check ${url} after retries: ${cause.message}`, { cause });
      }
      if (attempt === 0) console.log(`[stage-npm] Registry check failed for ${name}@${version}; retrying`);
      await delay(interval);
      continue;
    }
    const { status } = response;
    if (status === 200) return;
    const retryable = status === 404 || status === 429 || status >= 500;
    if (!retryable || Date.now() + interval >= deadline) {
      throw new Error(`npm tarball unavailable (HTTP ${status}): ${url}`);
    }
    if (attempt === 0) console.log(`[stage-npm] Waiting for ${name}@${version} to become downloadable`);
    await delay(interval);
  }
}
