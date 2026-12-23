import { createHmac } from "node:crypto";

function runNumber(value, name) {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number <= 0) throw new Error(`Invalid ${name}`);
  return number;
}

export function releaseClient(env, project, request = fetch) {
  const url = new URL(env.OLEM_RELEASE_ADMIN_URL);
  if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("OLEM_RELEASE_ADMIN_URL must be an HTTPS origin.");
  }
  const secret = env.OLEM_RELEASE_CALLBACK_SECRET;
  if (!secret || secret.length < 32) throw new Error("OLEM_RELEASE_CALLBACK_SECRET must be at least 32 characters.");
  if (!/^[0-9a-f]{40}$/.test(env.SOURCE_SHA)) throw new Error("Missing or invalid release commit SHA.");

  const release = {
    repository: env.GITHUB_REPOSITORY,
    tag: env.RELEASE_TAG,
    sourceSha: env.SOURCE_SHA,
    runId: runNumber(env.GITHUB_RUN_ID, "GITHUB_RUN_ID"),
    runAttempt: runNumber(env.GITHUB_RUN_ATTEMPT, "GITHUB_RUN_ATTEMPT"),
    requestId: env.REQUEST_ID || "",
  };

  async function send(resource, payload, file) {
    const json = JSON.stringify(payload);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = createHmac("sha256", secret).update(`${timestamp}.${json}`).digest("hex");
    const response = await request(`${url.origin}/api/internal/projects/${project}/${resource}`, {
      method: file ? "PUT" : "POST",
      headers: {
        "Content-Type": file ? "application/octet-stream" : "application/json",
        "x-release-timestamp": timestamp,
        "x-release-signature": signature,
        ...(file && { "Content-Length": String(file.size), "x-release-metadata": json }),
      },
      body: file ?? json,
      redirect: "error",
      signal: AbortSignal.timeout(file ? 300_000 : 30_000),
    });
    if (!response.ok) {
      throw new Error(`Release ${payload.target ?? "notification"} failed (HTTP ${response.status}).`);
    }
  }

  return {
    upload: (asset, file) => send("assets", { tag: release.tag, ...asset }, file),
    notify: (assets) => send("releases", { ...release, assets }),
  };
}

export async function notifyRelease(env) {
  await releaseClient(env, "olem").notify();
}

if (import.meta.main) await notifyRelease(process.env);
