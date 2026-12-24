"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { buffer } = require("node:stream/consumers");
const { host, hostKey, archiveName, vendorPath, installedBinary } = require("./platform.cjs");
const installBinary = require("./install-binary.cjs");
const pkg = require("../package.json");

async function downloadBuffer(url, redirectsLeft = 5) {
  const headers = { "User-Agent": `${pkg.name}/${pkg.version}` };
  const res = await new Promise((resolve, reject) => {
    const req = https.get(url, { headers }, resolve).on("error", reject);
    req.setTimeout(60_000, () => req.destroy(new Error(`Download timed out fetching ${url}`)));
  });
  if (res.statusCode === 200) return buffer(res);
  res.destroy();
  if (res.statusCode < 300 || res.statusCode >= 400 || !res.headers.location) {
    throw new Error(`HTTP ${res.statusCode} fetching ${url}`);
  }
  if (redirectsLeft <= 0) throw new Error(`Too many redirects fetching ${url}`);
  return downloadBuffer(new URL(res.headers.location, url).toString(), redirectsLeft - 1);
}

async function fallbackDownload() {
  if (process.env.OLEM_SKIP_POSTINSTALL_DOWNLOAD === "1" || installedBinary()) {
    return;
  }

  if (!host) {
    console.warn(`[olem postinstall] Unsupported platform ${hostKey}; skipping binary download.`);
    return;
  }

  const repo = process.env.OLEM_REPO || pkg.olemRepo || "SuperGness/olem";
  const version = pkg.version;
  const archive = archiveName(version, host);
  const baseUrl = `https://github.com/${repo}/releases/download/v${version}`;
  const archiveUrl = `${baseUrl}/${archive}`;
  const shaUrl = `${archiveUrl}.sha256`;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "olem-npm-"));
  try {
    const [archiveBuf, shaBuf] = await Promise.all([
      downloadBuffer(archiveUrl),
      downloadBuffer(shaUrl),
    ]);
    const expectedSha = shaBuf.toString("utf8").trim().split(/\s+/)[0].toLowerCase();
    const actualSha = crypto.createHash("sha256").update(archiveBuf).digest("hex").toLowerCase();
    if (!expectedSha || expectedSha !== actualSha) {
      throw new Error(`SHA-256 mismatch for ${archive}: expected ${expectedSha}, got ${actualSha}`);
    }

    const archivePath = path.join(tmpDir, archive);
    fs.writeFileSync(archivePath, archiveBuf);

    await installBinary(archivePath, vendorPath);
  } catch (err) {
    console.warn(
      `[olem postinstall] Optional fallback download skipped (${err.message}). ` +
        `If platform optionalDependencies were omitted, install via install.sh / install.ps1.`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function postinstall() {
  await fallbackDownload();
  // Project dependencies and transient npx installs must not edit the user's hosts.
  if (process.env.npm_config_global !== "true" || process.env.OLEM_NO_SETUP === "1") return;
  const binary = installedBinary();
  if (!binary) return;
  const result = spawnSync(binary, ["migrate"], { stdio: "inherit", windowsHide: true });
  if (result.status !== 0) {
    console.warn(`[olem postinstall] Host migration failed (${result.error?.message ?? result.status}). Run 'olem migrate' to retry.`);
  }
}

postinstall();
