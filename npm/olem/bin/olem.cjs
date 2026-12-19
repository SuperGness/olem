#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const { installedBinary, hostKey, platformPkg } = require("../scripts/platform.cjs");
const { spawnSync } = require("node:child_process");

const pkg = require("../package.json");

function resolveBinaryPath() {
  if (process.env.OLEM_BINARY_PATH && fs.existsSync(process.env.OLEM_BINARY_PATH)) {
    return process.env.OLEM_BINARY_PATH;
  }

  const installed = installedBinary({ allowSibling: true });
  if (installed) return installed;

  throw new Error(
    `Could not locate prebuilt Olem binary for ${hostKey}` +
      (platformPkg ? ` (package ${platformPkg})` : "") +
      ".\nReinstall without `--no-optional`, or install directly via:\n" +
      "  macOS/Linux: curl -fsSL https://raw.githubusercontent.com/" +
      (pkg.olemRepo || "SuperGness/olem") +
      "/main/install.sh | sh\n" +
      "  Windows:     irm https://raw.githubusercontent.com/" +
      (pkg.olemRepo || "SuperGness/olem") +
      "/main/install.ps1 | iex"
  );
}

function main() {
  let binPath;
  try {
    binPath = resolveBinaryPath();
  } catch (err) {
    console.error(`[olem] ${err.message}`);
    process.exit(1);
  }

  const isHeadless = !process.stdin.isTTY && !process.stdout.isTTY && !process.stderr.isTTY;
  const result = spawnSync(binPath, process.argv.slice(2), {
    stdio: "inherit",
    windowsHide: isHeadless,
  });

  if (result.error) {
    console.error(`[olem] Failed to launch ${binPath}: ${result.error.message}`);
    process.exit(1);
  }
  if (result.signal) {
    process.kill(process.pid, result.signal);
    return;
  }
  process.exit(result.status ?? 1);
}

main();
