"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");

const execFileAsync = promisify(execFile);

// Stage on the destination volume. A failed copy or chmod must never leave
// a partial executable that a subsequent installation would trust.
module.exports = async function installBinary(archivePath, destPath) {
  const binName = path.basename(destPath);
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(dir, ".olem-stage-"));
  const candidate = path.join(tmpDir, binName);
  try {
    if (archivePath.endsWith(".zip")) {
      if (process.platform === "win32") {
        await execFileAsync("powershell", [
          "-NoProfile",
          "-Command",
          `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${tmpDir.replace(/'/g, "''")}' -Force`,
        ]);
      } else {
        await execFileAsync("unzip", ["-q", archivePath, "-d", tmpDir]);
      }
    } else if (archivePath.endsWith(".tar.gz")) {
      let tarBin = "tar";
      if (process.platform === "win32") {
        const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
        const winTar = path.join(sysRoot, "System32", "tar.exe");
        if (fs.existsSync(winTar)) tarBin = winTar;
      }
      await execFileAsync(tarBin, ["-xzf", archivePath, "-C", tmpDir]);
    } else {
      fs.copyFileSync(archivePath, candidate);
    }
    if (!fs.lstatSync(candidate, { throwIfNoEntry: false })?.isFile()) {
      throw new Error(`Archive ${archivePath} did not contain ${binName}`);
    }
    if (!binName.endsWith(".exe")) fs.chmodSync(candidate, 0o755);
    fs.renameSync(candidate, destPath);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
};
