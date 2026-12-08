"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const pkg = require("../package.json");

const TARGET_TRIPLES = {
  "darwin-arm64": { triple: "aarch64-apple-darwin", ext: "tar.gz" },
  "darwin-x64": { triple: "x86_64-apple-darwin", ext: "tar.gz" },
  "linux-x64": { triple: "x86_64-unknown-linux-gnu", ext: "tar.gz" },
  "linux-arm64": { triple: "aarch64-unknown-linux-gnu", ext: "tar.gz" },
  "win32-x64": { triple: "x86_64-pc-windows-msvc", ext: "zip" },
  "win32-arm64": { triple: "aarch64-pc-windows-msvc", ext: "zip" },
};

function hasOptionalBinary() {
  const isWin = process.platform === "win32";
  const binName = isWin ? "olem.exe" : "olem";
  const key = `${process.platform}-${process.arch}`;
  const platformPkg = (pkg.olemPlatformPackages || {})[key];
  if (platformPkg) {
    try {
      const pkgJsonPath = require.resolve(`${platformPkg}/package.json`);
      const candidate = path.join(path.dirname(pkgJsonPath), "bin", binName);
      if (fs.existsSync(candidate)) {
        return true;
      }
    } catch {
      // Optional dependency not installed (e.g. `--omit=optional`)
    }
  }
  const vendorCandidate = path.resolve(__dirname, "..", "vendor", binName);
  return fs.existsSync(vendorCandidate);
}

function downloadBuffer(url, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    https
      .get(
        url,
        { headers: { "User-Agent": `${pkg.name}/${pkg.version}` } },
        (res) => {
          if (
            res.statusCode &&
            res.statusCode >= 300 &&
            res.statusCode < 400 &&
            res.headers.location
          ) {
            res.resume();
            if (redirectsLeft <= 0) {
              reject(new Error(`Too many redirects fetching ${url}`));
              return;
            }
            const nextUrl = new URL(res.headers.location, url).toString();
            resolve(downloadBuffer(nextUrl, redirectsLeft - 1));
            return;
          }
          if (res.statusCode !== 200) {
            res.resume();
            reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
            return;
          }
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve(Buffer.concat(chunks)));
          res.on("error", reject);
        }
      )
      .on("error", reject);
  });
}

async function fallbackDownload() {
  if (process.env.OLEM_SKIP_POSTINSTALL_DOWNLOAD === "1" || hasOptionalBinary()) {
    return;
  }

  const key = `${process.platform}-${process.arch}`;
  const target = TARGET_TRIPLES[key];
  if (!target) {
    console.warn(`[olem postinstall] Unsupported platform ${key}; skipping binary download.`);
    return;
  }

  const repo = process.env.OLEM_REPO || pkg.olemRepo || "SuperGness/olem";
  const version = pkg.version;
  const archiveName = `olem-v${version}-${target.triple}.${target.ext}`;
  const baseUrl = `https://github.com/${repo}/releases/download/v${version}`;
  const archiveUrl = `${baseUrl}/${archiveName}`;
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
      throw new Error(`SHA-256 mismatch for ${archiveName}: expected ${expectedSha}, got ${actualSha}`);
    }

    const archivePath = path.join(tmpDir, archiveName);
    fs.writeFileSync(archivePath, archiveBuf);

    const extractDir = path.join(tmpDir, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    if (target.ext === "zip") {
      execFileSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`,
        ],
        { stdio: "ignore" }
      );
    } else {
      execFileSync("tar", ["-xzf", archivePath, "-C", extractDir], { stdio: "ignore" });
    }

    const binName = process.platform === "win32" ? "olem.exe" : "olem";
    const extractedBin = path.join(extractDir, binName);
    if (!fs.existsSync(extractedBin)) {
      throw new Error(`Extracted archive did not contain ${binName}`);
    }

    const vendorDir = path.resolve(__dirname, "..", "vendor");
    fs.mkdirSync(vendorDir, { recursive: true });
    const destBin = path.join(vendorDir, binName);
    fs.copyFileSync(extractedBin, destBin);
    if (process.platform !== "win32") {
      fs.chmodSync(destBin, 0o755);
    }
  } catch (err) {
    console.warn(
      `[olem postinstall] Optional fallback download skipped (${err.message}). ` +
        `If platform optionalDependencies were omitted, install via install.sh / install.ps1.`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

fallbackDownload();
