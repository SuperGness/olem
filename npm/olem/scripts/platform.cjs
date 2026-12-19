"use strict";

const fs = require("node:fs");
const path = require("node:path");
const pkg = require("../package.json");

function target(os, cpu, triple) {
  const key = `${os}-${cpu}`;
  const abi = os === "linux" ? "-gnu" : os === "win32" ? "-msvc" : "";
  return {
    key,
    os,
    cpu,
    triple,
    suffix: key + abi,
    libc: os === "linux" ? "glibc" : undefined,
    bin: os === "win32" ? "olem.exe" : "olem",
    ext: os === "win32" ? "zip" : "tar.gz",
  };
}

const platforms = [
  target("darwin", "arm64", "aarch64-apple-darwin"),
  target("darwin", "x64", "x86_64-apple-darwin"),
  target("linux", "x64", "x86_64-unknown-linux-gnu"),
  target("linux", "arm64", "aarch64-unknown-linux-gnu"),
  target("win32", "x64", "x86_64-pc-windows-msvc"),
  target("win32", "arm64", "aarch64-pc-windows-msvc"),
];

const hostKey = `${process.platform}-${process.arch}`;
const host = platforms.find((entry) => entry.key === hostKey);
const binName = host?.bin ?? (process.platform === "win32" ? "olem.exe" : "olem");
const platformPkg = pkg.olemPlatformPackages?.[hostKey];
const vendorPath = path.resolve(__dirname, "..", "vendor", binName);

function archiveName(version, platform) {
  return `olem-v${version}-${platform.triple}.${platform.ext}`;
}

function installedBinary({ allowSibling = false } = {}) {
  if (platformPkg) {
    try {
      const file = require.resolve(`${platformPkg}/package.json`);
      const binary = path.join(path.dirname(file), "bin", binName);
      if (fs.existsSync(binary)) return binary;
    } catch (error) {
      if (error.code !== "MODULE_NOT_FOUND") {
        console.warn(`[olem] Could not resolve ${platformPkg}: ${error.message}`);
      }
    }
    // Local staging places the platform packages alongside the launcher.
    if (allowSibling) {
      const sibling = path.resolve(__dirname, "../..", path.posix.basename(platformPkg), "bin", binName);
      if (fs.existsSync(sibling)) return sibling;
    }
  }
  return fs.existsSync(vendorPath) ? vendorPath : undefined;
}

module.exports = { platforms, hostKey, host, platformPkg, vendorPath, archiveName, installedBinary };
