#!/usr/bin/env node
/**
 * Stages and optionally publishes Olem's multi-platform npm packages:
 *   - `@olemer/cli-darwin-arm64`   <- aarch64-apple-darwin
 *   - `@olemer/cli-darwin-x64`     <- x86_64-apple-darwin
 *   - `@olemer/cli-linux-x64-gnu`  <- x86_64-unknown-linux-gnu
 *   - `@olemer/cli-linux-arm64-gnu`<- aarch64-unknown-linux-gnu
 *   - `@olemer/cli-win32-x64-msvc` <- x86_64-pc-windows-msvc
 *   - `@olemer/cli-win32-arm64-msvc`<- aarch64-pc-windows-msvc
 *   - `@olemer/cli` (main launcher package)
 *
 * Usage:
 *   node scripts/stage-npm.mjs --artifacts-dir ./dist/releases --out-dir ./dist/npm
 *   node scripts/stage-npm.mjs --smoke-test --binary ./target/debug/olem
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile, execFileSync, spawn } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const PLATFORMS = [
  {
    key: "darwin-arm64",
    suffix: "darwin-arm64",
    triple: "aarch64-apple-darwin",
    os: "darwin",
    cpu: "arm64",
    bin: "olem",
    ext: "tar.gz",
  },
  {
    key: "darwin-x64",
    suffix: "darwin-x64",
    triple: "x86_64-apple-darwin",
    os: "darwin",
    cpu: "x64",
    bin: "olem",
    ext: "tar.gz",
  },
  {
    key: "linux-x64",
    suffix: "linux-x64-gnu",
    triple: "x86_64-unknown-linux-gnu",
    os: "linux",
    cpu: "x64",
    libc: "glibc",
    bin: "olem",
    ext: "tar.gz",
  },
  {
    key: "linux-arm64",
    suffix: "linux-arm64-gnu",
    triple: "aarch64-unknown-linux-gnu",
    os: "linux",
    cpu: "arm64",
    libc: "glibc",
    bin: "olem",
    ext: "tar.gz",
  },
  {
    key: "win32-x64",
    suffix: "win32-x64-msvc",
    triple: "x86_64-pc-windows-msvc",
    os: "win32",
    cpu: "x64",
    bin: "olem.exe",
    ext: "zip",
  },
  {
    key: "win32-arm64",
    suffix: "win32-arm64-msvc",
    triple: "aarch64-pc-windows-msvc",
    os: "win32",
    cpu: "arm64",
    bin: "olem.exe",
    ext: "zip",
  },
];

function parseArgs(argv) {
  const opts = {
    version: null,
    mainName: "@olemer/cli",
    repo: process.env.OLEM_REPO || "SuperGness/olem",
    artifactsDir: null,
    outDir: path.join(REPO_ROOT, "dist", "npm"),
    smokeTest: false,
    binary: null,
    publish: false,
    dryRunPublish: false,
    tag: "latest",
    provenance: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--version" && argv[i + 1]) opts.version = argv[++i].replace(/^v/, "");
    else if (a === "--name" && argv[i + 1]) opts.mainName = argv[++i];
    else if (a === "--repo" && argv[i + 1]) opts.repo = argv[++i];
    else if (a === "--artifacts-dir" && argv[i + 1]) opts.artifactsDir = path.resolve(argv[++i]);
    else if (a === "--out-dir" && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (a === "--binary" && argv[i + 1]) opts.binary = path.resolve(argv[++i]);
    else if (a === "--tag" && argv[i + 1]) opts.tag = argv[++i];
    else if (a === "--smoke-test") opts.smokeTest = true;
    else if (a === "--publish") opts.publish = true;
    else if (a === "--dry-run") opts.dryRunPublish = true;
    else if (a === "--provenance") opts.provenance = true;
    else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node scripts/stage-npm.mjs [--artifacts-dir <dir>] [--out-dir <dir>] [--version X.Y.Z] [--name @olemer/cli] [--repo owner/olem] [--publish] [--dry-run] [--smoke-test --binary <path>]"
      );
      process.exit(0);
    }
  }
  return opts;
}

function readCargoWorkspaceVersion() {
  const cargoToml = fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const m = cargoToml.match(/\[workspace\.package\][\s\S]*?version\s*=\s*"([^"]+)"/);
  if (!m) throw new Error("Could not extract [workspace.package].version from Cargo.toml");
  return m[1];
}

function platformPackageName(mainName, suffix) {
  return `${mainName}-${suffix}`;
}

function platformDirName(pkgName) {
  return pkgName.includes("/") ? pkgName.split("/")[1] : pkgName;
}

async function extractBinaryFromArchive(archivePath, binName, destPath) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "olem-stage-"));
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
    } else {
      let tarBin = "tar";
      if (process.platform === "win32") {
        const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
        const winTar = path.join(sysRoot, "System32", "tar.exe");
        if (fs.existsSync(winTar)) tarBin = winTar;
      }
      await execFileAsync(tarBin, ["-xzf", archivePath, "-C", tmpDir]);
    }
    const candidate = path.join(tmpDir, binName);
    if (!fs.existsSync(candidate)) {
      throw new Error(`Archive ${archivePath} did not contain ${binName}`);
    }
    fs.mkdirSync(path.dirname(destPath), { recursive: true });
    fs.copyFileSync(candidate, destPath);
    if (!binName.endsWith(".exe")) {
      fs.chmodSync(destPath, 0o755);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function stagePlatformPackage(p, opts, version, sourceBinOrArchive) {
  const pkgName = platformPackageName(opts.mainName, p.suffix);
  const dirName = platformDirName(pkgName);
  const pkgDir = path.join(opts.outDir, dirName);
  const binDest = path.join(pkgDir, "bin", p.bin);

  fs.rmSync(pkgDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(pkgDir, "bin"), { recursive: true });

  if (sourceBinOrArchive.endsWith(".tar.gz") || sourceBinOrArchive.endsWith(".zip")) {
    await extractBinaryFromArchive(sourceBinOrArchive, p.bin, binDest);
  } else {
    fs.copyFileSync(sourceBinOrArchive, binDest);
    if (!p.bin.endsWith(".exe")) {
      fs.chmodSync(binDest, 0o755);
    }
  }

  const pkgJson = {
    name: pkgName,
    version,
    description: `Prebuilt ${p.triple} binary for ${opts.mainName}`,
    license: "AGPL-3.0-only",
    homepage: `https://github.com/${opts.repo}`,
    repository: {
      type: "git",
      url: `git+https://github.com/${opts.repo}.git`,
    },
    os: [p.os],
    cpu: [p.cpu],
    ...(p.libc ? { libc: [p.libc] } : {}),
    files: ["bin/", "LICENSE", "THIRD_PARTY_NOTICES.md"],
    preferUnplugged: true,
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify(pkgJson, null, 2) + "\n");
  fs.writeFileSync(
    path.join(pkgDir, "README.md"),
    `# \`${pkgName}\`\n\nPlatform-specific \`${p.triple}\` binary package for \`${opts.mainName}\`.\n`
  );
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(pkgDir, "LICENSE"));
  fs.copyFileSync(
    path.join(REPO_ROOT, "THIRD_PARTY_NOTICES.md"),
    path.join(pkgDir, "THIRD_PARTY_NOTICES.md")
  );
  return { pkgName, pkgDir };
}

function stageMainPackage(opts, version, stagedPlatformKeys) {
  const templateDir = path.join(REPO_ROOT, "npm", "olem");
  const mainDir = path.join(opts.outDir, "olem");
  fs.rmSync(mainDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(mainDir, "bin"), { recursive: true });
  fs.mkdirSync(path.join(mainDir, "scripts"), { recursive: true });

  const basePkg = JSON.parse(fs.readFileSync(path.join(templateDir, "package.json"), "utf8"));
  const optionalDependencies = {};
  const olemPlatformPackages = {};
  for (const p of PLATFORMS) {
    const pName = platformPackageName(opts.mainName, p.suffix);
    olemPlatformPackages[p.key] = pName;
    if (stagedPlatformKeys === null || stagedPlatformKeys.has(p.key)) {
      optionalDependencies[pName] = version;
    }
  }

  const finalPkg = {
    ...basePkg,
    name: opts.mainName,
    version,
    homepage: `https://github.com/${opts.repo}`,
    repository: {
      type: "git",
      url: `git+https://github.com/${opts.repo}.git`,
    },
    bugs: {
      url: `https://github.com/${opts.repo}/issues`,
    },
    optionalDependencies,
    olemRepo: opts.repo,
    olemPlatformPackages,
  };

  fs.writeFileSync(path.join(mainDir, "package.json"), JSON.stringify(finalPkg, null, 2) + "\n");
  fs.copyFileSync(path.join(templateDir, "bin", "olem.cjs"), path.join(mainDir, "bin", "olem.cjs"));
  fs.chmodSync(path.join(mainDir, "bin", "olem.cjs"), 0o755);
  fs.copyFileSync(
    path.join(templateDir, "scripts", "postinstall.cjs"),
    path.join(mainDir, "scripts", "postinstall.cjs")
  );
  const rootReadme = path.join(REPO_ROOT, "README.md");
  const npmReadme = path.join(templateDir, "README.md");
  fs.copyFileSync(fs.existsSync(npmReadme) ? npmReadme : rootReadme, path.join(mainDir, "README.md"));
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(mainDir, "LICENSE"));
  fs.copyFileSync(
    path.join(REPO_ROOT, "THIRD_PARTY_NOTICES.md"),
    path.join(mainDir, "THIRD_PARTY_NOTICES.md")
  );
  return mainDir;
}

function findArtifactForPlatform(artifactsDir, version, p) {
  const archiveName = `olem-v${version}-${p.triple}.${p.ext}`;
  const directArchive = path.join(artifactsDir, archiveName);
  if (fs.existsSync(directArchive)) return directArchive;

  const subArchive = path.join(artifactsDir, p.triple, archiveName);
  if (fs.existsSync(subArchive)) return subArchive;

  const rawBin = path.join(artifactsDir, p.triple, p.bin);
  if (fs.existsSync(rawBin)) return rawBin;

  return null;
}

function npmRegistryBaseUrl() {
  return (
    process.env.npm_config_registry ||
    process.env.NPM_CONFIG_REGISTRY ||
    "https://registry.npmjs.org"
  ).replace(/\/+$/, "");
}

function runNpm(args, options = {}) {
  const isWindows = process.platform === "win32";
  return new Promise((resolve, reject) => {
    let child;
    if (isWindows) {
      // Prefer invoking npm-cli.js directly via node.exe (zero shell, avoids Node DEP0190).
      const npmCli = path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
      if (fs.existsSync(npmCli)) {
        child = spawn(process.execPath, [npmCli, ...args], {
          cwd: options.cwd,
          stdio: ["ignore", "pipe", "pipe"],
        });
      } else {
        const comSpec = process.env.ComSpec || "cmd.exe";
        const quoteCmd = (s) => (/[\s"&|<>^()%!]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
        const cmdLine = ["npm.cmd", ...args.map(quoteCmd)].join(" ");
        child = spawn(comSpec, ["/d", "/s", "/c", cmdLine], {
          cwd: options.cwd,
          windowsVerbatimArguments: true,
          stdio: ["ignore", "pipe", "pipe"],
        });
      }
    } else {
      child = spawn("npm", args, {
        cwd: options.cwd,
        stdio: ["ignore", "pipe", "pipe"],
      });
    }
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code, signal) => {
      resolve({ code, signal, stdout, stderr });
    });
  });
}

function printPrefixedOutput(prefix, text, stream) {
  if (!text) return;
  for (const line of text.split(/\r?\n/)) {
    if (line.length > 0) {
      stream.write(`${prefix} ${line}\n`);
    }
  }
}

async function isVersionAlreadyPublished(pkgName, version) {
  const url = `${npmRegistryBaseUrl()}/${encodeURIComponent(pkgName)}`;
  try {
    const res = await fetch(url, {
      headers: { accept: "application/vnd.npm.install-v1+json" },
      signal: AbortSignal.timeout(10_000),
    });
    if (res.status === 404) return false;
    if (res.ok) {
      const data = await res.json();
      return Boolean(data?.versions && Object.prototype.hasOwnProperty.call(data.versions, version));
    }
  } catch {
    // Fall back to `npm view` below (e.g., private registry auth or transient fetch failure).
  }
  try {
    const res = await runNpm(["view", `${pkgName}@${version}`, "version"]);
    return res.code === 0 && res.stdout.trim() === version;
  } catch {
    return false;
  }
}

async function runPublish(pkgDir, opts) {
  const pkgMeta = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  if (!opts.dryRunPublish && (await isVersionAlreadyPublished(pkgMeta.name, pkgMeta.version))) {
    console.log(`[stage-npm] Skipping ${pkgMeta.name}@${pkgMeta.version} (already published)`);
    return;
  }
  const args = ["publish", "--access", "public", "--tag", opts.tag];
  if (opts.provenance) args.push("--provenance");
  if (opts.dryRunPublish) args.push("--dry-run");
  console.log(`[stage-npm] Running npm ${args.join(" ")} in ${pkgDir}`);
  const result = await runNpm(args, { cwd: pkgDir });
  const prefix = `[stage-npm:${pkgMeta.name}]`;
  printPrefixedOutput(prefix, result.stdout, process.stdout);
  printPrefixedOutput(prefix, result.stderr, process.stderr);
  if (result.code !== 0) {
    const reason = result.signal ? `signal ${result.signal}` : `exit code ${result.code}`;
    throw new Error(`npm publish failed for ${pkgMeta.name}@${pkgMeta.version} (${reason})`);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const version = opts.version || readCargoWorkspaceVersion();

  if (opts.smokeTest) {
    const hostKey = `${process.platform}-${process.arch}`;
    const hostPlatform = PLATFORMS.find((p) => p.key === hostKey);
    if (!hostPlatform) {
      throw new Error(`Unsupported host platform for smoke test: ${hostKey}`);
    }
    const binSource =
      opts.binary ||
      path.join(
        REPO_ROOT,
        "target",
        "release",
        process.platform === "win32" ? "olem.exe" : "olem"
      );
    if (!fs.existsSync(binSource)) {
      throw new Error(`Binary not found at ${binSource}; pass --binary <path>`);
    }

    const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "olem-npm-smoke-"));
    try {
      const smokeOpts = { ...opts, outDir: tmpOut };
      const staged = await stagePlatformPackage(hostPlatform, smokeOpts, version, binSource);
      const mainDir = stageMainPackage(smokeOpts, version, new Set([hostPlatform.key]));

      const verOut = execFileSync(
        process.execPath,
        [path.join(mainDir, "bin", "olem.cjs"), "--version"],
        { encoding: "utf8" }
      ).trim();
      if (!verOut.includes(version)) {
        throw new Error(`Unexpected launcher --version output: ${verOut}`);
      }
      const docRaw = execFileSync(
        process.execPath,
        [path.join(mainDir, "bin", "olem.cjs"), "doctor", "--root", REPO_ROOT, "--json"],
        { encoding: "utf8" }
      );
      const doc = JSON.parse(docRaw);
      if (!doc.schema || !doc.schema.passed) {
        throw new Error(`Launcher doctor schema check failed: ${docRaw}`);
      }
      console.log(
        `[stage-npm] Smoke test PASSED (${staged.pkgName} -> ${verOut}, schema=${doc.schema.full_bytes} B)`
      );
    } finally {
      fs.rmSync(tmpOut, { recursive: true, force: true });
    }
    return;
  }

  fs.mkdirSync(opts.outDir, { recursive: true });
  const stagedPlatforms = [];
  const stagedKeys = new Set();

  if (opts.artifactsDir) {
    const matched = PLATFORMS.map((p) => ({
      p,
      src: findArtifactForPlatform(opts.artifactsDir, version, p),
    })).filter((entry) => entry.src !== null);

    const stagedResults = await Promise.all(
      matched.map(async ({ p, src }) => {
        const res = await stagePlatformPackage(p, opts, version, src);
        return { p, src, res };
      })
    );

    for (const { p, src, res } of stagedResults) {
      stagedPlatforms.push(res);
      stagedKeys.add(p.key);
      console.log(`[stage-npm] Staged ${res.pkgName} from ${path.basename(src)}`);
    }
    if (stagedPlatforms.length === 0) {
      throw new Error(`No matching platform artifacts found in ${opts.artifactsDir}`);
    }
  }

  const mainDir = stageMainPackage(
    opts,
    version,
    opts.artifactsDir ? stagedKeys : null
  );
  console.log(`[stage-npm] Staged main package ${opts.mainName}@${version} -> ${mainDir}`);

  if (opts.publish || opts.dryRunPublish) {
    const results = await Promise.allSettled(
      stagedPlatforms.map((sp) => runPublish(sp.pkgDir, opts))
    );
    const failures = results.filter((r) => r.status === "rejected");
    if (failures.length > 0) {
      const reasons = failures.map((f) => f.reason?.message || String(f.reason)).join("; ");
      throw new Error(`Failed to publish ${failures.length} platform package(s): ${reasons}`);
    }
    await runPublish(mainDir, opts);
  }
}

main().catch((error) => {
  console.error(`[stage-npm] ${error?.message || error}`);
  process.exitCode = 1;
});
