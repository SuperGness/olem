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
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { text } from "node:stream/consumers";
import { REPO_ROOT, releaseOptions } from "./release-options.mjs";
import { waitForNpmTarball } from "./npm-availability.mjs";
import { testCacheEnv } from "./test-cache.mjs";
import platform from "../npm/olem/scripts/platform.cjs";
import installBinary from "../npm/olem/scripts/install-binary.cjs";

const { platforms, host, hostKey, archiveName } = platform;

function options() {
  const values = releaseOptions({
    name: { type: "string", default: "@olemer/cli" },
    "artifacts-dir": { type: "string" },
    "out-dir": { type: "string", default: path.join(REPO_ROOT, "dist", "npm") },
    binary: { type: "string" },
    tag: { type: "string", default: "latest" },
    "smoke-test": { type: "boolean" },
    publish: { type: "boolean" },
    "dry-run": { type: "boolean" },
    provenance: { type: "boolean" },
    help: { type: "boolean", short: "h" },
  });
  if (values.help) {
    console.log("Usage: node scripts/stage-npm.mjs [--artifacts-dir <dir>] [--out-dir <dir>] [--version X.Y.Z] [--name @olemer/cli] [--repo owner/olem] [--publish] [--dry-run] [--tag <tag>] [--provenance] [--smoke-test --binary <path>]");
    process.exit(0);
  }
  if (!/^(?:@[^/@\\\s]+\/)?[^/@\\\s]+$/.test(values.name)) {
    throw new Error("--name must be a package name like @olemer/cli");
  }
  return {
    ...values,
    outDir: path.resolve(values["out-dir"]),
    artifactsDir: values["artifacts-dir"] && path.resolve(values["artifacts-dir"]),
  };
}

function writePackage(dir, pkg) {
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  for (const file of ["LICENSE", "THIRD_PARTY_NOTICES.md"]) {
    fs.copyFileSync(path.join(REPO_ROOT, file), path.join(dir, file));
  }
}

async function stagePlatformPackage(p, opts, sourceBinOrArchive) {
  const pkgName = `${opts.name}-${p.suffix}`;
  const pkgDir = path.join(opts.outDir, path.posix.basename(pkgName));
  const binDest = path.join(pkgDir, "bin", p.bin);
  fs.rmSync(pkgDir, { recursive: true, force: true });
  await installBinary(sourceBinOrArchive, binDest);

  const pkgJson = {
    name: pkgName,
    version: opts.version,
    description: `Prebuilt ${p.triple} binary for ${opts.name}`,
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
  writePackage(pkgDir, pkgJson);
  fs.writeFileSync(
    path.join(pkgDir, "README.md"),
    `# \`${pkgName}\`\n\nPlatform-specific \`${p.triple}\` binary package for \`${opts.name}\`.\n`
  );
  return { pkgName, pkgDir, key: p.key, source: path.basename(sourceBinOrArchive) };
}

function stageMainPackage(opts, stagedPlatformKeys) {
  const { version } = opts;
  const templateDir = path.join(REPO_ROOT, "npm", "olem");
  const mainDir = path.join(opts.outDir, "olem");
  fs.rmSync(mainDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(mainDir, "bin"), { recursive: true });

  const basePkg = JSON.parse(fs.readFileSync(path.join(templateDir, "package.json"), "utf8"));
  const optionalDependencies = {};
  const olemPlatformPackages = {};
  for (const p of platforms) {
    const pName = `${opts.name}-${p.suffix}`;
    olemPlatformPackages[p.key] = pName;
    if (stagedPlatformKeys === null || stagedPlatformKeys.has(p.key)) {
      optionalDependencies[pName] = version;
    }
  }

  const finalPkg = {
    ...basePkg,
    name: opts.name,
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

  writePackage(mainDir, finalPkg);
  fs.copyFileSync(path.join(templateDir, "bin", "olem.cjs"), path.join(mainDir, "bin", "olem.cjs"));
  fs.chmodSync(path.join(mainDir, "bin", "olem.cjs"), 0o755);
  fs.cpSync(path.join(templateDir, "scripts"), path.join(mainDir, "scripts"), { recursive: true });
  const rootReadme = path.join(REPO_ROOT, "README.md");
  const npmReadme = path.join(templateDir, "README.md");
  fs.copyFileSync(fs.existsSync(npmReadme) ? npmReadme : rootReadme, path.join(mainDir, "README.md"));
  return mainDir;
}

function findArtifactForPlatform(artifactsDir, version, p) {
  const archive = archiveName(version, p);
  return [
    path.join(artifactsDir, archive),
    path.join(artifactsDir, p.triple, archive),
    path.join(artifactsDir, p.triple, p.bin),
  ].find((candidate) => fs.existsSync(candidate));
}

function npmRegistryBaseUrl() {
  return (
    process.env.npm_config_registry ||
    process.env.NPM_CONFIG_REGISTRY ||
    "https://registry.npmjs.org"
  ).replace(/\/+$/, "");
}

async function runNpm(args, cwd) {
  const spawnOptions = { cwd, stdio: ["ignore", "pipe", "pipe"] };
  let child;
  if (process.platform === "win32") {
    const npmCli = path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
    if (fs.existsSync(npmCli)) {
      child = spawn(process.execPath, [npmCli, ...args], spawnOptions);
    } else {
      const quoteCmd = (s) => (/[\s"&|<>^()%!]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
      const cmdLine = ["npm.cmd", ...args.map(quoteCmd)].join(" ");
      child = spawn(process.env.ComSpec || "cmd.exe", ["/d", "/s", "/c", cmdLine], {
        ...spawnOptions,
        windowsVerbatimArguments: true,
      });
    }
  } else {
    child = spawn("npm", args, spawnOptions);
  }
  const [[code, signal], stdout, stderr] = await Promise.all([
    once(child, "close"),
    text(child.stdout),
    text(child.stderr),
  ]);
  return { code, signal, stdout, stderr };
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
      if (data?.versions && typeof data.versions === "object") {
        return Object.hasOwn(data.versions, version);
      }
    }
  } catch {
    // Fall back to `npm view` below (e.g., private registry auth or transient fetch failure).
  }
  const target = `${pkgName}@${version}`;
  const result = await runNpm(["view", target, "version"]);
  if (result.code === 0 && result.stdout.trim() === version) return true;
  if (/\b(?:E404|ETARGET)\b/.test(result.stderr)) return false;
  const reason = result.signal || `exit code ${result.code}`;
  throw new Error(`Could not verify ${target} with npm view (${reason}). Publishing stopped.`);
}

async function runPublish(pkgDir, opts) {
  const pkgMeta = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  if (!opts["dry-run"] && (await isVersionAlreadyPublished(pkgMeta.name, pkgMeta.version))) {
    console.log(`[stage-npm] Skipping ${pkgMeta.name}@${pkgMeta.version} (already published)`);
    return;
  }
  const args = ["publish", "--access", "public", "--tag", opts.tag];
  if (opts.provenance) args.push("--provenance");
  if (opts["dry-run"]) args.push("--dry-run");
  console.log(`[stage-npm] Running npm ${args.join(" ")} in ${pkgDir}`);
  const result = await runNpm(args, pkgDir);
  const prefix = `[stage-npm:${pkgMeta.name}]`;
  printPrefixedOutput(prefix, result.stdout, process.stdout);
  printPrefixedOutput(prefix, result.stderr, process.stderr);
  if (result.code !== 0) {
    const reason = result.signal ? `signal ${result.signal}` : `exit code ${result.code}`;
    throw new Error(`npm publish failed for ${pkgMeta.name}@${pkgMeta.version} (${reason})`);
  }
}

async function main() {
  const opts = options();
  const { version } = opts;
  if (opts["smoke-test"]) {
    if (!host) throw new Error(`Unsupported host platform for smoke test: ${hostKey}`);
    const binSource = opts.binary || path.join(REPO_ROOT, "target", "release", host.bin);
    if (!fs.existsSync(binSource)) {
      throw new Error(`Binary not found at ${binSource}; pass --binary <path>`);
    }

    const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "olem-npm-smoke-"));
    try {
      const smokeOpts = { ...opts, outDir: tmpOut };
      const staged = await stagePlatformPackage(host, smokeOpts, binSource);
      const mainDir = stageMainPackage(smokeOpts, new Set([host.key]));

      const env = { ...process.env, ...testCacheEnv(tmpOut) };
      delete env.OLEM_BINARY_PATH;
      const verOut = execFileSync(
        process.execPath,
        [path.join(mainDir, "bin", "olem.cjs"), "--version"],
        { encoding: "utf8", env }
      ).trim();
      if (!verOut.includes(version)) {
        throw new Error(`Unexpected launcher --version output: ${verOut}`);
      }
      const docRaw = execFileSync(
        process.execPath,
        [path.join(mainDir, "bin", "olem.cjs"), "doctor", "--root", REPO_ROOT, "--json"],
        { encoding: "utf8", env }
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
  if (fs.realpathSync(opts.outDir) === fs.realpathSync(path.join(REPO_ROOT, "npm"))) {
    throw new Error("--out-dir would overwrite the source package in npm/olem");
  }
  const sources = opts.artifactsDir
    ? platforms.map((p) => ({ p, path: findArtifactForPlatform(opts.artifactsDir, version, p) }))
        .filter((entry) => entry.path)
    : [];
  if (opts.artifactsDir && !sources.length) {
    throw new Error(`No matching platform artifacts found in ${opts.artifactsDir}`);
  }
  const stagedPlatforms = await Promise.all(
    sources.map(({ p, path }) => stagePlatformPackage(p, opts, path))
  );
  for (const { pkgName, source } of stagedPlatforms) {
    console.log(`[stage-npm] Staged ${pkgName} from ${source}`);
  }
  const keys = opts.artifactsDir ? new Set(stagedPlatforms.map((p) => p.key)) : null;
  const mainDir = stageMainPackage(opts, keys);
  console.log(`[stage-npm] Staged main package ${opts.name}@${version} -> ${mainDir}`);

  if (opts.publish || opts["dry-run"]) {
    const checkDownloads = !opts["dry-run"] && npmRegistryBaseUrl() === "https://registry.npmjs.org";
    const results = await Promise.allSettled(stagedPlatforms.map(async ({ pkgDir, pkgName }) => {
      await runPublish(pkgDir, opts);
      if (checkDownloads) await waitForNpmTarball(pkgName, version);
    }));
    const failures = results.filter((r) => r.status === "rejected");
    if (failures.length > 0) {
      const reasons = failures.map((f) => f.reason?.message || String(f.reason)).join("; ");
      throw new Error(`Failed to publish ${failures.length} platform package(s): ${reasons}`);
    }
    await runPublish(mainDir, opts);
    if (checkDownloads) await waitForNpmTarball(opts.name, version);
  }
}

main().catch((error) => {
  console.error(`[stage-npm] ${error?.message || error}`);
  process.exitCode = 1;
});
