#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const cargoManifest = new URL("../Cargo.toml", import.meta.url);
const cargoLockfile = new URL("../Cargo.lock", import.meta.url);
const stableVersion = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const usage = "Usage: node scripts/release.mjs <version> [remote-or-url]";

function run(command, args, output = "pipe") {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    stdio: ["inherit", output, "inherit"],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const reason = result.signal || `exit code ${result.status}`;
    throw new Error(`${command} ${args[0]} failed (${reason}).`);
  }
  return result.stdout?.trim() ?? "";
}

function compareVersions(left, right) {
  const leftParts = left.split(".").map(BigInt);
  const rightParts = right.split(".").map(BigInt);
  for (let i = 0; i < leftParts.length; i++) {
    if (leftParts[i] < rightParts[i]) return -1;
    if (leftParts[i] > rightParts[i]) return 1;
  }
  return 0;
}

function release(args) {
  if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
    console.log(usage);
    return;
  }
  const [input, remote = "origin"] = args;
  const version = input?.replace(/^v/, "") ?? "";
  if (args.length > 2 || !stableVersion.test(version) || !remote) {
    throw new Error(usage);
  }

  if (run("git", ["branch", "--show-current"]) !== "main") {
    throw new Error("Check out main before releasing.");
  }
  if (run("git", ["status", "--porcelain", "--untracked-files=normal"])) {
    throw new Error("Commit or stash your changes before releasing.");
  }

  const manifest = readFileSync(cargoManifest, "utf8");
  const workspacePackage = manifest
    .split(/(?=^\[)/m)
    .find((section) => section.startsWith("[workspace.package]"));
  const versionLine = /^([ \t]*version[ \t]*=[ \t]*")([^"\r\n]+)(")/m;
  const currentVersion = workspacePackage?.match(versionLine)?.[2];
  if (!currentVersion || !stableVersion.test(currentVersion)) {
    throw new Error("Expected an X.Y.Z version in Cargo.toml [workspace.package].");
  }
  if (compareVersions(version, currentVersion) < 0) {
    throw new Error(`The requested version ${version} is older than ${currentVersion}.`);
  }

  const tag = `v${version}`;
  const tagRef = `refs/tags/${tag}`;
  const hasLocalTag = run("git", ["tag", "--list", tag]) === tag;
  if (
    hasLocalTag &&
    (version !== currentVersion ||
      run("git", ["rev-parse", `${tagRef}^{commit}`]) !== run("git", ["rev-parse", "HEAD"]))
  ) {
    throw new Error(`Local tag ${tag} already points to a different release.`);
  }

  const remoteRef = run("git", ["ls-remote", "--refs", "--", remote, tagRef]);
  if (remoteRef) {
    if (hasLocalTag && remoteRef.split("\t")[0] === run("git", ["rev-parse", tagRef])) {
      console.log(`${tag} has already been pushed. Check the Release workflow for its status.`);
      return;
    }
    throw new Error(`Remote tag ${tag} already exists. Choose a new version.`);
  }

  if (version !== currentVersion) {
    const previousLockfile = readFileSync(cargoLockfile);
    const updatedPackage = workspacePackage.replace(versionLine, (_line, prefix, _old, suffix) => {
      return `${prefix}${version}${suffix}`;
    });
    writeFileSync(cargoManifest, manifest.replace(workspacePackage, () => updatedPackage));
    try {
      run("cargo", ["metadata", "--format-version", "1"], "ignore");
    } catch (error) {
      writeFileSync(cargoManifest, manifest);
      writeFileSync(cargoLockfile, previousLockfile);
      throw error;
    }
    run("git", ["add", "--", "Cargo.toml", "Cargo.lock"], "inherit");
    run("git", ["commit", "-m", `Release ${tag}`], "inherit");
  } else {
    run("cargo", ["metadata", "--locked", "--format-version", "1"], "ignore");
  }
  if (!hasLocalTag) {
    run("git", ["tag", "-a", tag, "-m", `Release ${tag}`], "inherit");
  }

  try {
    run(
      "git",
      ["push", "--atomic", "--no-follow-tags", "--", remote, "HEAD:refs/heads/main", tagRef],
      "inherit",
    );
  } catch (error) {
    throw new Error(`${error.message} Fix the push error, then rerun the same release command.`);
  }
  console.log(`Pushed ${tag}. GitHub Actions will build and publish it if all release checks pass.`);
}

try {
  release(process.argv.slice(2));
} catch (error) {
  console.error(`[release] ${error.message}`);
  process.exitCode = 1;
}
