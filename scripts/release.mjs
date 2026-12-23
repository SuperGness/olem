#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const cargoLockfile = new URL("../Cargo.lock", import.meta.url);
const stableVersion = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const usage = `Usage: node scripts/release.mjs [--expect-main <sha>] <version> [remote-or-url]
       node scripts/release.mjs --expect-main <sha> desktop-vX.Y.Z [remote-or-url]`;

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
  const guarded = args[0] === "--expect-main";
  const expectedSha = guarded ? args[1] : undefined;
  if (guarded) {
    if (!/^[0-9a-f]{40}$/.test(expectedSha)) throw new Error(usage);
    args = args.slice(2);
  }
  const [input, remote = "origin"] = args;
  const desktop = guarded && input?.startsWith("desktop-v");
  const version = desktop ? input.slice("desktop-v".length) : input?.replace(/^v/, "") ?? "";
  if (args.length > 2 || !stableVersion.test(version) || !remote) {
    throw new Error(usage);
  }

  if (run("git", ["branch", "--show-current"]) !== "main") {
    throw new Error("Check out main before releasing.");
  }
  if (run("git", ["status", "--porcelain", "--untracked-files=normal"])) {
    throw new Error("Commit or stash your changes before releasing.");
  }

  if (guarded) {
    const head = run("git", ["rev-parse", "HEAD"]);
    const remoteHead = run("git", ["ls-remote", "--refs", "--", remote, "refs/heads/main"]).split("\t")[0];
    if (head !== expectedSha || remoteHead !== expectedSha) {
      throw new Error("main has changed. Check its current commit before requesting a new release.");
    }
  }

  const manifestPath = desktop ? "crates/olem-desktop/Cargo.toml" : "Cargo.toml";
  const cargoManifest = new URL(`../${manifestPath}`, import.meta.url);
  const sectionName = desktop ? "[package]" : "[workspace.package]";
  const manifest = readFileSync(cargoManifest, "utf8");
  const packageSection = manifest.split(/(?=^\[)/m).find((section) => section.startsWith(sectionName));
  const versionLine = /^([ \t]*version[ \t]*=[ \t]*")([^"\r\n]+)(")/m;
  const currentVersion = packageSection?.match(versionLine)?.[2];
  if (!currentVersion || !stableVersion.test(currentVersion)) {
    throw new Error(`Expected an X.Y.Z version in ${manifestPath} ${sectionName}.`);
  }
  if (guarded && !desktop && version === currentVersion) {
    throw new Error(`Choose a version newer than ${currentVersion}. To retry a release, use its existing tag.`);
  }
  if (compareVersions(version, currentVersion) < 0) {
    throw new Error(`The requested version ${version} is older than ${currentVersion}.`);
  }

  const tag = desktop ? `desktop-v${version}` : `v${version}`;
  const tagRef = `refs/tags/${tag}`;
  const hasLocalTag = run("git", ["tag", "--list", tag]) === tag;
  if (guarded && hasLocalTag) throw new Error(`Local tag ${tag} already exists. Retry with the existing tag.`);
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
    const updatedPackage = packageSection.replace(versionLine, (_line, prefix, _old, suffix) => {
      return `${prefix}${version}${suffix}`;
    });
    writeFileSync(cargoManifest, manifest.replace(packageSection, () => updatedPackage));
    try {
      run("cargo", ["metadata", "--format-version", "1"], "ignore");
    } catch (error) {
      writeFileSync(cargoManifest, manifest);
      writeFileSync(cargoLockfile, previousLockfile);
      throw error;
    }
    run("git", ["add", "--", manifestPath, "Cargo.lock"], "inherit");
  } else {
    run("cargo", ["metadata", "--locked", "--format-version", "1"], "ignore");
  }
  if (version !== currentVersion || desktop) {
    // Even the first Desktop tag needs a real main update for the atomic lease.
    const flags = version === currentVersion ? ["--allow-empty"] : [];
    run("git", ["commit", ...flags, "-m", `Release ${tag}`], "inherit");
  }
  if (!hasLocalTag) {
    run("git", ["tag", "-a", tag, "-m", `Release ${tag}`], "inherit");
  }

  // main can move while Cargo runs, even to an ancestor of the approved commit.
  const leases = guarded
    ? [`--force-with-lease=refs/heads/main:${expectedSha}`, `--force-with-lease=${tagRef}:`]
    : [];
  try {
    run(
      "git",
      ["push", "--atomic", "--no-follow-tags", ...leases, "--", remote, "HEAD:refs/heads/main", tagRef],
      "inherit",
    );
  } catch (error) {
    if (guarded) throw new Error(`${error.message} Check main and ${tag} on the remote before retrying.`);
    throw new Error(`${error.message} Fix the push error, then rerun the same release command.`);
  }
  console.log(desktop ? `Pushed ${tag}. The Desktop workflow will build packages for a draft.`
    : `Pushed ${tag}. GitHub Actions will build and publish it if all release checks pass.`);
}

try {
  release(process.argv.slice(2));
} catch (error) {
  console.error(`[release] ${error.message}`);
  process.exitCode = 1;
}
