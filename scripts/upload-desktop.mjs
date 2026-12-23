import { createHash } from "node:crypto";
import { openAsBlob, readFileSync } from "node:fs";
import { join } from "node:path";
import { releaseClient } from "./notify-release.mjs";

const targets = [
  "aarch64-apple-darwin", "x86_64-apple-darwin",
  "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
];

export async function uploadDesktopRelease(env, directory = "dist/desktop", request = fetch) {
  const tag = env.RELEASE_TAG;
  if (!/^desktop-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(tag)) {
    throw new Error("Expected a desktop-vX.Y.Z tag.");
  }
  const client = releaseClient(env, "olem-desktop", request);
  const packages = [];
  // Check all four before sending any bytes. File-backed blobs keep memory bounded.
  for (const target of targets) {
    const suffix = target.endsWith("-darwin") ? ".dmg" : "-setup.exe";
    const name = `olem-${tag}-${target}${suffix}`;
    const path = join(directory, name);
    const checksum = readFileSync(`${path}.sha256`, "utf8").trimEnd();
    const file = await openAsBlob(path);
    if (!Number.isSafeInteger(file.size) || file.size <= 0) throw new Error(`Invalid package size for ${name}.`);
    const digest = createHash("sha256");
    for await (const chunk of file.stream()) digest.update(chunk);
    const sha256 = digest.digest("hex");
    if (checksum !== `${sha256}  ${name}`) throw new Error(`Invalid SHA-256 checksum for ${name}.`);
    packages.push({ file, asset: { target, size: file.size, sha256 } });
  }

  for (const { asset, file } of packages) await client.upload(asset, file);
  await client.notify(packages.map(({ asset }) => asset));
}

if (import.meta.main) await uploadDesktopRelease(process.env);
