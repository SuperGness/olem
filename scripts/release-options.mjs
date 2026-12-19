import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));

export function releaseOptions(options) {
  const { values } = parseArgs({
    options: {
      version: { type: "string" },
      repo: { type: "string", default: process.env.OLEM_REPO || "SuperGness/olem" },
      ...options,
    },
  });
  if (values.version !== undefined) values.version = values.version.replace(/^v/, "");
  for (const [name, value] of Object.entries(values)) {
    if (typeof value === "string" && !value.trim()) throw new Error(`--${name} requires a value`);
  }
  if (!values.version) {
    const cargo = fs.readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8");
    const workspace = cargo.split(/^\[workspace\.package\]\s*$/m)[1]?.split(/^\s*\[/m)[0];
    const version = workspace?.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (!version) throw new Error("Missing [workspace.package].version in Cargo.toml");
    values.version = version[1];
  }
  return values;
}
