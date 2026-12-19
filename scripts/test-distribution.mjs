import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";
import installBinary from "../npm/olem/scripts/install-binary.cjs";

function workspace(t) {
  const dir = fs.mkdtempSync(join(tmpdir(), "olem-pack-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("a failed installation keeps the previous executable and removes incomplete files", async (t) => {
  const dir = workspace(t);
  const source = join(dir, "source");
  const dest = join(dir, "olem");
  fs.writeFileSync(source, "replacement");
  fs.writeFileSync(dest, "installed");
  t.mock.method(fs, "copyFileSync", (_, path) => {
    fs.writeFileSync(path, "partial");
    throw new Error("ENOSPC");
  });
  await assert.rejects(installBinary(source, dest), /ENOSPC/);
  assert.equal(fs.readFileSync(dest, "utf8"), "installed");
  assert.deepEqual(fs.readdirSync(dir).sort(), ["olem", "source"]);
});

test("inconsistent release checksums cannot replace the last usable Homebrew formula", (t) => {
  const dir = workspace(t);
  const sums = join(dir, "SHA256SUMS");
  const dest = join(dir, "olem.rb");
  const file = "olem-v1.2.3-aarch64-apple-darwin.tar.gz";
  fs.writeFileSync(dest, "previous");
  for (const digest of ["bad", "b".repeat(64)]) {
    fs.writeFileSync(sums, `${"a".repeat(64)}  ${file}\n${digest} *${file}\n`);
    const result = spawnSync(process.execPath, [
      "scripts/render-homebrew-formula.mjs", "--out", dest, "--checksums", sums,
      "--version", "1.2.3", "--allow-placeholders",
    ], { encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /(?:Invalid|Conflicting) SHA-256/);
    assert.equal(fs.readFileSync(dest, "utf8"), "previous");
  }
});

function uninstall(home, unix, windows) {
  const win = process.platform === "win32";
  const shell = win
    ? process.env.PATH.split(delimiter).map(dir => join(dir, "pwsh.exe")).find(fs.existsSync)
    : "/bin/sh";
  assert.ok(shell, "pwsh is required on Windows to test uninstall.ps1");
  const args = win
    ? ["-NoProfile", "-NonInteractive", "-File", "uninstall.ps1", ...windows]
    : ["uninstall.sh", ...unix];
  const result = spawnSync(shell, args, {
    encoding: "utf8",
    env: {
      SystemRoot: process.env.SystemRoot,
      PATH: win ? home : "/usr/bin:/bin",
      POWERSHELL_TELEMETRY_OPTOUT: "1",
      HOME: home,
      USERPROFILE: home,
      LOCALAPPDATA: home,
      CODEX_HOME: home,
      OLEM_CACHE_DIR: home,
      OLEM_INSTALL_DIR: home,
      OLEM_NON_INTERACTIVE: "1",
    },
  });
  assert.ifError(result.error);
  return result;
}

test("the uninstaller rejects empty host lists and a cache path covering personal files", (t) => {
  const home = workspace(t);
  const run = (unix, windows) => {
    const result = uninstall(home, ["--dry-run", ...unix], ["-DryRun", ...windows]);
    assert.notEqual(result.status, 0, result.stdout);
    return result.stderr;
  };
  assert.match(run(["--host", ""], ["-Hosts", ""]), /host/i);
  assert.match(run(["--host", "none", "--purge"], ["-Hosts", "none", "-Purge"]), /OLEM_CACHE_DIR/);
});

test("offline cleanup never truncates the text after an unclosed managed block", (t) => {
  const home = workspace(t);
  const file = join(home, "AGENTS.md");
  const original = "personal notes\n<!-- OLEM_MANAGED_START -->\nuser data\n";
  fs.writeFileSync(file, original);
  const result = uninstall(home, ["--host", "codex"], ["-Hosts", "codex"]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /AGENTS\.md/);
  assert.equal(fs.readFileSync(file, "utf8"), original);
});

test("offline cleanup keeps the server example inside a multiline TOML string", (t) => {
  const home = workspace(t);
  const file = join(home, "config.toml");
  const example = 'instructions = """\n[mcp_servers.olem]\nkeep these notes\n"""\n';
  const rest = '[mcp_servers.other]\ncommand = "mine"\n';
  fs.writeFileSync(file, example + '[mcp_servers.olem]\ncommand = "olem"\n' + rest);
  const result = uninstall(home, ["--host", "codex"], ["-Hosts", "codex"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fs.readFileSync(file, "utf8"), example + rest);
});
