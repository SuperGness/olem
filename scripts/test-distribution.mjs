import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";
import installBinary from "../npm/olem/scripts/install-binary.cjs";
import { notifyRelease } from "./notify-release.mjs";
import { waitForNpmTarball } from "./npm-availability.mjs";
import { uploadDesktopRelease } from "./upload-desktop.mjs";

test("npm metadata can precede a downloadable platform package", async (t) => {
  const pending = [404, 429, 503, 200];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://registry.npmjs.org/@olemer/cli-darwin-arm64/-/cli-darwin-arm64-0.1.16.tgz");
    assert.equal(options.method, "HEAD");
    return new Response(null, { status: pending.shift() });
  });
  await waitForNpmTarball("@olemer/cli-darwin-arm64", "0.1.16", { intervalMs: 1 });
  assert.equal(pending.length, 0);
});

test("a missing or forbidden npm tarball stops publication with its URL", async (t) => {
  let status = 403;
  t.mock.method(globalThis, "fetch", async () => new Response(null, { status }));
  await assert.rejects(waitForNpmTarball("@olemer/cli", "0.1.16"), /403.*cli-0\.1\.16\.tgz/);
  status = 404;
  await assert.rejects(waitForNpmTarball("@olemer/cli", "0.1.16", { timeoutMs: 0 }), /404.*cli-0\.1\.16\.tgz/);
});

test("a registry connection error identifies the affected npm package", async (t) => {
  t.mock.method(globalThis, "fetch", async () => {
    throw new Error("connection reset");
  });
  await assert.rejects(
    waitForNpmTarball("@olemer/cli", "0.1.16", { intervalMs: 1, timeoutMs: 4 }),
    /cli-0\.1\.16\.tgz.*connection reset/
  );
});

test("a transient registry connection error is retried before success", async (t) => {
  let attempts = 0;
  t.mock.method(globalThis, "fetch", async () => {
    attempts += 1;
    if (attempts < 3) throw new Error("connection reset");
    return new Response(null, { status: 200 });
  });
  await waitForNpmTarball("@olemer/cli", "0.1.16", { intervalMs: 1, timeoutMs: 100 });
  assert.equal(attempts, 3);
});

function workspace(t) {
  const dir = fs.mkdtempSync(join(tmpdir(), "olem-pack-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function releaseFixture(t) {
  const dir = workspace(t);
  const cwd = join(dir, "checkout");
  const remote = join(dir, "origin.git");
  const options = {
    cwd, encoding: "utf8",
    env: {
      ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_"))),
      GIT_CONFIG_GLOBAL: join(dir, "gitconfig"), GIT_CONFIG_NOSYSTEM: "1",
      GIT_ALLOW_PROTOCOL: "file", CARGO_NET_OFFLINE: "true",
    },
  };
  const git = (...args) => execFileSync("git", args, options).trim();
  const origin = (...args) => git(`--git-dir=${remote}`, ...args);
  const release = (...args) => spawnSync(process.execPath, ["scripts/release.mjs", ...args], options);
  fs.mkdirSync(join(cwd, "scripts"), { recursive: true });
  fs.copyFileSync(new URL("./release.mjs", import.meta.url), join(cwd, "scripts/release.mjs"));
  fs.writeFileSync(join(cwd, "Cargo.toml"), `[workspace]
members = ["crates/olem-desktop"]
[workspace.package]
version = "1.0.0"
[package]
name = "fixture"
version.workspace = true
edition = "2021"
[lib]
path = "lib.rs"
`);
  fs.writeFileSync(join(cwd, "lib.rs"), "");
  const desktop = join(cwd, "crates/olem-desktop");
  fs.mkdirSync(join(desktop, "src"), { recursive: true });
  fs.writeFileSync(join(desktop, "src/lib.rs"), "");
  fs.writeFileSync(join(desktop, "Cargo.toml"), `[package]
name = "olem-desktop"
version = "0.1.1"
edition = "2021"
`);
  execFileSync("cargo", ["generate-lockfile"], options);
  git("init", "-q", "-b", "main");
  git("config", "user.name", "Release test");
  git("config", "user.email", "test@example.org");
  git("add", ".");
  git("commit", "-qm", "Initial");
  git("commit", "-qm", "Approved", "--allow-empty");
  git("clone", "-q", "--bare", ".", remote);
  git("remote", "add", "origin", remote);
  return { cwd, git, origin, release, approved: git("rev-parse", "HEAD") };
}

test("a new release updates main, the lockfile and the annotated tag in one local push", (t) => {
  const { git, origin, release, approved } = releaseFixture(t);
  const result = release("--expect-main", approved, "v1.1.0");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(origin("rev-parse", "main^"), approved);
  assert.equal(origin("cat-file", "-t", "v1.1.0"), "tag");
  const source = origin("rev-parse", "v1.1.0^{commit}");
  assert.equal(source, origin("rev-parse", "main"));
  for (const path of ["Cargo.toml", "Cargo.lock"]) {
    assert.match(origin("show", `v1.1.0:${path}`), /version = "1\.1\.0"/);
  }
  assert.equal(git("status", "--porcelain"), "");
  assert.match(release("--expect-main", source, "v1.1.0").stderr, /newer/);
  assert.match(release("v1.1.0").stdout, /already been pushed/);
});

test("desktop accepts an untagged current version and only bumps its own crate and lockfile", (t) => {
  const { origin, release, approved } = releaseFixture(t);
  const first = release("--expect-main", approved, "desktop-v0.1.1");
  assert.equal(first.status, 0, first.stderr);
  const initial = origin("rev-parse", "desktop-v0.1.1^{commit}");
  assert.equal(origin("rev-parse", `${initial}^`), approved);
  assert.equal(origin("diff", "--name-only", approved, initial), "");
  assert.match(release("--expect-main", initial, "desktop-v0.1.1").stderr, /already exists/);
  assert.match(release("--expect-main", initial, "desktop-v0.1.0").stderr, /older/);
  const next = release("--expect-main", initial, "desktop-v0.1.2");
  assert.equal(next.status, 0, next.stderr);
  assert.equal(origin("cat-file", "-t", "desktop-v0.1.2"), "tag");
  assert.equal(origin("rev-parse", "desktop-v0.1.2^{commit}"), origin("rev-parse", "main"));
  assert.equal(origin("diff", "--name-only", initial, "main"), "Cargo.lock\ncrates/olem-desktop/Cargo.toml");
  assert.match(origin("show", "main:Cargo.lock"), /name = "olem-desktop"\nversion = "0\.1\.2"/);
  assert.match(origin("show", "main:crates/olem-desktop/Cargo.toml"), /version = "0\.1\.2"/);
  assert.equal(origin("tag", "--list", "v*"), "");
});

test("a stale main or occupied tag fails before changing the checkout", (t) => {
  const { git, origin, release, approved } = releaseFixture(t);
  const previous = git("rev-parse", "HEAD^");
  assert.match(release("--expect-main", previous, "v1.1.0").stderr, /main has changed/);
  origin("update-ref", "refs/heads/main", previous);
  assert.match(release("--expect-main", approved, "v1.1.0").stderr, /main has changed/);
  origin("update-ref", "refs/heads/main", approved);
  origin("tag", "v1.1.0", previous);
  assert.match(release("--expect-main", approved, "v1.1.0").stderr, /already exists/);
  assert.equal(git("rev-parse", "HEAD"), approved);
  assert.equal(git("status", "--porcelain"), "");
  assert.equal(git("tag"), "");
});

test("a concurrent rewind of main rejects even a fast-forward push and leaves no remote tag", (t) => {
  const { cwd, git, origin, release, approved } = releaseFixture(t);
  const previous = git("rev-parse", "HEAD^");
  fs.writeFileSync(join(cwd, ".git/hooks/post-commit"),
    `#!/bin/sh\ngit --git-dir=../origin.git update-ref refs/heads/main ${previous}\n`, { mode: 0o755 });
  const result = release("--expect-main", approved, "v1.1.0");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /git push failed/);
  assert.equal(origin("rev-parse", "main"), previous);
  assert.equal(origin("tag"), "");
});

const callbackEnv = {
  OLEM_RELEASE_ADMIN_URL: "https://release.example.org/",
  OLEM_RELEASE_CALLBACK_SECRET: "x".repeat(32),
  GITHUB_REPOSITORY: "example/olem", RELEASE_TAG: "v1.1.0", SOURCE_SHA: "b".repeat(40),
  GITHUB_RUN_ID: "123456", GITHUB_RUN_ATTEMPT: "2",
};

test("release notifications sign the exact JSON for both console and ordinary runs", async (t) => {
  const requests = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 204 }));
  for (const requestId of ["", "36040738-fbf3-4ee5-8e53-7ae459288bb4"]) {
    await notifyRelease({ ...callbackEnv, REQUEST_ID: requestId });
    const [url, { method, headers, body, redirect }] = requests.mock.calls.at(-1).arguments;
    assert.equal(url, "https://release.example.org/api/internal/projects/olem/releases");
    assert.equal(method, "POST");
    assert.equal(redirect, "error");
    assert.equal(headers["Content-Type"], "application/json");
    assert.deepEqual(JSON.parse(body), {
      repository: "example/olem", tag: "v1.1.0", sourceSha: "b".repeat(40),
      runId: 123456, runAttempt: 2, requestId,
    });
    const timestamp = headers["x-release-timestamp"];
    assert.ok(Math.abs(Number(timestamp) - Math.floor(Date.now() / 1000)) <= 1);
    assert.equal(headers["x-release-signature"],
      createHmac("sha256", callbackEnv.OLEM_RELEASE_CALLBACK_SECRET).update(`${timestamp}.${body}`).digest("hex"));
  }
});

test("configuration and HTTP errors fail the notification job", async (t) => {
  const requests = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 503 }));
  await assert.rejects(notifyRelease({ ...callbackEnv, OLEM_RELEASE_ADMIN_URL: "http://example.org" }), /HTTPS/);
  await assert.rejects(notifyRelease({ ...callbackEnv, OLEM_RELEASE_CALLBACK_SECRET: "" }), /32 characters/);
  await assert.rejects(notifyRelease({ ...callbackEnv, GITHUB_RUN_ATTEMPT: "0" }), /GITHUB_RUN_ATTEMPT/);
  assert.equal(requests.mock.callCount(), 0);
  await assert.rejects(notifyRelease(callbackEnv), /HTTP 503/);
});

const desktopEnv = {
  ...callbackEnv, RELEASE_TAG: "desktop-v0.1.1", REQUEST_ID: "36040738-fbf3-4ee5-8e53-7ae459288bb4",
};

function desktopFixture(t) {
  const dir = workspace(t);
  const files = [
    ["aarch64-apple-darwin", ".dmg"], ["x86_64-apple-darwin", ".dmg"],
    ["x86_64-pc-windows-msvc", "-setup.exe"], ["aarch64-pc-windows-msvc", "-setup.exe"],
  ].map(([target, suffix], index) => {
    const name = `olem-desktop-v0.1.1-${target}${suffix}`;
    const bytes = Buffer.from([0, index, 255, 0]);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const path = join(dir, name);
    fs.writeFileSync(path, bytes);
    fs.writeFileSync(`${path}.sha256`, `${sha256}  ${name}${suffix === ".dmg" ? "\n" : "\r\n"}`);
    return { path, bytes, asset: { target, size: bytes.length, sha256 } };
  });
  return { dir, files };
}

test("desktop signs each binary's metadata, then submits all four assets without release notes", async (t) => {
  const { dir, files } = desktopFixture(t);
  const methods = [];
  await uploadDesktopRelease(desktopEnv, dir, async (url, options) => {
    const request = new Request(url, options);
    const { headers, method } = request;
    const timestamp = headers.get("x-release-timestamp");
    assert.match(timestamp, /^\d{10}$/);
    const signed = method === "PUT" ? headers.get("x-release-metadata") : await request.text();
    assert.equal(headers.get("x-release-signature"),
      createHmac("sha256", desktopEnv.OLEM_RELEASE_CALLBACK_SECRET).update(`${timestamp}.${signed}`).digest("hex"));
    const base = "https://release.example.org/api/internal/projects/olem-desktop";
    if (method === "PUT") {
      const { asset, bytes } = files[methods.length];
      assert.equal(url, `${base}/assets`);
      assert.equal(headers.get("content-type"), "application/octet-stream");
      assert.equal(headers.get("content-length"), String(bytes.length));
      assert.equal(signed, JSON.stringify({ tag: desktopEnv.RELEASE_TAG, ...asset }));
      assert.deepEqual(Buffer.from(await request.arrayBuffer()), bytes);
    } else {
      assert.equal(url, `${base}/releases`);
      assert.equal(headers.get("content-type"), "application/json");
      assert.deepEqual(JSON.parse(signed), {
        repository: "example/olem", tag: "desktop-v0.1.1", sourceSha: "b".repeat(40),
        runId: 123456, runAttempt: 2, requestId: desktopEnv.REQUEST_ID, assets: files.map(({ asset }) => asset),
      });
    }
    methods.push(method);
    return new Response(null, { status: 201 });
  });
  assert.deepEqual(methods, ["PUT", "PUT", "PUT", "PUT", "POST"]);
});

test("missing, empty or corrupt desktop packages stop the entire upload", async (t) => {
  const { dir, files } = desktopFixture(t);
  const upload = () => uploadDesktopRelease(desktopEnv, dir, () => assert.fail("unexpected upload"));
  const { path } = files.at(-1);
  fs.writeFileSync(path, "");
  await assert.rejects(upload(), /Invalid package size/);
  fs.writeFileSync(path, "tampered");
  await assert.rejects(upload(), /Invalid SHA-256/);
  fs.unlinkSync(`${path}.sha256`);
  await assert.rejects(upload(), /ENOENT/);
});

test("a failed desktop upload never submits a partial draft", async (t) => {
  const { dir } = desktopFixture(t);
  const methods = [];
  await assert.rejects(uploadDesktopRelease(desktopEnv, dir, async (_, { method }) => {
    methods.push(method);
    return new Response(null, { status: methods.length === 2 ? 503 : 200 });
  }), /HTTP 503/);
  assert.deepEqual(methods, ["PUT", "PUT"]);
});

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

test("Homebrew migrates installed hosts only after installing the new executable", (t) => {
  const dest = join(workspace(t), "olem.rb");
  execFileSync(process.execPath, ["scripts/render-homebrew-formula.mjs", "--out", dest,
    "--version", "1.2.3", "--allow-placeholders"]);
  const text = fs.readFileSync(dest, "utf8");
  assert.match(text, /def post_install\s+system bin\/"olem", "migrate"\s+end/);
  assert.doesNotMatch(text, /system .*"setup"/);
});

test("npm postinstall migrates only global installations", { skip: process.platform === "win32" }, (t) => {
  const root = workspace(t);
  fs.cpSync("npm/olem/scripts", join(root, "scripts"), { recursive: true });
  fs.writeFileSync(join(root, "package.json"), "{}");
  fs.mkdirSync(join(root, "vendor"));
  fakeCli(join(root, "vendor"));
  const run = (extra) => execFileSync(process.execPath, [join(root, "scripts/postinstall.cjs")], {
    encoding: "utf8", env: { HOME: root, PATH: process.env.PATH, ...extra },
  }).trim();
  assert.equal(run({}), "");
  assert.equal(run({ npm_config_global: "true", OLEM_NO_SETUP: "1" }), "");
  assert.equal(run({ npm_config_global: "true" }), "called migrate");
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

function runDistributionScript(script, home, unix, windows, extraEnv = {}) {
  const win = process.platform === "win32";
  const shell = win
    ? process.env.PATH.split(delimiter).map(dir => join(dir, "pwsh.exe")).find(fs.existsSync)
    : "/bin/sh";
  assert.ok(shell, `pwsh is required on Windows to test ${script}.ps1`);
  const args = win
    ? ["-NoProfile", "-NonInteractive", "-File", `${script}.ps1`, ...windows]
    : [`${script}.sh`, ...unix];
  const result = spawnSync(shell, args, {
    encoding: "utf8",
    env: {
      SystemRoot: process.env.SystemRoot,
      ComSpec: process.env.ComSpec,
      PATHEXT: process.env.PATHEXT,
      PATH: win ? home : "/usr/bin:/bin",
      POWERSHELL_TELEMETRY_OPTOUT: "1",
      HOME: home,
      USERPROFILE: home,
      LOCALAPPDATA: home,
      CODEX_HOME: home,
      OLEM_CACHE_DIR: home,
      OLEM_INSTALL_DIR: home,
      OLEM_NON_INTERACTIVE: "1",
      ...extraEnv,
    },
  });
  assert.ifError(result.error);
  return result;
}

function uninstall(home, unix, windows, extraEnv) {
  return runDistributionScript("uninstall", home, unix, windows, extraEnv);
}

function fakeCli(home) {
  const win = process.platform === "win32";
  const file = join(home, win ? "olem.cmd" : "olem");
  fs.writeFileSync(file, win ? "@echo called %*\r\n" :
    '#!/bin/sh\nif [ "$1" = --version ]; then echo "olem 1.0.0"; else echo "called $*"; fi\n', { mode: 0o755 });
  return file;
}

test("an in-place script upgrade migrates existing hosts and honors --no-setup", { skip: process.platform === "win32" }, (t) => {
  const home = workspace(t);
  const archive = join(home, "fixture.tar.gz");
  fakeCli(home);
  execFileSync("tar", ["-czf", archive, "-C", home, "olem"]);
  for (const flags of [[], ["--no-setup"]]) {
    const result = runDistributionScript("install", home, flags, [], { OLEM_ARCHIVE: archive });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.stdout.split("\n").filter(line => line.startsWith("called ")),
      flags.length ? [] : ["called migrate"]);
  }
});

test("managed client setup handles explicit, detected, all and none selections", (t) => {
  const home = workspace(t);
  const win = process.platform === "win32";
  const archive = join(home, win ? "missing.zip" : "fixture.tar.gz");
  if (!win) {
    fakeCli(home);
    execFileSync("tar", ["-czf", archive, "-C", home, "olem"]);
  }
  const profiles = { KIMI_CODE_HOME: join(home, "Kimi Code") };
  fs.mkdirSync(profiles.KIMI_CODE_HOME);
  const run = (unix, windows, env, expected) => {
    const result = runDistributionScript("install", home, unix, windows, {
      ...profiles, OLEM_ARCHIVE: archive, CODEX_HOME: join(home, "missing"), ...env,
    });
    if (win) {
      // Stop after selection so the installer never changes the real Windows User PATH.
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /missing\.zip/);
      if (expected && expected !== "detected") assert.ok(result.stdout.includes(`: ${expected}`), result.stdout);
      else assert.doesNotMatch(result.stdout, /Target hosts specified|Detected hosts/);
    } else {
      assert.equal(result.status, 0, result.stderr);
      const calls = result.stdout.split("\n").filter(line => line.startsWith("called "));
      const selection = expected === "detected" ? "--yes" : expected === "all" ? "--all" : `--host ${expected}`;
      assert.deepEqual(calls, expected ? [`called setup --binary ${join(home, "olem")} ${selection}`] : []);
    }
  };
  run(["--host", "Qoder,kimi,qoder,claude-code"], ["-Hosts", "Qoder,kimi,qoder,claude-code"], {}, "qoder,kimi,claude");
  run(["--yes"], ["-Yes"], {}, "detected");
  run([], [], { OLEM_HOSTS: "all" }, "all");
  run([], [], { OLEM_HOST: "none" }, "");
});

test("managed client uninstall forwards only selected targets and respects the registry", (t) => {
  const home = workspace(t);
  const cli = fakeCli(home);
  const config = join(home, "custom config");
  fs.mkdirSync(join(config, "olem"), { recursive: true });
  fs.writeFileSync(join(config, "olem", "hosts.json"), "{}");
  const run = (unix, windows, env, expected) => {
    const result = uninstall(home, unix, windows, { XDG_CONFIG_HOME: config, ...env });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.stdout.split(/\r?\n/).filter(line => line.startsWith("called ")), expected);
    assert.ok(fs.existsSync(cli));
  };
  run(["--dry-run"], ["-DryRun"], { OLEM_HOSTS: "CodeBuddy,kimi,Qoder,kimi" }, [
    "called uninstall --global --host codebuddy,kimi,qoder --dry-run",
  ]);
  run(["--yes", "--keep-binary"], ["-Yes", "-KeepBinary"], {}, ["called uninstall --global --managed-only"]);
  run(["--host", "none"], ["-Hosts", "none"], {}, []);
  run(["--host", "all"], ["-Hosts", "all"], {}, [
    ...["agy", "claude", "codex", "dsh", "pi"].map(id => `called uninstall --global --host ${id}`),
    "called uninstall --global --managed-only",
  ]);
});

test("managed clients without a CLI are reported and their files stay intact", (t) => {
  const home = workspace(t);
  const registry = join(home, ".config", "olem", "hosts.json");
  const settings = join(home, ".qoder", "settings.json");
  fs.mkdirSync(join(home, ".config", "olem"), { recursive: true });
  fs.mkdirSync(join(home, ".qoder"));
  fs.writeFileSync(registry, "{}");
  fs.writeFileSync(settings, '{"mcpServers":{"olem":{}}}');
  for (const env of [{ OLEM_HOST: "qoder" }, { OLEM_YES: "1" }]) {
    const result = uninstall(home, [], [], env);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Olem CLI not found/i);
    assert.match(result.stderr, /qoder/i);
    assert.equal(fs.readFileSync(registry, "utf8"), "{}");
    assert.equal(fs.readFileSync(settings, "utf8"), '{"mcpServers":{"olem":{}}}');
  }
});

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

test("offline Claude cleanup changes only the selected profile", (t) => {
  const home = workspace(t);
  const custom = join(home, "Claude profile");
  fs.mkdirSync(custom);
  const defaultFile = join(home, ".claude.json");
  const customFile = join(custom, ".claude.json");
  const original = JSON.stringify({ mcpServers: { olem: { command: "olem" }, other: { command: "keep" } } });
  for (const file of [defaultFile, customFile]) fs.writeFileSync(file, original);
  for (const [file, env] of [[customFile, { CLAUDE_CONFIG_DIR: custom }], [defaultFile, {}]]) {
    const result = uninstall(home, ["--host", "claude"], ["-Hosts", "claude"], env);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")).mcpServers, { other: { command: "keep" } });
    if (file === customFile) assert.equal(fs.readFileSync(defaultFile, "utf8"), original);
  }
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
