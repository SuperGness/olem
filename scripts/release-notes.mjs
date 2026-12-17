#!/usr/bin/env node
/**
 * Collects git context between releases and finalizes AI-generated or fallback
 * GitHub Release notes for Olem.
 *
 * Usage:
 *   node scripts/release-notes.mjs collect \
 *     --tag v0.1.10 \
 *     [--prev-tag v0.1.9] \
 *     --repo SuperGness/olem \
 *     --out-dir dist/release-notes \
 *     [--github-output "$GITHUB_OUTPUT"]
 *
 *   node scripts/release-notes.mjs finalize \
 *     --meta dist/release-notes/meta.json \
 *     --fallback dist/release-notes/fallback-body.md \
 *     --out dist/release-notes/release-notes.md \
 *     [--ai-file /tmp/response.txt] \
 *     [--ai-outcome success] \
 *     [--summary "$GITHUB_STEP_SUMMARY"]
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const STABLE_TAG_RE = /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const RELEASE_COMMIT_RE = /^Release v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/i;

// Keep prompt input comfortably below Linux MAX_ARG_STRLEN (128 KiB) because
// actions/ai-inference@v3 invokes `copilot -p <prompt>` via argv.
const MAX_COMMITS_BYTES = 8_000;
const MAX_STAT_BYTES = 4_000;
const MAX_DIFF_BYTES = 15_000;
const MAX_FILE_DIFF_BYTES = 2_600;
const MAX_COMMITS_INITIAL = 40;

const DIFF_EXCLUDES = [
  ":(exclude)Cargo.lock",
  ":(exclude)site/package-lock.json",
  ":(exclude)*.svg",
  ":(exclude)*.png",
  ":(exclude)*.jpg",
  ":(exclude)*.jpeg",
  ":(exclude)*.webp",
  ":(exclude)*.csv",
  ":(exclude)docs/olem-ab-audit-*",
];

function git(args, { allowFailure = false } = {}) {
  const result = spawnSync("git", args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    if (allowFailure) return null;
    const stderr = (result.stderr || "").trim();
    throw new Error(`git ${args.join(" ")} failed (exit ${result.status}): ${stderr}`);
  }
  return result.stdout ?? "";
}

function compareSemver(a, b) {
  const left = a.replace(/^v/, "").split(".").map(BigInt);
  const right = b.replace(/^v/, "").split(".").map(BigInt);
  for (let i = 0; i < 3; i++) {
    if (left[i] < right[i]) return -1;
    if (left[i] > right[i]) return 1;
  }
  return 0;
}

function truncateUtf8(text, maxBytes, suffix = "\n... [truncated]") {
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  const budget = Math.max(0, maxBytes - suffixBytes);
  const buf = Buffer.from(text, "utf8");
  let end = Math.min(budget, buf.length);
  // Avoid splitting a multi-byte UTF-8 character (continuation bytes match 10xxxxxx).
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  let sliced = buf.subarray(0, end).toString("utf8");
  const lastNewline = sliced.lastIndexOf("\n");
  if (lastNewline > sliced.length * 0.6) {
    sliced = sliced.slice(0, lastNewline);
  }
  return `${sliced}${suffix}`;
}

function neutralizeDelimiters(text) {
  return text.replace(/<\/untrusted_git_data>/gi, "</untrusted_git_data_escaped>");
}

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("--")) continue;
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith("--")) {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = "true";
    }
  }
  return flags;
}

function resolvePrevTag(tag, explicitPrevTag) {
  if (explicitPrevTag) {
    const verified = git(["rev-parse", "--verify", "--quiet", `refs/tags/${explicitPrevTag}^{commit}`], {
      allowFailure: true,
    });
    if (!verified) {
      throw new Error(`Explicit --prev-tag "${explicitPrevTag}" does not resolve to a commit.`);
    }
    return explicitPrevTag;
  }

  const mergedRaw = git(["tag", "--merged", tag]);
  const candidates = mergedRaw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((t) => STABLE_TAG_RE.test(t) && compareSemver(t, tag) < 0)
    .sort(compareSemver);

  return candidates.length > 0 ? candidates[candidates.length - 1] : null;
}

function isPureReleaseBumpCommit(commit) {
  if (!RELEASE_COMMIT_RE.test(commit.subject.trim())) return false;
  const filesRaw = git(["show", "--name-only", "--pretty=format:", commit.hash], { allowFailure: true });
  if (!filesRaw) return false;
  const files = filesRaw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  return files.length > 0 && files.every((file) => file === "Cargo.toml" || file === "Cargo.lock");
}

function collectCommits(prevTag, tag) {
  const rangeArgs = prevTag ? [`${prevTag}..${tag}`] : ["-n", String(MAX_COMMITS_INITIAL), tag];
  const format = "%H%x1f%h%x1f%cs%x1f%an%x1f%s%x1f%b%x1e";
  const raw = git(["log", "--no-merges", `--format=${format}`, ...rangeArgs]);
  const parsed = raw
    .split("\x1e")
    .map((record) => record.trim())
    .filter(Boolean)
    .map((record) => {
      const [hash = "", shortHash = "", date = "", author = "", subject = "", body = ""] = record.split("\x1f");
      return {
        hash: hash.trim(),
        shortHash: shortHash.trim(),
        date: date.trim(),
        author: author.trim(),
        subject: subject.trim(),
        body: body.trim(),
      };
    });

  const meaningful = parsed.filter((commit) => !isPureReleaseBumpCommit(commit));
  return {
    all: parsed,
    meaningful,
  };
}

function filePriority(filePath) {
  if (filePath.startsWith("crates/")) return 0;
  if (filePath === "Cargo.toml") return 1;
  if (filePath.startsWith("scripts/") || filePath.startsWith("npm/") || filePath.startsWith("Formula/")) return 2;
  if (filePath.startsWith("install.") || filePath.startsWith("uninstall.")) return 3;
  if (filePath.startsWith(".github/")) return 4;
  if (filePath === "README.md") return 5;
  if (filePath.startsWith("docs/")) return 6;
  return 7;
}

function collectDiffStat(prevTag, tag) {
  if (prevTag) {
    return git(["diff", "--stat=100", `${prevTag}..${tag}`], { allowFailure: true })?.trim() || "";
  }
  return git(["show", "--stat=100", "--pretty=format:", tag], { allowFailure: true })?.trim() || "";
}

function collectCuratedDiff(prevTag, tag) {
  if (!prevTag) {
    return "(Initial release — full diff omitted; rely on commit log and diffstat above.)";
  }

  const nameStatusRaw = git(
    ["diff", "--name-only", `${prevTag}..${tag}`, "--", ".", ...DIFF_EXCLUDES],
    { allowFailure: true },
  );
  if (!nameStatusRaw) return "";

  const files = nameStatusRaw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .sort((a, b) => filePriority(a) - filePriority(b) || a.localeCompare(b));

  const chunks = [];
  let usedBytes = 0;
  let omittedFiles = 0;

  for (const file of files) {
    if (usedBytes >= MAX_DIFF_BYTES) {
      omittedFiles += 1;
      continue;
    }
    const rawDiff = git(["diff", "--unified=2", `${prevTag}..${tag}`, "--", file], { allowFailure: true });
    if (!rawDiff || !rawDiff.trim()) continue;

    const remaining = MAX_DIFF_BYTES - usedBytes;
    const perFileLimit = Math.min(MAX_FILE_DIFF_BYTES, remaining);
    if (perFileLimit < 240) {
      omittedFiles += 1;
      continue;
    }

    const piece = truncateUtf8(rawDiff.trim(), perFileLimit, `\n... [${file} diff truncated]`);
    const pieceBytes = Buffer.byteLength(piece, "utf8") + 2;
    chunks.push(piece);
    usedBytes += pieceBytes;
  }

  if (omittedFiles > 0) {
    chunks.push(`... (${omittedFiles} additional changed file(s) omitted due to prompt size budget)`);
  }
  return chunks.join("\n\n");
}

function buildFooter(meta) {
  const owner = meta.repo.split("/")[0] || "SuperGness";
  const lines = [
    "---",
    "",
    "### 📥 安装与升级",
    "",
    "```bash",
    "# 已安装用户一键自升级（SHA-256 校验）",
    "olem update",
    "",
    "# npm / npx（跨平台）",
    "npx -y @olemer/cli setup",
    "",
    "# macOS / Linux",
    `curl -fsSL https://raw.githubusercontent.com/${meta.repo}/main/install.sh | sh`,
    "",
    "# Homebrew",
    `brew upgrade ${owner}/tap/olem || brew install ${owner}/tap/olem`,
    "```",
    "",
    "```powershell",
    "# Windows (PowerShell)",
    `irm https://raw.githubusercontent.com/${meta.repo}/main/install.ps1 | iex`,
    "```",
    "",
    `**完整变更对比**: ${meta.compareUrl}`,
  ];
  return lines.join("\n");
}

function classifyCommit(subject) {
  if (/^(feat|新增|添加|支持|引入|实现)/i.test(subject)) return "features";
  if (/^(fix|修复|修正|解决|处理)/i.test(subject)) return "fixes";
  if (/(Windows|macOS|Linux|Homebrew|npm|打包|安装|卸载|CI|工作流|release)/i.test(subject)) return "platform";
  if (/^(docs|文档|精简 README|在 README|README)/i.test(subject) || /\bREADME\b/i.test(subject)) return "docs";
  if (/^(perf|refactor|优化|改进|提升|完善|统一|增强|调整|重构|提高)/i.test(subject)) return "improvements";
  return "other";
}

function buildFallbackBody(meta, commits) {
  const sections = {
    features: { title: "## 🚀 新特性", items: [] },
    improvements: { title: "## 🔧 改进与优化", items: [] },
    fixes: { title: "## 🐛 问题修复", items: [] },
    platform: { title: "## 📦 平台适配与打包", items: [] },
    docs: { title: "## 📚 文档与工程维护", items: [] },
    other: { title: "## ✨ 主要变更", items: [] },
  };

  for (const commit of commits) {
    const bucket = classifyCommit(commit.subject);
    const link = `[\`${commit.shortHash}\`](https://github.com/${meta.repo}/commit/${commit.hash})`;
    sections[bucket].items.push(`- ${commit.subject} (${link})`);
  }

  const parts = [];
  if (commits.length === 0) {
    parts.push(`本版本 \`${meta.tag}\` 仅包含版本元数据更新，无新增代码提交。`);
  } else {
    const rangeDesc = meta.prevTag ? `自 \`${meta.prevTag}\` 以来` : "本版本";
    parts.push(`${rangeDesc}共包含 **${commits.length}** 项变更：`);
    for (const key of ["features", "improvements", "fixes", "platform", "other", "docs"]) {
      const section = sections[key];
      if (section.items.length === 0) continue;
      parts.push("", section.title, "", ...section.items);
    }
  }

  parts.push("", buildFooter(meta));
  return `${parts.join("\n")}\n`;
}

function buildContextDocument(meta, commits, diffStat, curatedDiff) {
  const commitLines = commits.map((commit) => {
    const header = `- [${commit.shortHash}] (${commit.date}) ${commit.subject}`;
    if (!commit.body) return header;
    const indentedBody = commit.body
      .split(/\r?\n/)
      .slice(0, 8)
      .map((line) => `  ${line}`)
      .join("\n");
    return `${header}\n${indentedBody}`;
  });

  const commitsSection = truncateUtf8(
    commitLines.length > 0 ? commitLines.join("\n") : "(No non-release commits in range)",
    MAX_COMMITS_BYTES,
    "\n... [additional commits truncated]",
  );

  const statSection = truncateUtf8(
    diffStat || "(No diffstat available)",
    MAX_STAT_BYTES,
    "\n... [diffstat truncated]",
  );

  const diffSection = curatedDiff || "(No code diff excerpts available)";

  const rawContent = [
    `Release Tag: ${meta.tag}`,
    `Previous Tag: ${meta.prevTag || "(initial release)"}`,
    `Repository: ${meta.repo}`,
    `Commit Count: ${meta.commitCount}`,
    "",
    "=== COMMITS ===",
    commitsSection,
    "",
    "=== DIFFSTAT ===",
    statSection,
    "",
    "=== KEY CODE DIFF EXCERPTS (lockfiles and generated assets excluded) ===",
    diffSection,
  ].join("\n");

  return `<untrusted_git_data>\n${neutralizeDelimiters(rawContent)}\n</untrusted_git_data>\n`;
}

function writeGithubOutputs(outputFile, values) {
  if (!outputFile) return;
  const lines = Object.entries(values).map(([key, value]) => `${key}=${String(value ?? "").replace(/[\r\n]+/g, " ")}`);
  fs.appendFileSync(outputFile, `${lines.join("\n")}\n`, "utf8");
}

function cmdCollect(flags) {
  const tag = flags.tag?.trim();
  if (!tag || !STABLE_TAG_RE.test(tag)) {
    throw new Error(`Invalid or missing --tag "${tag || ""}". Expected vX.Y.Z.`);
  }
  const repo = (flags.repo || process.env.GITHUB_REPOSITORY || "SuperGness/olem").trim();
  const outDir = path.resolve(flags["out-dir"] || path.join(REPO_ROOT, "dist", "release-notes"));

  const tagCommit = git(["rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`], {
    allowFailure: true,
  });
  if (!tagCommit) {
    throw new Error(`Tag "${tag}" not found in local git history.`);
  }

  const prevTag = resolvePrevTag(tag, flags["prev-tag"]?.trim() || null);
  const { meaningful } = collectCommits(prevTag, tag);
  const diffStat = collectDiffStat(prevTag, tag);
  const curatedDiff = collectCuratedDiff(prevTag, tag);

  const compareUrl = prevTag
    ? `https://github.com/${repo}/compare/${prevTag}...${tag}`
    : `https://github.com/${repo}/commits/${tag}`;

  const meta = {
    tag,
    version: tag.slice(1),
    prevTag,
    repo,
    compareUrl,
    commitCount: meaningful.length,
    hasChanges: meaningful.length > 0,
  };

  fs.mkdirSync(outDir, { recursive: true });
  const contextText = buildContextDocument(meta, meaningful, diffStat, curatedDiff);
  const fallbackBody = buildFallbackBody(meta, meaningful);

  fs.writeFileSync(path.join(outDir, "meta.json"), `${JSON.stringify(meta, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(outDir, "context.md"), contextText, "utf8");
  fs.writeFileSync(path.join(outDir, "fallback-body.md"), fallbackBody, "utf8");

  writeGithubOutputs(flags["github-output"], {
    prev_tag: prevTag || "",
    commit_count: meaningful.length,
    has_changes: meaningful.length > 0 ? "true" : "false",
    compare_url: compareUrl,
  });

  console.log(
    `[release-notes] Collected ${meaningful.length} commit(s) for ${prevTag || "(initial)"} -> ${tag} ` +
      `(context=${Buffer.byteLength(contextText, "utf8")} bytes).`,
  );
}

function sanitizeAiNotes(rawText) {
  let text = rawText.replace(/\r\n/g, "\n").trim();

  // Unwrap a single outer markdown fence if the model wrapped the whole answer.
  const fenced = text.match(/^```(?:markdown|md)?\s*\n([\s\S]*?)\n```$/i);
  if (fenced) {
    text = fenced[1].trim();
  }

  // Drop redundant H1 title (GitHub Release renders the tag/title separately).
  text = text.replace(/^#\s+[^\n]*v?\d+\.\d+\.\d+[^\n]*\n+/i, "").trim();

  // Remove any trailing Full Changelog / compare link to avoid duplication with our deterministic footer.
  text = text
    .replace(/\n+(?:\*\*|__)?(?:Full Changelog|完整变更对比)(?:\*\*|__)?\s*[:：]\s*https?:\/\/\S+\s*$/i, "")
    .trim();

  return text;
}

function looksLikeValidReleaseNotes(text) {
  if (!text || text.length < 30) return false;
  // Reject obvious CLI / auth error transcripts that occasionally appear on stdout.
  if (/^(error:|fatal:|unauthorized|authentication failed|usage:\s*copilot)/i.test(text)) {
    return false;
  }
  return true;
}

function emitWarning(message) {
  if (process.env.GITHUB_ACTIONS === "true") {
    console.log(`::warning::${message}`);
  } else {
    console.warn(`[release-notes] WARNING: ${message}`);
  }
}

function cmdFinalize(flags) {
  const metaPath = path.resolve(flags.meta || "");
  const fallbackPath = path.resolve(flags.fallback || "");
  const outPath = path.resolve(flags.out || "");
  if (!flags.meta || !flags.fallback || !flags.out) {
    throw new Error("finalize requires --meta, --fallback, and --out.");
  }

  const meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
  const fallbackBody = fs.readFileSync(fallbackPath, "utf8");
  const aiFile = flags["ai-file"]?.trim() || "";
  const aiOutcome = (flags["ai-outcome"] || "").trim().toLowerCase();

  let finalBody = fallbackBody;
  let mode = "fallback";
  let fallbackReason = "";

  if (!meta.hasChanges) {
    mode = "no-changes";
  } else if (aiOutcome && aiOutcome !== "success") {
    fallbackReason = `AI inference step ended with outcome "${aiOutcome}"`;
  } else if (!aiFile || !fs.existsSync(aiFile)) {
    fallbackReason = "AI response file was not produced";
  } else {
    const rawAi = fs.readFileSync(aiFile, "utf8");
    const sanitized = sanitizeAiNotes(rawAi);
    if (!looksLikeValidReleaseNotes(sanitized)) {
      fallbackReason = "AI response was empty or invalid";
    } else {
      finalBody = `${sanitized}\n\n${buildFooter(meta)}\n`;
      mode = "ai";
    }
  }

  if (mode === "fallback") {
    emitWarning(`GitHub Copilot release notes unavailable (${fallbackReason}); using deterministic commit summary.`);
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, finalBody, "utf8");

  if (flags.summary) {
    const modeLabel =
      mode === "ai"
        ? "GitHub Copilot AI"
        : mode === "no-changes"
          ? "No code changes (metadata-only release)"
          : `Deterministic fallback (${fallbackReason})`;
    const summaryBlock = [
      `## Release Notes Preview (${meta.tag})`,
      "",
      `- **Range**: \`${meta.prevTag || "(initial)"}\` → \`${meta.tag}\` (${meta.commitCount} commits)`,
      `- **Generator**: ${modeLabel}`,
      "",
      finalBody,
      "",
    ].join("\n");
    fs.appendFileSync(flags.summary, summaryBlock, "utf8");
  }

  console.log(`[release-notes] Finalized ${outPath} (mode=${mode}, bytes=${Buffer.byteLength(finalBody, "utf8")}).`);
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);
  if (command === "collect") {
    cmdCollect(flags);
  } else if (command === "finalize") {
    cmdFinalize(flags);
  } else {
    throw new Error("Usage: node scripts/release-notes.mjs <collect|finalize> [options]");
  }
}

try {
  main();
} catch (error) {
  console.error(`[release-notes] ${error.message}`);
  process.exitCode = 1;
}
