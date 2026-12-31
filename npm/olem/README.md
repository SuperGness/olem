# `@olemer/cli`

Cross-host AI coding acceleration & deterministic verification engine providing 6 MCP tools (`full` mode) for **Claude Code**, **Codex CLI**, **Google Antigravity**, **DeepSeek Harness (`dsh`)**, **Pi Coding Agent**, **CodeBuddy**, **Kimi Code**, and **Qoder**, plus custom stdio MCP hosts (`--custom` / `--print`).

## Quick Start

```bash
# Detect installed AI coding tools and interactively select which hosts to configure:
npx -y @olemer/cli setup

# Non-interactive / CI setup (auto-configure detected hosts or specify explicitly):
npx -y @olemer/cli setup --yes
npx -y @olemer/cli setup --host agy,claude

# Verify host connections, MCP schema budget, and daemon health:
npx -y @olemer/cli doctor

# Check whether a newer Olem release is available:
olem update --check

# Interactively select configured hosts to remove Olem from (preserves user configs):
npx -y @olemer/cli uninstall
```

Or install globally:

```bash
npm install -g @olemer/cli
olem setup
```

Global npm upgrades migrate existing Olem integrations automatically. If package scripts are disabled, the next MCP or session startup checks for outdated settings. Use `olem migrate --dry-run` to preview pending global migrations or `olem migrate` to retry them.

## License

Licensed under [GNU Affero General Public License v3.0 (AGPL-3.0-only)](https://github.com/SuperGness/olem/blob/main/LICENSE).
