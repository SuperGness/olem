# Olem M4 Release Evaluation Report

- **Host Platform**: `macos` / `aarch64`
- **All Release Gates Passed**: `true`
- **Single Binary Size**: `23.24 MiB (24367344 B)` (`< 25 MB` = `true`)
- **Locked License Audit**: `355` external crates, `uluru_present=false`, `violations=0`

## 1. Deterministic Tool-Flow Simulation (M4-05 Twin-Workspace Scripted Baseline; Byte-Estimated Tokens)

> Note: Rounds and tokens below measure deterministic scripted tool pipelines (`bytes / 4` estimate), not live stochastic LLM sessions. For multi-trial live-host A/B confidence intervals, run `olem bench run --host claude|agy|dsh --trials 5`.

| Task Category | Init Tree Blake3 | Arm | Success | Rounds | Est. Tokens (In / Out / Total) | 1st-Pass Syntax / Compile | Mutation Score (Strict Kill) | Cache Saved | Token / Round Reduction |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `cross_module_refactor` | `0093c144cf581fdc` | **native** | PASS | 7 | 4125 / 110 / **4235** | true / false | N/A | 0 B (estimated) | - |
| `cross_module_refactor` | `0093c144cf581fdc` | **olem** | PASS | 3 | 878 / 282 / **1160** | true / true | 50.0% (50.0%) | 0 B (estimated) | -72.6% tok / -57.1% rounds |
| `implicit_cochange` | `99134c76ffd57c83` | **native** | PASS | 6 | 1241 / 688 / **1928** | true / false | N/A | 0 B (estimated) | - |
| `implicit_cochange` | `99134c76ffd57c83` | **olem** | PASS | 2 | 459 / 143 / **602** | true / true | 100.0% (100.0%) | 0 B (estimated) | -68.8% tok / -66.7% rounds |
| `concurrency_boundary_fix` | `7cd3647e6e52ac2c` | **native** | PASS | 5 | 2919 / 1263 / **4181** | true / true | N/A | 0 B (estimated) | - |
| `concurrency_boundary_fix` | `7cd3647e6e52ac2c` | **olem** | PASS | 3 | 1976 / 73 / **2048** | true / true | 100.0% (50.0%) | 4417 B (estimated) | -51.0% tok / -40.0% rounds |

- **Summary Averages (`n=3`)**: Token reduction `64.1%` | Round reduction `54.6%` | First-pass syntax `100%` | First-pass compile `100%` | Avg mutation score `83.3%` (strict kill rate `66.7%`)

## 2. PRD Stage Target Comparison

| Metric | PRD Target | Measured Value | Sample Size | Status | Notes |
| :--- | :--- | :--- | :--- | :---: | :--- |
| 5-Tool MCP Schema Budget (Sidecar Off / On) | <= 1,843 B + Gemini valid array items | 1765 B (off) / 1802 B (on), items_valid=true | n=2 schema modes (5 tools) | **PASS** | Draft & WarpGrep capabilities dynamically hidden when sidecar unavailable. |
| Twin-Workspace Token Reduction (3 M4 Task Categories) | >= 35% token reduction vs native baseline | 64.1% avg token reduction | n=3 twin workspaces (6 arms) | **PASS** | Deterministic twin-workspace replay (`cross_module_refactor`, `implicit_cochange`, `concurrency_boundary_fix`). |
| Interaction Round Reduction | >= 30% fewer tool rounds | 54.6% avg round reduction | n=3 task categories | **PASS** | Co-change & caller impact prevent missed-file retry rounds. |
| First-Pass Syntax & Compile Pass Rate (Olem) | >= 95% first-pass syntax, >= 90% first-pass compile | 100.0% syntax / 100.0% compile | n=3 tasks | **PASS** | Tree-sitter AST gate blocks syntax regressions pre-commit. |
| Mutation Score ((killed+timeout)/effective, Stryker/PIT) | >= 75% mutation score (<=4 mutants, 3s timeout) | 83.3% | n=3 mutation runs | **PASS** | Standard Stryker/PIT convention (`(killed + timeout) / effective_samples`) across parallel CoW replicas. |
| Effective Mutation Kill Rate (strict, `killed/effective`) | Observed separately (`Timeout` excluded from `Killed`) | 66.7% | n=3 mutation runs | **OBSERVED** | All 4 outcomes (`Killed`, `Survived`, `Timeout`, `EquivalentCandidate`) verified; `Timeout` reported separately. |
| DAP Failure Diagnostic Snapshot & Fallback | <=5 frames, <=2 depth, <=1.5 KB, redacted | live=1230B (5f, 5 redactions); fallback=902B (4f, 2 slice lines) | n=2 paths (live DAP + fallback) | **PASS (ENV-GATED LIVE LLDB)** | macOS DevToolsSecurity guard prevents blocking GUI auth dialog when disabled. |
| Local Gain Panel & Antigravity Dual-Layer Parser | Traceable Measured/Estimated/Missing + L1/L2 AGY | 3 host(s) measured; AGY transcripts=251; L2 enriched=251 | n=251 AGY transcripts | **PASS** | Separates provider Measured, Estimated, and Missing; silent fallback on corrupt/missing `.db`. |
| Locked Dependency License Audit | 0 violations, uluru absent | 355 crates, uluru_present=false, violations=0 | n=355 locked crates | **PASS** | M4 added zero external Cargo dependencies. |
| Single Release Binary Size | < 25 MB | 23.24 MiB (24367344 B) | n=1 release binary | **PASS** | Inspected binary: ./target/release/olem |

## 3. Tested Inference Sidecar Backends (M4-03)

| Backend | Test Mode | Extension Parameter Verified | Fast Apply Commit | Broken AST Rejected (`AbortedAst`) |
| :--- | :--- | :--- | :---: | :---: |
| `vllm` | `local_http_mock_dialect` | `guided_decoding_backend=outlines` | true | true |
| `sglang` | `local_http_mock_dialect` | `cache_salt=olem-sidecar` | true | true |
| `mlx` | `local_http_mock_dialect` | `repetition_context_size=20` | true | true |
| `mindie` | `local_http_mock_dialect` | `do_sample=false` | true | true |

- **5-Tool MCP Schema**: sidecar inactive = `1765` B (`draft`/`warp_grep` hidden = `true`), sidecar active = `1802` B (`<= 1,843` B, Gemini `items` valid = `true`).

## 4. Release Target Capability & Limitation Matrix

| Target / Host | Support Level | Verified Capabilities | Known Limitations |
| :--- | :--- | :--- | :--- |
| macOS (aarch64-apple-darwin) [Verified Host] | Full (Tier 1) | APFS clonefile CoW snapshots & parallel mutant replicas, Seatbelt write-fence, UDS daemon, SQLite WAL+FTS5, QuickJS+Oxc Code Mode, olem gain dual-layer parser, <25 MB release binary | Live `lldb-dap` attach requires `DevToolsSecurity -enable`; when disabled, automatically falls back to `RUST_BACKTRACE=1` + static `backward_slice` without blocking. |
| Linux (x86_64 / aarch64 GNU) | Full (Code-Verified) | Landlock ABI v1+ write-fence, copy/reflink snapshots, UDS daemon, QuickJS+Oxc Code Mode, DAP stdio adapter discovery (`lldb-dap`/`codelldb`) | Requires Linux kernel >= 5.13 for Landlock write-fencing; falls back to isolated snapshot cwd on older kernels. Not natively executed on this macOS build host. |
| Windows (x86_64 GNU / MSVC) | Supported (Cross-Compiled & Gated) | Named Pipes (`\\.\pipe\olem-*`) daemon IPC, `LockFileEx` exclusive locks, Win32 Job Objects (kill-on-close process tree, memory/process limits, UI restrictions), `cmd.exe` snapshot verification (`snapshot_isolated=true`, `write_fenced=false`) | Does not claim kernel filesystem write-fencing (`write_fenced=false`); workspace isolation relies on snapshot directory cloning + Job Object process containment. |
| Claude Code / Codex CLI / Antigravity / DeepSeek Harness (dsh) Hosts | Full (4 Hosts E2E Verified) | Standard stdio MCP (3 tools lite / 5 tools full & ultra, <=1,843 B, Gemini & DSH valid schemas), idempotent install/uninstall (preserving Cordis `!!js` tags), host-specific hooks, `[olem L0 map]` MCP instructions & `olem gain` log parsing | Antigravity Layer 2 `.db` Protobuf schema is undocumented and read-only best-effort; silently degrades to Layer 1 `transcript.jsonl` if schema shifts. |
| Inference Sidecar (`vllm`, `sglang`, `mlx`, `mindie`) | Optional (Mock HTTP/1.1 Verified) | Zero-dep HTTP/1.1 client, backend-specific extension params, Fast Apply merged through Tree-sitter AST gate + TxJournal, WarpGrep match pruning, dynamic MCP capability hiding | Local plain `http://` only (no TLS crate to keep binary <25 MB); TLS endpoints require a local reverse proxy. Tested against local HTTP/1.1 mock servers on this host. |

## 5. Unmet / Environment-Gated Items

- macOS live lldb-dap attach gated by host `DevToolsSecurity -status` (Developer mode disabled); verified live framed DAP protocol via `olem __mock-dap-adapter` and verified deterministic fallback (`fallback_backtrace_slice`) on real panicking Cargo test.
- Inference sidecar backends (`vllm`, `sglang`, `mlx`, `mindie`) verified against local HTTP/1.1 mock dialect servers because no GPU inference daemon is running on this build host.
- M4 twin-workspace A/B evaluation executes deterministic native-vs-olem tool workflows (`n=3` task categories); multi-seed paid LLM host sweeps remain supported via `olem bench run --host claude|agy|dsh`.
- Standard mutation score passes at 83.3% (>= 75.0%); strict kill rate excluding `Timeout` mutants is observed at 66.7%.
