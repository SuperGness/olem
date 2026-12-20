# Third-Party Notices & License Audit (Olem)

This document is generated directly from the locked Cargo dependency graph (`cargo metadata --format-version 1 --locked`) and records both each dependency's **original declared license** and **selected permissive branch** under the Olem license policy.

## Summary

- **External runtime & build crates audited**: 123
- **Cargo legacy `/` separator crates parsed as SPDX `OR`**: 6
- **Multi-license crates with copyleft branch excluded via permissive `OR` selection**: 0
- **`uluru` (MPL-2.0) present in dependency graph**: No (verified absent)
- **Policy violations**: 0

## Embedded C / Native Source Components

| Component | Host Crate | Raw License | Selected License | Notes |
| :--- | :--- | :--- | :--- | :--- |
| SQLite 3 C amalgamation (sqlite3.c / sqlite3.h) | `libsqlite3-sys 0.40.0` | `Public Domain` | `Public Domain` | Statically compiled via rusqlite bundled feature (includes FTS5) |
| QuickJS JavaScript Engine C source (quickjs.c / quickjs.h) | `rquickjs-sys 0.15.0` | `MIT` | `MIT` | Statically compiled via rquickjs / rquickjs-sys for isolated Code Mode worker |

## Dual-License Branch Policy Pre-Registrations

| Crate | Scope | Raw Declared License | Selected Branch |
| :--- | :--- | :--- | :--- |
| `self_cell` | Not currently pulled in; locked policy applies if introduced | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` |

## Notable Locked Multi-License & Legacy `/` Crates

| Crate | Version | Raw Declared License | Selected License | Syntax |
| :--- | :--- | :--- | :--- | :--- |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` | SPDX boolean |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` | SPDX boolean |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |

## Full Locked External Crate Inventory

| Crate | Version | Raw Declared License | Selected License |
| :--- | :--- | :--- | :--- |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | `MIT` |
| `allocator-api2` | `0.2.21` | `MIT OR Apache-2.0` | `MIT` |
| `anstream` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle` | `1.0.14` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-parse` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-query` | `1.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-wincon` | `3.0.11` | `MIT OR Apache-2.0` | `MIT` |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | `MIT` |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | `MIT` |
| `ast-grep-core` | `0.51.3` | `MIT` | `MIT` |
| `bit-set` | `0.11.1` | `Apache-2.0 OR MIT` | `MIT` |
| `bit-vec` | `0.10.2` | `Apache-2.0 OR MIT` | `MIT` |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` |
| `borsh` | `1.8.1` | `MIT OR Apache-2.0` | `MIT` |
| `borsh-derive` | `1.8.1` | `Apache-2.0` | `Apache-2.0` |
| `bstr` | `1.14.0` | `MIT OR Apache-2.0` | `MIT` |
| `bytes` | `1.12.2` | `MIT` | `MIT` |
| `cc` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `cfg_aliases` | `0.2.2` | `MIT` | `MIT` |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | `MIT` |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | `MIT` |
| `colorchoice` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | `MIT` |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | `MIT` |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | `MIT` |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | `MIT` |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` |
| `find-msvc-tools` | `0.1.16` | `MIT OR Apache-2.0` | `MIT` |
| `foldhash` | `0.2.0` | `Zlib` | `Zlib` |
| `globset` | `0.4.22` | `Unlicense OR MIT` | `MIT` |
| `grep-matcher` | `0.1.10` | `Unlicense OR MIT` | `MIT` |
| `grep-regex` | `0.1.15` | `Unlicense OR MIT` | `MIT` |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | `MIT` |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `ignore` | `0.4.35` | `Unlicense OR MIT` | `MIT` |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | `MIT` |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | `MIT` |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | `MIT` |
| `libsqlite3-sys` | `0.40.0` | `MIT` | `MIT` |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | `MIT` |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | `MIT` |
| `mio` | `1.2.5` | `MIT` | `MIT` |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | `MIT` |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | `MIT` |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `pin-project-lite` | `0.2.18` | `Apache-2.0 OR MIT` | `MIT` |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | `MIT` |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | `MIT` |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | `MIT` |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | `MIT` |
| `relative-path` | `2.0.4` | `MIT OR Apache-2.0` | `MIT` |
| `rquickjs` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-core` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-sys` | `0.15.0` | `MIT` | `MIT` |
| `rusqlite` | `0.43.0` | `MIT` | `MIT` |
| `rustc-hash` | `2.1.5` | `Apache-2.0 OR MIT` | `MIT` |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | `MIT` |
| `ruzstd` | `0.9.1` | `MIT` | `MIT` |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | `MIT` |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | `MIT` |
| `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | `MIT` |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | `MIT` |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | `MIT` |
| `streaming-iterator` | `0.1.9` | `MIT OR Apache-2.0` | `MIT` |
| `strsim` | `0.11.1` | `MIT` | `MIT` |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `tiktoken` | `5.1.1` | `MIT OR Apache-2.0` | `MIT` |
| `tiktoken-vocab-openai` | `1.0.0` | `MIT` | `MIT` |
| `tokio` | `1.54.1` | `MIT` | `MIT` |
| `tokio-macros` | `2.7.2` | `MIT` | `MIT` |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `tree-sitter` | `0.27.2` | `MIT` | `MIT` |
| `tree-sitter-bash` | `0.25.1` | `MIT` | `MIT` |
| `tree-sitter-c` | `0.24.2` | `MIT` | `MIT` |
| `tree-sitter-cpp` | `0.23.4` | `MIT` | `MIT` |
| `tree-sitter-gdscript` | `6.1.0` | `MIT` | `MIT` |
| `tree-sitter-go` | `0.25.0` | `MIT` | `MIT` |
| `tree-sitter-java` | `0.23.5` | `MIT` | `MIT` |
| `tree-sitter-javascript` | `0.25.0` | `MIT` | `MIT` |
| `tree-sitter-language` | `0.1.9` | `MIT` | `MIT` |
| `tree-sitter-php` | `0.25.2` | `MIT` | `MIT` |
| `tree-sitter-python` | `0.25.0` | `MIT` | `MIT` |
| `tree-sitter-rust` | `0.24.2` | `MIT` | `MIT` |
| `tree-sitter-typescript` | `0.23.2` | `MIT` | `MIT` |
| `twox-hash` | `2.1.5` | `MIT` | `MIT` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | `MIT` |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | `MIT` |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | `MIT` |
| `winnow` | `1.0.5` | `MIT` | `MIT` |
| `zmij` | `1.0.23` | `MIT` | `MIT` |

## Tokenizer and embedded o200k_base vocabulary

MIT License

Rust tiktoken — Copyright (c) 2023-2026 GOLIA株式会社

[OpenAI tiktoken vocabulary](https://github.com/openai/tiktoken) — Copyright (c) 2022 OpenAI

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
