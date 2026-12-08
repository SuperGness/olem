# Third-Party Notices & License Audit (Olem v4.2)

This document is generated directly from the locked Cargo dependency graph (`cargo metadata --format-version 1 --locked`) and records both each dependency's **original declared license** and **selected permissive branch** under the Olem v4.2 license policy.

## Summary

- **External runtime & build crates audited**: 355
- **Cargo legacy `/` separator crates parsed as SPDX `OR`**: 10
- **Multi-license crates with copyleft branch excluded via permissive `OR` selection**: 2
- **`uluru` (MPL-2.0) present in dependency graph**: No (verified absent)
- **Policy violations**: 0

## Embedded C / Native Source Components

| Component | Host Crate | Raw License | Selected License | Notes |
| :--- | :--- | :--- | :--- | :--- |
| SQLite 3 C amalgamation (sqlite3.c / sqlite3.h) | `libsqlite3-sys 0.40.0` | `Public Domain` | `Public Domain` | Statically compiled via rusqlite bundled feature (includes FTS5) |
| QuickJS JavaScript Engine C source (quickjs.c / quickjs.h) | `rquickjs-sys 0.15.0` | `MIT` | `MIT` | Statically compiled via rquickjs / rquickjs-sys for isolated Code Mode worker |

## Dual-License Branch Policy Pre-Registrations (v4.2)

| Crate | Scope | Raw Declared License | Selected Branch |
| :--- | :--- | :--- | :--- |
| `self_cell` | Active in Cargo.lock | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` |

## Notable Locked Multi-License & Legacy `/` Crates

| Crate | Version | Raw Declared License | Selected License | Syntax |
| :--- | :--- | :--- | :--- | :--- |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` | SPDX boolean |
| `bytecount` | `0.6.9` | `Apache-2.0/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `dragonbox_ecma` | `0.1.12` | `Apache-2.0 WITH LLVM-exception OR BSL-1.0` | `Apache-2.0 WITH LLVM-exception` | SPDX boolean |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` | SPDX boolean |
| `escape-simd` | `0.1.1` | `MIT AND Apache-2.0` | `MIT AND Apache-2.0` | SPDX boolean |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `filetime` | `0.2.30` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` | SPDX boolean |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` | SPDX boolean |
| `unicode-id-start` | `1.5.0` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `unicode-normalization` | `0.1.26` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |

## Full Locked External Crate Inventory

| Crate | Version | Raw Declared License | Selected License |
| :--- | :--- | :--- | :--- |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | `MIT` |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | `MIT` |
| `allocator-api2` | `0.2.21` | `MIT OR Apache-2.0` | `MIT` |
| `anstream` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle` | `1.0.14` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-parse` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-query` | `1.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-wincon` | `3.0.11` | `MIT OR Apache-2.0` | `MIT` |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | `MIT` |
| `arc-swap` | `1.9.5` | `MIT OR Apache-2.0` | `MIT` |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | `MIT` |
| `ast-grep-core` | `0.51.3` | `MIT` | `MIT` |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | `MIT` |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | `MIT` |
| `base64-simd` | `0.8.0` | `MIT` | `MIT` |
| `bit-set` | `0.11.1` | `Apache-2.0 OR MIT` | `MIT` |
| `bit-vec` | `0.10.2` | `Apache-2.0 OR MIT` | `MIT` |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | `MIT` |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` |
| `block-buffer` | `0.12.1` | `MIT OR Apache-2.0` | `MIT` |
| `borsh` | `1.8.1` | `MIT OR Apache-2.0` | `MIT` |
| `borsh-derive` | `1.8.1` | `Apache-2.0` | `Apache-2.0` |
| `bstr` | `1.14.0` | `MIT OR Apache-2.0` | `MIT` |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | `MIT` |
| `bytecount` | `0.6.9` | `Apache-2.0/MIT` | `MIT` |
| `bytes` | `1.12.2` | `MIT` | `MIT` |
| `castaway` | `0.2.4` | `MIT` | `MIT` |
| `cc` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `cfg_aliases` | `0.2.2` | `MIT` | `MIT` |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | `MIT` |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | `MIT` |
| `clru` | `0.6.3` | `MIT` | `MIT` |
| `cobs` | `0.3.0` | `MIT OR Apache-2.0` | `MIT` |
| `colorchoice` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `compact_str` | `0.10.0` | `MIT` | `MIT` |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | `MIT` |
| `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` |
| `cow-utils` | `0.1.3` | `MIT` | `MIT` |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | `MIT` |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | `MIT` |
| `dashmap` | `6.2.1` | `MIT` | `MIT` |
| `defmt` | `0.3.101` | `MIT OR Apache-2.0` | `MIT` |
| `defmt` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `defmt-macros` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `defmt-parser` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | `MIT` |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | `MIT` |
| `dragonbox_ecma` | `0.1.12` | `Apache-2.0 WITH LLVM-exception OR BSL-1.0` | `Apache-2.0 WITH LLVM-exception` |
| `dunce` | `1.0.5` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` |
| `dyn-clone` | `1.0.20` | `MIT OR Apache-2.0` | `MIT` |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | `MIT` |
| `embedded-io` | `0.4.0` | `MIT OR Apache-2.0` | `MIT` |
| `embedded-io` | `0.6.1` | `MIT OR Apache-2.0` | `MIT` |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` |
| `encoding_rs_io` | `0.1.8` | `MIT OR Apache-2.0` | `MIT` |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | `MIT` |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | `MIT` |
| `escape-simd` | `0.1.1` | `MIT AND Apache-2.0` | `MIT AND Apache-2.0` |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` |
| `faster-hex` | `2.1.0` | `MIT` | `MIT` |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `filetime` | `0.2.30` | `MIT/Apache-2.0` | `MIT` |
| `find-msvc-tools` | `0.1.16` | `MIT OR Apache-2.0` | `MIT` |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | `MIT` |
| `foldhash` | `0.2.0` | `Zlib` | `Zlib` |
| `futures` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-executor` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `getrandom` | `0.4.3` | `MIT OR Apache-2.0` | `MIT` |
| `gix` | `0.91.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-actor` | `0.45.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-attributes` | `0.38.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-bitmap` | `0.6.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-chunk` | `0.10.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-command` | `0.12.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-commitgraph` | `0.43.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-config` | `0.63.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-config-value` | `0.21.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-date` | `0.19.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-diff` | `0.71.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-dir` | `0.33.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-discover` | `0.58.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-encoding` | `0.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-error` | `0.5.3` | `MIT OR Apache-2.0` | `MIT` |
| `gix-filter` | `0.37.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-fs` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-glob` | `0.30.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-hash` | `0.29.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-hashtable` | `0.19.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-ignore` | `0.25.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-imara-diff` | `0.3.4` | `Apache-2.0` | `Apache-2.0` |
| `gix-index` | `0.59.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-lock` | `27.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-macros` | `0.2.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-note` | `0.4.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-object` | `0.67.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-odb` | `0.88.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-pack` | `0.78.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-packetline` | `0.24.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-parallel` | `0.50.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-path` | `0.14.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-pathspec` | `0.23.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-protocol` | `0.69.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-quote` | `0.10.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-ref` | `0.70.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-refspec` | `0.48.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-revision` | `0.53.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-revwalk` | `0.39.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-sec` | `0.17.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-shallow` | `0.16.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-status` | `0.38.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-submodule` | `0.37.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-tempfile` | `27.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-trace` | `0.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-transport` | `0.63.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-traverse` | `0.65.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-url` | `0.41.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-utils` | `0.5.3` | `MIT OR Apache-2.0` | `MIT` |
| `gix-validate` | `0.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `gix-worktree` | `0.60.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-worktree-stream` | `0.40.0` | `MIT OR Apache-2.0` | `MIT` |
| `gix-zlib` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `globset` | `0.4.22` | `Unlicense OR MIT` | `MIT` |
| `grep-matcher` | `0.1.10` | `Unlicense OR MIT` | `MIT` |
| `grep-regex` | `0.1.15` | `Unlicense OR MIT` | `MIT` |
| `grep-searcher` | `0.1.18` | `Unlicense OR MIT` | `MIT` |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | `MIT` |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | `MIT` |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | `MIT` |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `hmac-sha1-compact` | `1.1.9` | `ISC` | `ISC` |
| `hybrid-array` | `0.4.15` | `MIT OR Apache-2.0` | `MIT` |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `icu_locale_fallback` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `icu_locale_fallback_data` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `icu_segmenter` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `icu_segmenter_data` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` |
| `ignore` | `0.4.35` | `Unlicense OR MIT` | `MIT` |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | `MIT` |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | `MIT` |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | `MIT` |
| `jiff` | `1.1.0` | `Unlicense OR MIT` | `MIT` |
| `jiff-core` | `1.1.0` | `Unlicense OR MIT` | `MIT` |
| `jiff-static` | `1.1.0` | `Unlicense OR MIT` | `MIT` |
| `jiff-tzdb` | `1.0.0` | `Unlicense OR MIT` | `MIT` |
| `jiff-tzdb-platform` | `1.0.0` | `Unlicense OR MIT` | `MIT` |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | `MIT` |
| `json-escape-simd` | `3.1.3` | `MIT` | `MIT` |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | `MIT` |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | `MIT` |
| `libsqlite3-sys` | `0.40.0` | `MIT` | `MIT` |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `litemap` | `0.8.3` | `Unicode-3.0` | `Unicode-3.0` |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | `MIT` |
| `lock_api` | `0.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | `MIT` |
| `matchers` | `0.2.0` | `MIT` | `MIT` |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | `MIT` |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | `MIT` |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | `MIT` |
| `mio` | `1.2.5` | `MIT` | `MIT` |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | `MIT` |
| `nonempty` | `0.12.0` | `MIT` | `MIT` |
| `nonmax` | `0.5.5` | `MIT OR Apache-2.0` | `MIT` |
| `nu-ansi-term` | `0.50.3` | `MIT` | `MIT` |
| `num-bigint` | `0.5.1` | `MIT OR Apache-2.0` | `MIT` |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | `MIT` |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | `MIT` |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | `MIT` |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `outref` | `0.5.2` | `MIT` | `MIT` |
| `oxc` | `0.152.0` | `MIT` | `MIT` |
| `oxc-browserslist` | `5.0.1` | `MIT` | `MIT` |
| `oxc_allocator` | `0.152.0` | `MIT` | `MIT` |
| `oxc_ast` | `0.152.0` | `MIT` | `MIT` |
| `oxc_ast_macros` | `0.152.0` | `MIT` | `MIT` |
| `oxc_ast_visit` | `0.152.0` | `MIT` | `MIT` |
| `oxc_codegen` | `0.152.0` | `MIT` | `MIT` |
| `oxc_compat` | `0.152.0` | `MIT` | `MIT` |
| `oxc_data_structures` | `0.152.0` | `MIT` | `MIT` |
| `oxc_diagnostics` | `0.152.0` | `MIT` | `MIT` |
| `oxc_ecmascript` | `0.152.0` | `MIT` | `MIT` |
| `oxc_estree` | `0.152.0` | `MIT` | `MIT` |
| `oxc_index` | `5.0.1` | `MIT` | `MIT` |
| `oxc_parser` | `0.152.0` | `MIT` | `MIT` |
| `oxc_regular_expression` | `0.152.0` | `MIT` | `MIT` |
| `oxc_semantic` | `0.152.0` | `MIT` | `MIT` |
| `oxc_sourcemap` | `9.0.0` | `BSD-3-Clause` | `BSD-3-Clause` |
| `oxc_span` | `0.152.0` | `MIT` | `MIT` |
| `oxc_str` | `0.152.0` | `MIT` | `MIT` |
| `oxc_syntax` | `0.152.0` | `MIT` | `MIT` |
| `oxc_transformer` | `0.152.0` | `MIT` | `MIT` |
| `oxc_transformer_plugins` | `0.152.0` | `MIT` | `MIT` |
| `oxc_traverse` | `0.152.0` | `MIT` | `MIT` |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | `MIT` |
| `parking_lot` | `0.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `parking_lot_core` | `0.10.0` | `MIT OR Apache-2.0` | `MIT` |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | `MIT` |
| `pastey` | `0.2.3` | `MIT OR Apache-2.0` | `MIT` |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `phf` | `0.14.0` | `MIT` | `MIT` |
| `phf_generator` | `0.14.0` | `MIT` | `MIT` |
| `phf_macros` | `0.14.0` | `MIT` | `MIT` |
| `phf_shared` | `0.14.0` | `MIT` | `MIT` |
| `pin-project-lite` | `0.2.18` | `Apache-2.0 OR MIT` | `MIT` |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | `MIT` |
| `portable-atomic-util` | `0.2.8` | `Apache-2.0 OR MIT` | `MIT` |
| `postcard` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | `Unicode-3.0` |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | `MIT` |
| `prodash` | `31.0.1` | `MIT` | `MIT` |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | `MIT` |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `redox_syscall` | `0.5.18` | `MIT` | `MIT` |
| `redox_syscall` | `0.9.5` | `MIT` | `MIT` |
| `ref-cast` | `1.0.27` | `MIT OR Apache-2.0` | `MIT` |
| `ref-cast-impl` | `1.0.27` | `MIT OR Apache-2.0` | `MIT` |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | `MIT` |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | `MIT` |
| `relative-path` | `2.0.4` | `MIT OR Apache-2.0` | `MIT` |
| `rmcp` | `3.12.0` | `Apache-2.0` | `Apache-2.0` |
| `ropey` | `1.6.1` | `MIT` | `MIT` |
| `rquickjs` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-core` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-sys` | `0.15.0` | `MIT` | `MIT` |
| `rusqlite` | `0.43.0` | `MIT` | `MIT` |
| `rustc-hash` | `2.1.3` | `Apache-2.0 OR MIT` | `MIT` |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | `MIT` |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` |
| `schemars` | `1.2.3` | `MIT` | `MIT` |
| `schemars_derive` | `1.2.3` | `MIT` | `MIT` |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` |
| `seq-macro` | `0.3.6` | `MIT OR Apache-2.0` | `MIT` |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_derive_internals` | `0.30.0` | `MIT OR Apache-2.0` | `MIT` |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | `MIT` |
| `serde_spanned` | `0.6.9` | `MIT OR Apache-2.0` | `MIT` |
| `sha1dc` | `0.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | `MIT` |
| `sharded-slab` | `0.1.7` | `MIT` | `MIT` |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | `MIT` |
| `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | `MIT` |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `siphasher` | `1.0.4` | `MIT OR Apache-2.0` | `MIT` |
| `slab` | `0.4.12` | `MIT` | `MIT` |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | `MIT` |
| `smawk` | `0.3.3` | `MIT` | `MIT` |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | `MIT` |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `str_indices` | `0.4.4` | `MIT OR Apache-2.0` | `MIT` |
| `streaming-iterator` | `0.1.9` | `MIT OR Apache-2.0` | `MIT` |
| `strsim` | `0.11.1` | `MIT` | `MIT` |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | `MIT` |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | `MIT` |
| `synstructure` | `0.14.0` | `MIT` | `MIT` |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | `MIT` |
| `textwrap` | `0.16.4` | `MIT` | `MIT` |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `thread_local` | `1.1.10` | `MIT OR Apache-2.0` | `MIT` |
| `tinystr` | `0.8.5` | `Unicode-3.0` | `Unicode-3.0` |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `tokio` | `1.54.1` | `MIT` | `MIT` |
| `tokio-macros` | `2.7.2` | `MIT` | `MIT` |
| `tokio-util` | `0.7.20` | `MIT` | `MIT` |
| `toml` | `0.8.23` | `MIT OR Apache-2.0` | `MIT` |
| `toml_datetime` | `0.6.11` | `MIT OR Apache-2.0` | `MIT` |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_edit` | `0.22.27` | `MIT OR Apache-2.0` | `MIT` |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_write` | `0.1.2` | `MIT OR Apache-2.0` | `MIT` |
| `tracing` | `0.1.44` | `MIT` | `MIT` |
| `tracing-attributes` | `0.1.31` | `MIT` | `MIT` |
| `tracing-core` | `0.1.36` | `MIT` | `MIT` |
| `tracing-log` | `0.2.0` | `MIT` | `MIT` |
| `tracing-subscriber` | `0.3.23` | `MIT` | `MIT` |
| `tree-sitter` | `0.27.2` | `MIT` | `MIT` |
| `tree-sitter-bash` | `0.25.1` | `MIT` | `MIT` |
| `tree-sitter-c` | `0.24.2` | `MIT` | `MIT` |
| `tree-sitter-cpp` | `0.23.4` | `MIT` | `MIT` |
| `tree-sitter-go` | `0.25.0` | `MIT` | `MIT` |
| `tree-sitter-java` | `0.23.5` | `MIT` | `MIT` |
| `tree-sitter-javascript` | `0.25.0` | `MIT` | `MIT` |
| `tree-sitter-language` | `0.1.9` | `MIT` | `MIT` |
| `tree-sitter-python` | `0.25.0` | `MIT` | `MIT` |
| `tree-sitter-rust` | `0.24.2` | `MIT` | `MIT` |
| `tree-sitter-typescript` | `0.23.2` | `MIT` | `MIT` |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | `MIT` |
| `unicode-bom` | `2.0.3` | `Apache-2.0` | `Apache-2.0` |
| `unicode-general-category` | `1.1.0` | `Apache-2.0` | `Apache-2.0` |
| `unicode-id-start` | `1.5.0` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-normalization` | `0.1.26` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-segmentation` | `1.13.3` | `MIT OR Apache-2.0` | `MIT` |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | `MIT` |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | `MIT` |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | `MIT` |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | `MIT` |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | `MIT` |
| `valuable` | `0.1.1` | `MIT` | `MIT` |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` |
| `vsimd` | `0.8.0` | `MIT` | `MIT` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | `MIT` |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | `MIT` |
| `winnow` | `0.7.15` | `MIT` | `MIT` |
| `winnow` | `1.0.5` | `MIT` | `MIT` |
| `winreg` | `0.56.0` | `MIT` | `MIT` |
| `writeable` | `0.6.4` | `Unicode-3.0` | `Unicode-3.0` |
| `yoke` | `0.8.4` | `Unicode-3.0` | `Unicode-3.0` |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | `Unicode-3.0` |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | `Unicode-3.0` |
| `zerovec` | `0.11.9` | `Unicode-3.0` | `Unicode-3.0` |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | `Unicode-3.0` |
| `zlib-rs` | `0.6.9` | `Zlib` | `Zlib` |
| `zmij` | `1.0.23` | `MIT` | `MIT` |
