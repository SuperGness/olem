# Third-Party Notices & License Audit (Olem)

This document is generated directly from the locked Cargo dependency graph (`cargo metadata --format-version 1 --locked`) and records both each dependency's **original declared license** and **selected permissive branch** under the Olem license policy.

## Summary

- **External runtime & build crates audited**: 420
- **Cargo legacy `/` separator crates parsed as SPDX `OR`**: 16
- **Multi-license crates with copyleft branch excluded via permissive `OR` selection**: 1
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
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` | SPDX boolean |
| `cexpr` | `0.6.0` | `Apache-2.0/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `downcast-rs` | `1.2.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | `Apache-2.0 AND MIT` | SPDX boolean |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` | SPDX boolean |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `foreign-types` | `0.5.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `foreign-types-macros` | `0.2.4` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `foreign-types-shared` | `0.3.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `linux-raw-sys` | `0.4.15` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `plain` | `0.2.3` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` | SPDX boolean |
| `rustix` | `0.38.44` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `scoped-tls` | `1.0.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |

## Full Locked External Crate Inventory

| Crate | Version | Raw Declared License | Selected License |
| :--- | :--- | :--- | :--- |
| `ab_glyph` | `0.2.33` | `Apache-2.0` | `Apache-2.0` |
| `ab_glyph_rasterizer` | `0.1.10` | `Apache-2.0` | `Apache-2.0` |
| `accesskit` | `0.25.2` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_atspi_common` | `0.21.2` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_consumer` | `0.39.3` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_ios` | `0.3.0` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_macos` | `0.27.3` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_unix` | `0.24.2` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_windows` | `0.35.3` | `MIT OR Apache-2.0` | `MIT` |
| `accesskit_winit` | `0.34.3` | `Apache-2.0` | `Apache-2.0` |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | `MIT` |
| `ahash` | `0.8.17` | `MIT OR Apache-2.0` | `MIT` |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | `MIT` |
| `allocator-api2` | `0.2.21` | `MIT OR Apache-2.0` | `MIT` |
| `android-activity` | `0.6.2` | `MIT OR Apache-2.0` | `MIT` |
| `android_system_properties` | `0.1.7` | `MIT OR Apache-2.0` | `MIT` |
| `anstream` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle` | `1.0.14` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-parse` | `1.0.0` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-query` | `1.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `anstyle-wincon` | `3.0.11` | `MIT OR Apache-2.0` | `MIT` |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | `MIT` |
| `arrayref` | `0.3.9` | `BSD-2-Clause` | `BSD-2-Clause` |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | `MIT` |
| `as-raw-xcb-connection` | `1.0.1` | `MIT OR Apache-2.0` | `MIT` |
| `ast-grep-core` | `0.51.3` | `MIT` | `MIT` |
| `async-broadcast` | `0.7.2` | `MIT OR Apache-2.0` | `MIT` |
| `async-channel` | `2.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `async-executor` | `1.14.1` | `Apache-2.0 OR MIT` | `MIT` |
| `async-io` | `2.7.0` | `Apache-2.0 OR MIT` | `MIT` |
| `async-lock` | `3.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `async-process` | `2.6.0` | `Apache-2.0 OR MIT` | `MIT` |
| `async-recursion` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `async-signal` | `0.2.15` | `Apache-2.0 OR MIT` | `MIT` |
| `async-task` | `4.8.0` | `Apache-2.0 OR MIT` | `MIT` |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | `MIT` |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | `MIT` |
| `atspi` | `0.29.0` | `Apache-2.0 OR MIT` | `MIT` |
| `atspi-common` | `0.13.0` | `Apache-2.0 OR MIT` | `MIT` |
| `atspi-proxies` | `0.13.0` | `Apache-2.0 OR MIT` | `MIT` |
| `autocfg` | `1.5.2` | `Apache-2.0 OR MIT` | `MIT` |
| `bindgen` | `0.72.1` | `BSD-3-Clause` | `BSD-3-Clause` |
| `bit-set` | `0.11.1` | `Apache-2.0 OR MIT` | `MIT` |
| `bit-vec` | `0.10.2` | `Apache-2.0 OR MIT` | `MIT` |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | `MIT` |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` |
| `block2` | `0.5.1` | `MIT` | `MIT` |
| `blocking` | `1.7.0` | `Apache-2.0 OR MIT` | `MIT` |
| `borsh` | `1.8.1` | `MIT OR Apache-2.0` | `MIT` |
| `borsh-derive` | `1.8.1` | `Apache-2.0` | `Apache-2.0` |
| `bstr` | `1.14.0` | `MIT OR Apache-2.0` | `MIT` |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | `MIT` |
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `bytemuck_derive` | `1.12.1` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `bytes` | `1.12.2` | `MIT` | `MIT` |
| `calloop` | `0.13.0` | `MIT` | `MIT` |
| `calloop-wayland-source` | `0.3.0` | `MIT` | `MIT` |
| `cc` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `cexpr` | `0.6.0` | `Apache-2.0/MIT` | `MIT` |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `cfg_aliases` | `0.2.2` | `MIT` | `MIT` |
| `chrono` | `0.4.46` | `MIT OR Apache-2.0` | `MIT` |
| `clang-sys` | `1.9.1` | `Apache-2.0` | `Apache-2.0` |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | `MIT` |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | `MIT` |
| `colorchoice` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `const-random` | `0.1.20` | `MIT OR Apache-2.0` | `MIT` |
| `const-random-macro` | `0.1.18` | `MIT OR Apache-2.0` | `MIT` |
| `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` |
| `convert_case` | `0.12.0` | `MIT` | `MIT` |
| `core-foundation` | `0.9.4` | `MIT OR Apache-2.0` | `MIT` |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | `MIT` |
| `core-graphics` | `0.23.2` | `MIT OR Apache-2.0` | `MIT` |
| `core-graphics-types` | `0.1.3` | `MIT OR Apache-2.0` | `MIT` |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `cpui` | `0.4.3` | `Apache-2.0` | `Apache-2.0` |
| `cpui-desktop` | `0.4.3` | `Apache-2.0` | `Apache-2.0` |
| `cpui-icons` | `0.4.3` | `Apache-2.0` | `Apache-2.0` |
| `cpui-render` | `0.4.3` | `Apache-2.0` | `Apache-2.0` |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | `MIT` |
| `crunchy` | `0.2.4` | `MIT` | `MIT` |
| `ctor` | `0.10.1` | `Apache-2.0 OR MIT` | `MIT` |
| `cursor-icon` | `1.2.0` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `dispatch` | `0.2.0` | `MIT` | `MIT` |
| `dispatch2` | `0.3.1` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | `MIT` |
| `dlib` | `0.5.3` | `MIT` | `MIT` |
| `downcast-rs` | `1.2.1` | `MIT/Apache-2.0` | `MIT` |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | `Apache-2.0 AND MIT` |
| `dtor` | `0.8.1` | `Apache-2.0 OR MIT` | `MIT` |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | `MIT` |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` |
| `endi` | `1.1.1` | `MIT` | `MIT` |
| `enumflags2` | `0.7.12` | `MIT OR Apache-2.0` | `MIT` |
| `enumflags2_derive` | `0.7.12` | `MIT OR Apache-2.0` | `MIT` |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | `MIT` |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | `MIT` |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | `MIT` |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | `MIT` |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `find-msvc-tools` | `0.1.16` | `MIT OR Apache-2.0` | `MIT` |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | `MIT` |
| `foldhash` | `0.2.0` | `Zlib` | `Zlib` |
| `font-types` | `0.12.7` | `MIT OR Apache-2.0` | `MIT` |
| `fontconfig` | `0.11.0` | `MIT` | `MIT` |
| `foreign-types` | `0.5.0` | `MIT/Apache-2.0` | `MIT` |
| `foreign-types-macros` | `0.2.4` | `MIT/Apache-2.0` | `MIT` |
| `foreign-types-shared` | `0.3.1` | `MIT/Apache-2.0` | `MIT` |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-lite` | `2.7.0` | `Apache-2.0 OR MIT` | `MIT` |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `gethostname` | `1.1.0` | `Apache-2.0` | `Apache-2.0` |
| `getrandom` | `0.4.3` | `MIT OR Apache-2.0` | `MIT` |
| `glob` | `0.3.4` | `MIT OR Apache-2.0` | `MIT` |
| `globset` | `0.4.22` | `Unlicense OR MIT` | `MIT` |
| `grep-matcher` | `0.1.10` | `Unlicense OR MIT` | `MIT` |
| `grep-regex` | `0.1.15` | `Unlicense OR MIT` | `MIT` |
| `harfrust` | `0.16.2` | `MIT` | `MIT` |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | `MIT` |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | `MIT` |
| `hashlink` | `0.12.3` | `MIT OR Apache-2.0` | `MIT` |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `hermit-abi` | `0.5.3` | `MIT OR Apache-2.0` | `MIT` |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | `MIT` |
| `iana-time-zone` | `0.1.65` | `MIT OR Apache-2.0` | `MIT` |
| `iana-time-zone-haiku` | `0.1.2` | `MIT OR Apache-2.0` | `MIT` |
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
| `itertools` | `0.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | `MIT` |
| `jni` | `0.22.5` | `MIT OR Apache-2.0` | `MIT` |
| `jni-macros` | `0.22.5` | `MIT OR Apache-2.0` | `MIT` |
| `jni-sys` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `jni-sys` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `jni-sys-macros` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `jobserver` | `0.1.36` | `MIT OR Apache-2.0` | `MIT` |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | `MIT` |
| `jsonc-parser` | `0.34.2` | `MIT` | `MIT` |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | `MIT` |
| `libloading` | `0.8.9` | `ISC` | `ISC` |
| `libredox` | `0.1.25` | `MIT` | `MIT` |
| `libsqlite3-sys` | `0.40.0` | `MIT` | `MIT` |
| `linkify` | `0.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `linux-raw-sys` | `0.4.15` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `litemap` | `0.8.3` | `Unicode-3.0` | `Unicode-3.0` |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | `MIT` |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | `MIT` |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | `MIT` |
| `memoffset` | `0.9.1` | `MIT` | `MIT` |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | `MIT` |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | `MIT` |
| `mio` | `1.2.5` | `MIT` | `MIT` |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | `MIT` |
| `ndk` | `0.9.0` | `MIT OR Apache-2.0` | `MIT` |
| `ndk-context` | `0.1.1` | `MIT OR Apache-2.0` | `MIT` |
| `ndk-sys` | `0.6.0+11769913` | `MIT OR Apache-2.0` | `MIT` |
| `nix` | `0.32.0` | `MIT` | `MIT` |
| `nom` | `7.1.3` | `MIT` | `MIT` |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | `MIT` |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | `MIT` |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | `MIT` |
| `objc-sys` | `0.3.5` | `MIT` | `MIT` |
| `objc2` | `0.5.3` | `MIT` | `MIT` |
| `objc2` | `0.6.5` | `MIT` | `MIT` |
| `objc2-app-kit` | `0.2.2` | `MIT` | `MIT` |
| `objc2-cloud-kit` | `0.2.2` | `MIT` | `MIT` |
| `objc2-contacts` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-data` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-foundation` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-core-graphics` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-core-image` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-location` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-text` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-encode` | `4.1.0` | `MIT` | `MIT` |
| `objc2-foundation` | `0.2.2` | `MIT` | `MIT` |
| `objc2-foundation` | `0.3.2` | `MIT` | `MIT` |
| `objc2-io-surface` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-link-presentation` | `0.2.2` | `MIT` | `MIT` |
| `objc2-metal` | `0.2.2` | `MIT` | `MIT` |
| `objc2-quartz-core` | `0.2.2` | `MIT` | `MIT` |
| `objc2-quartz-core` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-symbols` | `0.2.2` | `MIT` | `MIT` |
| `objc2-ui-kit` | `0.2.2` | `MIT` | `MIT` |
| `objc2-uniform-type-identifiers` | `0.2.2` | `MIT` | `MIT` |
| `objc2-user-notifications` | `0.2.2` | `MIT` | `MIT` |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | `MIT` |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `orbclient` | `0.3.55` | `MIT` | `MIT` |
| `ordered-stream` | `0.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `owned_ttf_parser` | `0.25.3` | `Apache-2.0` | `Apache-2.0` |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | `MIT` |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `phf` | `0.14.0` | `MIT` | `MIT` |
| `phf_generator` | `0.14.0` | `MIT` | `MIT` |
| `phf_macros` | `0.14.0` | `MIT` | `MIT` |
| `phf_shared` | `0.14.0` | `MIT` | `MIT` |
| `pin-project` | `1.2.0` | `Apache-2.0 OR MIT` | `MIT` |
| `pin-project-internal` | `1.2.0` | `Apache-2.0 OR MIT` | `MIT` |
| `pin-project-lite` | `0.2.18` | `Apache-2.0 OR MIT` | `MIT` |
| `piper` | `0.2.5` | `MIT OR Apache-2.0` | `MIT` |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | `MIT` |
| `plain` | `0.2.3` | `MIT/Apache-2.0` | `MIT` |
| `polling` | `3.12.0` | `Apache-2.0 OR MIT` | `MIT` |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | `Unicode-3.0` |
| `prettyplease` | `0.2.37` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | `MIT` |
| `pulldown-cmark` | `0.13.6` | `MIT` | `MIT` |
| `quick-xml` | `0.41.0` | `MIT` | `MIT` |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | `MIT` |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` |
| `raw-window-handle` | `0.6.2` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `read-fonts` | `0.47.0` | `MIT OR Apache-2.0` | `MIT` |
| `redox_syscall` | `0.4.1` | `MIT` | `MIT` |
| `redox_syscall` | `0.5.18` | `MIT` | `MIT` |
| `redox_syscall` | `0.9.5` | `MIT` | `MIT` |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | `MIT` |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | `MIT` |
| `relative-path` | `2.0.4` | `MIT OR Apache-2.0` | `MIT` |
| `rquickjs` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-core` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-macro` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-sys` | `0.15.0` | `MIT` | `MIT` |
| `rusqlite` | `0.43.0` | `MIT` | `MIT` |
| `rustc-hash` | `2.1.5` | `Apache-2.0 OR MIT` | `MIT` |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `rustix` | `0.38.44` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | `MIT` |
| `ruzstd` | `0.9.1` | `MIT` | `MIT` |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` |
| `scoped-tls` | `1.0.1` | `MIT/Apache-2.0` | `MIT` |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `sctk-adwaita` | `0.10.1` | `MIT` | `MIT` |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | `MIT` |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | `MIT` |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | `MIT` |
| `shlex` | `1.3.0` | `MIT OR Apache-2.0` | `MIT` |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | `MIT` |
| `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | `MIT` |
| `simd-adler32` | `0.3.10` | `MIT` | `MIT` |
| `simd_cesu8` | `1.2.1` | `Apache-2.0 OR MIT` | `MIT` |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `skrifa` | `0.50.0` | `MIT OR Apache-2.0` | `MIT` |
| `slab` | `0.4.12` | `MIT` | `MIT` |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | `MIT` |
| `smithay-client-toolkit` | `0.19.2` | `MIT` | `MIT` |
| `smol_str` | `0.2.2` | `MIT OR Apache-2.0` | `MIT` |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | `MIT` |
| `softbuffer` | `0.4.8` | `MIT OR Apache-2.0` | `MIT` |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `streaming-iterator` | `0.1.9` | `MIT OR Apache-2.0` | `MIT` |
| `strict-num` | `0.1.1` | `MIT` | `MIT` |
| `strsim` | `0.11.1` | `MIT` | `MIT` |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | `MIT` |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | `MIT` |
| `synstructure` | `0.14.0` | `MIT` | `MIT` |
| `sys-locale` | `0.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror` | `1.0.69` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror-impl` | `1.0.69` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `tiktoken` | `5.1.1` | `MIT OR Apache-2.0` | `MIT` |
| `tiktoken-vocab-openai` | `1.0.0` | `MIT` | `MIT` |
| `tiny-keccak` | `2.0.2` | `CC0-1.0` | `CC0-1.0` |
| `tiny-skia` | `0.11.4` | `BSD-3-Clause` | `BSD-3-Clause` |
| `tiny-skia-path` | `0.11.4` | `BSD-3-Clause` | `BSD-3-Clause` |
| `tiny-xlib` | `0.2.5` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `tinystr` | `0.8.5` | `Unicode-3.0` | `Unicode-3.0` |
| `tokio` | `1.54.1` | `MIT` | `MIT` |
| `tokio-macros` | `2.7.2` | `MIT` | `MIT` |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `tracing` | `0.1.45` | `MIT` | `MIT` |
| `tracing-attributes` | `0.1.32` | `MIT` | `MIT` |
| `tracing-core` | `0.1.37` | `MIT` | `MIT` |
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
| `ttf-parser` | `0.25.1` | `MIT OR Apache-2.0` | `MIT` |
| `twox-hash` | `2.1.5` | `MIT` | `MIT` |
| `typed-path` | `0.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `uds_windows` | `1.2.1` | `MIT` | `MIT` |
| `unicase` | `2.10.0` | `MIT OR Apache-2.0` | `MIT` |
| `unicode-bidi` | `0.3.18` | `MIT OR Apache-2.0` | `MIT` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | `MIT` |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | `MIT` |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | `MIT` |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | `MIT` |
| `uuid` | `1.30.0` | `Apache-2.0 OR MIT` | `MIT` |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | `MIT` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-futures` | `0.4.80` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | `MIT` |
| `wayland-backend` | `0.3.17` | `MIT` | `MIT` |
| `wayland-client` | `0.31.15` | `MIT` | `MIT` |
| `wayland-csd-frame` | `0.3.0` | `MIT` | `MIT` |
| `wayland-cursor` | `0.31.14` | `MIT` | `MIT` |
| `wayland-protocols` | `0.32.13` | `MIT` | `MIT` |
| `wayland-protocols-plasma` | `0.3.12` | `MIT` | `MIT` |
| `wayland-protocols-wlr` | `0.3.12` | `MIT` | `MIT` |
| `wayland-scanner` | `0.31.11` | `MIT` | `MIT` |
| `wayland-sys` | `0.31.11` | `MIT` | `MIT` |
| `web-sys` | `0.3.107` | `MIT OR Apache-2.0` | `MIT` |
| `web-time` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | `MIT` |
| `windows` | `0.62.2` | `MIT OR Apache-2.0` | `MIT` |
| `windows-collections` | `0.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | `MIT` |
| `windows-future` | `0.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | `MIT` |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | `MIT` |
| `windows-link` | `0.100.0` | `MIT OR Apache-2.0` | `MIT` |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | `MIT` |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows-numerics` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | `MIT` |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | `MIT` |
| `windows-sys` | `0.59.0` | `MIT OR Apache-2.0` | `MIT` |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | `MIT` |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows-threading` | `0.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `windows_aarch64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_i686_gnu` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_i686_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_i686_msvc` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_x86_64_gnu` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_x86_64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | `MIT` |
| `winit` | `0.30.13` | `Apache-2.0` | `Apache-2.0` |
| `winnow` | `1.0.5` | `MIT` | `MIT` |
| `writeable` | `0.6.4` | `Unicode-3.0` | `Unicode-3.0` |
| `x11-dl` | `2.21.0` | `MIT` | `MIT` |
| `x11rb` | `0.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `x11rb-protocol` | `0.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `xcursor` | `0.3.12` | `MIT` | `MIT` |
| `xim-ctext` | `0.3.0` | `MIT` | `MIT` |
| `xim-parser` | `0.2.2` | `MIT` | `MIT` |
| `xkbcommon-dl` | `0.4.2` | `MIT` | `MIT` |
| `xkeysym` | `0.2.1` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `yeslogic-fontconfig-sys` | `6.0.2` | `MIT` | `MIT` |
| `yoke` | `0.8.4` | `Unicode-3.0` | `Unicode-3.0` |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | `Unicode-3.0` |
| `zbus` | `5.19.0` | `MIT` | `MIT` |
| `zbus-lockstep` | `0.5.2` | `MIT` | `MIT` |
| `zbus-lockstep-macros` | `0.5.2` | `MIT` | `MIT` |
| `zbus_macros` | `5.19.0` | `MIT` | `MIT` |
| `zbus_names` | `4.3.5` | `MIT` | `MIT` |
| `zbus_xml` | `5.2.1` | `MIT` | `MIT` |
| `zcheapstr` | `1.4.0` | `MIT` | `MIT` |
| `zed-xim` | `0.4.0-zed` | `MIT` | `MIT` |
| `zeno` | `0.3.3` | `Apache-2.0 OR MIT` | `MIT` |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `MIT` |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `MIT` |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | `MIT` |
| `zeroize_derive` | `1.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | `Unicode-3.0` |
| `zerovec` | `0.11.9` | `Unicode-3.0` | `Unicode-3.0` |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | `Unicode-3.0` |
| `zip` | `9.10.1` | `MIT` | `MIT` |
| `zlib-rs` | `0.6.10` | `Zlib` | `Zlib` |
| `zmij` | `1.0.23` | `MIT` | `MIT` |
| `zvariant` | `5.15.1` | `MIT` | `MIT` |
| `zvariant_derive` | `5.15.1` | `MIT` | `MIT` |
| `zvariant_utils` | `4.2.0` | `MIT` | `MIT` |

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
