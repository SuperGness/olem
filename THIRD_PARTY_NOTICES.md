# Third-Party Notices & License Audit (Olem)

This document is generated directly from the locked Cargo dependency graph (`cargo metadata --format-version 1 --locked`) and records both each dependency's **original declared license** and **selected permissive branch** under the Olem license policy.

## Summary

- **External runtime & build crates audited**: 446
- **Cargo legacy `/` separator crates parsed as SPDX `OR`**: 19
- **Multi-license crates with copyleft branch excluded via permissive `OR` selection**: 2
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
| `self_cell` | Active in Cargo.lock | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` |

## Notable Locked Multi-License & Legacy `/` Crates

| Crate | Version | Raw Declared License | Selected License | Syntax |
| :--- | :--- | :--- | :--- | :--- |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` | SPDX boolean |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `downcast-rs` | `1.2.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | `Apache-2.0 AND MIT` | SPDX boolean |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` | SPDX boolean |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `foreign-types` | `0.5.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `foreign-types-macros` | `0.2.4` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `foreign-types-shared` | `0.3.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `guillotiere` | `0.7.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `khronos-egl` | `6.0.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `linux-raw-sys` | `0.4.15` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `plain` | `0.2.3` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` | SPDX boolean |
| `rustc-hash` | `1.1.0` | `Apache-2.0/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `rustix` | `0.38.44` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `scoped-tls` | `1.0.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` | SPDX boolean |
| `send_wrapper` | `0.6.0` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `type-map` | `0.5.1` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` | SPDX boolean |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | `MIT` | Cargo legacy `/` -> `OR` |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` | Cargo legacy `/` -> `OR` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` | SPDX boolean |

## Full Locked External Crate Inventory

| Crate | Version | Raw Declared License | Selected License |
| :--- | :--- | :--- | :--- |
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
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | `MIT` |
| `as-raw-xcb-connection` | `1.0.1` | `MIT OR Apache-2.0` | `MIT` |
| `ash` | `0.38.0+1.3.281` | `MIT OR Apache-2.0` | `MIT` |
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
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | `MIT` |
| `bit-set` | `0.10.0` | `Apache-2.0 OR MIT` | `MIT` |
| `bit-set` | `0.11.1` | `Apache-2.0 OR MIT` | `MIT` |
| `bit-vec` | `0.10.2` | `Apache-2.0 OR MIT` | `MIT` |
| `bit-vec` | `0.9.1` | `Apache-2.0 OR MIT` | `MIT` |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | `MIT` |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `blake3` | `1.8.9` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` |
| `block2` | `0.5.1` | `MIT` | `MIT` |
| `block2` | `0.6.2` | `MIT` | `MIT` |
| `blocking` | `1.7.0` | `Apache-2.0 OR MIT` | `MIT` |
| `borsh` | `1.8.1` | `MIT OR Apache-2.0` | `MIT` |
| `borsh-derive` | `1.8.1` | `Apache-2.0` | `Apache-2.0` |
| `bstr` | `1.14.0` | `MIT OR Apache-2.0` | `MIT` |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | `MIT` |
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `bytemuck_derive` | `1.12.1` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `byteorder-lite` | `0.1.0` | `Unlicense OR MIT` | `MIT` |
| `bytes` | `1.12.2` | `MIT` | `MIT` |
| `calloop` | `0.13.0` | `MIT` | `MIT` |
| `calloop-wayland-source` | `0.3.0` | `MIT` | `MIT` |
| `cc` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `cfg_aliases` | `0.2.2` | `MIT` | `MIT` |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | `MIT` |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | `MIT` |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | `MIT` |
| `codespan-reporting` | `0.13.1` | `Apache-2.0` | `Apache-2.0` |
| `color` | `0.3.3` | `Apache-2.0 OR MIT` | `MIT` |
| `colorchoice` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` |
| `core-foundation` | `0.9.4` | `MIT OR Apache-2.0` | `MIT` |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | `MIT` |
| `core-graphics` | `0.23.2` | `MIT OR Apache-2.0` | `MIT` |
| `core-graphics-types` | `0.1.3` | `MIT OR Apache-2.0` | `MIT` |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `MIT` |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | `MIT` |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | `MIT` |
| `crunchy` | `0.2.4` | `MIT` | `MIT` |
| `cursor-icon` | `1.2.0` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `dispatch` | `0.2.0` | `MIT` | `MIT` |
| `dispatch2` | `0.3.1` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `dlib` | `0.5.3` | `MIT` | `MIT` |
| `document-features` | `0.2.12` | `MIT OR Apache-2.0` | `MIT` |
| `downcast-rs` | `1.2.1` | `MIT/Apache-2.0` | `MIT` |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | `Apache-2.0 AND MIT` |
| `ecolor` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `eframe` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `egui` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `egui-wgpu` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `egui-winit` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `egui_system_font_provider` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | `MIT` |
| `emath` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `MIT AND BSD-3-Clause` |
| `endi` | `1.1.1` | `MIT` | `MIT` |
| `enumflags2` | `0.7.12` | `MIT OR Apache-2.0` | `MIT` |
| `enumflags2_derive` | `0.7.12` | `MIT OR Apache-2.0` | `MIT` |
| `epaint` | `0.38.1` | `MIT OR Apache-2.0` | `MIT` |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | `MIT` |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | `MIT` |
| `euclid` | `0.22.14` | `MIT OR Apache-2.0` | `MIT` |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | `MIT` |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | `MIT` |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `MIT` |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `MIT` |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `fdeflate` | `0.3.7` | `MIT OR Apache-2.0` | `MIT` |
| `fearless_simd` | `1.3.0` | `Apache-2.0 OR MIT` | `MIT` |
| `fearless_simd_macros` | `0.1.0` | `Apache-2.0 OR MIT` | `MIT` |
| `find-msvc-tools` | `0.1.16` | `MIT OR Apache-2.0` | `MIT` |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | `MIT` |
| `foldhash` | `0.2.0` | `Zlib` | `Zlib` |
| `font-types` | `0.12.7` | `MIT OR Apache-2.0` | `MIT` |
| `fontique` | `0.13.0` | `Apache-2.0 OR MIT` | `MIT` |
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
| `gl_generator` | `0.14.0` | `Apache-2.0` | `Apache-2.0` |
| `glifo` | `0.5.0` | `Apache-2.0 OR MIT` | `MIT` |
| `globset` | `0.4.22` | `Unlicense OR MIT` | `MIT` |
| `glow` | `0.17.0` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `glutin_wgl_sys` | `0.6.1` | `Apache-2.0` | `Apache-2.0` |
| `gpu-allocator` | `0.28.0` | `MIT OR Apache-2.0` | `MIT` |
| `grep-matcher` | `0.1.10` | `Unlicense OR MIT` | `MIT` |
| `grep-regex` | `0.1.15` | `Unlicense OR MIT` | `MIT` |
| `guillotiere` | `0.7.0` | `MIT/Apache-2.0` | `MIT` |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | `MIT` |
| `harfrust` | `0.15.0` | `MIT` | `MIT` |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | `MIT` |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | `MIT` |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `hermit-abi` | `0.5.3` | `MIT OR Apache-2.0` | `MIT` |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | `MIT` |
| `ignore` | `0.4.35` | `Unlicense OR MIT` | `MIT` |
| `image` | `0.25.10` | `MIT OR Apache-2.0` | `MIT` |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | `MIT` |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | `MIT` |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | `MIT` |
| `jni` | `0.22.5` | `MIT OR Apache-2.0` | `MIT` |
| `jni-macros` | `0.22.5` | `MIT OR Apache-2.0` | `MIT` |
| `jni-sys` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `jni-sys` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `jni-sys-macros` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `jobserver` | `0.1.36` | `MIT OR Apache-2.0` | `MIT` |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | `MIT` |
| `keyboard-types` | `0.8.3` | `MIT OR Apache-2.0` | `MIT` |
| `khronos-egl` | `6.0.0` | `MIT/Apache-2.0` | `MIT` |
| `khronos_api` | `3.1.0` | `Apache-2.0` | `Apache-2.0` |
| `kurbo` | `0.13.2` | `Apache-2.0 OR MIT` | `MIT` |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | `MIT` |
| `libloading` | `0.8.9` | `ISC` | `ISC` |
| `libm` | `0.2.16` | `MIT` | `MIT` |
| `libredox` | `0.1.25` | `MIT` | `MIT` |
| `libsqlite3-sys` | `0.40.0` | `MIT` | `MIT` |
| `linebender_resource_handle` | `0.1.1` | `Apache-2.0 OR MIT` | `MIT` |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `linux-raw-sys` | `0.4.15` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `litrs` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | `MIT` |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | `MIT` |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | `MIT` |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | `MIT` |
| `memoffset` | `0.9.1` | `MIT` | `MIT` |
| `miniz_oxide` | `0.8.9` | `MIT OR Zlib OR Apache-2.0` | `MIT` |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | `MIT` |
| `mio` | `1.2.5` | `MIT` | `MIT` |
| `moxcms` | `0.8.2` | `BSD-3-Clause OR Apache-2.0` | `Apache-2.0` |
| `muda` | `0.22.3` | `Apache-2.0 OR MIT` | `MIT` |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | `MIT` |
| `naga` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `naga-types` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `ndk` | `0.9.0` | `MIT OR Apache-2.0` | `MIT` |
| `ndk-context` | `0.1.1` | `MIT OR Apache-2.0` | `MIT` |
| `ndk-sys` | `0.6.0+11769913` | `MIT OR Apache-2.0` | `MIT` |
| `nohash-hasher` | `0.2.0` | `Apache-2.0 OR MIT` | `MIT` |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | `MIT` |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | `MIT` |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | `MIT` |
| `objc-sys` | `0.3.5` | `MIT` | `MIT` |
| `objc2` | `0.5.3` | `MIT` | `MIT` |
| `objc2` | `0.6.5` | `MIT` | `MIT` |
| `objc2-app-kit` | `0.2.2` | `MIT` | `MIT` |
| `objc2-app-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-cloud-kit` | `0.2.2` | `MIT` | `MIT` |
| `objc2-contacts` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-data` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-foundation` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-core-graphics` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-core-image` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-location` | `0.2.2` | `MIT` | `MIT` |
| `objc2-core-location` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-core-text` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-encode` | `4.1.0` | `MIT` | `MIT` |
| `objc2-foundation` | `0.2.2` | `MIT` | `MIT` |
| `objc2-foundation` | `0.3.2` | `MIT` | `MIT` |
| `objc2-io-surface` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-link-presentation` | `0.2.2` | `MIT` | `MIT` |
| `objc2-metal` | `0.2.2` | `MIT` | `MIT` |
| `objc2-metal` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-quartz-core` | `0.2.2` | `MIT` | `MIT` |
| `objc2-quartz-core` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-symbols` | `0.2.2` | `MIT` | `MIT` |
| `objc2-ui-kit` | `0.2.2` | `MIT` | `MIT` |
| `objc2-ui-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-uniform-type-identifiers` | `0.2.2` | `MIT` | `MIT` |
| `objc2-uniform-type-identifiers` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `objc2-user-notifications` | `0.2.2` | `MIT` | `MIT` |
| `objc2-user-notifications` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | `MIT` |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | `MIT` |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `MIT` |
| `orbclient` | `0.3.55` | `MIT` | `MIT` |
| `ordered-float` | `5.5.1` | `MIT` | `MIT` |
| `ordered-stream` | `0.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | `MIT` |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | `MIT` |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | `MIT` |
| `parlance` | `0.1.2` | `Apache-2.0 OR MIT` | `MIT` |
| `peniko` | `0.6.1` | `Apache-2.0 OR MIT` | `MIT` |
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
| `png` | `0.18.1` | `MIT OR Apache-2.0` | `MIT` |
| `poll-promise` | `0.3.0` | `MIT OR Apache-2.0` | `MIT` |
| `polling` | `3.12.0` | `Apache-2.0 OR MIT` | `MIT` |
| `pollster` | `1.0.3` | `MIT OR Apache-2.0` | `MIT` |
| `polycool` | `0.4.0` | `MIT OR Apache-2.0` | `MIT` |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | `MIT` |
| `portable-atomic-util` | `0.2.8` | `Apache-2.0 OR MIT` | `MIT` |
| `presser` | `0.3.1` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | `MIT` |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | `MIT` |
| `profiling` | `1.0.18` | `MIT OR Apache-2.0` | `MIT` |
| `pxfm` | `0.2.2` | `BSD-3-Clause OR Apache-2.0` | `Apache-2.0` |
| `quick-xml` | `0.41.0` | `MIT` | `MIT` |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | `MIT` |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` |
| `range-alloc` | `0.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `raw-window-handle` | `0.6.2` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `raw-window-metal` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | `MIT` |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | `MIT` |
| `read-fonts` | `0.46.0` | `MIT OR Apache-2.0` | `MIT` |
| `redox_syscall` | `0.4.1` | `MIT` | `MIT` |
| `redox_syscall` | `0.5.18` | `MIT` | `MIT` |
| `redox_syscall` | `0.9.5` | `MIT` | `MIT` |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | `MIT` |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | `MIT` |
| `relative-path` | `2.0.4` | `MIT OR Apache-2.0` | `MIT` |
| `renderdoc-sys` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `rfd` | `0.18.0` | `MIT` | `MIT` |
| `roxmltree` | `0.21.3` | `MIT OR Apache-2.0` | `MIT` |
| `rquickjs` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-core` | `0.15.0` | `MIT` | `MIT` |
| `rquickjs-sys` | `0.15.0` | `MIT` | `MIT` |
| `rusqlite` | `0.43.0` | `MIT` | `MIT` |
| `rustc-hash` | `1.1.0` | `Apache-2.0/MIT` | `MIT` |
| `rustc-hash` | `2.1.5` | `Apache-2.0 OR MIT` | `MIT` |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | `MIT` |
| `rustix` | `0.38.44` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | `MIT` |
| `ruzstd` | `0.9.1` | `MIT` | `MIT` |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` |
| `scoped-tls` | `1.0.1` | `MIT/Apache-2.0` | `MIT` |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | `MIT` |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | `MIT` |
| `send_wrapper` | `0.6.0` | `MIT/Apache-2.0` | `MIT` |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | `MIT` |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | `MIT` |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | `MIT` |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | `MIT` |
| `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | `MIT` |
| `simd-adler32` | `0.3.10` | `MIT` | `MIT` |
| `simd_cesu8` | `1.2.1` | `Apache-2.0 OR MIT` | `MIT` |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | `MIT` |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | `MIT` |
| `skrifa` | `0.49.0` | `MIT OR Apache-2.0` | `MIT` |
| `slab` | `0.4.12` | `MIT` | `MIT` |
| `slotmap` | `1.1.1` | `Zlib` | `Zlib` |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | `MIT` |
| `smithay-client-toolkit` | `0.19.2` | `MIT` | `MIT` |
| `smol_str` | `0.2.2` | `MIT OR Apache-2.0` | `MIT` |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | `MIT` |
| `spirv` | `0.4.0+sdk-1.4.341.0` | `Apache-2.0` | `Apache-2.0` |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | `MIT` |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `streaming-iterator` | `0.1.9` | `MIT OR Apache-2.0` | `MIT` |
| `strsim` | `0.11.1` | `MIT` | `MIT` |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | `MIT` |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | `MIT` |
| `synstructure` | `0.14.0` | `MIT` | `MIT` |
| `sys-locale` | `0.3.2` | `MIT OR Apache-2.0` | `MIT` |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | `MIT` |
| `termcolor` | `1.4.1` | `Unlicense OR MIT` | `MIT` |
| `thiserror` | `1.0.69` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror-impl` | `1.0.69` | `MIT OR Apache-2.0` | `MIT` |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | `MIT` |
| `tiktoken` | `3.8.3` | `MIT OR Apache-2.0` | `MIT` |
| `tokio` | `1.54.1` | `MIT` | `MIT` |
| `tokio-macros` | `2.7.2` | `MIT` | `MIT` |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | `MIT` |
| `tracing` | `0.1.45` | `MIT` | `MIT` |
| `tracing-attributes` | `0.1.32` | `MIT` | `MIT` |
| `tracing-core` | `0.1.37` | `MIT` | `MIT` |
| `tray-icon` | `0.28.0` | `MIT OR Apache-2.0` | `MIT` |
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
| `type-map` | `0.5.1` | `MIT/Apache-2.0` | `MIT` |
| `uds_windows` | `1.2.1` | `MIT` | `MIT` |
| `unicode-general-category` | `1.1.0` | `Apache-2.0` | `Apache-2.0` |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| `unicode-script` | `0.5.9` | `MIT OR Apache-2.0` | `MIT` |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | `MIT` |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | `MIT` |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | `MIT` |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | `MIT` |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | `MIT` |
| `vello_common` | `0.4.0` | `Apache-2.0 OR MIT` | `MIT` |
| `vello_cpu` | `0.4.0` | `Apache-2.0 OR MIT` | `MIT` |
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
| `wgpu` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-core` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-core-deps-apple` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-core-deps-emscripten` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-core-deps-wasm` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-core-deps-windows-linux-android` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-hal` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-naga-bridge` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
| `wgpu-types` | `30.0.2` | `MIT OR Apache-2.0` | `MIT` |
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
| `x11-dl` | `2.21.0` | `MIT` | `MIT` |
| `x11rb` | `0.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `x11rb-protocol` | `0.13.2` | `MIT OR Apache-2.0` | `MIT` |
| `xcursor` | `0.3.12` | `MIT` | `MIT` |
| `xkbcommon-dl` | `0.4.2` | `MIT` | `MIT` |
| `xkeysym` | `0.2.1` | `MIT OR Apache-2.0 OR Zlib` | `MIT` |
| `xml-rs` | `0.8.29` | `MIT` | `MIT` |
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
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `MIT` |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `MIT` |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` |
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
