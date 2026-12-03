An update to the `windows-bindgen` and `windows-metadata` crates, as requested in https://github.com/rust-lang/rust/pull/110152#issuecomment-1510991514. 

Other crates will not be updated at this time.

## What's Changed
* Standalone code generation now includes dependencies automatically by @kennykerr in https://github.com/microsoft/windows-rs/pull/2416
* Limit core types for standalone code generation by @kennykerr in https://github.com/microsoft/windows-rs/pull/2421
* Improved metadata diagnostic for invalid or missing nested types by @kennykerr in https://github.com/microsoft/windows-rs/pull/2423
* Support multi-arch definitions in standalone code generation by @kennykerr in https://github.com/microsoft/windows-rs/pull/2426
* Improve link formatting by @kennykerr in https://github.com/microsoft/windows-rs/pull/2428
* Produce conservative enum definitions in standalone code generation by @kennykerr in https://github.com/microsoft/windows-rs/pull/2430
* Enable additional `raw-dylib` testing by @kennykerr in https://github.com/microsoft/windows-rs/pull/2433
* Small fix for standalone generation of individual enumerators by @kennykerr in https://github.com/microsoft/windows-rs/pull/2434
* Add standalone code generation support for the Rust Standard Library by @kennykerr in https://github.com/microsoft/windows-rs/pull/2439
* Adds `link_name` support to the `windows-targets` crate by @kennykerr in https://github.com/microsoft/windows-rs/pull/2440
* Win32 metadata workarounds by @kennykerr in https://github.com/microsoft/windows-rs/pull/2441
* Consolidate formatting code by @kennykerr in https://github.com/microsoft/windows-rs/pull/2442
* Streamlined Win32 metadata iteration by @kennykerr in https://github.com/microsoft/windows-rs/pull/2444
* Simplified link generation by @kennykerr in https://github.com/microsoft/windows-rs/pull/2445
* Hardening for empty structs by @kennykerr in https://github.com/microsoft/windows-rs/pull/2447
* Update Win32 v49 and WDK v4 by @kennykerr in https://github.com/microsoft/windows-rs/pull/2446
* Remove metadata workarounds by @kennykerr in https://github.com/microsoft/windows-rs/pull/2448
* Fix `link_name` generation in standalone code generation by @kennykerr in https://github.com/microsoft/windows-rs/pull/2450
* Version 0.49.0 by @kennykerr in https://github.com/microsoft/windows-rs/pull/2454

**Full Changelog**: https://github.com/microsoft/windows-rs/compare/0.48.0...0.49.0
