## Why

The parity review of the Swift binding (`___REVIEW_PARITY_SWIFT.md`, 2026-12-27, commit f9ed6cef) found no fault of the C ABI and no CLI divergence beyond §7 of the command-line specification. It found two correctness faults and three quality findings whose correct behaviour is already fixed by the other bindings, by the Rust workspace or by the code itself:

- **SW-PAR-1 (P2, run).** `CryptainerFiles.encryptToFiles` (`ports/bindings/swift/Sources/WAFlightbox/CryptainerFiles.swift:111-114`) refuses a basename holding `/` or NUL with `stem.contains("/")` and `stem.contains("\0")`. Swift compares `Character`s, which are grapheme clusters: `/` followed by a combining mark such as U+0301 is one `Character`, not equal to `"/"`. Measured on Linux with Swift 6.4.3: the basename `"../\u{301}escaped"` was accepted and its cryptainer file written in the parent of the given directory, in the inline and flightbox layouts; `"sub/\u{301}nested"` wrote into a subdirectory; `"nul\u{0}\u{301}tail"` was accepted and created `nul%00\u{301}tail.crypt.json`. The Java, Go and TypeScript helpers test code units or bytes and refuse these names.
- **FFI-C-PAR-1 (P2, run).** `ports/bindings/native_rust_ffi/Cargo.lock` locks `serde`, `serde_core` and `serde_derive` 1.0.229, a yanked release, where `ports/reimplementations/rust/Cargo.lock` locks 1.0.230 since commit a8a4136. `compare_locked_crate_versions.py` fails naming the three crates, against requirement "Dependencies of the FFI layer" of `rust-flightbox-ffi`, and `cargo deny` refuses yanked crates (`deny.toml`). Only the CI job runs these checks; neither the Swift nor the Java build script does, so local runs did not see it.
- **SW-PAR-2 (P3, read).** The comment of `PrivacyInfo.xcprivacy` and the audit section of the Swift README say that the Swift layer calls no required-reason API and references no `lstat`, but `pathIsTaken` of the file helper calls `lstat`, of the file timestamp category. The manifest declares that category, so apps are not refused, but `audit_required_reason_apis.py` only searches Swift sources for Foundation names and would miss a C function such as `stat` or `lstat` called from Swift.
- **SW-PAR-3 (P3, read).** Requirements "Swift cryptainer files" and "Swift tool output file names" of `swift-flightbox-bindings` list only `.crypt`, `.crypt.json` and `.crypt.cbor` as stripped suffixes. The helper and the tool also strip `.flightbox`, in any letter case and for every format, as CLI specification §3.3 and `flightbox-encryptor-api` ask (C-PAR-2 and GO-PAR-3 in the other ports). No tool test covers `.flightbox` with another format.
- **SW-PAR-4, SW-PAR-5 (P3, read).** The Swift README says that the tool "gives a replaced file the default permissions", where a forced flightbox file keeps the permissions of the file it replaces (measured: `0600` kept), and that the tool has the file rules of the other tools, where §7 lists four Swift differences. The doc comment of `linkFile` (`host_tools/Sources/FlightboxHostTools/HostFiles.swift:122`) swaps the source and the destination.

## What Changes

- `encryptToFiles` refuses a basename whose normalized stem holds the byte `/` or the byte NUL in its UTF-8 form, whatever characters follow, before creating any file, with the invalid-argument error. Other basenames are unchanged.
- The FFI crate locks `serde`, `serde_core` and `serde_derive` 1.0.230, as the Rust workspace does, and the Swift build script runs the lockfile comparison.
- The audit of required-reason APIs also finds the C functions of each category called from Swift sources, and can scan the sources alone, which the Swift build script does on every host. The manifest comment and the README name the `lstat` call.
- New requirements of `swift-flightbox-bindings`: the byte-level basename refusal, the `.flightbox` suffix stripped by the helper and the tool, and the audit of Swift sources.
- Docs: Swift README (permissions of a replaced file, file rules of the tool, privacy audit), `linkFile` doc comment, CHANGELOG.

No format, API or status change. The arbitration items of the report (directory at `<flightbox file>~`, unopenable directory, privacy reasons, error detail text, `F_FULLFSYNC` in the library) are not part of this change.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `swift-flightbox-bindings`: the basename check of the file helper, the typed suffixes stripped by the helper and the tool, and the required-reason audit of the Swift sources.

## Impact

- Code: `ports/bindings/swift/Sources/WAFlightbox/CryptainerFiles.swift` (basename check), `ports/bindings/swift/audit_required_reason_apis.py`, `ports/bindings/swift/build_and_test_swift_bindings.sh`, `ports/bindings/native_rust_ffi/Cargo.lock`, `ports/bindings/swift/host_tools/Sources/FlightboxHostTools/HostFiles.swift` (comment only), `ports/bindings/swift/Sources/WAFlightbox/PrivacyInfo.xcprivacy` (comment only).
- Tests: `ports/bindings/swift/Tests/WAFlightboxTests/CryptainerFilesTests.swift`, `ports/bindings/swift/host_tools/Tests/FlightboxHostToolsTests/` (a tool run with `-o clip.FLIGHTBOX --format cbor`), the self-test of the audit script.
- Docs: `openspec/specs/swift-flightbox-bindings/spec.md` (through this change's delta), `ports/bindings/swift/README.md`, CHANGELOG.
- Order: independent of the pending changes. The lockfile bump also concerns the Java binding, which builds the same crate; `fix-java-binding-basename-suffix-folding` and `fix-java-host-tools-windows-names-and-chunk-size` do not touch the lockfile.
