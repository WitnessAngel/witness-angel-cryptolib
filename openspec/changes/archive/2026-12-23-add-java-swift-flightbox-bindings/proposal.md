## Why

The Witness Angel apps that run on phones today are Python apps: the Authenticator for Android and iOS (`docs/flightbox_cli_tutorial.rst`) is built with python-for-android and kivy-ios over wacryptolib (`docs/audits/archives/post_quantum_algorithms_report.md`, section 7), and it is a trustee, not an encryptor. No native Android, JVM or Apple app can create cryptainers without embedding a Python runtime and pycryptodome. That native recorder apps, server-side Java services or third-party apps recording evidence will want to embed the encryptor is an **assumption of this proposal**: the repository does not document such consumers. What the repository does document is the target: the encryptor specification names Kotlin and Swift among its intended languages (its introduction).

On 2026-11-22 the author decided that only Go gets a reimplementation of the encryptor, every other language using a binding to the Rust or C library, and that the JVM world gets **a thin Java wrapper, also used from Kotlin, with no Kotlin library**. This change replaces `add-kotlin-swift-flightbox-bindings`, whose UniFFI-generated Kotlin bindings no longer fit that decision. The Rust library (`ports/reimplementations/rust/`, change `add-rust-flightbox-encryptor`) already implements steps 1 to 3 in memory-safe code, builds for Android and Apple targets with stock toolchains, and is byte-identical to the C library. One small native layer over it can serve both Java and Swift.

## What Changes

- Add one native FFI crate over the existing `wa_flightbox` library and its RustCrypto backend, in its own cargo workspace under a new top-level `ports/bindings/` tree (bindings are not reimplementations). The Rust library's public API is used as is, without modifying it. The crate has:
  - a safe binding core: profile loading, the encryptor state machine, the "pull" model of outputs, OS randomness, error mapping, metadata decoding;
  - two thin edges over that core, which hold the only `unsafe` code, each block documented:
    - a small C ABI with a committed header, which Swift imports directly through a module map;
    - JNI entry points written in Rust with the `jni` crate and registered with `RegisterNatives`, which the Java wrapper calls.
- **Pull model**: each call returns the bytes it produced (payload ciphertext so far, then the cryptainer document). No Java or Swift code runs inside a native call, and the wrapper writes to the caller's streams itself.
- Randomness and the clock come from the operating system, inside the native layer (`getrandom` and the system clock), through the core's existing platform hooks. The public Java and Swift APIs take **no** caller randomness.
- A test-only build feature exposes the deterministic generator of the test drivers, so that tests compare binding outputs byte for byte with the Rust and C host tools. Release artifacts are built without it, which their build verifies.
- Add a **thin Java wrapper** (package `org.witnessangel.flightbox`, a few hundred lines, no runtime dependency, Java 11 bytecode), with:
  - `AutoCloseable` profiles and encryptors;
  - one checked `FlightboxException` carrying the status names of section 5.5 of the encryptor specification and the error location;
  - `byte[]`, `ByteBuffer`, `InputStream` and `OutputStream` input and output;
  - metadata as plain `java.util.Map` and `List` values;
  - a file helper applying the specification's naming and ordering rules;
  - JSpecify nullness annotations, so that Kotlin sees exact types without a Kotlin layer.

  The same classes are packaged as an Android AAR (per-ABI native libraries aligned for 16 KB pages, minSdk 24), and as a plain JAR with a separate JAR of desktop native libraries (Linux, macOS, Windows) that the wrapper extracts and loads.
- Add **Java host tools** following the command-line protocol of the C and Rust tools (`wa_flightbox_test_driver` with the subcommands the binding supports, and `wa_flightbox_encrypt_file_cli`). The existing interop suite then also drives the Java wrapper: wacryptolib decryption over the corpus, the CLI file rules, and parity with the C and Rust builds. The suite learns to skip the primitive subcommands that a build does not offer.
- Add a **thin Swift layer** over the same C ABI (module `WAFlightbox`, Swift 6 language mode), with:
  - `Data`, `ContiguousBytes`, `FileHandle` and closure outputs;
  - one Swift error type with the same status names;
  - a `MetadataValue` enum;
  - a file helper.

  It is packaged as an XCFramework of static libraries (iOS devices, iOS simulators, macOS) with a local Swift package, iOS 15 and macOS 12 minimum. **UniFFI is not used**, for Swift nor for Java.
- Secrets never cross the language boundary: symmetric keys, shards and ephemeral keys stay in native memory and are wiped there. Payload chunks are read in place from direct buffers and Swift bytes, or copied into a native scratch buffer that is wiped after each call. Only ciphertext and public documents come back.
- Tests:
  - Rust tests of the FFI crate, including Miri over the C ABI edge;
  - Java tests on the JVM and as Android instrumented tests;
  - Swift tests on macOS and on an iOS simulator;
  - byte parity through shared golden cases generated by the Rust test driver;
  - the interop suite over the Java host tools;
  - decryption by wacryptolib of cryptainers made by the Swift tests with operating-system randomness.
- Add `java_flightbox` and `swift_flightbox` tox environments and CI jobs, `README.md` guides, a bindings subsection in section 10 of the encryptor specification (shared with the WebAssembly bindings), and a CHANGELOG entry.

## Capabilities

### New Capabilities
- `rust-flightbox-ffi`: the native layer over the Rust flightbox library, shared by every binding of this change. It covers:
  - the operations and their mapping to the Rust API, and the pull model of outputs;
  - the C ABI and the JNI edges, with their rules on handles, threads, panics and `unsafe` code;
  - operating-system randomness, and the test-only deterministic generator;
  - errors, metadata, limits and options, and secrets at the boundary;
  - byte parity through golden cases, native builds, and dependency hygiene.
- `java-flightbox-bindings`: the thin Java wrapper for the JVM and Android, also used from Kotlin. It covers:
  - the API shape, lifecycle and exceptions, streams and buffers, metadata, thread safety and the file helper;
  - Kotlin interoperability through nullness annotations;
  - native library loading on desktop JVMs;
  - the Android AAR (ABIs, 16 KB pages, minimum API level, shrinker rules);
  - the Java host tools joining the interop suite, and tests.
- `swift-flightbox-bindings`: the thin Swift layer for iOS and macOS. It covers the API shape, lifecycle, errors, `Data` and file handles, metadata, `Sendable` and thread safety, the file helper, the XCFramework and Swift package, minimum OS versions, the privacy manifest, and tests.

### Modified Capabilities

(none: `rust-flightbox-encryptor` of the open change `add-rust-flightbox-encryptor`, `c-flightbox-encryptor` and `flightbox-device-profile` keep their requirements. The Rust library is consumed through its public API, and the interop suite's change to skip unsupported driver subcommands is test tooling, not a requirement of those capabilities. The CPython library's behaviour, API and wire formats do not change.)

## Impact

- Builds on `add-rust-flightbox-encryptor` (implemented, not yet archived), whose `wa_flightbox`, `wa_flightbox_backend_rustcrypto` and `wa_flightbox_backend_conformance` crates and host tools are used unchanged. Supersedes `add-kotlin-swift-flightbox-bindings`, which the coordinator removes. Shares the `ports/bindings/` conventions (tree, golden cases, pull model, native randomness, test-only deterministic feature) with the sibling change `add-typescript-flightbox-wasm-bindings`.
- New tree `ports/bindings/`:
  - `ports/bindings/native_rust_ffi/`: a cargo workspace with the FFI crate, its own `Cargo.lock`, toolchain pin and `deny.toml`, and the committed C header;
  - `ports/bindings/java/`: a Gradle build with the wrapper, the desktop natives JAR, the AAR, the host tools and an R8 test app;
  - `ports/bindings/swift/`: the Swift package and the XCFramework script;
  - `ports/bindings/golden_parity_cases/`.
- New dependencies, for `ports/bindings/` only:
  - Rust: `jni` 0.22 (MIT or Apache-2.0) and `getrandom` 0.4 (MIT or Apache-2.0);
  - Java: JSpecify 1.0 annotations (Apache-2.0);
  - tools: cbindgen 0.29 (MPL-2.0), used as a command-line tool to regenerate the header, not linked.

  No dependency is added to wacryptolib nor to the Rust workspace of `ports/reimplementations/rust/`. No JNA, no UniFFI.
- `ports/reimplementations/c-language/tests/interop/`: the support module learns one more implementation (`java`) and skips the driver subcommands that a build does not list in its `build-info`. Its start-script discovery accepts the `.bat` launchers of the Java tools on Windows. These edits sit beside those of `add-typescript-flightbox-wasm-bindings` (target architecture, `.mjs` launchers) and `add-go-flightbox-encryptor` in the same module. The C and Rust sources are not modified.
- Licence: the bindings are GPL-2.0-or-later like the rest of the repository. An app embedding them is distributed, as a whole, under the GPL, which matters for closed-source apps and for the Apple App Store. This change states it and leaves the licensing decision to the author (design Open Questions).
- `tox.ini` and `.github/workflows/ci.yml` gain two environments and the jobs that run them:
  - on `ubuntu-latest`: Rust with the Android targets, a JDK, Gradle, the Android SDK and NDK r30, and an x86_64 emulator with KVM;
  - a host matrix running the JVM tests on Linux arm64, macOS and Windows;
  - on `macos-26`: Xcode and the Apple Rust targets.
- `docs/flightbox_specifications/flightbox_encryptor_specification.md` gets, in section 10, a "Bindings over the Rust library" subsection shared with the WebAssembly bindings, and a note under the table of notes for new reimplementations. Both are found by their headings, since their numbers depend on the order in which changes land.
- Out of scope, left to later changes:
  - publishing (Maven Central, a remote Swift package), signing and versioning policy;
  - assembling a multi-platform desktop natives JAR in CI;
  - watchOS, tvOS, visionOS and Mac Catalyst;
  - a stable, public C API over the Rust library (the C ABI here is internal to the bindings and versioned with them);
  - a Kotlin library, and native Java, Kotlin or Swift reimplementations (closed by the author's decision);
  - signatures, decryption and key generation.
