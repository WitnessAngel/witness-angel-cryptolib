## Context

See proposal.md (Why) for the motivation, including the part that is an assumption. The facts below shape the approach. Facts marked **(verified)** were checked on 2026-11-22 against the source named; facts marked **(unverified)** come from memory or from secondary sources, and the tasks re-check them before relying on them.

**The Rust library to bind** (`reimplementations/rust/`, change `add-rust-flightbox-encryptor`, implemented, not archived):
- `wa_flightbox` is `no_std`, `#![forbid(unsafe_code)]`, generic over a `CryptoBackend` trait; `wa_flightbox_backend_rustcrypto` is the pure-Rust default backend; `wa_flightbox_backend_conformance::test_support::DeterministicHooks` is the splitmix64 generator and incrementing clock of the test drivers.
- The API used here: `DeviceProfile::load_from_cbor(&[u8], &EncryptorLimits)`; `CryptainerEncryptor::<B, S>::create` (inline) and `create_offloaded(.., payload_sink: S)`; `encrypt_payload_chunk(&[u8])`; `finalize(self) -> FinishedCryptainer`; `FinishedCryptainer::write_cryptainer(&mut impl OutputSink)`; `EncryptorLimits::new(..)` and `EncryptorOptions`; the `Value` and `Map` types (`Map::insert` reports duplicate keys); `DocumentFormat::cryptainer_suffix()` and `OFFLOADED_PAYLOAD_SUFFIX`.
- `PlatformHooks` (`fill_random`, `unix_time_in_ten_thousandths_of_second`) is borrowed only during creation, where every random draw of a cryptainer happens (encryptor specification §6.8). Payload encryption and finalization draw nothing.
- `OutputSink::write(&[u8]) -> Result<(), SinkError>` is the only output path.
- `ErrorKind` has 17 variants, `#[non_exhaustive]`, with `status_name()` and `description()`; `Error` adds a location string.
- The workspace `[profile.release]` sets `panic = "abort"`, `opt-level = "s"` and LTO, and `deny.toml` allows MIT, Apache-2.0, BSD-3-Clause, ISC, Unicode-3.0, Unlicense and GPL-2.0-or-later, not MPL-2.0. The toolchain is pinned to 1.96.1, MSRV 1.87.

**The interop suite** (`reimplementations/c-language/tests/interop/`) drives builds found through `WA_FLIGHTBOX_C_BUILD_DIR`. Each build is two host executables, a test driver with primitive subcommands (`symmetric-encrypt`, `hpke-seal`, `ml-kem-encapsulate`, `cbor-decode`, `wrap-key`, ...) and `encrypt-cryptainer`, and a command-line tool. Builds are identified by `(implementation, backend)` from `build-info`.

**UniFFI** (verified: the uniffi-rs CHANGELOG on GitHub and Context7 `/mozilla/uniffi-rs/v0.32.2`):
- Latest release is 0.32.2 (2026-09-22). 0.32.0 (2026-06-30) added recursive enums (Swift `indirect`), `#[uniffi::export(foreign)]` for foreign traits, and zero-copy `&[u8]` arguments.
- `&[u8]` arguments work only from foreign code to Rust, as arguments, not in callbacks, returns or async functions. Kotlin must pass a *direct* `ByteBuffer`, and anything else throws `IllegalArgumentException`. Swift passes `Data` through `withUnsafeBytes`.
- Panics are caught with `catch_unwind` and reported as unexpected errors, which cannot happen if the library is built with `panic = "abort"`. In Swift, an unexpected error in a non-throwing function is fatal.
- Foreign trait methods must return `Result`, with an error implementing `From<UnexpectedUniFFICallbackError>`, or a foreign exception panics.
- Kotlin bindings require JNA 5.12 or later. The `android` and `android_cleaner` options select Android-compatible code and the cleaner implementation.
- The unreleased branch renames `disable_java_cleaner` to `java_8_compatible` and adds `&mut [u8]` arguments. This design does not depend on either.
- UniFFI's licence is MPL-2.0 **(unverified, from memory; to be checked against its `Cargo.toml`)**. UniFFI's MSRV, and whether its macros' expansion compiles under `#![forbid(unsafe_code)]` in the user crate, are **(unverified)**.

**JNA** (verified: Maven Central metadata for `net.java.dev.jna:jna`, lastUpdated 2026-06-12, and the JNA README):
- Latest version is 5.19.1, under LGPL-2.1-or-later or Apache-2.0.
- 16 KB page support: 5.17.0 is the first with 16 KB aligned LOAD segments, and 5.19.1 is needed for the RELRO alignment that Android 16 checks. Source: JNA GitHub issues and PRs #1618 and #1647, a secondary source **(to be re-checked with `llvm-readelf` on the AAR, task 4.6)**.

**Android** (verified: developer.android.com, "Support 16 KB page sizes", NDK downloads and changelog, AGP release notes; kotlinlang.org releases):
- Apps targeting API 35 or higher must support 16 KB pages on 64-bit devices. From 2027-02-01, Google Play blocks updates that do not.
- NDK r28 and later align to 16 KB by default; r27 and earlier need `-Wl,-z,max-page-size=16384`. The `GNU_RELRO` end must also be aligned. 32-bit libraries are exempt. AGP 8.5.1 or later packages them uncompressed and aligned. Emulator system images with 16 KB pages exist for ARM64 and x86_64.
- Latest NDK LTS is r30 (`30.0.16248370`, clang-r574158c, sysroot up to API 37).
- AGP 9.5.1 is the latest stable (Gradle 9.6.0 minimum, JDK 17, API 37 maximum, default NDK 28.2). Kotlin 2.4.21 (2026-10-08) is the latest stable.
- The NDK r30 minimum API level (about 21) and the cargo-ndk version are **(unverified)**.

**Rust targets** (verified: the rustc platform support pages):
- `aarch64-linux-android`, `armv7-linux-androideabi` and `x86_64-linux-android` are tier 2 and support the latest LTS NDK.
- `aarch64-apple-ios`, `aarch64-apple-ios-sim` and `x86_64-apple-ios` are tier 2, minimum iOS 10, and respect `IPHONEOS_DEPLOYMENT_TARGET`. macOS targets respect `MACOSX_DEPLOYMENT_TARGET`.

**Operating-system randomness** (verified: getrandom 0.4.3 documentation on docs.rs, the version already in the Rust `Cargo.lock`):
- Linux and Android use the `getrandom` system call, falling back to `/dev/urandom`.
- iOS, tvOS and watchOS use `CCRandomGenerateBytes`.
- macOS uses `getentropy`.

**Platform crypto, for the rejected native route** (verified: Apple developer documentation JSON, Context7 `/apple/swift-crypto`, Maven Central for BouncyCastle, Context7 for cryptography-kotlin):
- **CryptoKit**:
  - `MLKEM768.PublicKey.encapsulate()` takes no randomness and needs iOS and macOS 26.
  - `HPKE.Sender` needs iOS 17 and macOS 14, and has no initializer taking a caller's ephemeral key.
  - It has no AES-CBC and no AES-EAX. `ChaChaPoly` and `AES.GCM` are one-shot only.
- **Security framework**: `SecKeyAlgorithm.rsaEncryptionRaw` (iOS 10, macOS 10.12) exists, so OAEP could be hand-built over raw RSA.
- **swift-crypto**: 5.0.0 (September 2026) re-exports CryptoKit on Apple platforms. `_CryptoExtras` was renamed `CryptoExtras` in 4.0.0.
- **BouncyCastle**: `bcprov-jdk18on` 1.87 (2026-11-11) has every primitive, including ML-KEM in `org.bouncycastle.crypto.kems.MLKEMGenerator`, and its lightweight API takes a `SecureRandom`.
- **cryptography-kotlin**: its CryptoKit provider lacks AES-CBC, AES-CTR and RSA encryption. Its providers list neither EAX nor ML-KEM.

**CI runners** (verified: the GitHub runner-images README):
- `macos-26` is arm64, and is `macos-latest`. `macos-26-intel` also exists. macOS 14 runners were retired on 2026-11-02.
- Xcode 27 is in preview on the runners, so the stable Xcode is 26 **(the exact minor version is unverified)**.

## Goals / Non-Goals

**Goals:**
- One Rust core for C-less mobile use: the Kotlin and Swift libraries add no cryptographic code, so the conformance, fuzzing and parity work of the Rust change covers them, and a format change is made once.
- Idiomatic, small foreign APIs with the error categories of §5.5, which an app developer can use without reading the FFI layer.
- Artifacts that the app stores accept today: 16 KB aligned Android libraries, simulator and device slices for Apple platforms.
- No secret, and no randomness choice, in the hands of the foreign runtime.

**Non-Goals:**
- A stable C ABI over the Rust library. The UniFFI-generated C symbols are an internal contract between the native library and its generated bindings, versioned together.
- Performance beyond "negligible next to the encryption itself" for video bitrates. No async API, no thread pool.
- Distribution: no Maven Central or remote Swift package publishing, signing or versioning policy (Open Questions).
- Using the platform crypto libraries, CryptoKit, JCA or Conscrypt, at all.

## Decisions

### D1. Route: bindings over the Rust library, generated by UniFFI

The candidates, with what each costs:

| Route | Byte parity under the deterministic generator | New crypto code | Maintenance | Verdict |
|---|---|---|---|---|
| **UniFFI bindings over Rust** | yes, by construction, since it is the same code | none | one FFI crate (a few hundred lines) and two thin layers | **chosen** |
| cbindgen C API, with hand-written JNI and a Swift module map | yes, by construction | none | hand-written `unsafe` JNI glue and C header, lifetimes managed by hand on both sides | rejected now |
| Native Kotlin over BouncyCastle | reachable: BC's lightweight API takes a `SecureRandom`, which a deterministic one can replace in tests | about 6k lines (codecs, profile loader, Shamir, HPKE composition, streaming), a fourth implementation | an 8 MB jar on Android, and every format change made three times | rejected |
| Native Swift over CryptoKit and CommonCrypto | not reachable for ML-KEM and HPKE, which take no caller randomness in CryptoKit | AES-EAX, streaming ChaCha20-Poly1305, OAEP over raw RSA, deterministic HPKE and ML-KEM all hand-written | the largest, and the least reviewable | rejected |
| Kotlin Multiplatform, one Kotlin codebase for both | the same as BC on the JVM; on Apple, cryptography-kotlin's CryptoKit provider lacks CBC, CTR, RSA encryption, EAX and ML-KEM | as native Kotlin, plus the missing Apple primitives | a KMP toolchain on top | rejected |

Reasons for UniFFI over a hand-written C API:
- It generates both bindings from one Rust definition, with the lifetimes of objects, error mapping and panic catching already handled.
- The FFI crate keeps no hand-written `unsafe` code.
- 0.32 has the one feature the streaming path needs: zero-copy `&[u8]` arguments.

The costs are the JNA dependency on the Kotlin side (a call costs a few microseconds more than JNI, negligible at one call per chunk of several KiB) and a code generator whose version is locked with the native library.

**What would change the decision:**
- A requirement that the Android app ship no native code at all, for example an auditor refusing native libraries: then native Kotlin over BouncyCastle, with the parity tests of this change.
- A requirement of platform-validated crypto (FIPS 140-3 modules of the OS): then platform crypto, giving up byte parity and accepting hand-written EAX and OAEP, and only once the format allows it.
- JNA's call overhead or its LGPL/Apache dual licence proving unacceptable: then the hand-written JNI route on Android, keeping UniFFI for Swift.

Confidence in the choice: high for "bindings, not reimplementations"; moderate (about 80%) for UniFFI over a hand-written C API, the main risk being generator churn between minor versions (R5).

### D2. One change, three capabilities, a new `bindings/` tree

- **One change.** The Kotlin and Swift libraries share the FFI crate, its error set, its pull model, its test-support build and its golden cases. Splitting them would leave the FFI crate specified in one change and consumed by another that might land first.
- **Three capabilities:**
  - `rust-flightbox-ffi` holds everything both languages see identically, so the Kotlin and Swift specs only state what differs.
  - `kotlin-flightbox-bindings` and `swift-flightbox-bindings` hold the rest.
  - The names follow the sibling changes (`go-flightbox-encryptor`, `typescript-flightbox-encryptor`), with "bindings" instead of "encryptor" because they hold no encryptor of their own.
- **Location:** `bindings/` at the repository root, with `bindings/rust_ffi/`, `bindings/kotlin/`, `bindings/swift/` and `bindings/golden_cases/`. `reimplementations/` is for independent implementations of the specification, and these are not. `bindings/rust_ffi/` is its own cargo workspace, not a member of `reimplementations/rust/`:
  - the Rust workspace's release profile has `panic = "abort"`, which would make every panic kill the app and defeat UniFFI's panic catching (D5), and changing it would change the embedded builds;
  - UniFFI and its build tooling bring a large dependency tree, MPL-2.0 licensed, that the embedded workspace's `Cargo.lock` and `deny.toml` should not carry;
  - its toolchain pin adds the mobile targets.

  It uses `wa_flightbox`, `wa_flightbox_backend_rustcrypto` and, behind the test-support feature only, `wa_flightbox_backend_conformance`, through path dependencies, so the two lockfiles must agree on shared crates. Task 2.2 checks that they resolve the same versions.

  Alternative rejected: a new member crate in `reimplementations/rust/`. It is simpler, but it forces the profile and licence changes above onto the embedded workspace.

### D3. The pull model: outputs returned, no foreign callbacks

The FFI encryptor object owns a `CryptainerEncryptor<RustCryptoBackend, SharedBuffer>`, where `SharedBuffer` is an `OutputSink` appending to a `Vec<u8>` that the FFI object drains after each call. Concretely:
- `encrypt_payload_chunk(&[u8]) -> Vec<u8>` returns the payload ciphertext produced during the call;
- `finalize() -> FinalOutput { remaining_payload: Vec<u8>, cryptainer: Vec<u8> }` returns the rest of the payload ciphertext and the cryptainer;
- the Kotlin and Swift layers write these to the caller's `OutputStream`, `FileHandle` or closure.

Why not a foreign `OutputSink` trait (`#[uniffi::export(foreign)]`):
- **Re-entrancy.** It runs app code inside a Rust call, while the encryptor's lock is held.
- **Error mapping.** A Kotlin `IOException` or a Swift error must be mapped through `UnexpectedUniFFICallbackError`, and must not panic.
- **Copies.** Callback arguments cannot be `&[u8]`, so every write is copied anyway.

Pulling keeps the boundary one-directional, makes "propagate the caller's I/O error unchanged" trivial, since the foreign layer does the write, and costs nothing more.

Copies per chunk:
- **Input.**
  - A Kotlin direct `ByteBuffer`, or Swift `Data`, is read in place.
  - A Kotlin `ByteArray` or heap buffer is first copied into a reusable direct buffer owned by the Kotlin encryptor wrapper. This copy is plaintext held by the app's own process, and the wrapper zero-fills it on close.
- **Output.** The ciphertext is copied about twice: from the `Vec<u8>` into a UniFFI `RustBuffer`, then into a `ByteArray` or `Data`. The exact count depends on generated code **(unverified)**.

At 64 KiB chunks this is a few memcpy of 64 KiB per call, far below the AES and ChaCha cost, and it is benchmarked in tasks 3.11 and 4.10 rather than assumed. The `SharedBuffer` holds at most one chunk's output plus one block, so memory does not grow with the payload (ffi spec, "Bounded memory").

### D4. Randomness and clock from the operating system; deterministic generator for tests only

The FFI crate implements `PlatformHooks` with `getrandom::fill` (0.4) and `std::time::SystemTime`. They are created inside `create`/`create_offloaded` and dropped when creation returns, matching the Rust library's borrow. A `getrandom` error maps to `RandomFailure`, hence `WA_STATUS_RANDOMNESS_FAILURE`, without fallback.

Rejected alternatives:
- **A foreign `RandomSource`** (for example Android's `SecureRandom`, or `SecRandomCopyBytes`). It lets a caller weaken every cryptainer through a bad generator, and it adds a callback during creation. On both platforms `getrandom` already calls the OS generator that these APIs wrap. Open Questions keeps it, for apps that must use an attested source.
- **The `rand` crate.** It is banned by the Rust workspace's `deny.toml`, and it is needless here.

The cargo feature `test-support` adds `create_deterministic(profile, metadata, options, seed: u64, start_time: u64, offloaded: bool)`, implemented with `DeterministicHooks`. The Kotlin and Swift test builds enable it. Release builds enable it nowhere, and their build scripts fail if it is enabled or if `nm` finds its symbol names in the library (ffi spec).

### D5. Errors and panics

- **One error enum.** The FFI crate exports `FlightboxError` with one variant per `ErrorKind`, each carrying `status_name`, `description` and `location`.
- **A wildcard arm.** Because `ErrorKind` is `#[non_exhaustive]`, a wildcard maps unknown kinds to `InternalError`. A unit test enumerates the 17 known kinds, so a new kind added to the Rust library shows up as a test failure, not silently.
- **Every exported function returns `Result`.** In Swift, an unexpected error from a non-throwing function is a crash.
- **Kotlin and Swift shapes.** In Kotlin, UniFFI generates a sealed exception class with one subclass per variant, which the Kotlin layer re-exports as `FlightboxException`. In Swift, it generates `enum FlightboxError: Error`, which the Swift layer extends with `LocalizedError`.
- **Panics.** The FFI workspace's release profile sets `panic = "unwind"`, so UniFFI's `catch_unwind` turns a panic into an internal error. A panic while the encryptor's mutex is held poisons it, and the FFI object maps a poisoned lock to `WrongState` from then on, which gives "refuses every further operation" without extra state. No panic is expected, since the Rust library returns errors on every input. This is defence in depth, tested with a test-support entry point that panics on purpose.

### D6. Objects, lifecycle and thread safety

- **`Profile`** wraps an `Arc<DeviceProfile>`. It is immutable, and `Send + Sync`.
- **`Encryptor`** wraps `Mutex<State>`, where `State` is one of `Open(CryptainerEncryptor<..>, SharedBuffer)`, `Finished`, `Failed` or `Closed`. Each method locks, checks the state, and replaces it with `Failed` on any error, or with `Finished` on `finalize`.
- **`close()`** drops the encryptor, so the Rust library's wipe-on-drop runs. UniFFI's generated destructor (Kotlin `Cleaner`/`close()`, Swift `deinit`) also drops it, so an encryptor the app forgets is wiped when collected.
- **Thread safety.** Calls are serialized by the mutex, never interleaved, from any thread.
- **No async exports.** `&[u8]` arguments are not allowed in async functions, and the work is CPU-bound. Callers move calls off the main thread themselves: Kotlin `Dispatchers.Default`, Swift a detached task or their own queue.
- **Swift `Sendable`.** UniFFI-generated objects are `Sendable` when the Rust type is `Send + Sync` **(unverified for 0.32; task 5.3 checks it under Swift 6 strict concurrency, and the Swift layer otherwise wraps them in a `final class` that is `@unchecked Sendable` over the Rust mutex)**.

### D7. Metadata values

The FFI crate exports a recursive enum `MetadataValue`, with these variants:
- `Null`, `Bool`, `Int(i64)`, `Text`, `Bytes`;
- `Uuid(Vec<u8>)`;
- `Array(Vec<MetadataValue>)`;
- `Map(Vec<MetadataEntry>)`.

Recursive enums need UniFFI 0.32, and Swift generates them as `indirect`. Maps are entry lists, not hash maps, so that the Rust library's duplicate-key rejection still applies, and so that the caller's order reaches the Rust library, which sorts canonically itself. UUIDs cross as 16 bytes, checked in Rust (invalid-argument otherwise). The Kotlin and Swift layers convert from `java.util.UUID` and `Foundation.UUID`.

Metadata can also be passed as WA-CBOR bytes, decoded with `decode_document_from_cbor` under the CBOR depth limit, for apps that already hold encoded metadata. Integers are limited to signed 64-bit, as in the Rust `Value`.

### D8. Limits and options

`Limits { key_cipher_nesting_depth: u8 = 8, cbor_nesting_depth: u8 = 64, max_rsa_modulus_bits: u32 = 4096 }` and `Options { document_format: DocumentFormat = ExtendedJson, payload_processing_slice_size: u32 = 4096 }` are UniFFI records with defaults, so Kotlin gets named parameters and Swift gets memberwise initializers with default values. They are validated by `EncryptorLimits::new` and the options check of the Rust library, never re-validated in the foreign layers.

`DocumentFormat` exposes only `ExtendedJson` and `Cbor`. The Rust `BuildDefault` has no meaning here, since both formats are always compiled in, and an explicit default keeps behaviour stable.

### D9. The idiomatic layers

The Kotlin layer, about 300 lines, is in the package `org.witnessangel.flightbox` **(an assumption; the package name is the author's choice)**. It provides:
- `Encryptor.create(profile, metadata, options)` and `Encryptor.createOffloaded(profile, payloadStream: OutputStream, ...)`;
- `encryptChunk(ByteArray, offset, length)` and `encryptChunk(ByteBuffer)`;
- `finalize(): FinishedCryptainer`, with `writeTo(OutputStream)` and `toByteArray()`;
- `Closeable`;
- `CryptainerFiles.encryptFile(...)`, applying §7.3, §9 and rule 14 of §11.1.

The Swift layer has the same shape with `Data`, `FileHandle`, a throwing `(Data) throws -> Void` closure, and `URL`.

Both file helpers implement the command-line tool's file rules in the foreign language: the payload file first, created exclusively (`CREATE_NEW`, `O_EXCL`), flushed and synced; then the cryptainer file; removal of both on failure. The rules are small and testable, and putting file I/O in Rust would need paths across the boundary and Android storage permissions in Rust.

### D10. Tests and parity, without a new interop build

- **Rust tests** of the FFI crate cover the error mapping, the lifecycle, the pull model against the Rust library's own sink output, metadata conversion, the panic path, and the wiping test with a recording allocator.
- **Golden cases.** A generator script runs the Rust test driver's `encrypt-cryptainer` with fixed seeds and times over the cases of the ffi spec, and writes `bindings/golden_cases/cases.json` with base64 inputs and outputs. A pytest test regenerates the cases with a freshly built Rust driver and compares. The Rust FFI, Kotlin and Swift tests each replay them through a test-support build.
- **Decryption check.** The Kotlin JVM tests and the Swift macOS tests write cryptainers created with OS randomness into a directory, and a pytest test decrypts them with wacryptolib and the corpus key pools (the corpus decryption helper that the Rust change's interop tests already use).
- **Device tests:**
  - Android instrumented tests on an x86_64 emulator with a 16 KB page image of API 35, and on an API 24 image;
  - iOS tests on a simulator through `xcodebuild test`.
- **Not in the C interop suite.** A Kotlin or Swift host tool would duplicate the Rust tool's coverage, since the same core is exercised. The suite's driver contract is mostly primitive subcommands that the bindings do not export and should not. Golden cases plus wacryptolib decryption test what the bindings can break: argument passing, chunking, the pull-model concatenation, metadata conversion and file rules.

  What would change this: if the interop suite moved to a top-level location and gained a cryptainer-only driver profile, a small JVM tool could join it. That would be a later change.

### D11. Packaging

Android:
- **The AAR.** A Gradle library module, `bindings/kotlin/flightbox/`, built with AGP 9.5 (Gradle 9.6, JDK 17) and Kotlin 2.4, holds the generated and hand-written Kotlin code, a `jna` dependency on the `@aar` artifact 5.19.1, and `jniLibs` for `arm64-v8a`, `armeabi-v7a` and `x86_64`.
- **The ABIs.** `x86` is dropped: no current device needs it, and the emulator tests use x86_64. Open Questions keeps it.
- **Native builds.** Built with cargo-ndk over NDK r30 (`ndkVersion "30.0.16248370"`). NDK r30 aligns to 16 KB by default, and the build also passes `-Wl,-z,max-page-size=16384` explicitly so a toolchain change cannot silently drop it.
- **Alignment check.** A Gradle task runs `llvm-readelf -l` on every packaged `.so`, its own and JNA's `libjnidispatch.so`, checking LOAD alignment `2**14` and the `GNU_RELRO` end. It is wired into `check`.
- **minSdk 24 (Android 7.0)** **(an assumption, Open Questions)**. It is UniFFI's Kotlin requirement as far as known, and an older floor adds nothing for new apps.
- **Shrinker rules.** `consumer-rules.pro` keeps JNA (`com.sun.jna.**`) and the generated bindings' classes that JNA reaches by reflection. The exact rule set is **(unverified)**, and is proven by the R8 test app (Kotlin spec).
- **JVM.** The JVM module packages host native libraries (Linux x86_64, macOS arm64, Windows x86_64) for tests only. A desktop JVM artifact is out of scope.

Apple:
- **The XCFramework.** A script builds static libraries for `aarch64-apple-ios`, `aarch64-apple-ios-sim` with `x86_64-apple-ios` (merged with `lipo`), and `aarch64-apple-darwin` with `x86_64-apple-darwin` (merged), with `IPHONEOS_DEPLOYMENT_TARGET=15.0` and `MACOSX_DEPLOYMENT_TARGET=12.0`. It then runs `xcodebuild -create-xcframework` with the generated header and module map.
- **Static libraries.** No embedded framework to sign, and the linker drops what the app does not use.
- **The Swift package.** `bindings/swift/Package.swift` (swift-tools-version 6.0) declares a `binaryTarget(path:)` and a Swift target with the generated and hand-written code, platforms `.iOS(.v15)` and `.macOS(.v12)`, and a `PrivacyInfo.xcprivacy` resource.
- **Minimum OS versions: iOS 15 and macOS 12** **(an assumption; nothing in the Rust core needs more, and Swift 6 strict concurrency compiles for them)**.
- **Remote distribution.** A remote SwiftPM consumer needs a `Package.swift` at the root of a repository and a URL-hosted `binaryTarget` with a checksum. That means either a root `Package.swift` in this Python-first repository or a separate distribution repository, which is left to the author (Open Questions).
- **Privacy manifest.** The manifest declares no tracking and no collected data. Whether the Rust standard library or the Swift layer's file helper use "required reason" APIs (for example `stat` or file timestamps) is **(unverified)**, and task 5.6 audits the linked symbols.

Size and reproducibility:
- **Binary size.** It is **(unverified)**, estimated at 0.8 to 1.5 MB per Android ABI with `opt-level = "s"`, LTO and `strip`. The Rust change's footprint figures cover the core only, without UniFFI scaffolding or `std`. Task 3.9 measures and records it in the READMEs.
- **Reproducible builds.** The toolchains are pinned (`rust-toolchain.toml`, the NDK version, the Xcode version in CI), with `--remap-path-prefix` for the workspace and the cargo home, `SOURCE_DATE_EPOCH` and `codegen-units = 1`. The ffi spec requires reproducible native libraries, not reproducible AARs or XCFrameworks, whose zip and plist metadata depend on Gradle and Xcode. Whether `ar` archives from rustc are deterministic on Apple targets is **(unverified)**, and is checked by the double build of task 3.10.

Licence:
- The repository is GPL-2.0-or-later. An app that links the native library, statically on iOS and dynamically on Android, is a combined work that must be distributed under the GPL.
- The App Store terms of use are widely held to conflict with GPL distribution **(a legal question, not verified)**. In practice the Swift package is usable on the App Store only under another licence from the copyright holder.
- The dependencies are compatible with GPL-2.0-or-later: MPL-2.0 is GPL-compatible through its secondary licence clause **(unverified for every UniFFI crate; `cargo deny` checks them)**; JNA's Apache-2.0 option is GPL-3.0-compatible and its LGPL-2.1+ option is GPL-2.0-compatible.

This change only states the situation, in the READMEs. The author decides (Open Questions).

### D12. Toolchains, tox and CI

- **The FFI workspace** pins Rust 1.96.1, like the embedded workspace, with the Android and Apple targets in `rust-toolchain.toml`, and its own `deny.toml`. That file starts from the embedded policy, adds MPL-2.0, and keeps the bans on `rand`, `openssl-sys` and `ring`.
- **tox `kotlin_flightbox`:**
  1. build the FFI crate for the host;
  2. run its Rust tests;
  3. generate the Kotlin bindings;
  4. run the Gradle JVM tests;
  5. run the golden freshness and wacryptolib decryption pytest checks.

  It does not need the NDK. The CI job adds the AAR build, the alignment check and the emulator tests.
- **tox `swift_flightbox`:** on macOS only, the same steps with `swift test`, then the XCFramework build and the simulator tests in CI.
- **CI jobs:**
  - `kotlin-flightbox` on `ubuntu-latest`: JDK 17, Android SDK and NDK r30, KVM enabled, and an emulator action (for example `reactivecircus/android-emulator-runner`, **version unverified**) for API 24 and an API 35 16 KB image;
  - `swift-flightbox` on `macos-26`: the runner's stable Xcode, and an iOS simulator destination.

  A failure in either job blocks merging, like the existing jobs.

### D13. Documentation

- **`bindings/README.md`** gives the architecture, the reasons for bindings over reimplementations, the build of the native libraries, the licence section and the measured sizes.
- **`bindings/kotlin/README.md` and `bindings/swift/README.md`** give installation from a local build, a complete offloaded example, threading, error handling, secret hygiene as stated in "Secret hygiene" below, and the test commands.
- **The encryptor specification** gets a §10 subsection, "Kotlin and Swift bindings (over the Rust library)", placed after the last implementation-profile subsection present when this change lands. The Go and TypeScript changes each add one, so its number is decided at that time. It states that the bindings follow the Rust profile entirely, through the Rust library, and lists only binding-level facts: OS randomness, no caller randomness, both formats, the pull model. The §10.4-style table of notes for new reimplementations gets a sentence under it, not a column, since the bindings are not a reimplementation. The table is found by its heading, not its number.
- **The CHANGELOG** gets an entry.

### Secret hygiene, stated honestly

What the design guarantees:
- No key, shard, ephemeral private key, shared secret or plaintext key struct crosses the boundary or lives in JVM or Swift memory. They are created, used and wiped in Rust, which uses `zeroize` like the Rust library, including when a forgotten encryptor is collected.
- Payload chunks passed as direct `ByteBuffer` or `Data` are read in place.

What it does not guarantee:
- **The plaintext payload is the app's.** It lives in the app's buffers, the camera pipeline and the file system, before and after the call. A Kotlin `ByteArray` chunk is also copied into the wrapper's direct buffer, which is zero-filled on close, not after each call.
- **Garbage collection.** The JVM and Swift runtimes may copy heap objects (moving GC, `Data` copy-on-write), and nothing can wipe those copies.
- **Process memory.** Swapping, core dumps and memory compression on mobile OSes are not controlled by the library, as for every implementation (§8 of the encryptor specification).
- **Public data.** The profile, the metadata and every output are public data by the specification. The metadata is in clear in the cryptainer.

## Risks / Trade-offs

- **R1** [The Rust library's API changes while `add-rust-flightbox-encryptor` is open] → The FFI crate uses only the public API listed in Context, and task 1.1 re-reads it when implementation starts. A compile failure is the detection.
- **R2** [Two lockfiles resolve different versions of crates shared with the Rust workspace, so the bindings test different code than the conformance suite] → Task 2.2 compares the shared crates' versions between the two lockfiles in CI.
- **R3** [16 KB alignment regresses through a toolchain or JNA update] → The alignment check runs in `check`, the emulator tests boot a 16 KB image, and JNA is pinned at 5.19.1 or later.
- **R4** [The GPL blocks the main intended consumers (closed-source and App Store apps)] → It is stated in the proposal, the READMEs and Open Questions. The technical design does not depend on the licence.
- **R5** [UniFFI generator churn: 0.x minor versions change the generated code and options] → UniFFI is pinned exactly in both `Cargo.toml` and the bindgen tool, the generated sources are produced at build time and not committed, and an upgrade is a reviewed change running the whole test matrix.
- **R6** [JNA overhead or its native library size, about 0.2 MB per ABI **(unverified)**, is unwelcome to app developers] → Measured in task 4.10. The fallback is D1's hand-written JNI route, Android only.
- **R7** [A panic aborts the app despite D5, for example inside a `Drop` during unwinding, or in a JNA thread] → `panic = "unwind"` is checked in the build script, the Rust library has no known panic path, and the panic test covers the normal case. A double panic remains an abort, accepted.
- **R8** [Kotlin `ByteArray` chunks cost a copy] → The direct-buffer overload is documented as the fast path, and the copy is benchmarked.
- **R9** [Simulator-only bugs or device-only bugs on Apple (real device tests are not in CI)] → The same Rust code runs on both, and the arm64 device slice is built and linked in CI. A manual device test is listed in task 7.4.

## Migration Plan

This change is additive. Nothing existing changes behaviour, and no artifact is published. Rollback is removing `bindings/`, the two tox environments and the two CI jobs. The Rust, C and CPython code are untouched.

## Open Questions

1. **Consumers.** Is there a planned native Kotlin or Swift app (a recorder, a third-party integration)? The proposal assumes there will be. If not, the change can wait, or ship Kotlin only.
2. **Licence.** Will Prolifik offer the bindings under another licence (or an exception) for closed-source and App Store apps? Under GPL-2.0-or-later alone, App Store distribution is in doubt (D11).
3. **Foreign random source.** Should an app be able to supply an attested or hardware randomness source, as a separate, clearly labelled entry point? The default stays the OS generator.
4. **Distribution.** Maven Central coordinates and signing, and a remote Swift package (a root `Package.swift` or a separate repository with hosted XCFramework zips).
5. **Platform floors.** minSdk 24, iOS 15 and macOS 12 are assumptions. Should the `x86` Android ABI be added, and should watchOS, tvOS, visionOS or Mac Catalyst slices follow?
6. **JVM desktop artifact.** Should the JVM host builds become a published desktop artifact?
7. **Input form.** Should apps also be able to start from a cryptoconf and PEM keys instead of a device profile? That would be a Rust library change first.
8. **Numbering of §10.** The subsection's number depends on the order in which the Go, TypeScript and this change land.
9. **Interop suite location.** If the interop suite moves out of `reimplementations/c-language/`, should the golden-case generator use it instead of calling the Rust driver directly?
