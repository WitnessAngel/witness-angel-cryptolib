## 1. Prerequisites

- [ ] 1.1 Re-read the public API of `wa_flightbox`, `wa_flightbox_backend_rustcrypto` and `wa_flightbox_backend_conformance::test_support` as it stands when implementation starts, against the list in design.md Context. Update design D3 to D8 if it differs. Verify by compiling a scratch crate under the system temp folder that calls `DeviceProfile::load_from_cbor`, `CryptainerEncryptor::create_offloaded`, `encrypt_payload_chunk`, `finalize` and `write_cryptainer` with a custom `OutputSink`.
- [ ] 1.2 Re-check every fact marked unverified in design.md Context and D11, and correct design.md where it differs. The facts are:
  - UniFFI's licence and MSRV, and whether `#[uniffi::export]` expands under `#![deny(unsafe_code)]`;
  - whether UniFFI objects are `Sendable` in Swift;
  - the cargo-ndk version;
  - the NDK r30 minimum API level;
  - the stable Xcode version on `macos-26`;
  - the emulator action version.

  Verify that design.md has no "unverified" mark left for these items.

## 2. FFI workspace

- [ ] 2.1 Create the cargo workspace `bindings/rust_ffi/` with the crate `wa_flightbox_ffi` (`crate-type = ["cdylib", "staticlib", "lib"]`), path dependencies on `wa_flightbox` and `wa_flightbox_backend_rustcrypto`, UniFFI pinned exactly at 0.32.x, and `getrandom` 0.4. Add a `rust-toolchain.toml` pinning 1.96.1 with the Android and Apple targets, and a release profile with `panic = "unwind"`, `opt-level = "s"`, LTO, `codegen-units = 1` and `strip`. Verify that `cargo build --release` succeeds on the host and that a build script assertion fails when `panic = "abort"` is configured.
- [ ] 2.2 Add a script that compares the versions of the crates shared by `bindings/rust_ffi/Cargo.lock` and `reimplementations/rust/Cargo.lock`. Verify that it passes, and that it fails, naming the crate, on a lockfile edited to a different version.
- [ ] 2.3 Add `bindings/rust_ffi/deny.toml`: the embedded workspace's policy plus MPL-2.0, keeping the bans on `rand`, `openssl-sys` and `ring`. Verify that `cargo deny check` passes, and that it fails, naming the crate, when a dependency with a disallowed licence is added in a scratch copy (ffi spec, "Disallowed licence").
- [ ] 2.4 Add the `uniffi-bindgen` binary to the workspace, pinned to the same UniFFI version, and a script generating the Kotlin (with the `android` and `android_cleaner` options) and Swift sources into build directories, never committed. Verify that the script produces both sets of sources from a host build.
- [ ] 2.5 Add `#![deny(unsafe_code)]` to the FFI crate and a check that fails when the token `unsafe` appears in its hand-written sources. Verify that the check fails on a scratch `unsafe` block (ffi spec, "No hand-written unsafe code").

## 3. FFI crate

- [ ] 3.1 Implement `FlightboxError` with one variant per `ErrorKind`, each carrying the status name, description and location, a wildcard mapping to the internal error, and `From` conversions. Verify with a test that enumerates the 17 kinds and checks distinct variants and the Rust library's status names and descriptions (ffi spec, "Every category mapped").
- [ ] 3.2 Implement `Profile` (`Arc<DeviceProfile>`), the `Limits` and `Options` records with defaults, `DocumentFormat` and the suffix functions. Verify with tests of the defaults, of a CBOR depth of 65, and of the same verdicts and locations as the Rust library over every device profile sample of the shared test vectors (ffi spec, "Defaults", "CBOR depth above the format maximum", "Same verdicts as the Rust library", "Missing public key").
- [ ] 3.3 Implement the recursive `MetadataValue` and its conversion to the Rust `Value` and `Map`, and the WA-CBOR metadata form. Verify with tests of the duplicate key, the keyword map, a 15-byte UUID and the nesting limit, all rejected before any random draw (checked with a counting test hook) (ffi spec, metadata scenarios).
- [ ] 3.4 Implement `Encryptor` with its `Mutex` state machine (open, finished, failed, closed), the shared-buffer sink, `encrypt_payload_chunk` returning new payload bytes, `finalize` returning the remaining payload and the cryptainer, `close`, and poisoned-lock mapping to wrong-state. Verify with tests:
  - the chunked prefix-and-concatenation property for chunks of 1, 15, 16, 17 and 4099 bytes against the Rust library's own sink output;
  - inline output;
  - wrong-state after finalization, failure and close;
  - 1 GiB in 64 KiB chunks with the held memory measured (ffi spec, "Outputs returned to the caller", "Encryptor lifecycle").
- [ ] 3.5 Implement the OS platform hooks with `getrandom` and `SystemTime`, created and dropped within creation. Verify with tests that two runs give different `cryptainer_uid`, `key_ciphertext` and payload ciphertexts, and that a failing hook, injected through the test-support feature, gives the randomness error and no output (ffi spec, "Fresh secrets per cryptainer").
- [ ] 3.6 Add the `test-support` cargo feature: deterministic creation from a seed and start time with `DeterministicHooks`, and an entry point that panics inside an encryptor call. Add a release check that fails if the feature is enabled or if `nm` finds its symbols in a release library. Verify with the deterministic double-run test, and by running the release check against a test build, which must fail (ffi spec, "Deterministic run", "Release artifact without the test option", "No randomness parameter in release builds").
- [ ] 3.7 Add the panic, wiping and public-output tests:
  - the panic test asserts the internal error, then wrong-state;
  - the wiping test, under a recording global allocator, closes an encryptor after one chunk and scans released blocks for the run's symkeys, shards and HPKE ephemeral keys;
  - the output test searches the outputs of a deterministic run for every random value of at least 12 bytes.

  Verify that all three pass, and that the wiping test fails when wiping is disabled in a scratch build (ffi spec, "Panic contained", "Secrets stay in Rust").
- [ ] 3.8 Add the golden-case generator in `bindings/golden_cases/`, which drives the Rust test driver's `encrypt-cryptainer` over the cases of the ffi spec into a committed `cases.json`. Add a pytest freshness check, and a Rust replay test through the test-support build. Verify that the replay passes, and that the freshness check fails, naming the case, on a hand-altered file (ffi spec, "Golden cases reproduced", "Stale golden files").
- [ ] 3.9 Cross-compile release builds for every target of the ffi spec (Android through cargo-ndk with NDK r30 and explicit `-Wl,-z,max-page-size=16384`; Apple with `IPHONEOS_DEPLOYMENT_TARGET=15.0` and `MACOSX_DEPLOYMENT_TARGET=12.0`; Linux, macOS and Windows hosts). Verify that every build succeeds, and record the stripped size per target, with JNA's library for Android, for the README.
- [ ] 3.10 Add `--remap-path-prefix` for the workspace and the cargo home, and `SOURCE_DATE_EPOCH`, then build the Android and Apple release libraries twice from two directories. Verify that each pair is byte-identical (ffi spec, "Reproducible native libraries").
- [ ] 3.11 Add a Rust benchmark of the chunk path at 4 KiB, 64 KiB and 1 MiB chunks, comparing the FFI object with the Rust library alone. Verify that the overhead is recorded, and that it is below 5% at 64 KiB, or else revise design D3.

## 4. Kotlin library

- [ ] 4.1 Create the Gradle build `bindings/kotlin/` (Gradle 9.6, AGP 9.5.x, Kotlin 2.4.x, JDK 17, versions locked in a version catalog and Gradle dependency locking) with an Android library module and a JVM test module sharing sources. Generate the UniFFI Kotlin sources and use JNA 5.19.1 (`@aar` on Android). Verify that `./gradlew assemble` succeeds.
- [ ] 4.2 Write the Kotlin layer:
  - `Profile.load`;
  - `Encryptor.create` and `createOffloaded(OutputStream)`;
  - `encryptChunk(ByteArray, offset, length)` and `encryptChunk(ByteBuffer)`, the latter through a reusable direct buffer for heap input, zero-filled on close;
  - `finalize`, `FinishedCryptainer.writeTo` and `toByteArray`;
  - `encryptInOneCall`;
  - `Closeable`;
  - `MetadataValue` with `java.util.UUID`.

  Verify with JVM tests of the Kotlin spec scenarios "Offloaded encryption into streams", "Direct buffer input" and "Use after finalization".
- [ ] 4.3 Re-export the generated exceptions as the sealed `FlightboxException` hierarchy with status names, descriptions and locations. Propagate stream `IOException`s unchanged and enter the failed state. Map Kotlin argument errors to the invalid-argument exception. Verify with JVM tests of "Catching one category" and "Failing payload stream".
- [ ] 4.4 Write `CryptainerFiles` (suffix stripping and lowercase suffixes, `CREATE_NEW`, the payload file synced before the cryptainer file, cleanup on failure). Verify with JVM tests of "Files written in order", "No partial files" and "Existing output refused".
- [ ] 4.5 Package the cargo-ndk outputs for `arm64-v8a`, `armeabi-v7a` and `x86_64` into the AAR, with `minSdk 24` and `ndkVersion "30.0.16248370"`. Verify that the AAR lists the three ABIs with the library and JNA's `libjnidispatch.so`.
- [ ] 4.6 Add a Gradle `check` task that runs `llvm-readelf -l` on every 64-bit `.so` of the AAR and fails unless every LOAD segment is aligned to `2**14` and the `GNU_RELRO` end is 16 KB aligned. Verify that it passes on the AAR and fails on a library rebuilt with a 4 KB page size (Kotlin spec, "Alignment check").
- [ ] 4.7 Write `consumer-rules.pro` for JNA and the generated classes, and a test app built in release mode with R8 that creates and checks a cryptainer. Verify that the app's instrumented test passes (Kotlin spec, "Shrunk app").
- [ ] 4.8 Run the shared Kotlin test suite on the JVM against host libraries, including the golden-case replay (test-support build), the thread hand-off test, and the writing of OS-randomness cryptainers to an output directory. Add the pytest check that decrypts that directory with wacryptolib and the corpus key pools. Verify that both pass (Kotlin spec, "Golden cases from Kotlin", "Decryption of Kotlin outputs", "Encryptor handed between threads").
- [ ] 4.9 Run the same suite as instrumented tests on an x86_64 emulator of API 24 and on an API 35 image with 16 KB pages. Verify that both pass with no page size compatibility warning in the logcat (Kotlin spec, "16 KB page device").
- [ ] 4.10 Measure the JVM-side cost per chunk call (JNA call, copies) at 4 KiB and 64 KiB chunks, with `ByteArray` and direct buffers. Verify that the figures are recorded in the Kotlin README, and revise design R6 if JNA exceeds 10% of the chunk time at 64 KiB.

## 5. Swift library

- [ ] 5.1 Write the XCFramework script: static libraries for iOS arm64, the iOS simulator (arm64 and x86_64 merged with `lipo`) and macOS (arm64 and x86_64 merged), the generated header and module map, then `xcodebuild -create-xcframework`. Verify that the script fails when a slice is missing, and that `vtool -show-build` reports iOS 15.0 and macOS 12.0 for every slice (Swift spec, "Minimum OS version").
- [ ] 5.2 Write `bindings/swift/Package.swift` (swift-tools-version 6.0, platforms `.iOS(.v15)` and `.macOS(.v12)`, a `binaryTarget(path:)` and a Swift target with the generated and hand-written sources). Verify that `swift build` succeeds on macOS.
- [ ] 5.3 Write the Swift layer:
  - `Profile.load`;
  - `Encryptor.create` and `createOffloaded`, writing to a `FileHandle` or a throwing closure;
  - `encryptChunk(Data)` and `encryptChunk(UnsafeRawBufferPointer)`;
  - `finalize`, `FinishedCryptainer.data` and `write(to:)`;
  - `encryptInOneCall`;
  - `close()` and `deinit`;
  - `MetadataValue` with `Foundation.UUID`;
  - `Sendable` conformances.

  Verify that it compiles without warnings in Swift 6 mode with complete concurrency checking, and with tests of "Offloaded encryption into file handles", "Slices of Data", "Use after finalization" and "Encryptor used from several tasks".
- [ ] 5.4 Extend the generated error enum with `LocalizedError`, status names and locations. Propagate the caller's errors unchanged and enter the failed state. Ensure that every exported function throws instead of trapping. Verify with tests of "Matching one category" and "Failing payload destination".
- [ ] 5.5 Write the Swift file helper (suffix stripping and lowercase suffixes, exclusive creation, the payload file synchronized before the cryptainer file, removal on failure). Verify with tests of "Files written in order" and "No partial files".
- [ ] 5.6 Audit the symbols linked from the XCFramework and the Swift layer against Apple's required-reason API list, and write `PrivacyInfo.xcprivacy` accordingly. Verify that the manifest is in the package and that `xcodebuild` of the test app reports no privacy manifest issue.
- [ ] 5.7 Run the Swift test suite on macOS, including the golden-case replay (test-support build) and the writing of OS-randomness cryptainers decrypted by the pytest check of task 4.8. Verify that both pass (Swift spec, "Golden cases from Swift", "Decryption of Swift outputs").
- [ ] 5.8 Run the test suite on an iOS simulator with `xcodebuild test`, and build and link a test app for an iOS device. Verify that the tests pass and that the device build links (Swift spec, "App build for a device and a simulator").

## 6. Tox and CI

- [ ] 6.1 Add the tox environment `kotlin_flightbox`, which runs:
  1. the host build;
  2. the Rust FFI tests;
  3. the binding generation;
  4. the Gradle JVM tests;
  5. the golden freshness and decryption pytest checks.

  Verify with `tox -e kotlin_flightbox` on Linux.
- [ ] 6.2 Add the tox environment `swift_flightbox` (macOS only), which runs the host build, the Rust FFI tests, `swift test`, and the pytest checks. Verify with `tox -e swift_flightbox` on macOS.
- [ ] 6.3 Add the CI job `kotlin-flightbox` on `ubuntu-latest`:
  - JDK 17, the Android SDK and NDK r30, KVM;
  - `cargo deny`, the lockfile comparison and the no-unsafe check;
  - the tox environment;
  - the AAR build with the alignment check and the release-symbol check;
  - the emulator tests on API 24 and on the API 35 16 KB image;
  - the R8 test app.

  Verify that the job passes on a pull request.
- [ ] 6.4 Add the CI job `swift-flightbox` on `macos-26`:
  - the tox environment;
  - the XCFramework build with the slice and release-symbol checks;
  - the simulator tests;
  - the device link;
  - the reproducibility double build of task 3.10 for the Apple targets.

  Verify that the job passes on a pull request.

## 7. Documentation and validation

- [ ] 7.1 Write `bindings/README.md`: the architecture and the reason for bindings over reimplementations, the native builds, the measured sizes of task 3.9, the licence situation of design D11, and secret hygiene as stated in design.md. Verify that every command in it runs as written.
- [ ] 7.2 Write `bindings/kotlin/README.md`: installing from a local build, a complete offloaded example with `CryptainerFiles`, threading, exceptions, the benchmark figures of task 4.10, and the test commands. Verify that the example compiles in the JVM test module.
- [ ] 7.3 Write `bindings/swift/README.md`: adding the local package, a complete offloaded example, concurrency, errors, and the test commands. Verify that the example compiles in the Swift test target.
- [ ] 7.4 Run the Kotlin instrumented tests on one physical arm64 Android device, with 16 KB pages if available, and the Swift tests on one physical iPhone. Verify by recording the devices and results in the READMEs; this is a manual step, not run in CI.
- [ ] 7.5 Add to `docs/flightbox_specifications/flightbox_encryptor_specification.md` a subsection "Kotlin and Swift bindings (over the Rust library)" after the last implementation-profile subsection of section 10, numbered after it. Add a sentence under the table of notes for new reimplementations, found by its heading. Verify that the section numbering and the internal links of the specification are consistent.
- [ ] 7.6 Add the CHANGELOG entry. Verify that it names the three capabilities, the `bindings/` tree and the two tox environments.
- [ ] 7.7 Run `openspec validate add-kotlin-swift-flightbox-bindings --strict`. Verify that it reports the change as valid.
