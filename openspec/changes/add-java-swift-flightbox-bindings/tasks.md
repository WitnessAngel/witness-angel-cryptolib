## 1. Prerequisites and re-checks

- [x] 1.1 Re-read the public API of `wa_flightbox`, `wa_flightbox_backend_rustcrypto` and `wa_flightbox_backend_conformance::test_support` listed in design.md (Context) at the current state of `add-rust-flightbox-encryptor`, and record any difference in design.md; verified when every listed item is found, or the design is updated
- [x] 1.2 Re-check every fact marked unverified in design.md and record the result with its source there:
  - the NDK r30 minimum API level (`meta/platforms.json`);
  - the names of the `jni` 0.22 array region functions that replace the deprecated `Env` ones;
  - whether JDK 17 accepts `--enable-native-access=ALL-UNNAMED`;
  - whether Kotlin reads JSpecify annotations from a `compileOnly` dependency;
  - the Android emulator images with 16 KB pages, and the emulator action version;
  - the Xcode version on `macos-26`, and JDK 25 as the current LTS;
  - `java.nio.file` being API 26, JSpecify 1.0.0 and its licence, and JEP 421;

  verified when no "unverified" mark remains without a recorded check or a stated reason
  - _Swift and Xcode facts re-checked on 2026-11-23 with the Swift layer: the Xcode table of developer.apple.com (Xcode 27.2 with Swift 6.4, Xcode 26.6 with Swift 6.3 and iOS 15), the default Xcode 26.6 and the iPhone 17 simulators of the `macos-26` image, and the privacy mark of D15, checked off a Mac (design.md, Implementation notes of the Swift layer). The Xcode behaviours listed there stay unverified, for lack of a Mac._
- [x] 1.3 Build on the assumptions recorded under Open Questions of design.md for questions 1, 4, 5 and 6 (the reading of "thin", checked exceptions, the Java bytecode level, the platform floors), which change what gets built, the author having asked on 2026-11-22 that the implementation proceed without further questions; if the author answers otherwise, update the specs and the design accordingly; verified when each assumption or answer is recorded in design.md

## 2. FFI workspace and binding core

- [x] 2.1 Create the cargo workspace `bindings/rust_ffi/`:
  - the crate `wa_flightbox_ffi` (`cdylib`, `staticlib`, `rlib`; features `c-abi`, `jni`, `test-support`) with path dependencies on the Rust library;
  - a release profile with `panic = "unwind"`, `opt-level = "s"`, LTO and one codegen unit, and a build script asserting `panic = "unwind"`;
  - `rust-toolchain.toml` pinning 1.96.1 with the Android and Apple targets;
  - `deny.toml`, the embedded policy unchanged.

  Verified by `cargo build`, `cargo test` and `cargo deny check` passing
- [x] 2.2 Run the lockfile comparison script `bindings/scripts/compare_locked_crate_versions.py` (shared with the WebAssembly bindings, which create it; write it if it is missing) on `bindings/rust_ffi/Cargo.lock`, comparing the versions of the crates it shares with `reimplementations/rust/Cargo.lock`; verified by it passing on the real lockfiles and failing, naming the crate, on a copy with one shared version changed
- [x] 2.3 Implement `Status` in `binding_core`, with explicit discriminants equal to `wa_status_t`, the mapping from `ErrorKind` (wildcard to internal error), names and descriptions; verified by unit tests comparing the values with the constants parsed from the C header and covering the 17 known kinds
- [x] 2.4 Implement profile loading with limits, and options, over the Rust library, the profile shared by `Arc`; verified by unit tests for default and custom limits, out-of-range limits and slice sizes refused before any loading, and a profile released before its encryptor
  - _Without `Arc`: the library's encryptor keeps no reference to its profile, so the profile is held by value (design.md, Implementation notes, "D5 and task 2.4")._
- [x] 2.5 Implement the encryptor state machine (`Open`, `Finished`, `Failed` under a `Mutex`) and the pull model; verified by unit tests:
  - the concatenated outputs equal the Rust library's sink output for chunk sizes 0, 1 and 4099, inline and offloaded;
  - the pending output stays bounded over a 64 MiB payload;
  - use after finish or close, a contended call, and a poisoned mutex give the wrong-state status
- [x] 2.6 Implement the operating-system platform hooks (`getrandom` 0.4, `SystemTime`) used only during creation, a `getrandom` error mapping to the randomness-failure status; verified by a unit test that two creations from one profile differ, and that the cryptainer's time fields are within a second of the system clock
- [x] 2.7 Implement metadata decoding from WA-CBOR bytes under the profile's CBOR depth limit; verified by unit tests for a valid map, a non-map top level, a keyword map, a float (unsupported type) and nesting beyond the limit
  - _A keyword map gives the decoding error, as the code of the Rust library does and against its doc comment; the ffi and Swift specs were corrected (design.md, Implementation notes, task 1.1)._
- [x] 2.8 Implement the per-encryptor scratch buffer, wiped after each call, and the wiping of secrets on release in every state; verified by a test under a recording allocator showing no freed block holding key or chunk bytes
- [x] 2.9 Add `#![deny(unsafe_code)]` at the crate root, `#[allow(unsafe_code)]` only on `c_abi` and `jni_edge`, the `clippy::undocumented_unsafe_blocks` lint as an error, and a check failing when `unsafe` appears outside those two modules; verified by clippy passing and the check failing on a deliberately misplaced `unsafe` block

## 3. Native edges, test support, golden cases and native builds

- [x] 3.1 Implement the C ABI (`wa_ffi_` prefix, `int32_t` status returns, location buffer, lent outputs, `catch_unwind` in every function) and add the cbindgen configuration and the committed `include/wa_flightbox_ffi.h`, with a freshness check; verified by the check passing, and failing after a signature change without regeneration
- [x] 3.2 Write the C ABI tests in Rust (null arguments, lent output lifetimes, every status, panic containment through the test-support panic entry point) and run them under `cargo +nightly miri test`; verified by both runs passing
- [ ] 3.3 Implement the JNI edge: `JNI_OnLoad` registering the methods of `org.witnessangel.flightbox.NativeBridge` with `native_method!`, the exception class cached as a `GlobalRef`, and an `ErrorPolicy` mapping panics to the internal-error status; verified by `cargo clippy --features jni` passing, and by the Java tests of 4.10 including a wrapper with a mismatched native declaration that fails at load
  - _Implemented: the edge, the native method list of design.md (Implementation notes, "D10: the native methods") and the test-support natives. `cargo clippy --all-targets --features jni` (and with `c-abi,jni,test-support`) passes with `-D warnings`. A scratch JVM check without Gradle (JDK 21, `-Xcheck:jni`, no warning) passed 37 checks on a test-support library and 31 on a release library, and a mismatched `NativeBridge` failed at `System.load` with `NoSuchMethodError`. Remaining: the Java tests of 4.10._
- [ ] 3.4 Implement the JNI chunk inputs (`byte[]` ranges copied in windows of at most 64 KiB into the scratch buffer, direct `ByteBuffer`s read in place) and the outputs as new `byte[]` or `null`; verified by the Java tests of 4.7
  - _Implemented. The JVM smoke check of 3.3 checked these points:_
    - _deterministic runs through the array and the direct buffer entries gave the same bytes;_
    - _a 150,000-byte array chunk was copied in three windows, and an empty chunk gave `null`;_
    - _the 64 KiB scratch buffer held only zeros after a copied chunk;_
    - _ranges beyond the array or the buffer, a negative offset, and a heap buffer given to `encryptChunkFromDirectBuffer` gave the invalid-argument status._

    _Remaining: the Java tests of 4.7._
- [x] 3.5 Implement the `test-support` feature on both edges (deterministic creation from a seed and a start time with `DeterministicHooks`, a panic entry point, a live-object counter, the `#[used]` marker string, `"test_support": true` in the build information); verified by a Rust test reproducing a Rust test driver output byte for byte
- [ ] 3.6 Add the release check (feature disabled, marker string absent, no `wa_ffi_test_` symbol under `nm`) to the native build scripts; verified by it passing on a release build and failing on a test-support build, for an Android `.so`, a desktop library and an Apple static library
  - _Implemented in `build_native_libraries.sh` (`check-release`, `check-test-support`, run after every build). Passing on release and failing on test-support builds: the three Android libraries, the Windows DLL and `.lib`, the Linux `.so` and the Linux C ABI `.a` (WSL). The Apple slices are built by the script on macOS only, and no macOS host was available. Remaining: the Apple static libraries._
- [x] 3.7 Extend the shared golden cases of `bindings/golden_cases/` (design D16; `generate_golden_cases.py`, `cases.json` and `test_golden_cases_fresh.py`, created by the WebAssembly bindings, or written here in the same format if they are missing) with the `metadata_description` field, without changing any existing field or case, and add the Rust FFI replay test; verified by the freshness check and the replay passing, and by the WebAssembly bindings' golden case tests still passing on the regenerated file
- [x] 3.8 Write `bindings/rust_ffi/build_native_libraries.sh` for the three Android ABIs (NDK clang linker, explicit `max-page-size=16384`) and the host desktop library, and an alignment check with `llvm-readelf -l` (LOAD alignment `2**14`, 16 KB-aligned `GNU_RELRO` end); verified by the check passing on the 64-bit libraries
- [ ] 3.9 Measure the stripped release library size per Android ABI, per desktop platform and per Apple slice, and that of a C library build for `arm64-v8a`, and record them in `bindings/README.md`; verified by the recorded table
  - _Measured and recorded: the three Android ABIs, `windows-x86_64` and `linux-x86_64`, release and test-support, and a C library build for `arm64-v8a` (189,960 bytes, against 766,704 for the Rust library). Remaining: the Apple slices and the macOS and `linux-aarch64` desktop libraries, for lack of those hosts._
- [ ] 3.10 Check reproducibility: two clean Android builds and two clean Apple builds from different directories give identical native libraries; verified by the comparison in CI, or by a recorded finding and a fix for any difference
  - _Android: builds from two directories first differed, cargo hashing the absolute paths of the library crates into their metadata. The finding and its fix, a build from a staged workspace, are recorded in design.md (Implementation notes, "D15 and task 3.10"). Two clean builds in directories of different depths then gave identical libraries for the three ABIs, through `build_native_libraries.sh check-reproducibility --android` on Windows; the Linux desktop library was compared the same way in WSL. Remaining: the Apple double build on macOS, and the comparison in CI (task 7.3)._
- [x] 3.11 Benchmark, in Rust, chunk encryption through the binding core against the Rust library directly, at 4 KiB, 64 KiB and 1 MiB chunks; verified by the recorded figures showing the overhead, expected below 5 % at 64 KiB

## 4. Java wrapper, Android library and desktop natives

- [ ] 4.1 Create the Gradle build in `bindings/java/` (wrapper for Gradle 9.6, version catalog with AGP 9.5.1 and JSpecify 1.0, dependency locking, the modules of design D6); verified by `./gradlew help` and `./gradlew dependencies --write-locks` succeeding and the lock files committed
- [ ] 4.2 Write the public API of design D11 in `flightbox`, settling the final names, with `@NullMarked` in `package-info.java`, Javadoc on every public member, and `--release 11`; verified by compilation, by a test reading class file version 55 from every class, and by Javadoc building without warnings
- [ ] 4.3 Implement the library loader (Android through `java.vm.name`, then the system property, `System.loadLibrary`, and extraction from the natives JAR into a private directory); verified by JVM tests for each source, and for the missing-library error naming the three places tried
- [ ] 4.4 Implement `FlightboxException` and `FlightboxStatus`; verified by a test comparing every constant's name and description with the native ones, and by the error-location and status tests of the Java spec
- [ ] 4.5 Implement `DeviceProfile`, `EncryptorLimits`, `EncryptorOptions` and `DocumentFormat`; verified by tests for loading, the `withX` copies, the defaults equal to the native ones, and the suffix constants checked against native
- [ ] 4.6 Implement `CryptainerEncryptor` (synchronized methods, `close()` zeroing the handle, the inline and offloaded variants, `finish()`, `encryptInOneCall`) and the reclamation through `PhantomReference` and a `ReferenceQueue` drained at each creation; verified by tests of the lifecycle, of `close()` racing with chunk calls from several threads, and of a forgotten encryptor released at a later creation (test-support live-object counter)
- [ ] 4.7 Implement the chunk inputs (`byte[]` with ranges, direct, heap and read-only `ByteBuffer`s, `InputStream`) and the payload `OutputStream` writes, an `IOException` failing the encryptor; verified by tests that every input form gives the same bytes, that read-only buffers' window arrays are zero-filled, and the failed-state scenario of the Java spec
- [ ] 4.8 Implement `CryptainerMetadata` with its deterministic WA-CBOR encoder; verified by tests equal to the golden metadata bytes, and by the refusal of unsupported types (with the path) and of cyclic or 65-level structures
- [ ] 4.9 Implement `CryptainerFiles`; verified by tests of the naming and suffix stripping in any letter case, exclusive creation, the payload file synced before the cryptainer file, and no partial files after a failing source
- [ ] 4.10 Add the `flightbox-test-support` module and the JVM test suite (golden case replay, every Java spec scenario), run on JDK 11 and JDK 25 and once under `-Xcheck:jni`; verified by `./gradlew :flightbox:check` passing in each configuration with no `-Xcheck:jni` warning
- [ ] 4.11 Build the `flightbox-android` AAR (`minSdk 24`, `compileSdk 37`, NDK r30, three ABIs, the shared sources, `consumer-rules.pro`, Android lint with `NewApi` as an error) with the alignment check of 3.8 wired into `check`; verified by `./gradlew :flightbox-android:check` and a listing of the AAR showing the three libraries and no desktop library
- [ ] 4.12 Benchmark the Java wrapper on the JVM for `byte[]` and direct `ByteBuffer` chunks at 4 KiB, 64 KiB and 1 MiB, against the Rust figures of 3.11; verified by the figures recorded in `bindings/java/README.md`
- [ ] 4.13 Add `android-test-app` with the instrumented tests (golden cases, outputs written with their `manifest.json` for the pytest check `bindings/tests/test_binding_outputs_decryption.py`, lifecycle) and an R8 release build using only the consumer rules; verified by the tests passing on an API 24 emulator and on a 16 KB page emulator of the latest stable API level, and by the R8 build creating a cryptainer
- [ ] 4.14 Build the `flightbox-natives-desktop` JAR from the host library, or from `WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR`, with the resource layout of design D10 and the ProGuard rules under `META-INF/proguard/`; verified by a JVM test loading from the JAR alone
- [ ] 4.15 Add the `kotlin-usage-check` module (Kotlin 2.1 or later, `allWarningsAsErrors`, the README's Kotlin example, `use {}`, property access, and a compile-failure test for a nullable argument); verified by the example compiling and running, and the failure test failing to compile as expected

## 5. Swift layer and Apple packaging

- [ ] 5.1 Write `bindings/swift/build_xcframework.sh` (static libraries for the iOS device, merged iOS simulator and merged macOS slices with iOS 15 and macOS 12 deployment targets, the header and module map `CWAFlightboxFFI`, `xcodebuild -create-xcframework`, a `vtool -show-build` check, the release check of 3.6); verified by the script failing when a slice is missing or has another minimum OS, and passing otherwise
- [ ] 5.2 Write `Package.swift` (tools version 6.0, a `binaryTarget(path:)`, the `WAFlightbox` target in the Swift 6 language mode, `.iOS(.v15)` and `.macOS(.v12)`); verified by `swift build` passing without warnings
- [ ] 5.3 Implement `DeviceProfile`, the limits and options structs, `FlightboxStatus` and `FlightboxError`; verified by tests of loading, the defaults, and statuses, names, descriptions and locations equal to the native ones
- [ ] 5.4 Implement `CryptainerEncryptor` (an `NSLock`, `FileHandle` and closure outputs, `ContiguousBytes` input read in place, `finish()`, `close()`, `deinit`) and the one-call operation, with the lint step refusing `!`, `try!`, `fatalError` and `precondition` in `Sources/`; verified by tests of the Swift spec scenarios (slices of `Data`, use after finish, failing closure, several tasks) and the lint passing
- [ ] 5.5 Implement `MetadataValue` with its literal conformances and WA-CBOR encoder, and the file helper; verified by tests equal to the golden metadata bytes, the keyword map refused, and the file naming, ordering and cleanup scenarios
- [ ] 5.6 Add `PrivacyInfo.xcprivacy`, after auditing the symbols the XCFramework links against Apple's required-reason API list; verified by the audit recorded in `bindings/swift/README.md` and the manifest declaring every reason found
  - _Audit done off a Mac on 2026-12-08, with `bindings/swift/audit_required_reason_apis.py` on the five Apple static libraries (LLVM 22 `llvm-nm`, every member read): one hit, `fstat`, declared as `C617.1`; recorded in `bindings/swift/README.md` with its limits (libraries never linked, call site not traced, `clock_gettime`). Not ticked: Xcode's privacy report of an archived app, which needs a Mac, is the check left._
- [ ] 5.7 Run the Swift tests (golden case replay, every Swift spec scenario) on macOS and on an iOS simulator through `xcodebuild test`, link an arm64 iOS device build, and run the shared pytest check `bindings/tests/test_binding_outputs_decryption.py` on the cryptainers that the macOS run writes into `WA_BINDING_OUTPUTS_DIR` with their `manifest.json`; verified by all of them passing

## 6. Java host tools in the interop suite

- [ ] 6.1 Extend the interop support module, keeping what the Go and WebAssembly changes added to it (implementation `go`, the target architecture in a build's identity, `.mjs` launchers): the implementation `java`, the `subcommands` list of `build-info` (absent meaning all), and a helper skipping a test for a build that lacks a subcommand it needs; verified by the suite giving the same results as before for the builds already supported
- [ ] 6.2 Make the build discovery accept the `.bat` launchers on Windows; verified by an interop support test on Windows finding a directory holding only `.bat` launchers
- [ ] 6.3 Write the Java host tools in `flightbox-host-tools` (`wa_flightbox_test_driver` with `build-info`, `load-profile` and `encrypt-cryptainer`; `wa_flightbox_encrypt_file_cli` with the C CLI's rules) and install them with the `application` plugin (start scripts with `--enable-native-access=ALL-UNNAMED` where accepted and `-XX:TieredStopAtLevel=1`); verified by the interop suite passing with the Java tools, the Rust host tools and a C build together, parity included, and the primitive tests reported as skipped for the Java build only
- [ ] 6.4 Measure the interop suite's duration with and without the Java build and record it in `bindings/java/README.md`; verified by the recorded figures, a follow-up being proposed if the run exceeds 15 minutes

## 7. tox, CI and device checks

- [ ] 7.1 Add the tox environment `java_flightbox` running the steps of design D17; verified by `tox -e java_flightbox` passing on Linux and on Windows
- [ ] 7.2 Add the tox environment `swift_flightbox`; verified by `tox -e swift_flightbox` passing on macOS
- [ ] 7.3 Add the CI jobs `java-flightbox`, `java-flightbox-hosts` (`ubuntu-24.04-arm`, `macos-26`, `windows-latest`) and `swift-flightbox` of design D17, with cbindgen 0.29.4, `cargo deny`, the lockfile comparison, the `unsafe` placement check, Miri, the emulator tests and the reproducibility checks; verified by all jobs passing on the change's pull request
- [ ] 7.4 Run the Android test app on one physical arm64 phone and the Swift tests on one physical iPhone, and record the models and OS versions in the READMEs; verified by the recorded results

## 8. Documentation

- [ ] 8.1 Write `bindings/README.md` (architecture, the reasons for bindings over reimplementations, the conventions of design D20, native builds and sizes, aborts on double panic or small allocation failure, secret hygiene, licence situation); verified by review against design D19
  - _The native layer's sections are written: architecture, edge conventions, native builds and sizes, checks, aborts, secret hygiene and licence, plus the `metadata_description` format. Remaining: the Java and Swift parts as those layers land, and the review._
- [ ] 8.2 Write `bindings/java/README.md` (local installation, complete Java and Kotlin offloaded examples, threading, exceptions, closing and reclamation, JDK 24+ native access, Android notes, benchmark figures); verified by the Kotlin example being the one compiled by `kotlin-usage-check` and the Java example by a test
- [x] 8.3 Write `bindings/swift/README.md` (Swift package use, a complete example, concurrency, errors, the privacy manifest audit); verified by the example being compiled by the Swift tests
  - _`ReadmeExampleTests` (the README example is the compiled one, and it runs) passed in `swift test` on Linux, Swift 6.4.3, through `build_and_test_swift_bindings.sh` (2026-12-08)._
- [x] 8.4 In `docs/flightbox_specifications/flightbox_encryptor_specification.md`, found by heading: create the §10 subsection "Bindings over the Rust library" after the last implementation profile subsection, or add this change's paragraph if the WebAssembly bindings created it, and add a sentence under the table of "Notes for new reimplementations"; verified by the Sphinx `doc` tox environment building without warnings
  - _Subsection 10.5 gained a Java and Swift paragraph, and 10.6 a sentence under its table. `tox -e doc` (WSL, `-W`) builds without warnings, but the specification is not in the Sphinx tree (no `toctree` entry), so that build does not read it._
- [ ] 8.5 Add a CHANGELOG entry for the Java and Swift bindings; verified by review
  - _Entry written under Development, before the Go one. Not ticked: it needs the review, and it describes the Java wrapper and the Java host tools, which are not finished (tasks 4 and 6)._

## 9. Validation

- [ ] 9.1 Run `openspec validate add-java-swift-flightbox-bindings --strict`; verified by it reporting the change as valid
  - _Passes after groups 1 to 3 (2026-11-23). It is to be run again when the change is complete._
