## Context

See proposal.md (Why) for the motivation, including the part that is an assumption, and the author's two decisions of 2026-11-22 that frame this change. Those decisions close two routes: Java, Kotlin or Swift reimplementations, and a Kotlin library. This design only settles how to do the bindings well.

Facts marked **(verified)** were checked on 2026-11-22 against the source named. Facts marked **(verified by the obsolete change)** were checked the same day by `add-kotlin-swift-flightbox-bindings` and are reused as such. Facts marked **(unverified)** come from memory or from secondary sources, and task 1.2 re-checks them before they are relied on. Facts marked **(checked 2026-11-23)** were re-checked by task 1.2 against the source named; "Implementation notes (2026-11-23)" at the end of Decisions lists every mark and its outcome.

**The Rust library** (`ports/reimplementations/rust/`, change `add-rust-flightbox-encryptor`, implemented, not archived; read in the worktree):
- `wa_flightbox` is `no_std`, `#![forbid(unsafe_code)]`, and generic over a `CryptoBackend` trait. `wa_flightbox_backend_rustcrypto` is the pure-Rust default backend.
- `wa_flightbox_backend_conformance::test_support::DeterministicHooks` is the splitmix64 generator and incrementing clock of the test drivers. It depends on `serde_json`, which is acceptable for a test-only feature.
- The API used here:
  - `DeviceProfile::load_from_cbor(&[u8], &EncryptorLimits)`;
  - `CryptainerEncryptor::<B, S>::create`, or `create_offloaded(.., payload_ciphertext_sink: S)`;
  - `encrypt_payload_chunk(&[u8])`, then `finalize(self) -> FinishedCryptainer` and `write_cryptainer(&mut impl OutputSink)`;
  - `EncryptorLimits::new(usize, usize, usize)`, which checks the ranges 1..=64, 8..=64 and 2048..=8192 in multiples of 8;
  - `EncryptorOptions { document_format, payload_processing_slice_size }`, the slice size being a multiple of 16 of at least 16;
  - `decode_document_from_cbor`, `DocumentFormat::cryptainer_suffix()` and `OFFLOADED_PAYLOAD_SUFFIX`.
- `PlatformHooks` (`fill_random`, `unix_time_in_ten_thousandths_of_second`) is borrowed only during creation, where every random draw happens (encryptor specification §6.8). `OutputSink::write(&[u8]) -> Result<(), SinkError>` is the only output path.
- `ErrorKind` has 17 variants, `#[non_exhaustive]`, with `ALL`, `status_name()` and `description()`. `Error` adds a location. The order of `ALL` is that of the C status codes.
- Small internal allocations abort on failure, and only caller-sized buffers report `OutOfMemory` (Rust README, "Allocation failures and panics").
- The workspace `[profile.release]` has `panic = "abort"`, `opt-level = "s"`, LTO and one codegen unit. `deny.toml` allows MIT, Apache-2.0, BSD-3-Clause, ISC, Unicode-3.0, Unlicense and GPL-2.0-or-later, and bans `rand`, `openssl-sys` and `ring`. The toolchain is pinned to 1.96.1, MSRV 1.87, edition 2024.

**The C library** (`ports/reimplementations/c-language/include/wa_flightbox/`, read in the worktree):
- A public C99 API with opaque `wa_device_profile_t` and `wa_cryptainer_encryptor_t`, status returns (`wa_status_t`, 0 for success, 17 error values), and a caller buffer for error locations.
- Output goes through `wa_output_sink_t` callbacks. Memory, randomness and the clock come from a `wa_platform_hooks_t` that must outlive every object.
- Limits (`WA_MAX_*`) and document formats are **compile-time** macros, not run-time options.
- The crypto backend is Mbed TLS 3.6.8, plus the vendored mlkem-native, or wolfCrypt 5.8.4 (GPL-3.0). CMake fetches the Mbed TLS archive at configure time unless `WA_USE_SYSTEM_CRYPTO_LIBRARIES=ON`.
- It is tested with sanitizers, out-of-memory sweeps and libFuzzer, but its decoder and validators are memory-unsafe code.
- Symbols are prefixed `wa_`. Measured on Cortex-M4: `wa_flightbox` 23 KB, mlkem-native 8 KB and the minimal mbedcrypto 40 KB of text (C README).

**The interop suite** (`ports/reimplementations/c-language/tests/interop/`, read in the worktree):
- It finds builds through `WA_FLIGHTBOX_C_BUILD_DIR`, a list separated by `os.pathsep`. Each build is a directory holding `wa_flightbox_test_driver` and `wa_flightbox_encrypt_file_cli`, or `.exe`.
- `build-info` gives `implementation` (absent means C), `backend` and `document_formats`. Builds are identified by `(implementation, backend)`, and the parity tests compare one build per identity.
- The driver's subcommands are `build-info`, `symmetric-encrypt`, `hpke-seal`, `ml-kem-encapsulate`, `cbor-decode`, `serialize`, `wrap-key`, `load-profile` and `encrypt-cryptainer` (`--profile --input --output-cryptainer [--output-payload] [--format] [--metadata] [--chunk-size] [--seed] [--time]`). Six of them exercise internal primitives, which neither the binding nor the public Rust API exposes.
- `test_c_flightbox_cli_files.py` checks the CLI's file rules: forced replacement through temporary files, deletion on failure, refusal of outputs that are inputs under another path or a hard link, stdin used once, and strict chunk sizes.

**Routes from the JVM to native code:**
- **jni crate** (verified: crates.io API and docs.rs for 0.22.4):
  - 0.22.4, released 2026-03-16, MIT OR Apache-2.0, MSRV 1.85;
  - `EnvUnowned::with_env` wraps the closure in `catch_unwind`, and an `ErrorPolicy` maps errors and panics to Java exceptions;
  - `register_native_methods` is `unsafe fn`, and `native_method!` builds compile-time type-checked `NativeMethod`s;
  - `get_direct_buffer_address` is safe but returns a raw pointer, and `new_direct_byte_buffer` is `unsafe`;
  - `byte_array_from_slice` is safe;
  - the `Env` array region and element functions are deprecated since 0.22.0, the replacements being on the array types: `JPrimitiveArray::get_region(&self, env, start, buf)`, `set_region(&self, env, start, buf)` and `len(&self, env)`, `Env::get_byte_array_region` carrying the note "use JByteArray::get_region instead" **(checked 2026-11-23: the jni 0.22.4 sources from crates.io, `src/objects/jprimitive_array.rs` and `src/env.rs`; Context7 has no entry for jni-rs)**.
- **Foreign Function and Memory API**: final in JDK 22 (JEP 454) **(verified: openjdk.org)**. Android does not offer it: `developer.android.com/reference/java/lang/foreign/package-summary` returns 404 **(verified)**, and PanamaPort, a third-party reimplementation for Android 8.0 (API 26) and later, exists to fill that gap **(verified: its GitHub page)**.
- **uniffi-bindgen-java** (IronCore Labs; verified: docs.rs for 0.5.2):
  - 0.5.2 of 2026-09-24, over UniFFI 0.32;
  - it generates FFM code, needs Java 22 or later, and on Android needs the PanamaPort runtime dependency and API 26 or later;
  - it describes itself as "currently unstable", most changes being expected to bump the minor version.
- **JNA**: 5.19.1, LGPL-2.1-or-later or Apache-2.0, with a native `libjnidispatch` per platform **(verified by the obsolete change)**.
- **JDK 24 and later**, JEP 472 **(verified: JEP text through search results; the JEP page returned 403)**:
  - `System.load`, `System.loadLibrary` and the binding of `native` methods are restricted operations, which print a warning unless native access is enabled, with `--enable-native-access=ALL-UNNAMED`, or with `Enable-Native-Access: ALL-UNNAMED` in the manifest of an executable JAR;
  - a later release is to deny them by default;
  - FFM is restricted the same way, and so is JNA, which goes through JNI. No route avoids this.
- **Rust 1.81**: a panic unwinding out of an `extern "C"` (or `extern "system"`) function aborts the process **(verified: the 1.81.0 release notes)**. `catch_unwind` needs `panic = "unwind"`.

**Android** (verified on developer.android.com unless noted):
- `java.lang.ref.Cleaner` is API 33. `Reference.reachabilityFence` is API 28. The `reachabilityFence` API note states that enclosing every access in `synchronized (this)` blocks also ensures reachability.
- NDK r30 (clang-r574158c, sysroots up to API 37) **(verified: the r30 changelog)**. Its NDK version string `30.0.16248370` comes from the obsolete change. The NDK minimum API is 21 and the maximum 37 **(checked 2026-11-23: `meta/platforms.json` of the installed NDK, whose `source.properties` gives `Pkg.Revision = 30.0.16248370`)**.
- 16 KB pages **(verified by the obsolete change)**:
  - apps targeting API 35 or higher must support them on 64-bit devices, and Google Play blocks non-compliant updates from 2027-02-01;
  - NDK r28 and later align to 16 KB by default, and the `GNU_RELRO` end must be aligned too;
  - AGP 8.5.1 or later packages libraries uncompressed and aligned.
- AGP 9.5.1 (Gradle 9.6.0, JDK 17 to run) **(verified by the obsolete change)**.
- Rust targets `aarch64-linux-android`, `armv7-linux-androideabi` and `x86_64-linux-android` are tier 2 **(verified by the obsolete change)**.
- `java.nio.file` is API 26 **(checked 2026-11-23: developer.android.com, the package reference)**, so a minSdk 24 library uses `java.io.File`.

**Kotlin** (verified: kotlinlang.org "What's new in 2.1.0" and "Calling Java from Kotlin", through search results):
- Since Kotlin 2.1.0, JSpecify nullness mismatches are errors by default.
- Types in `@NullMarked` code are seen as non-null or nullable Kotlin types, not platform types.
- Whether Kotlin reads the JSpecify annotations of a library whose JSpecify dependency is `compileOnly` is **(checked 2026-11-23, unresolved)**: neither the Kotlin documentation nor jspecify.dev states it, and Spring's migration guidance makes JSpecify a transitive dependency of its JARs. D11 keeps the `api` dependency, and task 4.15 can settle the question by compiling the Kotlin check against a `compileOnly` variant. **(Settled 2026-12-08 by task 4.15 for Kotlin 2.4.21: it reads the annotations without JSpecify on the class path; see the implementation notes of the Java layer.)**

**Apple** (verified: developer.apple.com "SDKs and system requirements", and the GitHub runner-images README):
- Xcode 27.2 is the latest stable release (Swift 6.4), with deployment targets iOS 15–27 and macOS 12–27. Xcode 26.x (Swift 6.2 to 6.3) supports iOS 15 and macOS 11 and later. **(Checked 2026-11-23: developer.apple.com/support/xcode lists Xcode 27.2 with Swift 6.4, iOS 15–27 and macOS 12–27, a 27.3 beta, and Xcode 26.6 with Swift 6.3, iOS 15–26.5 and macOS 11–26.5.)**
- `macos-26` (arm64, also `macos-latest`) has Xcode 26, 26.6 by default **(checked 2026-11-23: the `actions/runner-images` readme of the macos-26 image, its 20260729 release notes and issue 14344, which switched the default from 26.5 to 26.6)**. Xcode 27 is a preview image (`xcode-27`).
- `ubuntu-24.04-arm` and `windows-11-arm` runners exist.
- App Store uploads must target iOS 13 or later since 2026-09-09, and iOS 15 from April 2027 **(secondary source: MacObserver)**.
- Rust Apple targets respect `IPHONEOS_DEPLOYMENT_TARGET` and `MACOSX_DEPLOYMENT_TARGET` **(verified by the obsolete change)**.

**Other tools**:
- cbindgen 0.29.4 (2026-06-09, MPL-2.0, MSRV 1.74) **(verified: crates.io API)**.
- `getrandom` 0.4.3, the version in the Rust `Cargo.lock`, uses the `getrandom` system call or `/dev/urandom` on Android, `CCRandomGenerateBytes` on iOS and `getentropy` on macOS **(verified by the obsolete change)**.
- JSpecify 1.0.0 (July 2024), Apache-2.0 **(checked 2026-11-23: jspecify.dev and central.sonatype.com, which also list 1.0.1)**.

## Goals / Non-Goals

**Goals:**
- One native layer over the Rust core for every non-Go binding of this change, so that the conformance, fuzzing and parity work of the Rust change covers them, and a format change is made once.
- Language layers that a reviewer can read in one sitting: no generated binding code, no binding runtime, no cryptographic code.
- `unsafe` code confined to two small, documented edge modules, with undefined-behaviour checking on the C edge.
- Artifacts that the app stores accept today: 16 KB aligned Android libraries, and simulator and device slices for Apple platforms.
- No secret, and no randomness choice, in the hands of the foreign runtime.
- The Java wrapper exercised by the same interop suite as the C and Rust builds.

**Non-Goals:**
- A public, stable C API over the Rust library, which the Rust change left to a later change. The C ABI here is a contract between the native library and the two language layers, versioned with them. The C library remains the repository's public C API.
- A Kotlin library, or Kotlin-specific artifacts (coroutines, `Flow`, extension functions).
- Async APIs, thread pools, or performance beyond "negligible next to the encryption itself" at video bitrates.
- Distribution: Maven Central, a remote Swift package, signing and versioning policy.
- Using JCA, Conscrypt, CryptoKit or CommonCrypto at all.

## Decisions

### D1. Reading of "thin"

"Thin" is the author's word. This design reads it as follows (Open Question 1):
- A Java API of about ten public types that a reviewer reads in one sitting: about 600 lines of Java, half of them the metadata encoder, the file helper and the library loader. The Swift layer has the same shape, at about 500 lines.
- No runtime dependency beyond the platform: no JNA, no UniFFI or PanamaPort runtime, no generated binding code. JSpecify annotations are the only added artifact, and they carry no code.
- Nothing Kotlin-specific. Kotlin gets exact types from nullness annotations, and `use {}` from `AutoCloseable`.
- The wrapper does marshalling, streams and files. Every rule on profiles, metadata, limits and options stays in Rust, and the wrapper never re-validates.
- The native glue is small too: one Rust crate whose safe core holds the state machine, with two edges of a few hundred lines each.

### D2. How Java reaches native code: hand-written JNI, written in Rust with the `jni` crate

| Route | Runs on Android | Runtime dependency | Glue to write and review | Verdict |
|---|---|---|---|---|
| **JNI in Rust (`jni` 0.22), registered with `RegisterNatives`** | yes, any API level | none | about 400 lines of Rust; `unsafe` limited to handle conversion, direct buffer access and registration | **chosen** |
| JNI in C over a C ABI | yes | none | about 500 lines of memory-unsafe C: local references, pending exceptions, array release modes by hand | rejected: same reach, all glue unsafe |
| JNA over a C ABI | yes (JNA AAR) | JNA 5.19 JAR and `libjnidispatch` per ABI, LGPL/Apache | Java-side pointer and memory management, reflective, R8 keep rules for JNA | rejected: a runtime dependency, and unsafe memory handling moved into Java |
| FFM API (`java.lang.foreign`) | **no**: not in Android's API; PanamaPort (third party, API 26+) | none on JDK 22+, PanamaPort on Android | Java downcall handles and `MemorySegment`s | rejected: two code paths, and Java 22 for desktop users |
| uniffi-bindgen-java 0.5.2 | only through PanamaPort, API 26+ | PanamaPort on Android | generated, unread code; "currently unstable" generator | rejected: unstable, generated, a runtime dependency on Android |
| UniFFI Kotlin bindings | yes | JNA | generated Kotlin | closed by the author's decision (no Kotlin library) |

Why Rust over C for the JNI glue:
- `with_env` contains panics.
- Local references are scoped by lifetimes.
- A pending Java exception surfaces as an `Err` that cannot be ignored silently.
- The glue calls the safe binding core directly (D5) instead of re-crossing a C boundary.

The cost is the `jni` crate, 0.x, whose 0.22 release reworked its API. It is pinned exactly, and an upgrade is a reviewed change (R4).

The JDK 24+ native-access warning (JEP 472) applies to every route, so it does not discriminate. The documentation and the host tools' launch scripts handle it (D10).

**What would change the decision:**
- A requirement of no native code in the app at all: then no binding is possible, and the author's decision would need revisiting.
- Android adopting FFM in its public API: FFM could then replace JNI on both platforms, but the wrapper's public API would not change.

Confidence: high (about 90%) that JNI is right for Android. About 80% that Rust is the right language for the glue, the main risk being `jni` crate churn.

### D3. Which native library: the Rust library, not the C library

| Criterion | Rust library | C library |
|---|---|---|
| Memory safety of what parses inputs (device profile decoder and validators, metadata) | safe Rust, `forbid(unsafe_code)` | memory-unsafe, mitigated by fuzzing and sanitizers |
| Glue needed for Java | JNI in safe-by-default Rust (D2) | JNI in C, all of it unsafe |
| Glue needed for Swift | a C ABI edge, about 300 lines of Rust | none: Swift imports `wa_flightbox.h` directly, but must bridge its sink callbacks and hooks with `@convention(c)` functions and `Unmanaged` contexts |
| Limits as options | run-time values (`EncryptorLimits`) | compile-time macros: one build per set of limits |
| Toolchain on Android and Apple | rustup targets and the NDK linker; Xcode for the XCFramework | the NDK's CMake and Xcode natively; Mbed TLS fetched at configure time, or vendored |
| Crypto backend in release | RustCrypto: pure Rust, constant-time software AES (fixsliced) | Mbed TLS 3.6 (Apache-2.0 or GPL-2.0+), mlkem-native |
| Binary size per ABI (measured on `arm64-v8a` on 2026-11-23, task 3.9) | 766,704 bytes stripped, with `std` and `jni` (an earlier version of this table gave 766,848, a figure that matches no recorded measurement; 766,704 is the one in the sizes table of `ports/bindings/README.md`, verified by `sizes.txt` of the build) | 189,960 bytes stripped (Mbed TLS backend, no JNI glue) |
| Parity | byte-identical to C under the deterministic generator (tested) | byte-identical to Rust (tested) |
| Allocation failure | small allocations abort (as an app's own Java or Swift code would) | always reported |

The C library would be smaller and would spare the C ABI edge for Swift. But a phone app loads device profiles that come from provisioning (a server, a QR code, a file), outside the app's own code. Parsing them in memory-unsafe code inside an app process is the risk class that the Rust change was made to remove, and app platforms push toward memory-safe code. The run-time limits also matter to a library linked once into many apps. The size difference is real but small next to an app, and task 3.9 measures it.

**What would change the decision:**
- A measured size above about 2 MB per ABI that app developers refuse.
- A requirement for the Mbed TLS or wolfCrypt implementations specifically.

The C ABI of D5 is narrow enough (about 10 functions) that a shim over the C library could implement it later, under the same Swift layer, if that ever became necessary. The JNI edge would then need rewriting in C.

Confidence: about 85%.

### D4. Swift uses the same native layer, through the C ABI and a module map, without UniFFI

With Kotlin gone, UniFFI would serve Swift alone. It would bring a code generator pinned with the native library, generated Swift code of over a thousand lines that nobody reviews, an MPL-2.0 dependency tree, and its own error and panic conventions. In Swift, an unexpected error in a non-throwing function is a crash (obsolete change, verified for 0.32). Since Java already needs a native layer (D2), the C ABI edge is the only extra cost for Swift:
- about 10 `extern "C"` functions over the same safe core;
- a header generated by cbindgen and committed;
- a module map in the XCFramework.

The Swift layer is then hand-written, readable, and calls C directly, which Swift does without glue.

Rejected:
- **UniFFI for Swift only**: two FFI technologies in one crate, and generated code (above).
- **Swift over the C library directly**: no C ABI edge to write, but then Java and Swift would run different native code, and the parsing safety of D3 would be lost on Apple platforms.

Confidence: about 85%.

**Capability names**: `rust-flightbox-ffi` (kept from the obsolete change: the native layer over the Rust library), `java-flightbox-bindings` and `swift-flightbox-bindings`. They follow `c-flightbox-encryptor` and `rust-flightbox-encryptor`, with "bindings" because they hold no encryptor of their own.

### D5. One FFI crate: a safe binding core and two `unsafe` edges

The crate `wa_flightbox_ffi` (`crate-type = ["cdylib", "staticlib", "rlib"]`) has three modules:
- **`binding_core`** (no `unsafe`, `#![deny(unsafe_code)]` at the crate root):
  - `Profile` wraps an `Arc<DeviceProfile>` (implemented as `LoadedProfile`, without `Arc`: the encryptor keeps no reference to the profile, see Implementation notes);
  - `Encryptor` wraps a `Mutex<State>`, `State` being `Open { encryptor, pending_output }`, `Finished { remaining_payload, cryptainer }` or `Failed`;
  - the OS hooks (D8), the error mapping (D9) and the metadata decoding (D12).

  `pending_output` is a `Vec<u8>` sink that each call drains. It holds at most one chunk's output plus one block, since the Rust library writes to the sink before returning.
- **`c_abi`** (`#[allow(unsafe_code)]`): the C ABI of the ffi spec. Handles are `Box::into_raw` pointers.
- **`jni_edge`** (`#[allow(unsafe_code)]`, behind the `jni` cargo feature): `JNI_OnLoad`, `RegisterNatives` and the native methods (D10).

How concurrency stays sound:
- **Shared references only.** Both edges turn a handle into a shared reference, never a `&mut`, and every operation takes the `Mutex`. The only caller obligation that remains is not to release a handle while a call on it runs, which both language layers guarantee with their own lock (D10, D13).
- **Contention.** A contended `try_lock` gives `WrongState`. The C header documents that encryptor calls must not overlap, and the mutex makes a violation an error instead of undefined behaviour. A poisoned mutex (a panic during a call) also gives `WrongState` from then on, which yields "refuses every further operation" without extra state.

Checks on `unsafe`:
- **Lints.** `clippy::undocumented_unsafe_blocks` is denied, so every block carries its `// SAFETY:` argument.
- **Grep check.** A CI check fails when `unsafe` appears outside the two edge modules.
- **Miri.** The C ABI tests are Rust tests calling the `extern "C"` functions, and run under `cargo +nightly miri test`. Miri cannot run the JNI edge, which needs a JVM. The JNI edge is covered by the Java test suites and by a JVM run under `-Xcheck:jni` in CI.

Alternative rejected: separate crates for each edge. They would need the binding core as a third crate and a public internal API for nothing, since the edges are selected by cargo features within one crate anyway.

### D6. Tree and workspace

```
ports/bindings/
  README.md
  native_rust_ffi/                       cargo workspace (own Cargo.lock, rust-toolchain.toml, deny.toml)
    wa_flightbox_ffi/             binding_core, c_abi, jni_edge
    include/wa_flightbox_ffi.h    committed, generated by cbindgen, checked fresh
    build_native_libraries.sh     Android, Apple and desktop builds
  java/                           Gradle build (settings, version catalog, dependency locking)
    flightbox/                    java-library: the wrapper (org.witnessangel.flightbox)
    flightbox-natives-desktop/    JAR of desktop native libraries, as resources
    flightbox-android/            Android library: the wrapper's classes, jniLibs, consumer rules
    flightbox-test-support/       deterministic entry points, test builds only
    flightbox-host-tools/         wa_flightbox_test_driver and wa_flightbox_encrypt_file_cli
    android-test-app/             instrumented tests, R8 release build
    kotlin-usage-check/           Kotlin compile-only checks and the README example
  swift/
    Package.swift
    Sources/WAFlightbox/          the Swift layer
    Tests/WAFlightboxTests/
    build_xcframework.sh
  golden_parity_cases/                   cases.json, the generator, the pytest freshness check
```

`ports/bindings/native_rust_ffi/` is its own workspace, not a member of `ports/reimplementations/rust/`, for these reasons (kept from the obsolete change):
- Its release profile needs `panic = "unwind"` (D9), and changing the embedded workspace's profile would change device builds.
- Its toolchain pin adds the Android and Apple targets.
- Its dependencies (`jni`, `getrandom`) should not enter the embedded lockfile.

It uses `wa_flightbox`, `wa_flightbox_backend_rustcrypto` and, behind `test-support` only, `wa_flightbox_backend_conformance`, through path dependencies. Task 2.2 checks that the shared crates resolve to the same versions in both lockfiles. The workspace can host other binding crates later, for example a WebAssembly one, but this change does not require that.

Its `deny.toml` is the embedded policy unchanged. No MPL-2.0 crate is linked, since cbindgen runs as a separately installed command-line tool, pinned in CI.

### D7. Pull model, and how outputs cross each edge

Kept from the obsolete change: no foreign callback runs inside a native call. A callback would bring re-entrancy into app code while the encryptor's lock is held, error mapping of `IOException` and Swift errors through native frames, and JNI upcalls. Pulling makes "propagate the caller's I/O error unchanged" trivial, since the language layer does the write.

How outputs cross each edge:
- **C ABI.** Each chunk call lends a pointer and a length into `pending_output`, valid until the next call on that encryptor. `finish` lends two byte ranges, the remaining payload and the cryptainer document, valid until release. The Swift layer writes lent bytes straight to a `FileHandle` (`UnsafeRawBufferPointer` is a `DataProtocol`), and copies them into `Data` only for closures.
- **JNI.** Each chunk call returns a new `byte[]` (`byte_array_from_slice`), or `null` when nothing was produced. `finish` returns the remaining payload, and a second native call, made under the same Java lock, returns the cryptainer document.

Copies per chunk:
- **Input.**
  - A direct `ByteBuffer` or Swift bytes are read in place.
  - A Java `byte[]` (or a heap `ByteBuffer`'s backing array) is copied by `GetByteArrayRegion` in windows of at most 64 KiB into a scratch buffer owned by the native encryptor, which is wiped after each call.
  - A read-only heap `ByteBuffer` has no accessible array, so it is first copied into a Java window array, which is zero-filled after use.

  Critical array access (`GetPrimitiveArrayCritical`) is not used: it may suspend the garbage collector for the duration of an encryption, and the copy costs a memcpy.
- **Output.** One copy into a Java array or `Data`, then the caller's stream.

At 64 KiB chunks this is two memcpy of 64 KiB per call, far below the AES and ChaCha cost. Tasks 3.11 and 4.12 benchmark it instead of assuming it.

### D8. Randomness and clock from the operating system; deterministic generator for tests only

Kept from the obsolete change:
- **OS hooks.** The binding core implements `PlatformHooks` with `getrandom::fill` (0.4) and `std::time::SystemTime`, created and dropped within each creation, matching the Rust library's borrow. A `getrandom` error maps to `RandomnessFailure`, with no fallback.
- **No caller randomness.**
  - `SecureRandom`, or `SecRandomCopyBytes`, as a caller-supplied source would let one bad generator weaken every cryptainer, and would need an upcall during creation.
  - On both platforms `getrandom` already reaches the OS generator that those APIs wrap.

  Open Question 9 keeps a separate, clearly labelled entry point for apps that must use an attested source. The WebAssembly sibling makes the same choice with its own platform source, inside the native layer.
- **The `test-support` cargo feature** adds deterministic creation from a seed and a start time with `DeterministicHooks`, a deliberate panic entry point, and a live-object counter for the reclamation tests. It adds them to both edges:
  - **C ABI**: exported `wa_ffi_test_*` functions;
  - **JNI**: native methods registered on a class of the `flightbox-test-support` module only, which release AARs and JARs do not contain.

Changed from the obsolete change: the release check. JNI methods registered with `RegisterNatives` are not exported symbols, so `nm` alone cannot see them. The feature therefore also embeds a marker string (`WA_FLIGHTBOX_FFI_TEST_SUPPORT_BUILD`) through a `#[used]` static, which survives stripping. The release build scripts fail if the feature is enabled, if the marker string is found in a release library (Android `.so`, desktop libraries, Apple static libraries), or if `nm` finds a `wa_ffi_test_` symbol. A test build reports `"test_support": true` in its build information.

### D9. Errors and panics

- **Status values.** The binding core maps `ErrorKind` to a `Status` with explicit discriminants equal to the `wa_status_t` values of the C library, through `ErrorKind::ALL`, whose order is that of the C codes. A unit test compares the discriminants with the constants parsed from the C header. Because `ErrorKind` is `#[non_exhaustive]`, a wildcard arm maps unknown kinds to `InternalError`, and a test enumerates the 17 known kinds, so a new kind added to the Rust library shows up as a test failure.
- **C ABI.**
  - Functions return `int32_t` status codes, and locations are written into a caller buffer, the C library's own convention.
  - `wa_ffi_status_name` and `wa_ffi_status_description` return static strings.
  - Every function body runs inside `catch_unwind` and turns a panic into `WA_STATUS_INTERNAL_ERROR`. This is needed: since Rust 1.81, an unwind out of `extern "C"` aborts.
- **JNI.**
  - Errors are thrown as `org.witnessangel.flightbox.FlightboxException`, built by its constructor `(int status, String location)`, from a class reference cached as a `GlobalRef` in `JNI_OnLoad`.
  - A custom `ErrorPolicy` maps a panic to the same exception with the internal-error status, instead of the default `RuntimeException`.
  - A Java exception already pending, such as an `OutOfMemoryError` while allocating the output array, is left to propagate, and the encryptor enters the failed state.
- **Panics.** The FFI workspace's release profile sets `panic = "unwind"`, which a build script asserts. A panic poisons the encryptor's mutex, so the encryptor refuses everything afterwards (D5). No panic is expected, since the Rust library returns errors on every input. This is defence in depth, tested through the panic entry point of `test-support`.
- **Aborts.** A double panic, or a failed small allocation inside the Rust library, still aborts the process. The READMEs state it.

### D10. JNI specifics

- **Registration.** `JNI_OnLoad` registers the native methods of the package-private class `org.witnessangel.flightbox.NativeBridge` with `RegisterNatives`, each built with `native_method!`, which type-checks the Rust function against the declared JNI signature. A name or signature that the class lacks makes registration fail, which fails `System.loadLibrary` with a linkage error at load time, not at the first call (ffi spec, "Mismatched wrapper").

  Mangled `Java_...` exports were rejected: a mismatch is found only at the first call, every method becomes an exported symbol, and obfuscation of the class name breaks them silently.
- **Handles.** `NativeBridge` methods take and return `long` handles (`Box::into_raw` of a `Profile` or an `Encryptor`), turned into shared references by the edge (D5).

  A release while a call runs would be a use-after-free, so the Java classes prevent it:
  - every public method of `CryptainerEncryptor` and `DeviceProfile` is `synchronized`;
  - `close()` zeroes the handle under the same lock;
  - a zero handle gives the wrong-state exception without calling native code.

  `synchronized` methods also keep `this` strongly reachable for the duration of the native call, as the `reachabilityFence` API note states. That covers Android API 24 to 27, where `reachabilityFence` does not exist.
- **Reclamation without `Cleaner`.** `Cleaner` is API 33, and a library-owned thread is excluded by the spec. Instead, each native object gets a `PhantomReference` subclass holding its handle in an `AtomicLong`, kept in a static concurrent set and registered on a static `ReferenceQueue`.
  - `close()` removes the reference and releases the handle.
  - Each creation of a profile or encryptor first polls the queue and releases what it finds. `getAndSet(0)` makes the release exactly-once.

  A forgotten encryptor is therefore wiped at the next creation after it has been collected, or never, if none follows. The documentation says that `close()` (try-with-resources, `use {}`) is required for prompt wiping.

  Rejected:
  - `Object.finalize()`, deprecated for removal since JDK 18 (JEP 421, **checked 2026-11-23: openjdk.org/jeps/421**);
  - `Cleaner` behind an API-level check: two code paths for a safety net;
  - no safety net at all: native memory leaks with secrets in it.
- **References.** No global reference other than the cached classes. Local references are bounded per call, since the windowed copy reuses one scratch buffer.
- **Checks.** The JVM tests run once with `-Xcheck:jni` in CI.
- **Shrinker rules.** `consumer-rules.pro` in the AAR keeps:
  - `NativeBridge` with its name and its native methods (registration finds them by name);
  - `FlightboxException` with its `(int, String)` constructor (built from native code).

  The JAR carries the same rules under `META-INF/proguard/` for desktop users of ProGuard. The R8 test app proves the rules (Java spec, "Shrunk app").
- **Library loading** (Java spec, "Native library loading on JVMs"):
  - The library is `wa_flightbox_ffi`.
  - On Android, detected by `java.vm.name` being `Dalvik`, only `System.loadLibrary` is tried.
  - On other JVMs:
    1. the system property `org.witnessangel.flightbox.library.path`;
    2. `System.loadLibrary`;
    3. the resource `org/witnessangel/flightbox/native/<os>-<arch>/<file>` from the desktop natives JAR, extracted into `Files.createTempDirectory` (mode 0700 on POSIX) and loaded with `System.load`.
  - The extraction path uses `java.nio.file`, which Android lint flags above minSdk. It is never reached on Android, so the lint suppression is local and commented (Java spec, "Java language level and platform APIs").
  - The host tools' launch scripts pass `--enable-native-access=ALL-UNNAMED`. JDK 17 accepts that option, which JEP 412 (JDK 17) introduced with the value `ALL-UNNAMED` **(checked 2026-11-23: openjdk.org/jeps/412; JDK 21 accepted it in the smoke run of task 3.3)**. JDK 11, on which the JVM tests also run, predates the option, so the scripts pass it on JDK 17 and later only.

### D11. The Java API

Sketch of the public surface (signatures only; final names are settled in task 4.2):

```java
package org.witnessangel.flightbox;              // package-info.java: @NullMarked

public final class DeviceProfile implements AutoCloseable {
    public static DeviceProfile load(byte[] cbor) throws FlightboxException;
    public static DeviceProfile load(byte[] cbor, EncryptorLimits limits) throws FlightboxException;
    public void close();
}
public final class EncryptorLimits {             // immutable; withX(...) returns a copy
    public static EncryptorLimits defaults();
    public EncryptorLimits withMaxKeyCipherNestingDepth(int depth);   // and the two others
    public int getMaxKeyCipherNestingDepth();                         // Kotlin: limits.maxKeyCipherNestingDepth
}
public final class EncryptorOptions {            // documentFormat, payloadProcessingSliceSize
    public static EncryptorOptions defaults();
    public EncryptorOptions withDocumentFormat(DocumentFormat format);
}
public enum DocumentFormat { EXTENDED_JSON, CBOR; public String getCryptainerSuffix(); }
public final class CryptainerMetadata {
    public static CryptainerMetadata of(Map<String, ? extends @Nullable Object> map);
    public static CryptainerMetadata fromWaCbor(byte[] cbor);
}
public final class CryptainerEncryptor implements AutoCloseable {
    public static final String OFFLOADED_PAYLOAD_SUFFIX = ".payload";
    public static CryptainerEncryptor createInline(DeviceProfile profile,
            @Nullable CryptainerMetadata metadata, EncryptorOptions options) throws FlightboxException;
    public static CryptainerEncryptor createOffloaded(DeviceProfile profile,
            @Nullable CryptainerMetadata metadata, EncryptorOptions options, OutputStream payloadStream)
            throws FlightboxException;
    public void encryptChunk(byte[] chunk) throws FlightboxException, IOException;
    public void encryptChunk(byte[] chunk, int offset, int length) throws FlightboxException, IOException;
    public void encryptChunk(ByteBuffer chunk) throws FlightboxException, IOException;
    public void encryptAll(InputStream source) throws FlightboxException, IOException;
    public FinishedCryptainer finish() throws FlightboxException, IOException;
    public void close();
    public static byte[] encryptInOneCall(DeviceProfile profile, @Nullable CryptainerMetadata metadata,
            EncryptorOptions options, byte[] payload) throws FlightboxException;
}
public final class FinishedCryptainer {          // holds the document bytes only
    public byte[] toByteArray();
    public void writeTo(OutputStream out) throws IOException;
    public DocumentFormat getDocumentFormat();
    public String getCryptainerSuffix();
}
public final class FlightboxException extends Exception {
    public FlightboxStatus getStatus();
    public String getStatusName();
    public String getErrorLocation();            // "" when none
}
public enum FlightboxStatus { INVALID_ARGUMENT, UNSUPPORTED_FORMAT, /* ... 17 ... */ INTERNAL_ERROR;
    public String getStatusName(); public String getDescription(); }
public final class CryptainerFiles { /* D14 */ }
```

Choices in this sketch:
- **`finish()`, not `finalize()`.** A no-argument `finalize()` returning a value would clash with `Object.finalize()` and not compile. `finish()` follows `Deflater.finish()`. The Swift layer uses `finish()` too, for one vocabulary across bindings.
- **One checked exception with a status enum.** One subclass per category was rejected. Callers switch on `getStatus()` (Kotlin `when (e.status)`), and one class keeps the surface small.

  It is checked because most failures are input faults that a Java caller should handle: an invalid or unsupported profile, or invalid metadata. Kotlin ignores the distinction. Open Question 4 asks the author to confirm checked over unchecked.

  Java-side argument faults (`null`, a bad offset) throw the standard unchecked exceptions before any native call, as Java code expects.
- **Statuses in Java.** The 17 status names and descriptions are written in the Java enum, and a test compares each with `wa_ffi_status_name` and `wa_ffi_status_description` through `NativeBridge`. Fetching them from native code at class initialization would save 17 lines and cost a native call at load.
- **Suffixes in Java.** The suffix constants are written in Java the same way, and checked the same way.
- **Immutable values with `withX` methods.** Java has no named arguments, and Kotlin cannot use named arguments on Java methods. `getX()` getters become Kotlin properties.
- **Thread safety.** `DeviceProfile` is immutable and safe to share. `CryptainerEncryptor` serializes its calls (D10). `FinishedCryptainer` is immutable.
- **Language level.** Java 11 class files (`--release 11`, major version 55). That runs on every maintained JVM, and D8 handles it for Android. Java 8 would gain little in 2026, and Java 17 would exclude remaining Java 11 servers (Open Question 5). Within that level, only APIs present both in Java SE 11 and at API 24 are used, which Android lint enforces on the AAR build (`NewApi` as an error). `java.io.File`, not `java.nio.file`, for the file helper.
- **Kotlin.** `package-info.java` carries `@NullMarked`, and the few nullable positions carry `@Nullable`. Kotlin 2.1 and later treats mismatches as errors, and sees `T` and `T?`, not `T!`. `AutoCloseable` gives `use {}`. A `kotlin-usage-check` Gradle module, compiled with `allWarningsAsErrors`, holds the README's Kotlin example and a compile-failure test for a nullable argument. It is never published. JSpecify 1.0 is an `api` dependency of the JAR (annotations only, Apache-2.0); `compileOnly` would avoid even that, but whether Kotlin then still reads the annotations is unverified (task 1.2).
- **Package and coordinates (assumptions, Open Question 7).** Package `org.witnessangel.flightbox`. Maven coordinates `org.witnessangel:flightbox-java` (JAR), `org.witnessangel:flightbox-natives-desktop` (JAR) and `org.witnessangel:flightbox-android` (AAR), version 0.1.0, none of them published by this change.

### D12. Metadata: encoded to WA-CBOR by the language layers

The C ABI and JNI take metadata as WA-CBOR bytes only, decoded by `decode_document_from_cbor` under the profile's CBOR depth limit, then checked by the Rust library. The language layers encode their idiomatic value trees with a small deterministic WA-CBOR encoder (about 120 lines each). It handles definite lengths, shortest integers, tag 37 for UUIDs, and map keys sorted by their encoded bytes.

The Java tree is plain `Map`, `List` and boxed values (Java spec). The Swift one is an `indirect enum MetadataValue` with literal conformances.

Why not a value-tree API across the boundary (a builder per node type, as in the C library, or JNI walking Java objects):
- it multiplies native calls and `unsafe` edge code;
- JNI reflection over arbitrary `Object`s is the most error-prone JNI code there is;
- the encoder is pure Java or Swift, testable byte for byte against wacryptolib's `dump_to_cbor_bytes` through the golden cases.

This is encoding of the caller's input, not a reimplementation of the cryptainer codecs: the cryptainer and its key structs are still written by the Rust writers, and every metadata rule (map at the top, keyword maps, depth) is still applied by the Rust library.

The encoder refuses only what it cannot encode:
- unsupported Java types, with `IllegalArgumentException` naming the path;
- nesting beyond 64 levels, so that a cyclic `Map` cannot overflow the stack, with the nesting-too-deep exception.

Maps are Java `Map`s or Swift dictionaries, so duplicate keys cannot occur. `CryptainerMetadata.fromWaCbor` passes caller bytes through untouched.

### D13. The Swift layer

- **Modules.** `CWAFlightboxFFI` is the C module: the header and module map inside the XCFramework. `WAFlightbox` is the Swift module, in the Swift 6 language mode with complete concurrency checking.
- **`DeviceProfile`** is a `final class` holding the profile handle in a `let`. It is `@unchecked Sendable`, which is justified because the native profile is immutable and `Sync`. `deinit` releases it.
- **`CryptainerEncryptor`** is a `final class`, `@unchecked Sendable`, guarding its handle with an `NSLock`: `Mutex` from the Synchronization module needs iOS 18, and `OSAllocatedUnfairLock` needs iOS 16. Every method takes the lock, `close()` releases the handle under it, and `deinit` releases it if needed. (Implemented with an `NSRecursiveLock`, so that a call from inside the payload closure throws instead of deadlocking: see the implementation notes of the Swift layer.)
- **Initializers.**
  - `init(inline:metadata:options:)`;
  - `init(offloaded:metadata:options:payloadSink:)`, with a `(Data) throws -> Void` sink;
  - a convenience taking a `FileHandle`, which writes lent bytes without a copy.
- **Methods.** `encrypt(chunk: some ContiguousBytes)` reads the bytes in place through `withUnsafeBytes`. `finish() throws -> FinishedCryptainer`, and `close()`.
- **Errors.** `FlightboxError: Error, LocalizedError, Sendable` is a struct with `status: FlightboxStatus` and `location: String`. A struct with a status enum mirrors the Java exception, rather than one case per category with payloads.
- **No traps.** No `!`, `try!`, `fatalError` or `precondition` on library paths. A lint step (`swift build` with a grep for those tokens in `Sources/`) enforces it, since the spec forbids traps. (Implemented as a small Python lexer rather than a grep: see the implementation notes of the Swift layer.)
- **No async.** Callers move work off the main actor themselves: a detached task, or their own queue.

### D14. File helpers

`CryptainerFiles.encryptToFiles(profile, metadata, options, InputStream source, File directory, String basename, boolean offloaded)` and its Swift equivalent implement the encryptor specification's file rules in the language layer:
1. strip a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, and append the lowercase suffix of the format;
2. create the payload file exclusively (`File.createNewFile`, `O_EXCL` in Swift), then write, flush and sync it (`FileDescriptor.sync`, `FileHandle.synchronize`);
3. create the cryptainer file exclusively, after the payload file;
4. on failure, delete both files.

The rules are small and testable. Putting file I/O in Rust would bring paths across the boundary, Android storage concerns and Windows path handling into the native layer. Apps writing through Android's `ContentResolver` or the Storage Access Framework use the stream API instead.

The CLI's extra rules belong to the Java host tool, not to the wrapper: forced replacement through temporary files, refusal of outputs that are inputs (`Files.isSameFile`), and stdin.

### D15. Packaging

**Android:**
- **The AAR.** `flightbox-android` is an AGP 9.5 library module, with `compileSdk 37`, `minSdk 24` and NDK r30 (`ndkVersion "30.0.16248370"`). It compiles the wrapper's sources (shared with `flightbox`) and packages `jniLibs` for `arm64-v8a`, `armeabi-v7a` and `x86_64`.

  The AAR carries the wrapper's classes itself, rather than depending on the JAR, so that a local AAR works alone without Maven metadata. Both are built from one source set, never two copies.
- **No desktop natives.** The AAR contains no desktop native library, which would end up in APKs.
- **The ABIs.** `x86` is dropped, as in the obsolete change (Open Question 6).
- **Native builds.** `build_native_libraries.sh` calls `cargo build --release --features jni` for each Android target, with the NDK's clang as the linker (`CARGO_TARGET_<TRIPLE>_LINKER`) and `-C link-arg=-Wl,-z,max-page-size=16384` in explicit `RUSTFLAGS`, plus `-z common-page-size=16384`, without which lld ends `GNU_RELRO` on a 4 KB boundary (Implementation notes). It does not use cargo-ndk, to spare a tool.
- **Alignment check.** A Gradle task wired into `check` runs `llvm-readelf -l` on every packaged 64-bit library, requiring LOAD alignment `2**14` and a 16 KB-aligned `GNU_RELRO` end. There is no third-party native library to check, since there is no JNA.
- **minSdk 24 (Android 7.0)** is an assumption (Open Question 6). Nothing in the native layer needs more, the wrapper avoids API 26+ calls, and the floor is set by keeping the instrumented tests on an API 24 emulator.

**Desktop JVM:**
- **`flightbox`** is the classes-only JAR.
- **`flightbox-natives-desktop`** is a JAR whose resources hold `linux-x86_64`, `linux-aarch64` (glibc), `macos` (a universal arm64 and x86_64 dylib made with `lipo`) and `windows-x86_64` libraries.
- **Building them.** The build script builds the host platform's library. It also accepts libraries prebuilt elsewhere, through `WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR`, so that one machine can assemble a multi-platform JAR from CI artifacts. Automating that assembly in CI is out of scope (proposal).
- **Out of scope.** musl Linux and Windows arm64 (Open Question 6).

**Apple:**
- **The XCFramework.** `build_xcframework.sh` builds static libraries (`--features c-abi`) for:
  - `aarch64-apple-ios`;
  - `aarch64-apple-ios-sim` with `x86_64-apple-ios`, merged with `lipo`;
  - `aarch64-apple-darwin` with `x86_64-apple-darwin`, merged.

  It uses `IPHONEOS_DEPLOYMENT_TARGET=15.0` and `MACOSX_DEPLOYMENT_TARGET=12.0`, then runs `xcodebuild -create-xcframework` with the committed header and a module map. `vtool -show-build` checks each slice's minimum OS. (Implemented with `otool -l`, vtool not reading archives, and on the crate's object exactly: see the implementation notes of the Swift layer.)
- **The Swift package.** `Package.swift` (swift-tools-version 6.0) declares a `binaryTarget(path:)` and the Swift target, platforms `.iOS(.v15)` and `.macOS(.v12)`, and a `PrivacyInfo.xcprivacy` resource.
- **Minimum OS versions: iOS 15 and macOS 12.** They are the floors of the current stable Xcode 27 (Context). iOS 15 is also the App Store floor from April 2027. Xcode 26 on `macos-26` supports them too.
- **Remote distribution** needs a root `Package.swift` or a separate repository with a hosted, checksummed XCFramework (Open Question 7).
- **Privacy manifest.** It declares no tracking and no collected data. Task 5.6 audits the linked symbols against Apple's required-reason APIs: whether `std` or the file helper use `stat` or file timestamps is **(checked 2026-11-23 off a Mac, on static libraries never linked: `std` references `fstat`, a file timestamp API, and the manifest declares reason `C617.1`; the file helper calls `open`, `FileManager.fileExists`, `FileHandle` and `FileManager.removeItem`, none of them on Apple's list; see the implementation notes of the Swift layer)**.

**Size and reproducibility:**
- **Binary size** was estimated at 0.5 to 1 MB per Android ABI with `opt-level = "s"` (the release profile now uses `opt-level = 3`, see "Task 4.12"), LTO, one codegen unit and `strip`. The Rust change's footprint figures cover the core on Cortex-M only. Task 3.9 measured 0.50 to 0.84 MiB per Android ABI at `"s"`, and 0.57 to 0.93 MiB at `opt-level = 3`, against 0.18 MiB for a C library build on `arm64-v8a` (Implementation notes, and the table in `ports/bindings/README.md`).
- **Reproducible builds.** The toolchains are pinned (`rust-toolchain.toml`, the NDK version, the Xcode version in CI), with `--remap-path-prefix` for the workspace and the cargo home, `SOURCE_DATE_EPOCH` and `codegen-units = 1`. The spec requires reproducible native libraries, not reproducible AARs, JARs or XCFrameworks, whose archive metadata depend on Gradle and Xcode. rustc's `ar` archives are deterministic on Apple targets **(checked 2026-12-19 on macOS by the double build of task 3.10)**. The build script builds from a staged copy of the sources, since `--remap-path-prefix` alone left the Android libraries dependent on the checkout directory (Implementation notes).

### D16. Tests, golden cases, and the Java host tools in the interop suite

- **Rust tests of the FFI crate.**
  - Error mapping and status values against the C header.
  - The lifecycle, and the pull model against the Rust library's own sink output.
  - Metadata decoding, limits and options.
  - The panic path, through both edges.
  - The wiping test under a recording allocator: a test binary of this crate may use `unsafe` for its `GlobalAlloc`, as the Rust library's own tests do, outside the shipped modules.
  - The C ABI tests under Miri.
- **Golden cases** (kept from the obsolete change, extended):
  - The files, the format and the case set are those of design D3 of `add-typescript-flightbox-wasm-bindings`, which is implemented first and creates them: `ports/bindings/golden_parity_cases/generate_golden_parity_cases.py` runs the Rust test driver's `encrypt-cryptainer` with fixed seeds and times, and writes `cases.json`, a list of cases with the fields `name`, `profile_cbor_base64`, `payload_base64`, `chunk_sizes`, `metadata_cbor_base64` (or `null`), `document_format`, `offloaded`, `seed`, `start_time`, `cryptainer_base64` and `payload_ciphertext_base64`. A chunk size of 0 means the whole payload in one call, as for the driver. The profiles come from the corpus samples `2026_cbor_key_ciphertexts/01_single_layer` and `05_mixable`, and from `synthetic_all_payload_algos`, `synthetic_nested_symmetric_layers`, `current_05_shamir_authenticators` and `post_quantum_07_pq_hybrid_unsigned`.
  - This change adds one optional field per case with metadata, `metadata_description`: a JSON description of the metadata tree, which the Java and Swift tests encode with their own encoders and compare with `metadata_cbor_base64`, produced by wacryptolib's `dump_to_cbor_bytes`. A binding without a language-side encoder ignores the field.
  - `ports/bindings/golden_parity_cases/test_golden_parity_cases_fresh.py` regenerates the cases with a freshly built Rust driver and compares.
  - The Rust FFI tests, the Java JVM and Android tests, and the Swift macOS and simulator tests each replay them through a test-support build.
- **Java host tools join the interop suite.** This reverses the obsolete change's D10, which rejected a Kotlin host tool because the suite's driver contract is mostly primitive subcommands that a binding does not export. A plain JVM makes the tools cheap: about 300 lines of Java over the wrapper and the test-support module.
  - What the tools test: the suite's cryptainer tests cover every valid corpus cryptoconf, both formats, inline and offloaded, metadata kinds and chunk sizes. That is far more than the golden cases, through the real path of a Java program: argument marshalling, the metadata CBOR path, chunk windows, pull-model concatenation and stream writes. The validation differential compares the Java build's verdicts with wacryptolib's on the mutated cryptoconfs. The CLI file tests exercise the Java file handling. The parity tests compare the Java build byte for byte with the Rust and C builds.
  - The primitive subcommands stay unimplemented. Instead, `build-info` gains a `subcommands` list, absent meaning "all" for the C, Rust and Go drivers. The suite gains a helper that skips a test for a build lacking the subcommand it needs. This is test tooling in the C tree, done by tasks 6.1 and 6.2.
  - The support module is also changed by `add-typescript-flightbox-wasm-bindings` (a build's identity becomes implementation, backend and target architecture, and `.mjs` launchers are run with Node.js) and its docstrings by `add-go-flightbox-encryptor` (implementation `go`). The changes of this one are written on top of whatever is there, and keep those behaviours.
  - The tools are installed by Gradle's `application` plugin as start scripts named `wa_flightbox_test_driver` and `wa_flightbox_encrypt_file_cli`, plus `.bat` on Windows. Their directory goes into `WA_FLIGHTBOX_C_BUILD_DIR`. The suite's executable discovery accepts `.bat` on Windows.
  - JVM start-up costs about 0.3 to 0.5 s per driver call **(unverified estimate)**. Task 6.4 measures the suite's duration, and the tools' start scripts use `-XX:TieredStopAtLevel=1` and the default CDS archive. The run exceeded 15 minutes in `tox -e java_flightbox`, so task 6.5 adds a batch mode to the driver, the follow-up being approved by the author on 2026-12-09 (Implementation notes of the Java host tools).
- **Decryption by wacryptolib of real-randomness outputs.**
  - For Java, the CLI tests and the cryptainer tests driven through the CLI already do this.
  - For Swift, and for the Android instrumented tests, the tests write cryptainers created with OS randomness into the directory named by `WA_BINDING_OUTPUTS_DIR`, with a `manifest.json` listing the cryptainer files, the optional payload files and the SHA-256 of each expected payload. The pytest check `ports/bindings/tests/test_binding_outputs_decryption.py`, shared with the WebAssembly bindings, decrypts them with the corpus key pools under strict validation.
- **Device tests.**
  - Android instrumented tests run on an x86_64 emulator with an API 24 image and with a 16 KB page image of the latest stable API level (at least API 35), plus the R8 release test app. The 16 KB images are `system-images;android-35;google_apis_ps16k;x86_64`, the same for android-36, and 37.1 and 37.2 images that exist only with 16 KB pages; the API 35 image is reported to crash at random and the API 37 ones to be unstable in CI, so API 36 is the one to use **(checked 2026-11-23 through web search results: developer.android.com, the 16 KB page size guide, and reports in the issues of `ReactiveCircus/android-emulator-runner`; task 4.13 confirms it by running the image)**.
  - iOS tests run on a simulator through `xcodebuild test`, and an arm64 device build is linked.
  - A manual test on one physical phone of each platform is listed (task 7.4).

### D17. Toolchains, tox and CI

- **The FFI workspace** pins Rust 1.96.1, like the embedded workspace, with the Android and Apple targets in `rust-toolchain.toml`. Miri runs on the nightly toolchain that the Rust job already installs for fuzzing.
- **Gradle.**
  - Gradle 9.6 with AGP 9.5.1, versions in a version catalog with dependency locking.
  - JDK 17 runs Gradle.
  - The JVM tests run on JDK 11 and on JDK 25 through Gradle toolchains. JDK 25 is the current LTS, generally available since 2025-09-16, JDK 27 of 2026-09 not being an LTS release **(checked 2026-11-23: openjdk.org/projects/jdk/25, and web search results for the LTS status)**.
- **tox `java_flightbox`** (Linux, macOS or Windows), which does not need the Android SDK:
  1. the Rust FFI tests;
  2. the header freshness check, when cbindgen is installed;
  3. the host native builds, release and test-support;
  4. the Gradle JVM tests;
  5. the golden freshness check;
  6. the host tools' installation;
  7. the interop suite, with the Java tools and the Rust host tools (built by `cargo build -p wa_flightbox_host_tools` in `ports/reimplementations/rust/`), so that parity is checked.
- **tox `swift_flightbox`** (macOS only): the Rust FFI tests, the XCFramework build, `swift test`, and the golden freshness and decryption pytest checks. (It also runs on Linux, without the Apple steps: see the implementation notes of the Swift layer.)
- **CI jobs:**
  - `java-flightbox` on `ubuntu-latest`:
    - JDK 17, the Android SDK and NDK r30, KVM;
    - `cargo deny`, the lockfile comparison, the `unsafe` placement check, Miri, and cbindgen 0.29.4 installed with `--locked` for the header check;
    - the tox environment;
    - the AAR build with the alignment, `NewApi` and release-marker checks;
    - the emulator tests on API 24 and on the latest stable 16 KB image, through `reactivecircus/android-emulator-runner` v2.38.0, which accepts the target `google_apis_ps16k` since v2.35.0 **(checked 2026-11-23: the action's GitHub releases and readme)**;
    - the R8 test app;
    - the JVM tests under `-Xcheck:jni`.
  - `java-flightbox-hosts`, a matrix over `ubuntu-24.04-arm`, `macos-26` and `windows-latest`: the host native build and the JVM tests, which checks the loader and the libraries on each desktop platform.
  - `swift-flightbox` on `macos-26`:
    - the tox environment;
    - the XCFramework build with the slice and release-marker checks;
    - the simulator tests and the device link;
    - the Apple reproducibility double build of task 3.10.

  A failure in any of them blocks merging, like the existing jobs.

### D18. Licences

- **The repository is GPL-2.0-or-later.** An app that links the native library is a combined work that must be distributed under the GPL:
  - dynamically through JNI on Android and desktop JVMs;
  - statically on Apple platforms.

  The same applies to the Java classes it uses. Google Play accepts GPL apps whose source is offered. The App Store's terms are widely held to conflict with GPL distribution, which led to VLC's removal in 2011 **(a legal question, not verified)**. In practice, closed-source apps and App Store apps need another licence from the copyright holder.
- **Dependencies.**
  - `jni`, `getrandom` and the RustCrypto crates are MIT, Apache-2.0 or BSD-3-Clause (`x25519-dalek` 3.0.0, `curve25519-dalek` 5.1.0 and `subtle` 2.6.1, through the RustCrypto backend, are BSD-3-Clause; `ports/bindings/native_rust_ffi/Cargo.lock`), all allowed by `deny.toml`.
  - JSpecify is Apache-2.0. Apache-2.0 is compatible with GPL-3.0, which "or later" allows, as `deny.toml` already notes.
  - cbindgen (MPL-2.0) is a build tool whose output, the header, is not a derivative of it **(unverified legal reading: a legal question for the author, with Open Question 3, which no technical check settles)**.
  - No LGPL or MPL code is linked, since there is no JNA and no UniFFI.

This change only states the situation, in the READMEs. The author decides (Open Question 3).

### D19. Documentation

- **`ports/bindings/README.md`**:
  - the architecture (one native layer, two edges, two language layers) and the reasons for bindings over reimplementations;
  - the conventions of D20;
  - the native builds and the measured sizes;
  - the licence section, and secret hygiene as stated below.
- **`ports/bindings/java/README.md`**:
  - installation from a local build;
  - complete Java and Kotlin offloaded examples, the Kotlin one compiled by `kotlin-usage-check`;
  - threading, exceptions, closing and reclamation;
  - JDK 24+ native access, and the benchmark figures.
- **`ports/bindings/swift/README.md`**: the same for Swift.
- **The encryptor specification** gets a §10 subsection "Bindings over the Rust library", after the last implementation-profile subsection present when this change lands. It is shared with the WebAssembly bindings: whichever change lands first creates it, and the other adds its paragraph. It states that bindings follow the Rust profile entirely, through the Rust library, and lists only binding-level facts:
  - OS randomness, and no caller randomness;
  - both formats, and the pull model;
  - metadata given as WA-CBOR at the native boundary;
  - the Java host tools in the interop suite.

  The table of notes for new reimplementations gets a sentence under it, not a column, since bindings are not reimplementations. Both are found by their headings, not their numbers.
- **The CHANGELOG** gets an entry.

### D20. Conventions shared with the WebAssembly sibling

| Convention of `add-kotlin-swift-flightbox-bindings` | Here |
|---|---|
| Top-level `ports/bindings/` tree, separate from `ports/reimplementations/` | **kept** |
| `ports/bindings/native_rust_ffi/`, a cargo workspace separate from `ports/reimplementations/rust/`, with path dependencies and a lockfile comparison | **kept**. It may host further binding crates, which is not required |
| `panic = "unwind"` in that workspace's release profile | **kept** |
| `deny.toml` of the embedded policy plus MPL-2.0 | **changed**: the embedded policy unchanged, no MPL-2.0 crate being linked |
| UniFFI 0.32 for both languages | **dropped**: hand-written C ABI and JNI edges over a safe binding core |
| `ports/bindings/kotlin/` | **replaced** by `ports/bindings/java/` |
| `ports/bindings/golden_parity_cases/cases.json` from the Rust test driver's `encrypt-cryptainer`, with a pytest freshness check, replayed by every binding | **kept**, and extended with metadata descriptions for the language-side encoders, which a binding may ignore |
| Pull model: outputs returned by each call, no foreign callbacks | **kept**. On the C ABI, outputs are lent until the next call |
| OS randomness and clock inside the native layer (`getrandom`), no caller randomness in release APIs | **kept** |
| `test-support` cargo feature for the deterministic generator, absent from release artifacts, verified by the build | **kept**. The verification adds a marker string, since JNI methods are not exported symbols |
| Errors carrying the status names of §5.5, the description and the location | **kept**, and the C ABI status values equal `wa_status_t` |
| Secrets only in native memory, wiped there | **kept**, and copied chunks are wiped after each call |
| Bindings not joining the interop suite | **changed**: the Java host tools join. The suite learns to skip subcommands a build does not list |
| Encryptor specification §10 subsection | **changed** to "Bindings over the Rust library", shared with the WebAssembly bindings |

### Secret hygiene, stated honestly

What the design guarantees:
- No key, shard, ephemeral private key, shared secret or plaintext key struct crosses the boundary or lives in JVM or Swift memory. They are created, used and wiped in Rust, with `zeroize` like the Rust library, including when a forgotten encryptor is reclaimed (D10).
- Payload chunks given as direct buffers or Swift bytes are read in place. Chunks copied from Java arrays go through a native scratch buffer wiped before each call returns, and through a Java window array, zero-filled after use, for read-only heap buffers.

What it does not guarantee:
- **The plaintext payload is the app's.** It lives in the app's buffers, the camera pipeline and the file system, before and after the call.
- **Garbage collection.** The JVM and ART may move heap arrays during collection, and Swift may copy `Data` on write. Nothing can wipe those copies.
- **Forgotten encryptors.** An encryptor that is never closed is wiped only after collection and a later creation, or never.
- **Process memory.** Swapping, core dumps and memory compression are not controlled by the library, as for every implementation (§8 of the encryptor specification).
- **Public data.** The profile, the metadata and every output are public data by the specification. The metadata is in clear in the cryptainer.

### Implementation notes (2026-11-23)

These notes cover tasks 1.1 to 3.11: the crate `wa_flightbox_ffi` in `ports/bindings/native_rust_ffi/`, the golden case extension and the native build script. Where the implementation departs from a decision above, the decision is kept and this list says what was done instead, and why.

**Task 1.1: the Rust library at `a1692f8`.** Every item listed in Context was found. Points that the list leaves open:
- `CryptainerEncryptor::create` and `create_offloaded` take `hooks: &mut dyn PlatformHooks`. The binding core therefore has one creation function, which receives either the operating-system hooks or `DeterministicHooks`, without a generic parameter.
- `CryptainerEncryptor<B, S>` has no lifetime parameter, so it keeps no reference to the `DeviceProfile` it was created from.
- `finalize(self)` returns `Result<FinishedCryptainer>`, whose `write_cryptainer(&self, &mut impl OutputSink)` writes the document.
- **Finding in the Rust library, not fixed here**, since its crates are outside this change. The doc comment of `decode_document_from_cbor` (`wa_flightbox/src/encoding/wacbor_subprofile_decoder.rs`, line 277) gives `ErrorKind::InvalidProfile` for Extended JSON keyword maps. The decoder returns `ErrorKind::DecodingError` (line 174), as the C library does. The specs of this change follow the code: the keyword map scenarios of the ffi and Swift specs expect the decoding error.

**Task 1.2.** Each fact that was checked carries its source in place, marked **(checked 2026-11-23)**: in Context, D3, D10, D15, D16 and D17. The marks that remain, each with its reason:
- whether Kotlin reads JSpecify annotations from a `compileOnly` dependency: no documentation states it; task 4.15 can settle it;
- whether `std` or the file helper use `stat` or file timestamps (D15, privacy manifest): checked off a Mac by task 5.6 (`fstat` through `std`), to be checked again on an Xcode build;
- whether Apple static archives are deterministic (D15): checked on 2026-12-19, they are (see the implementation notes of the macOS run);
- the JVM start-up estimate (D16): task 6.4 measures it;
- the legal readings of D18: they are questions for the author.

**Task 1.3.** No answer from the author was received, so the assumptions recorded under Open Questions stand. The native layer uses those of question 6:
- Android API 24, through the NDK drivers `aarch64-linux-android24-clang`, `armv7a-linux-androideabi24-clang` and `x86_64-linux-android24-clang`;
- no `x86` ABI;
- `IPHONEOS_DEPLOYMENT_TARGET=15.0` and `MACOSX_DEPLOYMENT_TARGET=12.0`;
- the desktop platforms of D15.

Questions 1, 4 and 5 concern the Java layer (groups 4 to 6) and change nothing in the crate.

**D5 and task 2.4: no `Arc`.** The encryptor keeps no reference to the profile (task 1.1), so `LoadedProfile` holds the `DeviceProfile` and its `EncryptorLimits` by value, and the edges box it. An encryptor outlives its profile without shared ownership. The unit test `a_profile_released_before_its_encryptor_is_not_needed`, and the C ABI test `a_profile_released_before_its_encryptor`, cover that order. The ffi spec does not mention `Arc`, so it is unchanged.

**D7: the pull model.**
- The offloaded payload sink is a `PayloadCiphertextQueue`, an `Arc<Mutex<Vec<u8>>>` that the library encryptor writes to as its sink, and that the binding core drains into the output of each call.
- A queue buffer of more than 1 MiB is released after the call rather than kept, so that one large chunk does not pin its output's memory for the encryptor's lifetime.
- A unit test over 64 MiB checks that the pending output stays bounded.

**D7 and secret hygiene: the scratch buffer.**
- The buffer is 64 KiB, a `Zeroizing<Box<[u8]>>` allocated at the first copied chunk.
- After each copied call, only its first `min(chunk length, 64 KiB)` bytes are wiped, since a call writes nothing beyond them. `Zeroizing` wipes the whole buffer on release, in every state.
- Wiping all 64 KiB after each call cost 10.0 % at 4 KiB chunks in the benchmark of task 3.11. The partial wipe costs 1.7 %.
- The spec's requirement, a buffer holding only zeros when the call returns, still holds: the test-support native `scratchBufferHoldsOnlyZeros` checks the whole buffer.

**D7 and D9: the C ABI conventions,** as documented in `c_abi.rs` and the header:
- Every function returns an `int32_t` status with the values of `wa_status_t`, except the release functions and the constant getters.
- A null handle gives the invalid-argument status, and releasing a null handle does nothing.
- A byte input is a pointer and a length. A null pointer with length 0 is empty; a null pointer with any other length gives the invalid-argument status.
- `wa_ffi_encryptor_create` takes `has_metadata`. When it is false, `metadata_cbor` must be null with length 0, and anything else gives the invalid-argument status. This distinguishes "no metadata" from metadata given as empty bytes, which is invalid WA-CBOR.
- Byte outputs are lent, the pointer being null when the length is 0. Chunk outputs stay valid until the next call on the encryptor; `finish` outputs stay valid until release.
- A failed load or creation writes the error location into `error_location`, when it is not null, NUL-terminated and truncated to `error_location_capacity`. A successful one writes an empty string.
- The limits and options are passed as structs by value, `wa_ffi_encryptor_limits_t` and `wa_ffi_encryptor_options_t`, whose defaults come from `wa_ffi_default_encryptor_limits()` and `wa_ffi_default_encryptor_options()`.
- The test-support functions are declared under `#if defined(WA_FFI_TEST_SUPPORT)`:
  - `wa_ffi_test_encryptor_create_deterministic`, with a seed and a start time;
  - `wa_ffi_test_encryptor_trigger_panic`;
  - `wa_ffi_test_live_profile_count` and `wa_ffi_test_live_encryptor_count`;
  - the macro `WA_FFI_TEST_DEFAULT_START_TIME`.

**D9: panic output.** A caught panic still prints its message to the standard error stream ("thread ... panicked at ..."), from the default panic hook. The crate does not replace the hook, which belongs to the application. On Android the standard error stream goes nowhere unless redirected.

**D10: the native methods.** All are `static`. The Java names are the lowerCamelCase forms of the Rust function names, which `native_method!` derives. `NativeBridge` (`org/witnessangel/flightbox/NativeBridge`):

| Method | JNI signature | Behaviour |
|---|---|---|
| `loadProfile(byte[] profileCbor, int maxKeyCipherNestingDepth, int maxCborNestingDepth, int maxRsaModulusBits)` | `([BIII)J` | a profile handle |
| `releaseProfile(long profileHandle)` | `(J)V` | 0 does nothing |
| `createEncryptor(long profileHandle, byte[] metadataCbor, int documentFormat, int payloadProcessingSliceSize, boolean offloaded)` | `(J[BIIZ)J` | an encryptor handle; `metadataCbor` null for no metadata |
| `encryptChunkFromArray(long encryptorHandle, byte[] chunk, int offset, int length)` | `(J[BII)[B` | copied in windows of at most 64 KiB |
| `encryptChunkFromDirectBuffer(long encryptorHandle, ByteBuffer chunk, int position, int length)` | `(JLjava/nio/ByteBuffer;II)[B` | read in place; a heap buffer gives the invalid-argument status |
| `finishEncryptor(long encryptorHandle)` | `(J)[B` | the remaining payload ciphertext |
| `finishedCryptainer(long encryptorHandle)` | `(J)[B` | the cryptainer document, after `finishEncryptor` |
| `releaseEncryptor(long encryptorHandle)` | `(J)V` | 0 does nothing; wipes in every state |
| `statusName(int status)` | `(I)Ljava/lang/String;` | `WA_STATUS_...`, null for an unknown value |
| `statusDescription(int status)` | `(I)Ljava/lang/String;` | null for an unknown value |
| `cryptainerSuffix(int documentFormat)` | `(I)Ljava/lang/String;` | `.crypt.json` or `.crypt.cbor`, null for an unknown value |
| `offloadedPayloadSuffix()` | `()Ljava/lang/String;` | `.payload` |
| `defaultEncryptorLimits()` | `()[I` | `[8, 64, 4096]` |
| `defaultEncryptorOptions()` | `()[I` | `[1, 4096]`: document format code, slice size |
| `buildInformation()` | `()Ljava/lang/String;` | JSON: `library`, `version`, `backend`, `document_formats`, `edges`, `test_support` (plus `test_support_marker` in test builds) |

Rules shared by these methods:
- Document format codes are 1 (Extended JSON) and 2 (WA-CBOR), as in the C header.
- Byte outputs are new arrays, or null when empty.
- A zero handle, a null array, a negative value or a range outside the array gives the invalid-argument status, before the encryptor is touched.
- Errors are thrown as `FlightboxException(int status, String location)`. A JNI failure, such as a failed array allocation with no exception pending, is thrown with the internal-error status and an empty location.

`NativeTestSupportBridge` (`org/witnessangel/flightbox/NativeTestSupportBridge`) is registered by test-support builds when the class is present:

| Method | JNI signature |
|---|---|
| `createDeterministicEncryptor(long profileHandle, byte[] metadataCbor, int documentFormat, int payloadProcessingSliceSize, boolean offloaded, long seed, long startTime)` | `(J[BIIZJJ)J`; the seed is the bit pattern of the unsigned 64-bit seed, the start time a non-negative count of ten-thousandths of a second |
| `triggerPanic(long encryptorHandle)` | `(J)V` |
| `liveProfileCount()`, `liveEncryptorCount()` | `()J` |
| `scratchBufferLength(long encryptorHandle)` | `(J)I`; 0 before the first copied chunk and once the encryptor is no longer open |
| `scratchBufferHoldsOnlyZeros(long encryptorHandle)` | `(J)Z` |
| `randomCallCount(long encryptorHandle)` | `(J)J`; the calls to the random generator made by a deterministic creation, 0 for another one (added for deviation D9 of the 10.3 review of `generalize-flightbox-file-format`) |

**D10: load failures.**
- When `FlightboxException` or `NativeBridge` is missing, or the constructor or a method does not match, `JNI_OnLoad` leaves a `NoClassDefFoundError` or a `NoSuchMethodError` pending and returns `JNI_ERR`.
- HotSpot (JDK 21, the Android Studio runtime) then throws that error from `System.load`. With a mismatched declaration the error was `java.lang.NoSuchMethodError: Method org.witnessangel.flightbox.NativeBridge.encryptChunkFromArray(J[BII)[B not found`.
- ART (API 36, x86_64 emulator, 2026-12-08) does not rethrow the pending error: `System.load` throws `java.lang.UnsatisfiedLinkError: JNI_ERR returned from JNI_OnLoad in "…/libwa_flightbox_ffi.so"`, and a second attempt `UnsatisfiedLinkError: JNI_OnLoad failed on a previous attempt to load …`. The load still fails at load time, not at the first call, but the message does not name the missing method. The check was a scratch dex run with `app_process`: the wrapper classes with the `mismatchedNativeBridge` source set's `NativeBridge` and the release `x86_64` library loaded, the same classes with the real `NativeBridge` loaded. It was not repeated on API 24.

**Task 3.3 and 3.4: the JVM smoke check.** The Java tests of groups 4 to 7 do not exist yet. A scratch program without Gradle (`javac` and `java` of JDK 21, `-Xcheck:jni`) exercised both edges and printed no JNI warning:
- 37 checks passed with a test-support library;
- 31 checks passed with a release library, the test-support natives being unbound;
- the load failure above occurred with a mismatched `NativeBridge`.

**D15: 16 KB alignment.** With only `-z max-page-size=16384`, lld aligned every LOAD segment to `2**14` but ended `GNU_RELRO` at `0xbe000`, a 4 KB boundary. `-z common-page-size=16384` moves the end to `0xc0000`, and the build script passes both. The alignment check of the script failed on the first library and passes on the second.

**D15 and task 3.10: reproducibility.**
- With `--remap-path-prefix` alone, two Android release builds from copies of the sources in two directories differed for all three ABIs, and two builds from one directory were identical.
- The cause was the one that the WebAssembly bindings found (their D7). Cargo hashes the absolute path of a path dependency outside the workspace root into the crate's `-C metadata`, and under LTO that changes the code.
- `build_native_libraries.sh` therefore builds from a staged copy of the sources, laid out as in the repository, under a generated workspace manifest at its root (`target/native-staged-workspace/`). The copy is mapped to the same prefix as the repository.
- Two release builds in directories of different depths then gave identical libraries, with no path of the build machine in them. The SHA-256 digests began with `1078c0ef24d59594` (arm64-v8a), `3acd941864246cce` (armeabi-v7a) and `a5902f83f5bb4f1c` (x86_64), with `SOURCE_DATE_EPOCH=1795392000`. After the switch to `opt-level = 3` (2026-12-09) the comparison was run again, `check-reproducibility --android`, and passed for the three libraries; the digests then began with `ff8b2e812378a5e4`, `3297ba032ee98f28` and `ce7c78145d637635`.
- The subcommand `build_native_libraries.sh check-reproducibility [--android] [--desktop] [--apple]` makes the same comparison, for CI and for the Apple libraries on macOS. Run with `--android` on Windows, it passed for the three libraries.

**Task 3.9: sizes.** The sizes are in bytes, from the release profile (`opt-level = 3` since 2026-12-09, LTO, one codegen unit, `strip = "symbols"`; first measured at `opt-level = "s"`) built from the staged workspace. They are recorded in `ports/bindings/README.md`.
- Release libraries at `opt-level = 3` (2026-12-09): arm64-v8a 856,000, armeabi-v7a 592,628 and x86_64 978,880 (+11.6, +12.1 and +11.7 %). At `opt-level = "s"` (2026-11-23) they were 766,704, 528,588 and 876,624.
- Desktop libraries: windows-x86_64 793,088 at `opt-level = 3` (653,824 at `"s"`, +21 %) and linux-x86_64 855,904 at `"s"` (2026-11-23) and 953,384 at `opt-level = 3` (test-support 973,176 against 874,168 at `"s"`, +11.4 %; built in WSL, Ubuntu 24.04, on 2026-12-10), where `check-reproducibility --desktop` also passed. Only the Apple figures remain at `"s"`.
- The C library for arm64-v8a is 189,960 bytes. It was built with Mbed TLS 3.6.8 and mlkem-native (`WA_LIBRARY_ONLY=ON`, `MinSizeRel`, NDK r30, API 24), linked into a stripped shared library with `--whole-archive` of `libwa_flightbox.a` and `--gc-sections`, with the same page size flags. It has no JNI glue and no operating-system hooks.
- The Rust library is therefore about 4.5 times larger for `arm64-v8a`, at 0.82 MiB (0.73 MiB at `"s"`). That is well below the 2 MB threshold of D3, which stands.

**Task 3.11: the benchmark.**
- `cargo bench --bench chunk_encryption_overhead` encrypts 64 MiB, 7 runs, and compares three paths:
  - the Rust library directly, into a counting sink;
  - the binding core in place;
  - the binding core through the copied path.
- It ran on Windows (AMD Ryzen 7 7700X), offloaded, with the default options (Extended JSON, 4096-byte slices). Each figure is the best of the 7 runs.
- Figures in MiB/s for the library, and the overhead of the two binding paths against it:

| Profile | Chunk | Library | In place | Copied |
|---|---|---|---|---|
| `empty_plaintext_signatures` (one `AES_CBC` layer) | 4 KiB | 537.0 | +0.6 % | +3.1 % |
| | 64 KiB | 534.7 | +0.8 % | +3.6 % |
| | 1 MiB | 536.1 | +1.6 % | +3.8 % |
| `nested_all_layer_kinds` | 4 KiB | 210.5 | +0.5 % | +1.7 % |
| | 64 KiB | 208.9 | +0.1 % | +1.0 % |
| | 1 MiB | 210.9 | +2.1 % | +1.5 % |

- Every overhead is below the 5 % expected at 64 KiB.
- The copied path costs one memcpy and one partial wipe per chunk. Its relative cost is highest over the fastest profile.

**D16 and task 3.7: `metadata_description`.**
- The field is `null` for the 24 cases without metadata. Every other field and case of `cases.json` is unchanged, and the committed cases regenerated byte-identically before the field was added.
- A description is a JSON object with a `type` and, by type:
  - `null`;
  - `boolean`, with `value`;
  - `integer`, with `value` as a decimal string, so that 64-bit values survive JSON readers;
  - `text`, with `value`;
  - `bytes`, with `base64`, its content in base64 (the key of the generator and of `cases.json`);
  - `uuid`, with `value` in canonical text form;
  - `array`, with `items`;
  - `map`, with `entries`, a list of `{"key": text, "value": description}` in the order of the Python dictionary, the encoders sorting the keys.
- The freshness test builds the tree of each description, encodes it with wacryptolib's `dump_to_cbor_bytes`, and compares the result with `metadata_cbor_base64`, for the 24 cases with metadata.

**Spec corrections, in `specs/rust-flightbox-ffi/spec.md` and `specs/swift-flightbox-bindings/spec.md`:**
- An unknown `device_profile_format` is reported with the location `device_profile_format`, not an empty location, as the Rust library does.
- The missing-public-key scenario names the shared sample `missing_public_key_in_shard` and its real location, `cryptoconf.payload_cipher_layers[1].key_cipher_layers[1].key_shared_secret_shards[1].key_cipher_layers[0]`, so that the tests of every layer use a shared sample.
- A keyword map in metadata gives the decoding error, the Rust decoder refusing it as invalid WA-CBOR, as the C library does (task 1.1).

**Task 2.1: `cargo deny`.**
- `deny.toml` is the embedded policy unchanged. `cargo-deny 0.22.0 --all-features check` passes: advisories, bans, licences and sources.
- It reports two warnings:
  - two versions of `syn`, 2.0 for `thiserror` 2.0.21 and 3.0 for the `jni` macros;
  - the ISC licence being allowed but not used.
- As in the Rust workspace, the licences of development dependencies (`serde_json`, `wa_flightbox_backend_conformance`) are not checked.

**Linux.**
- In WSL (Ubuntu 24.04, x86_64), the crate built and its tests passed with each feature set.
- Clippy found three `unsafe` blocks without a `SAFETY` comment, and an unevenly grouped literal, in the allocator of the test `secret_wiping_on_release`. They are fixed, without a change of behaviour.

### Implementation notes of the Swift layer (2026-11-23)

These notes cover group 5, task 7.2, the Swift job of task 7.3 and task 8.3: `ports/bindings/swift/`, the tox environment `swift_flightbox` and the CI job `swift-flightbox`. No macOS host and no Xcode were available. What runs on Linux was run there, in WSL (Ubuntu 24.04, x86_64) with Swift 6.4.3. What is specific to Apple platforms was written from the documentation and never run, except the minimum OS check, run off a Mac. The notes say which is which.

**Linux as the development and test platform (extension of D13 and D15).**
- `Package.swift` keeps the `binaryTarget(path:)` of D15 on Apple platforms. On Linux, where no XCFramework exists, `CWAFlightboxFFI` is a `systemLibrary` target, `Sources/CWAFlightboxFFI/module.modulemap`, which names the committed header in place (`../../../native_rust_ffi/include/wa_flightbox_ffi.h`) and links `wa_flightbox_ffi`.
- On Linux, `build_and_test_swift_bindings.sh` builds the C ABI static library twice, release and test-support, runs the release checks of 3.6 on them, and copies them to `build/native/linux/{release,test-support}/`. Only the test target gets a `-L` to the test-support directory, through `unsafeFlags` under `.when(platforms: [.linux])`. The static library links without any extra system library on Linux.
- The environment variable `WA_FLIGHTBOX_FFI_VARIANT` (`release` by default, or `test-support`) chooses which XCFramework `Package.swift` declares on Apple platforms. The script builds the `WAFlightbox` target alone with `release`, then everything else with `test-support`.
- Only the test target passes `-Xcc -DWA_FFI_TEST_SUPPORT`, so that the `WAFlightbox` target never sees the test-support declarations of the header. SwiftPM accepts `unsafeFlags` in a root or local package, which is how the tests run; a package depending on this one remotely would refuse them, a question left to Open Question 7.
- Linux is not a platform the layer is delivered for, as the README states.
- The tox environment `swift_flightbox` therefore runs on Linux as well as on macOS, where D17 says macOS only. On Linux it runs every step except the XCFramework and `xcodebuild` steps, which the script reports as not applicable.

**D13: the lock and reentrancy.**
- The encryptor uses an `NSRecursiveLock`, not an `NSLock`, with a flag `isDeliveringPayloadCiphertext` set while a payload closure or file handle receives bytes. A call made from inside that closure on the same encryptor takes the lock again and throws the wrong-state error, where an `NSLock` would deadlock. A call from another thread waits.
- `close()` from inside the closure marks the encryptor closed. The handle is released when the closure returns, and the interrupted call then throws the wrong-state error. The native handle is never released during a native call or while lent bytes are in use.
- A native error other than the invalid-argument status, an error of the closure or file handle, and a lent null pointer with a nonzero length (reported as the internal error) release the handle and put the encryptor in the failed state. The invalid-argument status leaves the encryptor as it was, as in the binding core.
- An internal initializer takes the native creation function, so that the tests create deterministic encryptors through `wa_ffi_test_encryptor_create_deterministic` along the same Swift code path. `withNativeEncryptor(_:)`, internal too, gives the tests the handle for the panic entry point. Neither is public.

**D13: the trap lint** is `check_no_trapping_code.py`, not a grep. It blanks comments (nested ones included) and string literals (raw and multi-line ones included, interpolations kept as code). It then refuses calls to `fatalError`, `precondition`, `preconditionFailure`, `assert` and `assertionFailure`, and `try!`, `as!` and a postfix `!`. Its `--self-test` has 15 samples that it must refuse and 14 that it must accept. The self-test and the lint over `Sources/` pass.

**D14: the Swift file helper.**
- `CryptainerFiles.encryptToFiles` takes a payload source as a closure returning chunks, or as a `FileHandle` read in chunks of `readChunkSize` bytes (1 MiB by default).
- Files are created with `open(O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o666)`, so that neither an existing file nor a dangling symbolic link is written through.
- Before reading the payload source, the helper checks that neither file exists, so that an existing cryptainer file is reported before any work. A cryptainer file appearing during the encryption is still refused by `O_EXCL`, and the payload file is then removed.
- File errors are thrown as `NSError` values of the `NSPOSIXErrorDomain` domain, with the `errno` code and `NSFilePathErrorKey`. A basename that is empty, `.` or `..`, or that holds `/` or a NUL once the suffix is stripped, gives the invalid-argument `FlightboxError` with the location `basename`.
- Suffix stripping compares ASCII letters without case on the UTF-8 bytes, once, trying `.crypt.json`, `.crypt.cbor`, then `.crypt`.

**D16: the Swift tests.**
- They use Swift Testing, which Swift 6 toolchains ship on Linux and macOS, rather than XCTest. One root suite, `@Suite(.serialized) struct WAFlightboxTests`, holds every suite in extensions, so that the test-support live-object counters are exact. The concurrency tests make their own tasks.
- They replay the 48 golden cases with several chunk sizes and cover every scenario of the Swift spec. When `WA_BINDING_OUTPUTS_DIR` is set, they also write 31 cryptainers with OS randomness, with their `manifest.json`.
- The expected payload digests come from a small SHA-256 written in the tests and checked against the NIST vectors, since Foundation on Linux has no digest API.
- Probing the native layer from Swift gave these statuses, which the tests now assert:
  - top-level array metadata gives the invalid-profile status;
  - text, integer or null top-level metadata gives the decoding error;
  - with the default CBOR depth limit of 64, metadata of 63 nested maps is accepted and 64 refused;
  - with a limit of 16, 15 nested maps are accepted and 16 refused.
- The golden profiles have 2048-bit keys, so the RSA limit test loads the shared sample `rsa_4096_bits` with a limit of 2048. This gives the key-constraint-violation status at `trustee_public_keys[0]`.
- The README example is a function of `ReadmeExampleTests.swift`, which the tests compile and run, and compare with the Usage block of the README.

**Results on Linux.** `build_and_test_swift_bindings.sh` passed:
- the release checks on both static libraries;
- the lint;
- `swift build` of the library (release) and of the tests (test-support), without any warning;
- 54 tests in 10 suites under `swift test --parallel`, and the same under `swift test --sanitize=thread`;
- the decryption by wacryptolib of the 31 outputs, run with the shared pytest check on Windows over the outputs written in WSL.

The figures of the final clean rerun are in the task notes.

**D15: the minimum OS check (task 5.1).**
- The vtool man page states that vtool "does not work with object files or archives", so `vtool -show-build` cannot read a static library. `build_xcframework.sh` reads the load commands with `otool -l` instead (`LC_BUILD_VERSION`, and the older `LC_VERSION_MIN_*`), after splitting each fat archive with `lipo -thin`.
- The libraries built off a Mac (task 5.6 below) showed that only the object compiled from the crate, `wa_flightbox_ffi-*.rcgu.o`, records the deployment target of the build: iOS 15.0, iOS simulator 15.0 and macOS 12.0. The prebuilt objects of `compiler_builtins` and of the outline atomics record the defaults of the Rust targets:
  - `LC_VERSION_MIN_IPHONEOS` 10.0 on `aarch64-apple-ios` and `x86_64-apple-ios`;
  - iOS simulator 14.0 on `aarch64-apple-ios-sim`;
  - macOS 11.0 on `aarch64-apple-darwin`, and 10.12 on `x86_64-apple-darwin`.
- The check therefore requires the crate's object to record exactly iOS 15.0 or macOS 12.0, and every other object to record the same platform and that version or an earlier one. A check of every object at exactly the declared version would always fail. The packaging requirement of the Swift spec and its scenario are corrected to say this.
- The check ran off a Mac on the five Rust targets, with the NDK's `llvm-objdump --macho --private-headers` given as `WA_OTOOL`. That command prints the format of `otool -l`. The check passed on each release library, and failed when asked for iOS 16.0, for the wrong platform, or for macOS 10.15.
- The rest of `build_xcframework.sh` never ran: `lipo -create`, `xcodebuild -create-xcframework` and the layout checks of the XCFramework.

**Task 5.6: the privacy audit, off a Mac.**
- The libraries. No Mac was available, so the static libraries of the five targets were built on Windows, release and test-support, with the pinned toolchain and `cargo rustc --release --locked --target ... --features c-abi --crate-type staticlib` (the `cdylib` crate type would need an Apple linker), from the checkout rather than from the staged workspace of `build_native_libraries.sh`. They used `IPHONEOS_DEPLOYMENT_TARGET=15.0` and `MACOSX_DEPLOYMENT_TARGET=12.0`. They were never linked. The targets are `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`, `aarch64-apple-darwin` and `x86_64-apple-darwin`.
- The method. Their undefined symbols were read with the NDK's `llvm-nm` and compared with Apple's required-reason API list (developer.apple.com, "Describing use of required reason API", read on 2026-11-23).
- The one required-reason API found is `fstat`, of the file timestamp category: `_fstat`, or `_fstat$INODE64` on `x86_64-apple-darwin`. The crate's single LTO object references it through the Rust standard library, whose panic backtraces open and map the executable.
- Not referenced: `stat`, `lstat`, `statfs`, `mach_absolute_time`, and any user defaults, disk space or keyboard API.
- Also referenced, none of them a required-reason API: `CCRandomGenerateBytes` (iOS), `getentropy` (macOS), `clock_gettime`, `sysctlbyname`, `open`, `opendir`, `readdir_r`, `mmap`, `getcwd`, `getenv` and the `pthread` functions.
- The manifest. It declares the category `NSPrivacyAccessedAPICategoryFileTimestamp` with reason `C617.1` (files inside the app container, app group container or CloudKit container), since the files that `std` inspects are the app's own executable. It declares no tracking and no collected data.
- The gap of the first audit is closed (2026-12-08). The LLVM 21 tools of the NDK and of Swift 6.4.3 could not read the bitcode of some `compiler_builtins` members ("Unknown attribute kind"), which rustc 1.96.1 produces with LLVM 22. The `llvm-nm` of the toolchain's own `llvm-tools` component (LLVM 22) reads every member, and the five archives were audited again with it: 60 to 64 system symbols per target (undefined and defined by no member), and the one hit still `fstat`. `ports/bindings/swift/audit_required_reason_apis.py` keeps the method: it looks for the symbols of the categories of Apple's list, searches the Swift sources for the API names, and fails when the manifest declares other categories than those found. It passed on the five libraries, and failed on an empty manifest.
- Limits that stay, recorded in `ports/bindings/swift/README.md`: the libraries were never linked, the call site of `fstat` was not traced, `clock_gettime` (used by `Instant`) is not named by the list but is close to the system boot time category, and the Swift sources were searched for names without an Apple build. Xcode's privacy report of an archived app is the remaining check (task 5.7).
- The audit is to be redone on the libraries of an Xcode build, with Xcode's privacy report of an app archive.

**Task 3.9: Apple sizes, off a Mac.** The same libraries, in bytes:

| Target | Release archive | Test-support archive | `__text` of the crate's object |
|---|---|---|---|
| `aarch64-apple-ios` | 6,036,296 | 6,042,176 | 328,960 |
| `aarch64-apple-ios-sim` | 6,022,872 | 6,028,712 | 327,788 |
| `x86_64-apple-ios` | 5,938,528 | 5,943,672 | 412,332 |
| `aarch64-apple-darwin` | 5,966,984 | 5,972,776 | 314,716 |
| `x86_64-apple-darwin` | 5,996,152 | 6,001,504 | 412,642 |

- A static archive holds the whole standard library, most of which an app link drops. The `__text` of the crate's object is the better estimate of what an app gains.
- These are neither the merged slices of `build_native_libraries.sh --apple`, which needs macOS for `lipo`, nor linked sizes.
- The release checks of 3.6 passed on these release archives. Release archives define 13 `wa_ffi_` symbols. Test-support archives define 17, of which 4 are `wa_ffi_test_` symbols.
- Task 3.9 and the Apple half of 3.6 stay open for the macOS build.

**D17 and task 7.3: the CI job.**
- `swift-flightbox` runs on `macos-26` with the Xcode of the image, which it prints. Xcode is not pinned yet. D15 wants it pinned for reproducibility, with `DEVELOPER_DIR` or `xcode-select` set to `/Applications/Xcode_26.6.app`, which should follow the first green run.
- The iOS simulator destination defaults to `platform=iOS Simulator,name=iPhone 17`. `WA_IOS_SIMULATOR_DESTINATION` overrides it. The `macos-26` image lists that device for iOS 26.5 **(checked 2026-11-23: the `actions/runner-images` readme of the macos-26 arm64 image, which lists Xcode 26.6 as the default and the simulators "iPhone 17", "iPhone 17 Pro", "iPhone 17 Pro Max", "iPhone 17e" and "iPhone Air")**.
- The job then runs `build_native_libraries.sh check-reproducibility --apple` for task 3.10.

**Xcode behaviours that remain unverified, for lack of a Mac:**
- whether Xcode evaluates `Package.swift` again when `WA_FLIGHTBOX_FFI_VARIANT` changes; the script gives each `xcodebuild` run its own derived data directory, and runs both with `test-support`;
- whether `xcodebuild test` on a local package accepts the `unsafeFlags` of the test target, as `swift build` does on Linux;
- whether `xcodebuild -create-xcframework` names the slices `ios-arm64`, `ios-arm64_x86_64-simulator` and `macos-arm64_x86_64`, as `build_xcframework.sh` expects and checks after creating the XCFramework.

### Implementation notes of the Java layer (2026-12-08)

These notes cover tasks 4.1 to 4.11, 4.14 and 4.15: `ports/bindings/java/`, built and tested on Windows x86_64 with the JDK 21 of Android Studio running Gradle, and Temurin JDK 11.0.33 and 25.0.5.1 found through `org.gradle.java.installations.paths` (the build never downloads a JDK).

**Task 4.1: versions** **(checked 2026-12-08: services.gradle.org, Google's Maven repository and Maven Central)**.
- Gradle 9.9.3 and AGP 9.5.3, the current patch releases, instead of the 9.6 and 9.5.1 of D17: AGP 9.5.3 configures and builds the AAR, with `compileSdk 37`, under Gradle 9.9.3.
- Kotlin 2.4.21, the latest 2.4 release; 2.5.0 was released too, and the check needs only 2.1 or later. JSpecify 1.0.1, JUnit 4.13.2, AndroidX Test runner 1.7.0.
- Locking: `dependencies --write-locks` locks the root project only, so every module gets a `resolveAndLockAll` task resolving each resolvable configuration, as Gradle's documentation suggests. It resolves dependency graphs, not files: selecting the files of `:android-test-app:debugAndroidTestCompileClasspath` is ambiguous without the attributes that AGP's own tasks request. The lock files cover every module, the build script class path and the settings (the version catalog), and were written with the Android SDK found, so that the Android modules are locked too. Configurations that AGP and the Kotlin plugin create detached at execution time are not locked, as Gradle does not lock detached configurations.

**Task 4.2: the final names.** The API is the sketch of D11, plus:
- `DeviceProfile.getLimits()` and `isClosed()`; `CryptainerEncryptor.getDocumentFormat()`, `isOffloaded()` and `isClosed()`;
- `EncryptorOptions.withPayloadProcessingSliceSize(int)` and the getters of both value classes, with `equals`, `hashCode` and `toString`;
- `CryptainerMetadata.toWaCbor()`, and `of(..)` declaring `FlightboxException` for nesting beyond 64 levels;
- `FinishedCryptainer.getDocumentLength()`, and `FlightboxException.getDescription()`;
- `CryptainerFiles.cryptainerFileName(String, DocumentFormat)` beside `encryptToFiles` (D14).

`encryptInOneCall` declares `FlightboxException` only: an inline encryptor writes no stream, so an `IOException` cannot occur, and would be wrapped in an `IllegalStateException`.

**D17 and task 4.10: the test tasks of `flightbox`.** The classes are compiled by JDK 21 with `--release 11`, and `check` runs the one suite four times:
- `test` on JDK 11 and `testOnJdk25` on JDK 25, with the test-support library;
- `testUnderCheckJni` on JDK 25 with `-Xcheck:jni`. The JVM prints the `-Xcheck:jni` warnings on its own output, not through `System.out`, so the task writes the VM output to a log with `-XX:+LogVMOutput` and fails when the log holds a JNI warning or fatal error line. The scan relies on HotSpot's message formats ("WARNING in native method", "FATAL ERROR in native method", "WARNING: JNI local refs"); it has not been checked against a deliberately faulty native method;
- `testWithReleaseLibrary` on JDK 11 with the release library, the 9 tests needing the test-support natives being skipped (Java spec, "Release artifacts tested").

The tests of `src/portableTest/java` are also the instrumented tests of `android-test-app` (task 4.13), and write their outputs with OS randomness, with a `manifest.json`, into `jvm-<task>` subdirectories of `WA_BINDING_OUTPUTS_DIR`. The 18 outputs of each run were decrypted by the shared pytest check.

**Native libraries for the Gradle build.** `build_native_libraries.sh build --android` empties each variant directory first, which removes a desktop library built earlier with `--desktop`. The Gradle build needs both, so the script is to be run with both platforms, or without a platform option.

**Task 4.11.** Android lint runs on the debug variant; with `-Pwa.lintProbe=true` it refuses `java.util.Base64#getEncoder` (API 26) as a `NewApi` error, naming the file and line. The consumer rules of the AAR are the JAR's `META-INF/proguard/flightbox.pro`, so that one file serves R8 and desktop ProGuard.

**Task 4.15 and the open mark on JSpecify.** Kotlin 2.4.21 reads the JSpecify annotations from the wrapper's class files even when JSpecify is not on the class path: `NullableArgumentRefused.kt`, compiled with only the wrapper JAR and the Kotlin standard library, failed with the same "argument type mismatch: actual type is 'ByteArray?', but 'ByteArray' was expected", and its control compiled without warning under `-Werror`. A `compileOnly` dependency would therefore suffice for Kotlin 2.4. D11 keeps the `api` dependency, for older Kotlin compilers and for Java nullness checkers, which were not tried; Open Question 7 can revisit it.

**Task 4.12: the benchmark, a finding on `opt-level = "s"`, and the switch to `opt-level = 3`.** The figures are in `ports/bindings/java/README.md`, measured on Windows (AMD Ryzen 7 7700X) with the Rust benchmark of task 3.11 run the same day.
- With the release profile, the Java wrapper encrypted 26 % slower than the Rust library at 64 KiB chunks (399.2 against 537.6 MiB/s for one `AES_CBC` layer), the same at every chunk size. A per-call cost would have shrunk with larger chunks.
- The cause is the native library, not the wrapper. A DLL of the same profile with the C ABI edge added, driven from Python through `ctypes` with 1 MiB chunks, ran at 409.4 MiB/s (180.9 for `nested_all_layer_kinds`). At `opt-level = "s"`, the code of the Rust library is compiled differently into the `cdylib` than into the benchmark binary.
- At `opt-level = 3` (`CARGO_PROFILE_RELEASE_OPT_LEVEL=3`), the DLL ran at 785.5 and 489.9 MiB/s, close to the benchmark binary at the same level (797.6 and 499.9 MiB/s at 64 KiB), 1.9 and 2.7 times the `opt-level = "s"` DLL. The Windows DLL grew from 683,520 to 815,616 bytes (+19 %). The wrapper then costs 5 to 7 % against the Rust library at 64 KiB, the binding core 1 to 2 % of it.
- D15 chose `opt-level = "s"` for size, estimating that the cost would be negligible next to the encryption. The measurement showed a factor of about two in throughput, for about a fifth more size. **Decision of the author, 2026-12-09: the release profile of `ports/bindings/native_rust_ffi` uses `opt-level = 3`** (D15 amended; the workspace profile of the Rust encryptor is unchanged). The native libraries were rebuilt: the Android libraries grew by 11.6 to 12.1 % (arm64-v8a 766,704 to 856,000 bytes) and the Windows DLL by 21 % (653,824 to 793,088), the sizes being re-recorded in `ports/bindings/README.md`. The Java benchmark, re-run on the rebuilt DLL, gave 698 to 739 MiB/s for `empty_plaintext_signatures` and 463 to 480 for `nested_all_layer_kinds` (`ports/bindings/java/README.md`), within 6 to 8 % of the Rust library at 64 KiB. The Rust tests, clippy, deny, `:flightbox:check`, `:flightbox-android:check` (with the 16 KB alignment check), the release check and `check-reproducibility --android` pass with the new profile. The Linux and Apple libraries were not rebuilt.

**Task 4.13: the emulator runs (2026-12-08).**
- The 43 portable tests passed on API 24 and on the 16 KB page image of API 36. API 37, the latest stable level, has no 16 KB image, and the newest 16 KB images (`android-36.1`) were not installed, so the task stays unticked.
- `connectedAndroidTest` uninstalls the app at the end, and the `binding-outputs` external files directory goes with it. The runs therefore installed the debug and test APKs and ran `adb shell am instrument -w`, then `adb pull` of the directory and the pytest decryption check. A Gradle task doing this, or a test option keeping the outputs, remains to be written.
- On API 36, an `adb pull` run right after the release activity had logged its result got an empty cryptainer file and no manifest; the same pull a few seconds later got both files whole. The activity closes its streams without `sync()`, so the emulator's external storage layer may lag. Any automation should wait for, or poll, the manifest.
- Under Git Bash, device paths given to `adb` need `MSYS_NO_PATHCONV=1`, or they are rewritten into Windows paths.
- **Re-run with the opt-level 3 libraries (2026-12-10).** Both emulators pass the 46 portable tests, the R8 release APK creates a cryptainer on both, and the wacryptolib check passes on all four pulled directories (the manifest was polled for before each `adb pull`). The run found that `ReadmeExample` used `File.toPath` and `Files.readAllBytes` (API level 26), which fail with `NoSuchMethodError` on API 24: the example now reads the profile with a `FileInputStream`. With `MSYS_NO_PATHCONV=1` the host paths given to `adb install` and `adb pull` must be Windows paths (`cygpath -m`).

### Implementation notes of the Java host tools (2026-12-08)

These notes cover tasks 6.1 to 6.4 and 7.1, done on Windows x86_64 (AMD Ryzen 7 7700X), the interop suite being run by Python 3.11 with the start scripts on Temurin JDK 25.0.5.1.

**The support module (tasks 6.1 and 6.2).**
- `build-info` may list its `subcommands`; `CBuild.has_subcommand` and `skip_unless_subcommand` read the list, absent meaning all, and `run_driver` skips the running test for a build lacking the subcommand it is given, so no test needed changing.
- On Windows, the discovery tries `NAME.exe`, then `NAME.bat`, then `NAME`: the installation of the Java tools holds a POSIX start script without extension beside each `.bat`, which Windows cannot run.
- `test_c_flightbox_interop_support.py` checks the module itself with batch files and fake builds. It is marked `without_builds`, which the autouse fixture of `conftest.py` lets run when `WA_FLIGHTBOX_C_BUILD_DIR` is empty.
- With the Rust host tools and a fresh `gcc_mbedtls` C build, the suite gave 1227 passed and 22 skipped, as with the support module of the base commit.

**The tools (task 6.3).**
- They are a port of the Rust host tools (`wa_flightbox_host_tools`) over the wrapper and the test-support module: the driver offers `build-info`, `load-profile` and `encrypt-cryptainer`, and reports `"implementation": "java"`, `RUSTCRYPTO` and the subcommand list; `build-info` fails when the library of the installation is not a test-support build. `encrypt-cryptainer` uses `FlightboxTestSupport.createDeterministic*`, and prints the `random_call_count` that `FlightboxTestSupport.randomCallCount` reads from the encryptor once created (added for deviation D9 of the 10.3 review of `generalize-flightbox-file-format`, the flightbox file tests comparing it).
- The CLI keeps the Rust tool's rules and messages: the payload file is written first, outputs that are inputs are refused (`Files.isSameFile`), `--force` writes temporary siblings and renames them with `ATOMIC_MOVE` (`MoveFileEx` with `MOVEFILE_REPLACE_EXISTING` on Windows), the previous payload being moved aside and put back on failure. Each output is synchronized (`FileChannel.force(true)`) before its rename, the directory is not, and no rename is written through, as in the Rust tool of this branch.
- The tools find the native library in the `lib` directory of their installation, unless the system property `org.witnessangel.flightbox.library.path` is given through `JAVA_OPTS`. The start scripts run the JVM of `JAVA_HOME`: with a Java 8 runtime first on the `PATH` and no `JAVA_HOME`, they fail with `UnsupportedClassVersionError`.
- `:flightbox-host-tools:check` runs unit tests of the naming and parsing rules, and tests of the installed start scripts on JDK 11 (whose JVM ignores `--enable-native-access` through `-XX:+IgnoreUnrecognizedVMOptions`, with nothing printed on stderr).
- **Finding: non-ASCII arguments on Windows.** The `java` launcher of Windows takes its arguments from the ANSI code page (`main`, not `wmain`), and `ProcessHandle.Info.commandLine()` is empty for the current process on Windows (checked on JDK 11 and 25), so a name outside the code page reaches the tools with `?` in place of its characters: `test_non_ascii_paths` failed for the Java build. The support module skips that test for the Java tools on Windows only (`JAVA_ON_WINDOWS_UNSUPPORTED_TESTS`), and the wrapper is not concerned, its paths being Java strings. The names within the code page, such as `é`, pass.

**Task 6.4: the duration of the suite.** JVM start-up costs about 0.22 to 0.28 s per call of a start script, less than the estimate of D16.
- The Java build alone: 399 passed, 239 skipped, in 557 s (the skips being the primitive tests, parity, and the CLI tests of other platforms or of the C CLI only).
- The Rust host tools and a `gcc_mbedtls` C build: 326 s.
- The Java tools with these two builds: 1614 passed, 243 skipped, in 851 s (14 min 11 s). The Java build adds 525 s, about its time alone, and the parity tests between the three builds passed, the primitive tests being skipped for the Java build only.

That run stays just below the 15 minutes of D16, on a fast desktop machine. In `tox -e java_flightbox`, with the `gcc_wolfcrypt` C build as a fourth build, the golden cases and the decryption checks, the pytest run took 1092 s (18 min 12 s, 2218 tests passed), beyond the 15 minutes. The follow-up proposed is a batch mode of the driver protocol (one process running many `load-profile` and `encrypt-cryptainer` requests), which would remove the JVM start-up from every call but the first; a slower CI machine would cross the limit even with a single C build. The figures are to be copied into `ports/bindings/java/README.md`, which another task is writing.

**Task 6.5: the batch mode of the driver (2026-12-09).** The author approved the follow-up of task 6.4.
- `wa_flightbox_test_driver batch` (`TestDriverBatch`) reads requests on its standard input, each the command line of one run of the driver: an argument count, then each argument as a byte length and its UTF-8 bytes, integers being 32-bit big-endian. It writes for each the exit code, the standard output and the standard error of that run, framed the same way. The subcommands run as before, on streams given to them instead of those of the process, so that a response holds the bytes of a single run; `System.out` and `System.err` go to the response during a request.
- A request may not read the standard input (`-`, the requests being there) nor be `batch` itself (a usage error). An uncaught exception is written on the response's stderr as the JVM's handler writes it, with exit code 1, and a `VirtualMachineError` ends the batch after its response. The batch ends with exit code 0 at the end of its input, and 1 on a malformed request.
- `build-info` lists `batch` among the subcommands. The support module reads the capability from that list only when the list is there: the C, Rust and Go drivers, which list nothing, keep one process per call.
- `CBuild.run_driver` sends the calls of a build listing `batch`, after its `build-info`, to one `DriverBatchProcess` kept for the session and closed at exit. A call gives the `(exit code, stdout, stderr)` of a single run, so no test changed.
  - The process is started again when it has ended, or when the current directory has changed, since it resolves relative paths against its own.
  - A call beyond `TOOL_TIMEOUT` (600 s, as before) kills it with its children (`taskkill /T` on Windows, where the start script runs under `cmd.exe`) and raises `subprocess.TimeoutExpired`, as a single run does. A process ending without responding makes the call raise `RuntimeError` with its stderr, and the next call starts another.
  - A call with a `-` argument, and every call under `WA_FLIGHTBOX_NO_BATCH=1`, runs in its own process.
- Arguments reach the batch process in UTF-8, so the driver calls are not limited to the ANSI code page on Windows. The CLI still is: `test_non_ascii_paths`, a CLI test, stays skipped for the Java tools on Windows.
- The CLI keeps one JVM per run. Its tests are a small share of the calls, and they depend on the working directory and the standard input of each run.
- Tests:
  - `TestDriverBatchTest`: the framing, malformed requests, uncaught exceptions, and the driver's runs that do not reach the native library compared in and out of the batch mode;
  - `InstalledHostToolsTest`, on the installed start script with JDK 11: eleven requests, usage errors and failures included, give the exit codes, stdout and stderr of single runs byte for byte and the same files, and a profile path outside the ANSI code page loads;
  - six tests of the support module with a fake driver in Python: one process for many calls with the results of single runs, the responses of single runs, a failure, a crash and a timeout each followed by a new process, the current directory followed, and the calls reading stdin and the builds without `batch` run one process each.
- Durations on the machine of task 6.4:
  - the Java build alone: 131 s, 406 passed and 241 skipped (557 s before);
  - the Java tools, the Rust host tools and `gcc_mbedtls`: 357 s, 1620 passed and 243 skipped (851 s and 1614 passed before, the 6 more being the new tests of the support module). The Java build adds about 31 s to the 326 s of the other two;
  - the golden cases and the interop suite of `tox -e java_flightbox`, with the `gcc_wolfcrypt` build as a fourth build: 473 s, 2221 passed and 253 skipped (1092 s before), run by hand with the environment of tox, since the tox run stopped in the Gradle checks: the README test of `kotlin-usage-check` found no Kotlin block in `ports/bindings/java/README.md`, whose working copy, being edited by another task, had CRLF line endings. With the 90 s of setup and the 117 s of the build steps of the run of task 6.4, the tox run would take about 11 minutes

**Task 7.1.** `ports/bindings/java/build_and_test_java_bindings.sh` runs steps 1 to 6 of D17 (the golden case freshness check being run by the tox environment with the decryption check and the interop suite), in `ports/bindings/java/build` by default, and writes `interop_build_dirs.txt` with the Java tools, the Rust host tools it builds and the C builds of `WA_C_BUILD_ROOT` that exist.
- The decryption check reads one `manifest.json` per directory, and the Gradle test tasks write one directory each (`jvm-test`, `jvm-testOnJdk25`, `jvm-testWithReleaseLibrary`, `jvm-kotlin-usage-check`), so the tox environment runs it once per directory.
- The script empties `binding_outputs` before Gradle runs; the test tasks therefore declare their directory as an output, without which a second run with unchanged inputs would find them up to date and write nothing. Checked with `:kotlin-usage-check:test`: up to date while its directory exists, run again once it is deleted.
- `tox -e java_flightbox` passed on Windows (2026-12-09), in Git Bash with tox 4 provisioned by `uvx`, the header check run with cbindgen 0.29.4, and the two C builds of `WA_C_BUILD_ROOT`: the four directories of outputs decrypted, and 2215 passed and 253 skipped in the golden cases and the interop suite. That run took about 14 hours of wall time, over a night, while the first run took 1092 s, and no driver call reached its 600 s timeout, so the machine was most likely suspended; the first run gives the duration. Linux was not tried: WSL has no JDK here.

### Implementation notes of the macOS run (2026-12-19)

These notes cover the Apple parts of tasks 3.6, 3.9, 3.10, group 5 and 7.2, run for the first time on a Mac: macOS 27.3 (arm64), Xcode 27.3 (Apple Swift 6.4.4), Rust 1.96.1, the iOS 26.5 simulator. They replace what the notes above mark as never run or unverified on Apple platforms.

**A key left in released memory (defect of the Rust library, fixed).**
- `secret_wiping_on_release` failed on arm64 macOS: after finalization, a released block held the first 16 bytes of a payload key, in both document formats, inline and offloaded.
- `SymmetricCipherStream::finish` took the ChaCha20-Poly1305 state out of its slot with `Option::take()`. The state moved out was wiped, but its bytes stayed in the slot, in the node vector of the pipeline, released without being wiped. `AesEaxEncryption::finish` did the same with its CMAC state, which holds the subkeys.
- The defect is not specific to Apple: what `take()` leaves depends on the layout chosen by the compiler. An isolated probe found the key left on x86_64 as well, where the test passes. The arm64 Android library is compiled from the same code and was not checked.
- The fix: the CMAC is finished in place and dropped in place; the ChaCha20-Poly1305 state, which the backend interface consumes, is replaced by one of a zero key. Neither the backend interface nor any output changes.
- `allocator_robustness` of the Rust library passed on the defective code on arm64, so only the test of the FFI crate sees it, and only on arm64. The moved states still pass through the stack, unwiped, as before.
- **This fix was incomplete (2026-12-20).** `secret_wiping_on_release` failed on arm64 Linux (Ubuntu 24.04, unoptimised build): the AES-EAX state held the key of the ChaCha20-Poly1305 state after finalization. Assigning `None` to an `Option` may copy its unused bytes from the stack, where other states had left their keys. The enum of the cipher states had the same defect, a small state being stored in a slot of the size of the largest. With the `Option`s alone removed, `allocator_robustness` failed on macOS too, before any finalization.
- The complete fix: each state has a heap block of its exact size (`BoxedState`, whose allocation can fail with `OutOfMemory`), and flags replace the `Option`s, the tags of the nodes included. Both tests pass on arm64 macOS and arm64 Linux, `secret_wiping_on_release` in optimised builds too, where it also passed before this fix. x86_64 and Android were not run.

**D15: what the build scripts needed on macOS.**
- *Staged copy.* The tar of macOS (bsdtar) matches `--exclude=./Cargo.toml` at any depth, and dropped the manifest of the crate. The two root files are now removed after the copy. `build_and_test_typescript_bindings.sh` has the same exclusions and was not run here.
- *Stripping.* The dyld of macOS 27 refuses the dylibs that rustc 1.96.1 strips ("mis-aligned LINKEDIT string pool"). The procedural macro `curve25519_dalek_derive` could not be loaded, which broke the x86_64 targets: the release profile no longer strips host artifacts (`build-override`). The JNI dylib could not be loaded either: it is now built unstripped, then stripped by the `strip` of Xcode.
- *LTO.* Cargo drops LTO when an `rlib` is among the crate types, so the first archive had one object per crate (20.9 MB for `ios-arm64`) and failed the minimum OS check. The Apple libraries are built with `cargo rustc --crate-type staticlib`, as in the audit of task 5.6: 6.2 MB and one object. The JNI libraries are still built with every crate type: cargo passes no `-C lto` for the macOS one, contrary to D15, and the same command builds those of the other platforms, not checked here. Changing it is left to the author, since it would change the Android libraries already tested.
- *Install name.* rustc recorded the absolute output path in the JNI dylib. It is now `@rpath/libwa_flightbox_ffi.dylib`.

**Task 3.10.** `check-reproducibility --apple` passed, with no change needed for the archives: rustc writes zero timestamps, UIDs and GIDs, and no path of the machine is in them. The SHA-256 digests begin with `38f87af0ef6c99c7` (ios-arm64), `c447f30030e6ea63` (simulator) and `f54131c534ce1234` (macos), with `SOURCE_DATE_EPOCH=1797238590`. The desktop dylib differed until its install name was set, then was identical (`c600777ff91a34a5`).

**Task 5.1.** `vtool -show-build` answers "file is not mach-o" on an archive; on the object of the crate, extracted, it shows iOS 15.0, as `otool -l` does. The script failed with each of the three slices missing, with an iOS slice built for 16.0 and with a macOS slice built for 13.0, and passed on the real slices.

**The decryption step** failed outside tox: three self-tests of the pytest check need the Rust command-line tool, which nothing named. The script now builds it, unless `WA_RUST_ENCRYPT_FILE_CLI` is set.

**Xcode behaviours that were unverified:**
- `xcodebuild` uses the variant of `WA_FLIGHTBOX_FFI_VARIANT` with a derived data directory per run; a change of variant within one directory was not tried;
- `xcodebuild test` accepts the `unsafeFlags` of the test target of the local package;
- `xcodebuild -create-xcframework` names the slices as expected.

**Task 5.6.** The manifest agrees with a linked and archived app, whose one call of `fstat` was traced to the backtrace code of `std` (`ports/bindings/swift/README.md`). Xcode's privacy report, generated from the Organizer on 2026-12-20, is a blank page: Apple describes it as a summary of the collected data, and the manifest declares none. It is therefore no check of the required-reason APIs, contrary to what the notes of the Swift layer expected; the symbol audit is.

## Risks / Trade-offs

- **R1** [The Rust library's API changes while `add-rust-flightbox-encryptor` is open] → The binding core uses only the public API listed in Context, and task 1.1 re-reads it when implementation starts. A compile failure is the detection.
- **R2** [Two lockfiles resolve different versions of shared crates, so the bindings test different code than the conformance suite] → Task 2.2 compares the shared crates' versions between the two lockfiles in CI.
- **R3** [`unsafe` edge code is wrong in a way the tests miss (handle confusion, a lent pointer used after the next call)] →
  - shared references and a mutex make concurrent misuse an error (D5);
  - every block carries a documented soundness argument, checked by clippy;
  - Miri runs the C ABI tests, and `-Xcheck:jni` runs the JVM tests;
  - the language layers are the only callers, and each enforces "no release during a call".
- **R4** [`jni` 0.x churn: 0.22 reworked the API, and later minors may again] → Pinned exactly. The edge is about 400 lines, so an upgrade is a small reviewed change running the whole matrix.
- **R5** [16 KB alignment regresses through a toolchain update] → The alignment check runs in `check`, the emulator tests boot a 16 KB image, and the linker flag is explicit.
- **R6** [The GPL blocks the main intended consumers (closed-source and App Store apps)] → Stated in the proposal, the READMEs and Open Questions. The technical design does not depend on the licence.
- **R7** [A panic or allocation failure aborts the app] → `panic = "unwind"` is asserted, and `catch_unwind` runs on both edges. The Rust library has no known panic path. A double panic or a failed small allocation remains an abort, which is accepted and documented.
- **R8** [A future JDK denies native access by default (JEP 472)] → The README documents `--enable-native-access`. The host tools pass it. No route avoids it (Context).
- **R9** [The interop suite becomes slow with JVM start-up per driver call] → Measured in task 6.4. The batch mode of the driver (task 6.5) leaves one JVM start-up per build for the driver calls, the CLI runs keeping theirs.
- **R10** [The metadata encoders disagree with the Rust decoder or with wacryptolib] → They are compared byte for byte with wacryptolib's encoding through the golden cases, and the decoded result is checked by wacryptolib in the cryptainers.
- **R11** [The Rust native library is too large for app developers] → Measured in task 3.9 against a C library build. D3 states the threshold that would reopen the choice.
- **R12** [Simulator-only or device-only bugs on Apple (no real device in CI)] → The same Rust code runs on both, and the device slice is linked in CI. A manual device test is listed in task 7.4.

## Migration Plan

This change is additive. Nothing existing changes behaviour, and no artifact is published. Its only edits outside `ports/bindings/` are:
- the interop support's `subcommands` handling, `.bat` discovery and use of a driver's batch mode, which are backward compatible with the C, Rust and Go drivers and with the WebAssembly build of the Rust tools;
- `tox.ini`, `.github/workflows/ci.yml`, the encryptor specification and the CHANGELOG.

The obsolete change `add-kotlin-swift-flightbox-bindings` is deleted in the commit that adds this one, and remains in the git history. Rollback is removing `ports/bindings/`, the two tox environments, the CI jobs, and the interop support changes. The Rust, C and CPython code are untouched.

## Open Questions

**Assumptions taken for the implementation.** On 2026-11-22 the author asked that the bindings be implemented without further questions. The implementation therefore builds on this design's own choices for the questions that shape what gets built, each still to be confirmed by the author:
- question 1: "thin" is read as designed, the file helper and the `InputStream` convenience being in;
- question 4: `FlightboxException` is checked;
- question 5: Java 11 bytecode;
- question 6: minSdk 24, iOS 15 and macOS 12; no `x86` Android ABI; desktop natives for the platforms of design D10 only; no further Apple slice;
- question 7: the package and coordinates of D11, nothing being published.

The other questions do not block the implementation.

1. **Reading of "thin"** (D1): about ten public Java types, about 600 lines, no runtime dependency beyond annotations, no generated code, nothing Kotlin-specific. Is that the author's meaning? In particular, are the file helper and the `InputStream` convenience in or out?
2. **Consumers.** Is there a planned native Android, JVM or Apple app (a recorder, a server-side ingester, a third-party integration)? The proposal assumes there will be. If not, the change can wait, or ship Java only.
3. **Licence.** Will Prolifik offer the bindings under another licence, or an exception, for closed-source and App Store apps? Under GPL-2.0-or-later alone, App Store distribution is in doubt (D18).
4. **Checked or unchecked `FlightboxException`.** It is checked in this design (D11). An unchecked one would suit lambda-heavy Java code. Kotlin is unaffected either way.
5. **Bytecode level.** Java 11 is assumed (D11). Should it be 8, for older Android toolchains and legacy servers, or 17?
6. **Platform floors.**
   - minSdk 24, iOS 15 and macOS 12 are assumptions.
   - Should the `x86` Android ABI be added?
   - Should desktop natives cover musl Linux and Windows arm64?
   - Should watchOS, tvOS, visionOS or Mac Catalyst slices follow?
7. **Distribution.** The package `org.witnessangel.flightbox`, the Maven coordinates of D11, Maven Central and signing, a remote Swift package (a root `Package.swift` or a separate repository), and CI assembly of the multi-platform natives JAR.
8. **A public C API over the Rust library.** The C ABI here is internal. The Rust change deferred a public one. Should it grow into that, or stay internal while the C library remains the public C API?
9. **Foreign random source.** Should an app be able to supply an attested or hardware randomness source, as a separate, clearly labelled entry point? The default stays the OS generator, consistently with the WebAssembly bindings.
10. **Input form.** Should apps also be able to start from a cryptoconf and PEM keys instead of a device profile? That would be a Rust library change first.
11. **Encryptor specification §10.** Settled by the coordinator on 2026-11-22: the Go profile is §10.4, the shared subsection "Bindings over the Rust library" follows the last implementation profile, and the notes for new reimplementations come last. The WebAssembly change, implemented first, creates the subsection, and this change adds its paragraphs.
