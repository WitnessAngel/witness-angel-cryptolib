## 1. Prerequisites

- [x] 1.1 Check that `add-java-swift-flightbox-bindings` is archived, or else that its remaining tasks touch none of the Java and Swift public declarations renamed here (design, Risks). Verified when `openspec list` no longer shows it and `openspec/specs/java-flightbox-bindings/` and `openspec/specs/swift-flightbox-bindings/` exist (the targets of this change's MODIFIED deltas, without which archiving this change is refused), or when the overlap is recorded in design.md with the order agreed.
- [x] 1.2 Write `scripts/flightbox/check_retired_api_names.py` (design, Risks). It reads the public declarations of each tree:
  - the C headers under `include/`;
  - the `pub` items of `wa_flightbox`;
  - the exported identifiers of the Go package `flightbox`;
  - the generated TypeScript `.d.ts`;
  - Java's public members;
  - Swift's `public` declarations.

  It fails, naming the file and line, on any retired name: a bare `finalize` or `finish` as an encryptor method, `wa_ffi_encryptor_finish`, `create` as the inline Rust constructor, `ciphertext_location`, `payload_ciphertext_sink`, `PayloadSink`, `ciphertextLocation`, `metadataCbor`, `FlightboxLimits`, `keyCipherNestingDepth`, `rsaModulusMaxBits`, `DEFAULT_LIMITS`, `encryptInOneCall`, `encryptFileToCryptainer`, `normalizedBasename`, `write_cryptainer` on the Rust finished cryptainer, and Go's `Limits`, `NewLimits`, `DefaultLimits`, `NewEncryptor` and `Format()`. Accept a per-tree selection (`--tree c|rust|go|typescript|java|swift`). Verified by a pytest test feeding it small declaration samples: an old name (including `finish()` and `finalize()`) is reported, the new names pass, and `PayloadEncryptionPipeline.finalize()` is not flagged.

## 2. Rust library

- [x] 2.1 In `wa_flightbox`, rename `CryptainerEncryptor::create` to `create_inline`, `encrypt_payload_chunk` to `encrypt_chunk`, `finalize` to `finalize_cryptainer`, and `FinishedCryptainer::write_cryptainer` to `write_to`. Update every caller in the workspace: host tools, conformance crate, footprint probe, fuzz targets and tests. Verified by `build_and_test_all_backends.sh` passing, with the test vectors unchanged.
- [x] 2.2 Add `document_format()` and `is_offloaded()` to `CryptainerEncryptor`, and `cryptainer_suffix()` to `FinishedCryptainer`. Verified by unit tests on an inline JSON and an offloaded CBOR encryptor, before and after `finalize_cryptainer`.
- [x] 2.3 Add `wa_flightbox::VERSION`, the associated constant `CryptoBackend::NAME` (`RUSTCRYPTO`, `WOLFCRYPT`) and `build_information::<B>()`, which returns the common fields (`implementation` `rust`, `version`, `backend`, `document_formats`, `test_support`). Make the `build-info` subcommand of `wa_flightbox_test_driver` print them. Verified by unit tests under each cargo feature combination, and by the interop suite's `build-info` parsing.
- [x] 2.4 Make `Display` of `Error` follow the layout `WA_STATUS_<NAME>: <description> (at <location>)`. Verified by unit tests with and without a location.
- [x] 2.5 Update `ports/reimplementations/rust/README.md` (API section, examples, the trait constant in the backend section) and run `check_retired_api_names.py --tree rust`. Verified by the README examples compiling as doctests or an example target, and the check passing.

  _2026-12-20: `tox -e rust_flightbox` passed in WSL Ubuntu 24.04 with `WA_REQUIRE_ALL_STEPS=1` (every build of `build_and_test_all_backends.sh`, with the README example run as a doctest of `wa_flightbox_host_tools` and `check_retired_api_names.py --tree rust` reporting 0 retired names), then the interop suite: 2170 passed, 44 skipped; `ports/reimplementations/rust/test_vectors/` unchanged._

## 3. Bindings' internal layers over Rust

- [x] 3.1 Update the WebAssembly glue (`ports/bindings/typescript/rust/`) and `wa_flightbox_ffi` (`ports/bindings/native_rust_ffi/`) to the renamed Rust API, and rename their finalizing entry points:
  - the C ABI function `wa_ffi_encryptor_finish` becomes `wa_ffi_encryptor_finalize_cryptainer` (`c_abi.rs`);
  - the JNI native `finishEncryptor` becomes `finalizeCryptainer` (`jni_edge.rs`, `NATIVE_BRIDGE_METHODS`, and the package-private `NativeBridge` of the Java layer, which must change in the same commit);
  - the WASM handle method `finalize` becomes `finalizeCryptainer` (`wa_flightbox_wasm/src/encryptor.rs`), with its TypeScript call in `api.ts`.

  Regenerate `include/wa_flightbox_ffi.h`, and update the Swift glue's call in `CryptainerEncryptor.swift`. Their other boundaries stay unchanged. Verified by:
  - `cargo test` in both workspaces;
  - the header freshness check, the header declaring no `wa_ffi_encryptor_finish`;
  - the golden-case replay tests of the three bindings.
- [x] 3.2 Rename the build information key `library` to `implementation` in `wa_flightbox_ffi`'s build information, and add `native_library_version`. Verified by the updated `the_build_information_is_a_json_object_of_the_enabled_features` test.

  _Task 3.1, 2026-12-21: `cargo test` passed in both workspaces (`wa_flightbox_ffi`: 26 tests, and the c-abi, jni and test-support suites of `tox -e java_flightbox`; `wa_flightbox_wasm`: 14 native tests, and the wasm-bindgen-test suites of 2026-12-20); `wa_flightbox_ffi.h` is fresh and declares `wa_ffi_encryptor_finalize_cryptainer`, no `wa_ffi_encryptor_finish`; the golden-case replays pass in TypeScript (Vitest, Node.js 26 and 22, Chromium, Firefox, WebKit), Java (`GoldenCaseReplayTest`, desktop and both emulators) and Swift (`swift test` in WSL). The WebAssembly handle's method is `finalize_cryptainer`, in the snake_case of the module's other methods, rather than `finalizeCryptainer`; only `api.ts` calls it (design.md, implementation decisions)._

## 4. C library

- [x] 4.1 In `wa_cryptainer_encryptor.h`, replace `wa_cryptainer_encryptor_create` with two functions:
  - `wa_cryptainer_encryptor_create_inline(profile, metadata_or_null, options, out, error_location_buffer, size)`;
  - `wa_cryptainer_encryptor_create_offloaded(profile, metadata_or_null, options, payload_sink, out, error_location_buffer, size)`.

  Remove `ciphertext_location` and `payload_ciphertext_sink` from the options. Rename `encrypt_payload_chunk` to `wa_cryptainer_encryptor_encrypt_chunk` and `wa_cryptainer_encryptor_finalize` to `wa_cryptainer_encryptor_finalize_cryptainer`. Update the one-call helper, both tools, the fuzzers and the unit tests. Verified by `build_and_test_all_backends.sh` passing on both backends.
  - _2026-12-21: `build_and_test_all_backends.sh` passed in WSL (Ubuntu 24.04), "All builds and tests passed": the retired names check of the public headers, CTest in the GCC builds (Mbed TLS and wolfCrypt with both formats, Mbed TLS JSON-only and CBOR-only) and the Clang builds (Mbed TLS, wolfCrypt), all with ASan and UBSan, the libFuzzer targets (`WA_FUZZ_SECONDS=10`, Clang of Swift 6.4.3) and the two Cortex-M4 builds. The interop suite against both backends then passed: 1238 passed, 18 skipped. The first run had stopped at the Clang build of `test_wa_public_headers_compile.c` (`-Wunneeded-internal-declaration`), fixed in a09e0a7. `tox -e c_flightbox` itself stops in WSL at the Mbed TLS configuration, since tox exports `VIRTUAL_ENV` as the relative `.tox/c_flightbox`, which CMake's FindPython reads from the fetched source directory: the same two commands were run directly with the interpreter of that tox environment, as on 2026-12-08. Earlier, on Windows (MSYS2 UCRT64, GCC 16.2): CTest passed in four builds, and the interop suite 1236 passed, 20 skipped._
- [x] 4.2 Make both creation functions write the location of a faulty metadata item into the caller's buffer. Verified by unit tests for:
  - an ill-formed text deep in metadata;
  - a too-deep metadata tree;
  - a NULL buffer.
- [x] 4.3 Add `wa_cryptainer_encryptor_get_document_format`, `wa_cryptainer_encryptor_is_offloaded`, `WA_OFFLOADED_PAYLOAD_SUFFIX`, `WA_FLIGHTBOX_VERSION` (from the CMake project version) and `wa_flightbox_get_build_information()`. Make the test driver's `build-info` print the common fields. Verified by unit tests, and by the interop suite parsing `build-info`.
- [x] 4.4 Update `ports/reimplementations/c-language/README.md` (API, examples, footprint table if the symbols change) and run `check_retired_api_names.py --tree c`. Verified by the README example compiling in the CMake example target, or by a test building it, and the check passing.

## 5. Go library

- [x] 5.1 Replace `NewEncryptor` with `NewInlineEncryptor(profile, metadata, options)` and `NewOffloadedEncryptor(profile, metadata, payloadWriter, options)`. Remove `EncryptorOptions.Metadata` and `PayloadSink`, rename `Format` to `DocumentFormat`, and rename `Finalize` to `FinalizeCryptainer`. Rename `Limits`, `DefaultLimits` and `NewLimits` to `EncryptorLimits`, `DefaultEncryptorLimits` and `NewEncryptorLimits`. Update `cmd/`, the tests and the fuzz targets. Verified by `build_and_test_go.sh` (tests, race detector, `go vet`, `govulncheck`) passing, and the interop suite against the Go host tools.
  - _Note (2026-12-20): open on `govulncheck` alone._
    - Run in WSL (`build_and_test_go.sh`, `WA_FUZZ_SECONDS=10`): passed gofmt, vet, go mod verify, the tests, the race detector, the 386 tests, the fuzz smoke runs and the cross-builds.
    - The interop suite against the Go host tools passed: 616 passed, 32 skipped.
    - `govulncheck` v1.10.0 fails the script on GO-2026-7038, a flaw in `encoding/json` of the Go 1.27.4 standard library, fixed in go1.27.5. It is reached through `internal/testsupport/test_vectors.go`, which this change does not touch.
    - Missing: a passing run with Go 1.27.5 or later.
  - _2026-12-22: `build_and_test_go.sh` passes in WSL (Ubuntu 24.04) with Go 1.27.5 (`WA_FUZZ_SECONDS=10`), on dev after the merge of every branch: gofmt, vet, the dependency allowlist, go mod verify, the retired API names check (5 files, 0 retired names), the tests, the race detector, the 386 tests (100 identical 386/amd64 cryptainers), the runtimesecret variant, the fuzz smoke runs, the cross-builds, and `govulncheck` v1.10.0: "No vulnerabilities found". The two qemu-user steps were skipped, qemu not being installed, as in the earlier runs. The CI matrix asks for `1.27.x`, which now resolves to 1.27.5 or later._
- [x] 5.2 Add the getters, constants and one-call helper:
  - `(*Encryptor).DocumentFormat()` and `IsOffloaded()`;
  - `(*FinishedCryptainer).DocumentFormat()` (replacing `Format()`) and `CryptainerSuffix()`;
  - `EncryptPayloadInOneCall(profile, metadata, payload, options) ([]byte, error)`.

  Verified by unit tests, including the scenario "Same bytes as the streaming calls" under deterministic hooks.
- [x] 5.3 Promote the file logic of `internal/hosttools` to a public `EncryptToFiles(...) (EncryptedFiles, error)`, with `NormalizeCryptainerBasename` and `CryptainerFileName`, and make `wa_flightbox_encrypt_file_cli` use it. Verified by:
  - unit tests for inline and offloaded files;
  - a test that an existing file gives an error matching `fs.ErrExist` and stays unchanged;
  - the CLI interop tests.
- [x] 5.4 Add `Version`, `GetBuildInformation()` and the error layout `WA_STATUS_<NAME>: <description> (at <location>): <detail>`. Make `build-info` print the common fields, and add a test comparing `Version` with the version stated in the README. Verified by unit tests.
- [x] 5.5 Update `ports/reimplementations/go/README.md` and the package documentation, and run `check_retired_api_names.py --tree go`. Verified by the `Example` functions compiling and passing under `go test`, and the check passing.

## 6. TypeScript binding

- [x] 6.1 Replace `CryptainerEncryptor.create` and the `ciphertextLocation`, `metadata` and `metadataCbor` options with:
  - `CryptainerEncryptor.createInline(profile, metadata?, options?)` and `createOffloaded(profile, metadata?, options?)`;
  - a `CryptainerMetadata` class (`of(tree)`, `fromWaCbor(bytes)`) that converts and validates at construction.

  Rename `finalize()` to `finalizeCryptainer()` and the result field `cryptainer` to `document`. Change the one-call helper to `encryptPayloadInOneCall(profile, payload, metadata?, options?)`. Verified by the vitest suites under Node.js, Deno and Bun, the browser runs, and the golden-case replays.
- [x] 6.2 Rename `FlightboxLimits` to `EncryptorLimits`, with the members `maxKeyCipherNestingDepth`, `maxCborNestingDepth` and `maxRsaModulusBits`, and `DEFAULT_LIMITS` to `DEFAULT_ENCRYPTOR_LIMITS`. Add `DeviceProfile.limits`, and the `documentFormat` and `isOffloaded` getters on the encryptor. Verified by the limits and options tests (including the range refusals with their new locations, e.g. `limits.maxCborNestingDepth`).
- [x] 6.3 Adapt the helpers:
  - the Web Streams adapter keeps its shape over `createOffloaded` and `finalizeCryptainer`;
  - in the Node.js entry point, rename `encryptFileToCryptainer` to `encryptToFiles`;
  - add `cryptainerFileName`.

  Verified by the stream and file helper tests, including an existing target file.
- [x] 6.4 Add `FLIGHTBOX_VERSION` and `getBuildInformation()`, and apply the error text layout (`WA_STATUS_<NAME>: <description> (at <location>): <detail>`) in `FlightboxError`. Update `src/testing/` (`createDeterministicEncryptor` takes the inline or offloaded choice and a metadata argument). Verified by unit tests and the release check that the test build is absent from `dist/`.
- [x] 6.5 Update `ports/bindings/typescript/README.md` and run `check_retired_api_names.py --tree typescript` on the generated `.d.ts`. Verified by the README examples run as tests (or type-checked by `tsc`) and the check passing.

  _2026-12-20: `build_and_test_typescript_bindings.sh` run on Windows (Git Bash), every step run and none skipped: Vitest under Node.js 26 (135 tests) and 22 (134), in Chromium, Firefox and WebKit (327), Deno (5 files, 116 steps) and Bun, the page scenarios, the package and release checks, the README samples, and the golden-case replays; `check_retired_api_names.py --tree typescript` reports 0 retired names in the 13 `.d.ts` files. The two wasm-bindgen-test steps failed there only because wasm-bindgen-test-runner 0.2.130 writes the crate's Windows path unescaped into a JavaScript string, where `\unify-encryptor-apis` is an invalid Unicode escape; the same two steps, run on a copy of the working tree under a path without `\u`, passed (profile verdicts, memory bounds, memory scan, WASM boundary, and the 64 MiB capped build)._

## 7. Java binding

- [x] 7.1 Rename `CryptainerEncryptor.finish()` to `finalizeCryptainer()` and `CryptainerEncryptor.encryptInOneCall` to `encryptPayloadInOneCall`. Make `CryptainerFiles.encryptToFiles` return a new `EncryptedFiles` (`getCryptainerFile()`, nullable `getPayloadFile()`) and throw `FileAlreadyExistsException` for an existing file. Add `CryptainerFiles.normalizeCryptainerBasename`. Verified by the JUnit tests, the Kotlin usage check (`ReadmeExample.kt`), and the R8 release check of the Android archive, whose consumer rules keep the renamed native.
- [x] 7.2 Change the `FlightboxException` message to `WA_STATUS_<NAME>: <description> (at <location>)`, and add `FlightboxLibrary` (`getVersion()`, `getBuildInformation()`). Update `FlightboxTestSupport.buildInformation()` and the two host tools. Verified by unit tests on desktop, and the Android instrumented tests on the API 24 and API 36 16 KB emulators.
- [x] 7.3 Update `ports/bindings/java/README.md` and the Kotlin example, and run `check_retired_api_names.py --tree java`. Verified by `kotlin-usage-check` compiling and the check passing.

  _2026-12-20, commit 525bed1, every verification passing:_
  - _Windows, Gradle: `:flightbox:test` 62 tests (also `testOnJdk25` and `testUnderCheckJni`, 62 each, no JNI warning; `testWithReleaseLibrary` 62 with 9 skipped, which need the deterministic generator), `:kotlin-usage-check:test` 6 tests, compiled with warnings as errors, `:flightbox-host-tools:test` 14 tests, `:flightbox-android:check` (Android lint, packaged library checks), and the R8 release build of the test app;_
  - _emulators `wa_api24` and `wa_api36_16k` (16 KB pages), through `run_android_emulator_tests.sh`: 52 instrumented tests each, `GoldenCaseReplayTest` included; the R8 release app logs a cryptainer and its build information (`"implementation":"java"`, `"test_support":false`); wacryptolib decrypts the four output directories;_
  - _WSL, `tox -e java_flightbox`: passed, interop suite 1022 passed, 237 skipped; `check_retired_api_names.py --tree java`: 20 files, 0 retired names._
  - _`FileAlreadyExistsException` is built by reflection, since `java.nio.file` only exists from Android API level 26: a plain `IOException` with the same message below it (design.md, implementation decisions)._

## 8. Swift binding

- [x] 8.1 Add the following, and rename `finish()` to `finalizeCryptainer()` and `encryptInOneCall` to `encryptPayloadInOneCall`:
  - `DeviceProfile.close()`, idempotent; creation from a closed profile throws `wrongState`;
  - `CryptainerEncryptor.isOffloaded`;
  - `CryptainerFiles.normalizedCryptainerBasename`, replacing `normalizedBasename`, and `cryptainerFileName(basename:format:)`.

  Update the calls of `finish()` and `normalizedBasename` in `ports/bindings/swift/host_tools/` too (added by `add-swift-flightbox-cli`).

  Verified by the Swift tests on Linux, the build of the host tools, and the `check_no_trapping_code.py` lint.
- [x] 8.2 Apply the error text layout in `FlightboxError.description` and `errorDescription`, and add `FlightboxLibrary.version` and `FlightboxLibrary.buildInformation`, read from `wa_ffi_build_information`. Verified by unit tests, including a test comparing `version` with the README.
- [x] 8.3 Update `ports/bindings/swift/README.md` and run `check_retired_api_names.py --tree swift`. Verified by the README example compiling in the test target and the check passing. The macOS and iOS runs stay as pending as in the Java and Swift change.
  - _2026-12-19, for the API before this change: the macOS and iOS runs deferred to `add-java-swift-flightbox-bindings` were done there (macOS 27.3, Xcode 27.3). 54 tests in 10 suites, `ReadmeExampleTests` included, pass on macOS and on an iPhone 17 simulator (iOS 26.5), the arm64 device build links, and wacryptolib decrypts the outputs. To be run again after the renames; no physical iPhone yet._

  _2026-12-20: `build_and_test_swift_bindings.sh` run twice in WSL (Ubuntu 24.04, Swift 6.4.3, x86_64), with no failure: `swift test` 61 tests in 10 suites (also under the Thread Sanitizer), the host tools (6 tests, no warning), the trap lint, `check_retired_api_names.py --tree swift` (7 files, 0 retired names), the decryption of the Swift outputs by wacryptolib (26 passed) and the interop suite over the Swift host tools (252 passed, 396 skipped, the driver offering only `build-info`). Task 8.3 stays open for the runs on macOS, the iOS simulator and the arm64 device link, which need Apple tooling that this machine lacks; the Swift README records that its macOS and iOS results predate this change._

  _2026-12-23, done on macOS 27.3 (Mac mini, arm64, Xcode 27.3, Swift 6.4.4): `WA_REQUIRE_ALL_STEPS=1 tox -e swift_flightbox` passes its 15 steps, none skipped: `swift test` 85 tests in 11 suites, `ReadmeExampleTests` included, also under the Thread Sanitizer; `check_retired_api_names.py --tree swift` with 0 retired names; the Xcode tests on an iPhone 17 simulator (iOS 26.5); and the arm64 iOS device link. `build_native_libraries.sh check-reproducibility --apple` passes, the 3 libraries being byte-identical. The first run failed one test, `filesGetNFCNamesInTheDirectoryGiven`: Foundation's URL builders decompose names on Apple systems, so `CryptainerFiles` created files with NFD names. Fixed by joining paths as strings in a percent-encoded file URL (commit `3e8f62c`); the suite then passed on macOS and again in WSL (85 tests, 12 steps run, the Thread Sanitizer skipped)._

## 9. CPython

- [x] 9.1 Add `finalize_cryptainer()` to `CryptainerEncryptionPipeline`, holding the current body. Make `finalize()` raise an error naming `finalize_cryptainer()`, without a deprecation period, and refuse subclasses defining `finalize()`. Switch its callers (`_shortcuts.py:70`, `sensor.py:479` and `:514`) and the tests to `finalize_cryptainer()`. Leave `PayloadEncryptionPipeline.finalize()` and `EncryptionNodeBase.finalize()` unchanged (design D9). Verified by a test of the error (the pipeline still finalizes afterwards, the cryptainer decrypts, an overriding subclass is refused), and the full pytest suite passing.
- [x] 9.2 Add a CHANGELOG entry: the CPython rename, and the list of renames of the C, Rust, Go, TypeScript, Java and Swift APIs, old name to new name. Verified by review against the spec's scenarios.

  _2026-12-20, commit 2db55df: `test_cryptainer_encryption_pipeline_deprecated_finalize_alias` checks one `DeprecationWarning`, raised at the caller's line, and the same cryptainer skeleton as `finalize_cryptainer()`, both decrypting; the full pytest suite passed (1688 passed, 4 skipped) with the deprecation turned into an error by a `filterwarnings` entry of `pyproject.toml`. The CHANGELOG entry (commit 689e954) lists the renames of every implementation, checked against the spec's scenarios and the Java and Swift reports._

  _2026-12-21: the deprecation period is dropped (design D9). `finalize()` raises a `RuntimeError` naming `finalize_cryptainer()`, and a subclass defining `finalize()` raises a `TypeError` when defined; the `filterwarnings` entry of `pyproject.toml` is removed. `test_cryptainer_encryption_pipeline_removed_finalize` checks the error, that the pipeline then still encrypts, finalizes and decrypts, and that an overriding subclass is refused; the full pytest suite passed (1688 passed, 4 skipped), and the CHANGELOG entry now marks the rename as breaking._

## 10. Specification and shared documentation

- [x] 10.1 Add to section 10 of `docs/flightbox_specifications/flightbox_encryptor_specification.md` the cross-language API table (operation × language, as in the spec's scenarios), and update the C, Rust, Go and bindings subsections to the new names. Verified by a grep for retired names in `docs/flightbox_specifications/` finding none.
- [x] 10.2 Correct `ports/bindings/README.md`:
  - the output delivery convention per binding;
  - the removal of the `async` Swift claim (line 79);
  - the common API vocabulary.

  Verified by the scenario "Bindings documentation" of the spec.

  _2026-12-21: commit 69c1114. A grep of `docs/flightbox_specifications/` for the retired names of every language finds none (the remaining `ciphertext_location` and `finalize` words are cryptainer fields and CPython payload pipeline names kept by D9); `ports/bindings/README.md` states the common vocabulary and the delivery of payload ciphertext per binding (TypeScript returns it, Java pushes it to the `OutputStream`, Swift to a closure or `FileHandle`, all synchronously), with no `async` claim left._

## 11. Integration checks

- [x] 11.1 Run `check_retired_api_names.py` on all trees, the interop suite against the C (both backends), Rust (both backends, and the `wasm32-wasip1` build), Go and Java host tools, `ports/bindings/tests/test_binding_outputs_decryption.py` with fresh outputs from every binding, and `PYTHONPATH=src python -m pytest ports/bindings/golden_parity_cases`. Verified by all passing with `ports/bindings/golden_parity_cases/cases.json` and `ports/reimplementations/rust/test_vectors/` unchanged (`git diff --exit-code` on both).
- [x] 11.2 Run `openspec validate unify-flightbox-encryptor-apis --strict`. Verified by it passing.

  _Task 11.1, 2026-12-21, at commit a5fae65 (the Go tree unchanged since its run of 2026-12-20):_
  - _`check_retired_api_names.py` on all trees: c 9 files, rust 42, go 5, typescript 13, java 20, swift 7, ffi 1, no retired name;_
  - _the interop suite against the C host tools, Mbed TLS and wolfCrypt (WSL): 1238 passed, 18 skipped; Rust, RustCrypto and wolfCrypt (`tox -e rust_flightbox`, `WA_REQUIRE_ALL_STEPS=1`): 2170 passed, 44 skipped; the `wasm32-wasip1` build of the Rust tools (Windows, Node.js 26): 614 passed, 34 skipped; Go (WSL, 2026-12-20): 616 passed, 32 skipped; Java (`tox -e java_flightbox`): 1022 passed, 237 skipped; and the Swift host tools: 252 passed, 396 skipped;_
  - _`test_binding_outputs_decryption.py` with fresh outputs: TypeScript (Windows, `test_binding_outputs_are_decrypted` passed), Java (JVM outputs of the tox run, 4 passed each time, and the four emulator directories of 2026-12-20), Swift (26 passed); on Windows, `test_swift_cli_messages_are_those_of_the_rust_cli` fails for its argument `b"input-\xff.bin"`, which Windows cannot pass to a process, a test unchanged by this change;_
  - _`PYTHONPATH=src python -m pytest ports/bindings/golden_parity_cases` with the Rust test driver: 3 passed;_
  - _`git diff --exit-code` against `dev` on `ports/bindings/golden_parity_cases/cases.json` and `ports/reimplementations/rust/test_vectors/`: no difference._

  _Task 11.2, 2026-12-21: `openspec validate unify-flightbox-encryptor-apis --strict` passes ("Change is valid"), after the last edits of the artifacts. It adds two INFO notes: archiving would refuse the MODIFIED requirements of the `java-flightbox-bindings` and `swift-flightbox-bindings` deltas until `add-java-swift-flightbox-bindings` is archived and creates those specs (design.md, overlap with that change)._

## Workflow follow-up

- Archive the change once reviewed; the archive creates the `flightbox-encryptor-api` main spec and updates `go-flightbox-encryptor`.
- Delete `___REPORT_FEATURES_AND_PUBLIC_API.md` or refresh it from the new API table.
