# Tasks

## 0. Prerequisites

- [x] 0.1 Check that `add-single-file-cryptainer-format` is archived, or at least that its format specification and its `flightbox-file-format` delta are final, and that the maintainer has confirmed the label tag (its task 8.1): the ports will write files carrying it. Verify with `openspec list` and the line recorded in its design.md (D2), and note the result in design.md (Context).
  - _2026-12-22: noted in design.md (Context): the format specification and the delta are final, the label tag confirmed for the fixtures (8.1 of `add-single-file-cryptainer-format`), its IANA request set aside._
- [x] 0.2 Before group 2, check that `unify-flightbox-encryptor-apis`, `add-java-swift-flightbox-bindings` and `add-swift-flightbox-cli` are applied. Record in design.md the names this change extends: the creation calls, `finalize_cryptainer`, the getters, `encryptToFiles` and its offloaded selector (D13), the basename helpers. Verify that each recorded name is found in its tree with grep.
  - _2026-12-22, on dev after the merge of every branch (FUSION): the three changes are applied, not archived; the names are recorded in design.md (Context, "Names extended"), each found with grep in `ports/`._

## 1. Common specifications in docs/ (before any port code)

- [x] 1.1 In `docs/specifications/flightbox_file_format.md`, update the status line and the sources of truth so that they name the writer of each port. State in section 5.1 that its naming and commit rules apply to the layer that owns the file (a file helper or a host tool), the library requesting the commits through its destination. Verify that `pytest tests/test_wacryptolib_flightbox_file.py` still passes, since the test vector block of section 12 must stay unchanged.
- [x] 1.2 Rewrite section 11 of the same document as "Writers of the ports", following design D1 to D10:
  - 11.1 the library writer: committing destination and its two commit points, one chunk per output with the header written first and the length computed through the layers, size check of the head and tail, WA-CBOR only and the document format option, no extra random draw, nothing written after a failure;
  - 11.2 the bindings that return bytes, and their commit points;
  - 11.3 the file layer: `~`, exclusive creation, rename without replacement or with `--force`, directory commit, lazy creation, deletion on failure;
  - 11.4 the conformance checks run by the interop suite;
  - 11.5 what ports need not implement.

  Verify that each requirement of this change's `flightbox-file-format` delta maps to a paragraph, as a list in the pull request description.
- [x] 1.3 In `docs/flightbox_specifications/flightbox_encryptor_specification.md`:
  - remove "only CPython" from §7.3 and §9.2;
  - describe the flightbox file output in the C, Rust, Go and bindings profiles (§10.2 to §10.5), and add a "Layouts" row to the table of §10.6;
  - add a writer rule to the checklist of §11.1, and the flightbox checks to §12;
  - add to the cross-language API table the rows of the "Flightbox entries in the cross-language API table" requirement.

  Verify that `grep -n "Only CPython\|only CPython"` finds no line about flightbox files, and that the table has a cell for every covered implementation.
- [x] 1.4 In `docs/flightbox_specifications/flightbox_cli_specification.md`, specify `--format flightbox` in sections 3.1 to 3.8, following D8 and D9: synopsis and usage lines, the `.flightbox` suffix stripped by the basename normalization, output names, order of operations with lazy creation, existing final and `~` files, `--force` without `.tmp-NNN` and `.old-NNN`, messages, stdout. Also specify `--output-flightbox` in section 4.5, the new tests in section 6, and the Swift tool in section 1.1 if `add-swift-flightbox-cli` has not added it. Verify that every message quoted in the C, Rust and Swift scenarios of this change is quoted in the document.
- [x] 1.5 Have the maintainer review the three documents of group 1 (design D12). Apply the corrections to the documents and to the delta specs, so that they agree. Verify with `openspec validate generalize-flightbox-file-format --strict`, and with the review date recorded in design.md (D12). No task of groups 2 to 9 starts before this one is done.
  - _2026-12-22: reviewed by the maintainer after the implementation rather than before it, together with 10.3; the corrections are in the documents and the deltas, `openspec validate generalize-flightbox-file-format --strict` passes, and the date is in design.md (D12)._

## 2. Rust library writer

- [x] 2.1 Check assumption D4 in `wa_flightbox`: the `STARTED` tree of an offloaded WA-CBOR encryptor, encoded, equals its finished tree with the late fields reset as section 7 of the format specification defines. Verify with a unit test over the corpus device profiles, which also runs for C (3.1) and Go (4.1). If the check fails, stop and amend design D4 before going on.
- [x] 2.2 Add the `CommittingSink` trait and the `.flightbox` and `~` constants to the `no_std` core. Verify that the core builds for `thumbv7em-none-eabihf` with only the WA-CBOR feature, and that `cargo deny` passes.
- [x] 2.3 Implement the length computation of a call's output through the payload layers, and the framing adapter: shortest header first, then the slices, then the release check of the written length. Verify with unit tests over every layer combination (one or two layers of `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`), chunk sizes 0 to 64 and random sizes. The "Block cipher outputs" scenario holds, and two `payload_processing_slice_size` values give identical files.
- [x] 2.4 Implement `create_flightbox_file` following D4 to D6: document format option, size check through a counting sink, head written then committed during creation, tail written then committed at finalization, failed state, drop without a tail. Verify with recording-sink tests for each scenario of the `flightbox-file-format` and `rust-flightbox-encryptor` deltas (order of events, a failure at each write and commit, oversized metadata, a build without WA-CBOR), and with a `compile_fail` doctest for a chunk after finalization.
- [x] 2.5 Add a fuzz target that feeds random chunk sequences to a flightbox file encryptor, and checks that its tail and chunks equal the offloaded output of the same seed. Verify with a local run of at least 10 minutes without a finding.
- [x] 2.6 Extend the conformance crate and the footprint probe. Document the new call, the committing sink and the cost of tiny chunks in the Rust README, and measure its size table again. Verify that `build_and_test_all_backends.sh` passes with both backends.

## 3. C library writer

- [x] 3.1 Add `wa_flightbox_file_sink_t`, the `WA_FLIGHTBOX_FILE_SUFFIX` and `WA_TEMPORARY_FILE_SUFFIX` constants, and `wa_cryptainer_encryptor_create_flightbox_file`, with the rules of D4 to D6 (a NULL commit callback is an invalid argument). Verify with unit tests that mirror those of 2.1 and 2.4.
- [x] 3.2 Frame chunks in the C pipeline, with the length computation, the header first and the written-length check of D3. Verify with the layer and chunk size tests of 2.3, which read the same expected files as the Rust tests.
- [x] 3.3 Check the failure and memory behaviour:
  - commit failures, failed state, `destroy` during a recording without a tail;
  - secrets wiped through the platform hook;
  - the peak of the instrumented allocator equal for 1 MiB and 64 MiB payloads.

  Verify with unit tests for the scenarios of the `c-flightbox-encryptor` delta, run with both backends.
- [x] 3.4 Add a fuzz target for the framing, as in 2.5. Verify with a local run in WSL of at least 10 minutes without a finding.
- [x] 3.5 Document the new call, the sink and its commit callback in the C README, and measure its footprint table again. Verify that `build_and_test_all_backends.sh` passes, on Linux (CI) or with the MSYS2 build script on Windows.

## 4. Go library writer and file helper

- [x] 4.1 Add `NewFlightboxFileEncryptor`, which takes a writer that has `Sync() error`, with the framing, the size check, the document format rules and the failed state. Add the assumption check of 2.1. Verify with Go tests for the scenarios of the `go-flightbox-encryptor` delta, and with `go test -race` in WSL.
- [x] 4.2 Add the flightbox layout to the public file helper, following D8: the `~` file created exclusively, a sync after the head and after the tail, a rename without replacement (`unix.Renameat2` with `RENAME_NOREPLACE`, `MoveFileEx` without replacement, a `link`/`unlink` fallback), a directory sync, deletion on failure. Add `FlightboxFileName`, and make `NormalizeCryptainerBasename` strip `.flightbox`. Verify with tests of a leftover `~`, of a file appearing during the recording (`fs.ErrExist`), and of a failing source.
- [x] 4.3 Document the flightbox layout in the Go README. Verify that `build_and_test_go.sh` passes, cross-builds and `govulncheck` included.

## 5. Host tools, test drivers and the interoperability suite

- [x] 5.1 Add `--format flightbox` to the C `wa_flightbox_encrypt_file_cli`, and `--output-flightbox` to `encrypt-cryptainer` of the C test driver, as sections 3 and 4.5 of the command-line specification state. Verify with the C tool tests for the scenarios of the `c-flightbox-encryptor` delta.
- [x] 5.2 Do the same in the Rust host tools, in the native and `wasm32-wasip1` builds. Verify with the Rust tool tests, and by running the `.mjs` launchers once with `--format flightbox`.
- [x] 5.3 Do the same in the Go tools. Verify with the Go tool tests.
- [x] 5.4 Add the flightbox tests of D10 (checks 1 to 5) to the interoperability suite: wacryptolib's reader checks the findings, the state, the reset tail and the decryption. Verify that the suite passes against the C (Mbed TLS and wolfCrypt), Rust (native and `wasm32`) and Go builds. Also verify that it fails when the chunk length of one build is altered on purpose (for example a non-shortest header).

## 6. Native layers of the bindings and golden cases

- [x] 6.1 Add the flightbox file creation to the C ABI and the JNI edge of `wa_flightbox_ffi` (D7), and regenerate the header with the two commit points documented. Verify with `check_header_freshness.py`, `check_unsafe_code_placement.py`, the C ABI tests under Miri, and the scenarios of the `rust-flightbox-ffi` delta.
- [x] 6.2 Add the flightbox file creation to the WebAssembly crate and its export allowlist. Verify that the release module builds reproducibly, and that its size is recorded again in the TypeScript README.
- [x] 6.3 Add the flightbox cases of D11 to `ports/bindings/golden_parity_cases/`, and regenerate them with the Rust test driver. Verify with `test_golden_parity_cases_fresh.py`, and that the expected files equal those of the C test driver.

## 7. TypeScript binding

- [x] 7.1 Add `createFlightboxFile` (with `flightboxFileHead`, chunk outputs and `remainingFileBytes`), `isFlightboxFile`, the constants, `flightboxFileName`, and `.flightbox` in `normalizeCryptainerBasename`. Verify with the TypeScript tests for the scenarios of the `typescript-flightbox-bindings` and `rust-flightbox-wasm` deltas, on Node.js 22 and 26, Deno, Bun and the three browsers.
- [x] 7.2 Add the flightbox layout to the Web Streams adapter, and document that it commits nothing. Verify with a test that pipes a stream into a file, which wacryptolib then loads with no finding.
- [x] 7.3 Add the flightbox layout to the Node.js helper (D8: `FileHandle.sync()`, a rename without replacement through `link` then `unlink`, with the documented fallback; deletion on failure). Verify with tests of `EEXIST` on the final and `~` files, and of a source failing midway.
- [x] 7.4 Replay the golden flightbox cases, and add flightbox outputs to the wacryptolib decryption check of `ports/bindings/tests/`. Document the commit points and the flightbox layout in the TypeScript README. Verify with `tox -e typescript_flightbox`.

## 8. Java binding

- [x] 8.1 Add `createFlightboxFile` with the committing output, and the ready-made outputs over `FileChannel` and `FileOutputStream`, plus `isFlightboxFile`, the constants and the basename helpers. Verify with JUnit tests for the scenarios of the `java-flightbox-bindings` delta, counting the forces through a wrapping channel.
- [x] 8.2 Add the flightbox layout to the Java file helper and to the Android test app. Verify with the JUnit helper tests and with `run_android_emulator_tests.sh`.
- [x] 8.3 Add `--format flightbox` to the Java CLI, and `--output-flightbox` to the Java test driver, batch mode included. Verify by running the interop suite of 5.4 against the Java build.
- [x] 8.4 Replay the golden flightbox cases, extend the Kotlin check, and document the flightbox layout in the Java README. Verify with `tox -e java_flightbox` in WSL (script `wacl-toolchains/scratch/java/run_tox.sh`).

## 9. Swift binding

- [x] 9.1 Add `init(flightboxFile:)` over a `FileHandle` and over a pair of closures, plus `isFlightboxFile`, the constants and the basename helpers. Verify with Swift tests for the scenarios of the `swift-flightbox-bindings` delta, on Linux in WSL.
- [x] 9.2 Add the flightbox layout to the Swift file helper, with the rename without replacement of D8 (`renamex_np` on Apple systems, `renameat2` or `link`/`unlink` on Linux). Verify with Swift helper tests on Linux.
- [x] 9.3 Add `--format flightbox` to the Swift tool, and compare it with the Rust tool in the Swift build script. Verify that `build_and_test_swift_bindings.sh` passes on Linux. Record the Apple platform runs as not done in the Swift README if they cannot be made.
- [x] 9.4 Replay the golden flightbox cases, and document the flightbox layout in the Swift README. Verify with `tox -e swift_flightbox` where it runs.

## 10. Integration checks

- [x] 10.1 Update `ports/README.md` and `ports/bindings/README.md`: the flightbox layout of every port, and the output convention with its commit points. Verify that the bindings README names the commit points of TypeScript, Java and Swift, and promises no API that does not exist.
- [x] 10.2 Add the CHANGELOG entry. Verify that it names the new calls of each language, the CLI options and the interop checks.
- [x] 10.3 Compare the documents of group 1 with the implementations: each deviation found during groups 2 to 9 is either fixed in the code, or written into the documents with the maintainer's agreement. Verify with the diff of `docs/` since the review of 1.5, reviewed by the maintainer.
  - _2026-12-22: `review_10_3_deviations.md` lists the 11 deviations, 6 out-of-date statements and 4 amendments found, each with the maintainer's decision: fixed in the code (D1, D2, D4, D6 in C, D7, D9) or written into the documents (D3, D5, D6, D8, D10, D11, S1 to S6), and P1 to P4 agreed._
- [x] 10.4 Run every tox environment of the ports (`rust_flightbox`, `go_flightbox`, `typescript_flightbox`, `java_flightbox`, `swift_flightbox`; `c_flightbox` in CI), the main Python suite, and the interop suite against every build. Verify that all pass, and list in the pull request description those that could not run on this machine.
- [x] 10.5 Run `openspec validate generalize-flightbox-file-format --strict`, and list each scenario of the deltas with the test that covers it. Verify that the list is in the pull request description, and that no scenario lacks a test.

## Workflow follow-up

- Archive this change once `add-single-file-cryptainer-format`, `unify-flightbox-encryptor-apis` and `add-java-swift-flightbox-bindings` are archived, so that the capabilities it extends exist as main specs.
- After the archive, check that `openspec/specs/flightbox-file-format/spec.md` and `openspec/specs/flightbox-encryptor-api/spec.md` hold the added requirements.
