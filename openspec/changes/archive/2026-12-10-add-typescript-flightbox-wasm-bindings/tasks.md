## 1. Prerequisites

- [x] 1.1 Re-read the public API of `wa_flightbox` and the "not verified" list of design.md, and settle each item. Record the findings in design.md, adjusting D2, D6, D8 and D11 where an item contradicts them:
  - the stability of `std::os::wasi::fs::MetadataExt` on 1.96.1;
  - the format of the test driver's `--metadata` file;
  - the integer range of `Value`;
  - the library's nesting limit for metadata;
  - whether the inline ciphertext buffer is reserved fallibly;
  - whether the glue of `getrandom`'s `getRandomValues` import passes a view of linear memory.

  Verify: each item has a sourced answer in design.md.
- [x] 1.2 Re-check the latest stable versions of `wasm-bindgen`, `js-sys`, `wasm-bindgen-test`, Binaryen, TypeScript, Vitest, Playwright, Deno and Bun, and of the Node.js release lines. Pin the chosen ones, updating the versions in proposal.md and design.md if they moved. Verify: every pinned version appears once, in the manifests and the build script.
- [x] 1.3 Check whether `add-java-swift-flightbox-bindings` has landed. If it has, adapt groups 2 and 11 to the shared pieces it created, instead of creating them (design D3). Verify: no shared file of D3 exists twice under different names.

## 2. Shared bindings pieces (created here if absent)

- [x] 2.1 Write `bindings/README.md`, with the list of bindings and the conventions of design D3, item 1. Verify: it names both bindings and every shared path.
- [x] 2.2 Write `bindings/golden_cases/generate_golden_cases.py`. It builds the profiles of design D3, item 2, with the interop suite's helpers, runs the native Rust test driver's `encrypt-cryptainer` with fixed seeds, and writes `cases.json` in the format of D3. Then generate and commit `cases.json`. Verify: every payload cipher, asymmetric cipher, Shamir and nested symmetric layers appear in at least one case, checked by a script assertion.
- [x] 2.3 Write `bindings/golden_cases/test_golden_cases_fresh.py`, which regenerates into a temporary directory and compares case by case. Verify: it passes, and fails naming the case after a one-byte hand edit of `cases.json`.
- [x] 2.4 Write `bindings/tests/test_binding_outputs_decryption.py` over `WA_BINDING_OUTPUTS_DIR` and its `manifest.json`. It decrypts each cryptainer with wacryptolib under strict validation and compares the SHA-256 of the payload. Verify: it passes on outputs of the Rust command-line tool, and fails on a truncated cryptainer.
- [x] 2.5 Write `bindings/scripts/compare_locked_crate_versions.py`, which compares the crates common to `reimplementations/rust/Cargo.lock` and a given lockfile. Verify: it passes on identical versions, and fails naming the crate on a doctored lockfile.

## 3. WebAssembly workspace

- [x] 3.1 Create the cargo workspace `bindings/typescript/rust/`:
  - `Cargo.toml` with the release profile of design D7 (`opt-level = "s"`, LTO, `codegen-units = 1`, `panic = "abort"`, `strip = true`);
  - `rust-toolchain.toml` pinning 1.96.1 with `wasm32-unknown-unknown` and `wasm32-wasip1`;
  - the crate `wa_flightbox_wasm` with `#![forbid(unsafe_code)]`, depending on `wa_flightbox` and `wa_flightbox_backend_rustcrypto` by relative path.

  Verify: `cargo build --release --target wasm32-unknown-unknown` succeeds.
- [x] 3.2 Add `deny.toml`, a copy of the Rust workspace's policy (design D12). Verify: `cargo deny check` passes, and fails on a test dependency with a disallowed licence.
- [x] 3.3 Run `compare_locked_crate_versions.py` on the new `Cargo.lock`. Verify: it passes, and the build script runs it.
- [x] 3.4 Add a check that no `unsafe` appears in the crate's sources, besides `forbid(unsafe_code)`, which macro-generated code cannot hide behind. Verify: it fails on a hand-added `unsafe` block.

## 4. The `wa_flightbox_wasm` crate

- [x] 4.1 Implement `WasmError`, with a `match` over every `ErrorKind` with no wildcard arm, and its getters (design D2). Verify: a host unit test converts every member of `ErrorKind::ALL` to a distinct `kind_index`, with the library's status name and description.
- [x] 4.2 Implement `WasmProfile::load` over `&Uint8Array` with the three limits, the profile kept in an `Rc`. Verify: a `wasm-bindgen-test` loads a corpus-derived profile and rejects an out-of-range CBOR depth with the invalid-argument error.
- [x] 4.3 Implement the options mapping: the document format, the slice size, the offloaded flag. Verify: unit tests for the defaults and for a slice size that is not a multiple of 16.
- [x] 4.4 Implement `WasmMetadataBuilder`, with the stack machine and the WA-CBOR entry, building a `Value`. Verify: unit tests build nested maps and arrays, and an unbalanced `end()` gives the invalid-argument error.
- [x] 4.5 Implement `WasmEncryptor` with its state enum, `&mut self` methods, `close()`, and the move to `Failed` on any error. Verify: unit tests for each state transition, and for the wrong-state error after `finalize`, `close` and a failure.
- [x] 4.6 Implement the chunk path of design D2:
  - the `dyn_into::<Uint8Array>()` check;
  - 64 KiB pieces into a wiped scratch buffer;
  - the output `Uint8Array` sized by the held-back bound, returned as an exact `subarray`;
  - every JavaScript import declared with `catch`.

  Verify: a `wasm-bindgen-test` feeds an `ArrayBuffer` and a string (invalid-argument error) and a 1 MiB view with an offset (correct bytes).
- [x] 4.7 Implement finalization (`WasmFinished`), `cryptainer_suffix` and `offloaded_payload_suffix`. Verify: a `wasm-bindgen-test` checks the suffixes against the library's constants.
- [x] 4.8 Implement the platform hooks: `getrandom::fill` with `wasm_js`, and the clock from `Date.now()` times 10. Verify: a `wasm-bindgen-test` checks that the clock is within one second of `Date.now()`.
- [x] 4.9 Add the `test-support` feature with `create_deterministic_encryptor(seed, start_time)` over `DeterministicHooks`. Verify: two runs with the same inputs give identical bytes (spec "Deterministic run").

## 5. Rust tests of the module

- [x] 5.1 Configure `wasm-bindgen-test-runner` from `wasm-bindgen-cli` as the cargo runner for `wasm32-unknown-unknown`, under Node.js. Verify: `cargo test --target wasm32-unknown-unknown` runs the tests of group 4.
- [x] 5.2 Test the verdicts on every device profile sample against expectations generated natively by a host-target test. Verify: spec "Same verdicts as the Rust library" passes.
- [x] 5.3 Test the chunk prefix property (1, 15, 16, 17, 4099 bytes, `AES_CBC`) and the inline output. Verify: spec scenarios "Chunked payload output" and "Inline output" pass.
- [x] 5.4 Test fresh secrets per cryptainer, and the randomness error with `globalThis.crypto.getRandomValues` replaced by a throwing function. Verify: spec "Platform randomness and clock" passes.
- [x] 5.5 Test the error location of a missing public key, and 10,000 seeded mutations of the samples with no trap. Verify: spec "Errors across the boundary" passes.
- [x] 5.6 Write the memory scan test: deterministic run, one chunk, `close()`, then a search of the whole of `memory.buffer` for the run's symkeys, shards, ephemeral keys and chunk plaintext. Verify: spec "Secrets wiped after an abandoned encryptor" passes. Any finding is reported to the author, not waived. *(2026-12-10: passes with the stack scrub and the wiping allocator, 0 residues; the control test asserts that freed blocks are clean.)*
  Review of 2026-11-23: the scan now runs after each run and also searches 8-byte windows of each draw, and `the_scan_finds_deliberately_left_secrets` checks the search; it still fails with `fix/rust-backends-zeroization-and-build` merged, on residues of the library and its backend (design.md, "Review of 2026-11-23").
- [x] 5.7 Write the "only public data" test: the test-support generator logs its draws, and the outputs are searched for each value of 12 bytes or more. Verify: spec "Only public data returned" passes.
- [x] 5.8 Write the out-of-memory test with a build linked with `-C link-arg=--max-memory=67108864` and 100 MiB inline. Verify: it gives the out-of-memory error, then loads a profile. If the library traps instead, follow risk R3.
- [x] 5.9 Measure linear memory after 1 GiB offloaded in 64 KiB and in 64 MiB chunks, set the documented bound, and write the test. Verify: spec "Long recording in large chunks" passes, and the bound is in the README.
- [x] 5.10 Write `large_payload_reference` (host binary) and the Node.js test of 2^32 + 17 bytes with `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`, gated by `WA_RUN_LARGE_PAYLOAD_TESTS=1`. Verify: the digests and cryptainers are equal (spec "4 GiB and 17 bytes"), and the run time is recorded in design.md (risk R5).

## 6. TypeScript layer

- [x] 6.1 Create `bindings/typescript/` with these files:
  - `package.json`: private, `GPL-2.0-or-later`, `"type": "module"`, the `exports` of design D7, development dependencies only, `files` excluding `src/testing/`;
  - `package-lock.json`;
  - `tsconfig.json`, strict.

  Verify: `npm ci --ignore-scripts` and `tsc --noEmit` succeed.
- [x] 6.2 Implement `initFlightbox` and `initFlightboxSync` with the two loaders (`default` and `node` conditions), idempotence, retry after failure, and the wrapping of failures. Verify: spec "Module instantiation" scenarios pass under Node.js.
- [x] 6.3 Implement `FlightboxError`, and generate the `FlightboxErrorKind` union from the module's error list at build time. Verify: a test checks that the union has 17 names and that each error from Rust converts to its kind, status name, description and location.
- [x] 6.4 Implement the call wrapper and the realm-wide termination flag of design D6. Verify: spec "Trap during a chunk" passes with a test-support export that triggers a trap.
- [x] 6.5 Implement `DeviceProfile` and `CryptainerEncryptor`, with `close()`, `[Symbol.dispose]` when defined, and the plain `FinishedCryptainer`. Verify: spec "Lifecycle and resource release" scenarios pass, including `using` on Node.js 26.
- [x] 6.6 Implement the validation of limits and options in TypeScript, with field names in messages. Verify: spec "Limits and options as typed objects" scenarios pass.
- [x] 6.7 Implement the metadata walk over `WasmMetadataBuilder`, with `FlightboxUuid`, the type, shape and depth rules of design D6, and error paths. Verify: spec "Metadata as JavaScript values" scenarios pass, including Map against object byte identity.
- [x] 6.8 Implement `encryptPayloadInOneCall` and `OFFLOADED_PAYLOAD_SUFFIX`. Verify: a one-call cryptainer is decrypted by the check of task 2.4.
- [x] 6.9 Implement `./web-streams` (`createEncryptionStream`). Verify: spec "Piping a file through the stream" and "Aborted stream" pass.
- [x] 6.10 Implement `./node` (`encryptFileToCryptainer`): suffix normalization, `wx`, sync order, cleanup. Verify: spec "Node.js cryptainer files" scenarios pass.
  Review of 2026-11-23: the helper read the options late and twice, and could lose an offloaded payload while reporting success; it now reads them once at the call, closes its source when stopping early, and refuses a basename with a colon on Windows. `encryptPayloadInOneCall` (task 6.8) had the same double reading. Byte arrays now cross the boundary as plain views built from the arrays' internal slots (tasks 6.5 and 6.7; design.md, "Review of 2026-11-23").

## 7. Build, packaging and size

- [x] 7.1 Write the build steps of `build_and_test_typescript_bindings.sh` for the release and test builds:
  - cargo with `--remap-path-prefix`;
  - `wasm-bindgen --target web`, with a check that the CLI version equals the crate version;
  - `wasm-opt -Os` from the Binaryen tarball, checked against its committed SHA-256;
  - `tsc` into `dist/` and `dist-test/`.

  Verify: `dist/` holds the files of design D7.
- [x] 7.2 Add the release checks of design D4: no `test-support` in the feature resolution, and the exports equal to `bindings/typescript/rust/release_exports.txt`. Verify: the check passes on the release build and fails on the test build (spec "Release artifact without the test option").
- [x] 7.3 Measure and record in the README, between markers, the `.wasm` size (raw, gzip, Brotli, for `-Os` and `-Oz`) and the JavaScript sizes. Also record throughput in Node.js, Chromium, Firefox and WebKit for `AES_EAX` and `CHACHA20_POLY1305`. Add the 10 % size check. Verify: spec "Size regression" passes with a padded test file.
- [x] 7.4 Add the reproducibility check: two release builds in two directories, compared. Verify: spec "Reproducible module" passes in CI. *(2026-12-09: two release builds in two directories, plus a third, give identical `.wasm` and glue files, SHA-256 d94b7eb7…cbb4cf6, in WSL Ubuntu 24.04 through `WA_CHECK_REPRODUCIBILITY=1`; the CI run is skipped by the author's decision.)*
- [x] 7.5 Check the manifest: no `dependencies` or `peerDependencies`, `private` set, and the `npm pack --dry-run` file list without `src/testing/`. Verify: spec "No runtime dependency" passes.

## 8. WASI interoperability build

- [x] 8.1 In `wa_flightbox_host_tools`, add `"target_architecture": "wasm32"` to `build-info` under `cfg(target_family = "wasm")`. Verify: the native output is unchanged, and the wasm32 output has the field.
- [x] 8.2 In `wa_flightbox_host_tools`, add the WASI output-is-input check chosen in task 1.1 (design D11). Verify: the interop test of output equal to input passes for the wasm32 build when both paths are spelled the same.
- [x] 8.3 Write `bindings/typescript/interop/<tool>.mjs` launchers over `node:wasi`, and the build step for `cargo build --release --target wasm32-wasip1 -p wa_flightbox_host_tools` in `reimplementations/rust`, copying both into `$WA_BUILD_ROOT/wasi_host_tools/`. Verify: `node --no-warnings wa_flightbox_test_driver.mjs build-info` prints the spec's identity.
- [x] 8.4 In `c_flightbox_interop_support.py`, accept `name.mjs` run with `WA_FLIGHTBOX_NODE` or `node`, and use `(implementation, backend, target_architecture)` as the identity, with `"native"` as the default. Verify: the existing `rust_flightbox` tox env still passes unchanged.
- [x] 8.5 Add the skip list of WASI-unsupported tests, by name, in the support module. Run the interop suite with the native Rust and wasm32 builds. Verify: spec "Interop suite on wasm32" passes, and the parity test compares the two builds.

## 9. TypeScript tests in every runtime

- [x] 9.1 Write the Vitest suite on Node.js 22 and 26. It covers the API, errors, lifecycle, termination, metadata, options, streams, files and the golden cases (also with a JavaScript metadata tree), and it writes outputs with platform randomness into `WA_BINDING_OUTPUTS_DIR`. Verify: it passes on both versions, and task 2.4's check decrypts its outputs (spec "Decryption of TypeScript outputs").
- [x] 9.2 Run the runtime-neutral part under Deno (through `tests/harness.ts`, with `deno.lock`) and Bun. If a runner cannot run the shared files, write the framework-free golden-case script instead, as design D9 allows. Check the `node` condition resolution and Deno's `file:` fetch. Verify: the golden cases pass in both runtimes, and the README records which path is used.
- [x] 9.3 Run the suite in Vitest browser mode on Chromium, Firefox and WebKit through Playwright. Add the static-server scenarios: CSP with and without `'wasm-unsafe-eval'`, the wrong MIME type, and the Vite sample page built without plugins. Verify: spec "Strict content security policy", "Wrong MIME type", "Bundled page" and "Default location in a browser" pass in each engine.
- [x] 9.4 Write the Worker example (`initFlightboxSync` in a dedicated Worker, chunks posted with transfer) and its browser test. Verify: spec "Synchronous initialization in a worker" passes, and the README includes the example.

## 10. tox and CI

- [x] 10.1 Complete `build_and_test_typescript_bindings.sh` with the order of design D13, the `WA_REQUIRE_ALL_STEPS` behaviour, and `$WA_BUILD_ROOT/interop_build_dirs.txt`. Verify: a local run with every tool present ends with all steps reported as run.
- [x] 10.2 Add the tox env `typescript_flightbox` of design D13. Verify: `tox -e typescript_flightbox` passes locally on Linux. *(2026-12-09, WSL Ubuntu 24.04, `tox -e typescript_flightbox` not green: its script ran 23 steps, with Rust checks, `cargo deny`, the lockfile comparison, the 64 MiB test, the release and test builds with their checks, the reproducibility check, `tsc`, the package checks, Vitest under Node.js 26 (126 passed, 1 skipped) and 22 (125 passed, 1 skipped), Deno and Bun, and the WASI build all passing, and 3 failing: the memory scan (5.6), and, with the Playwright browsers not launchable in this WSL (missing system libraries, no root), the Vitest run in Chromium, Firefox and WebKit and the browser page scenarios. The interop and golden-case pytest run, made directly, gave 999 passed and 221 failed, all the failures in the wasm32 builds: the POSIX WASI launcher preopened `/`, which made wasi-libc resolve relative paths against `/`; fixed in `interop/wasi_launcher.mjs` (preopens `.` and the top-level directory of each absolute argument), then the wasm32 tests give 592 passed, 16 skipped. Remaining: the browser steps on a machine that can run them, and 5.6.) 2026-12-10, Windows 11: the full script of the env ran 25 steps, 0 skipped, 0 failed, including Vitest in Chromium, Firefox and WebKit and the browser page scenarios; in WSL it ran 24 steps with only these two browser steps failing (missing system libraries).*
- [ ] 10.3 Add the CI job `typescript-flightbox` on `ubuntu-latest`, with actions pinned by SHA, `WA_REQUIRE_ALL_STEPS=1` and `WA_RUN_LARGE_PAYLOAD_TESTS=1`. Verify: the job passes on the branch, and its duration is recorded (risk R5). *(Skipped by the user on 2026-12-10: no CI run; stays open.)*

## 11. Documentation

- [x] 11.1 Write `bindings/typescript/README.md` with the contents of design D14, the recorded figures, D8 in full, and the licence facts of D15. Verify: each code sample in it is run by a test, or copied from one.
- [x] 11.2 Complete `bindings/README.md` with the TypeScript entry. Verify: the paths it lists exist.
- [x] 11.3 Add the TypeScript paragraph to the bindings subsection of section 10 of `docs/flightbox_specifications/flightbox_encryptor_specification.md`, creating the subsection before the notes table for new reimplementations if it is absent (design D3, item 6). Mention the wasm32 interop build in `reimplementations/rust/README.md`. Verify: cross-references use titles, not section numbers.
- [x] 11.4 Add the CHANGELOG entry under "Development". Verify: it names the package, the tox env and the CI job.

## 12. Final checks

- [x] 12.1 Run `openspec validate add-typescript-flightbox-wasm-bindings --strict`, `tox -e typescript_flightbox` and `tox -e rust_flightbox`. Verify: all three pass, and the Open Questions of design.md are answered or still deferrable. *(2026-12-10: `openspec validate --strict` passes after the long requirements were split; `typescript_flightbox` script green on Windows, 26 steps, reproducibility check on; `tox -e rust_flightbox` green in WSL. serde, serde_core and serde_derive were moved from the yanked 1.0.229 to 1.0.230 in both lockfiles for cargo deny.)*
