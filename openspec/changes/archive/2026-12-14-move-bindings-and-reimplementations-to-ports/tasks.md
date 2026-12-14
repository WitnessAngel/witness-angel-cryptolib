## 0. Prerequisites

- [x] 0.1 List the unmerged branches and worktrees that touch `bindings/` or `reimplementations/` (`git worktree list`, `git log dev..<branch> --stat`). Have the user merge those that are ready and confirm that no session is editing the two trees. Verify by recording the list, and what happens to each branch, in this task's note
  - Note (2026-12-10): `bindings/` was committed to at 17:07-17:09 (`bindings/README.md` review) and `add-java-swift-flightbox-bindings` is still being ticked by another session, so the user chose to do the move on branch `ports-move` in the worktree `wacl-worktrees/ports-move` (from `dev` at `f4ee05d`). Worktrees `flightbox-bindings` (fb155ee) and `tmp-pending-fixes-check` (16d6457) are clean and get rebased after; `DONOTPUSH` is private, rebased by the user. Commits landing on the trees before the merge are carried across by rename detection when `ports-move` is rebased.
- [x] 0.2 On the commit to move from, build the TypeScript release module (the release step of `build_and_test_typescript_bindings.sh`). Record the SHA-256 of `wa_flightbox_wasm_bg.wasm`, `wa_flightbox_wasm.js` and `wa_flightbox_wasm.d.ts` in this task's note (design D4). Verify that a second release build gives the same three digests
  - Note (2026-12-10): built from `fed84de` (`dev` then; the next commits up to `f4ee05d` touch neither tree) with `--build-only` into `wacl-toolchains/scratch/ports_move/ts_baseline`: `wa_flightbox_wasm_bg.wasm` 72d7db393ab6e5a292372161f3f31263998f3f434fc84b1d05188a54e9fcfd11, `wa_flightbox_wasm.js` f12a6e361f4aca87617fc5dfc0868eddeb3f08a6ca73b7e3c8693ff541d8aceb, `wa_flightbox_wasm.d.ts` 50d98e7698318edc2a646e7593c47b0c7faef47248d65928340d87fd8ea7415e. The staged copy (`stage-release`) gave the same `.d.ts`; the module size check passed. The later `tsc` step failed on `@types/node` missing, an `npm ci` race in the shared `node_modules` of the main checkout, unrelated to the module.
- [x] 0.3 Check with `openspec list` whether `add-java-swift-flightbox-bindings` is archived. If it is, `git grep` its main spec `rust-flightbox-ffi` for the old paths, so that task 10.5 knows which requirements need a delta (design D7). Verify by noting the state, and the requirement names if any
  - Note (2026-12-10): `add-java-swift-flightbox-bindings` is open (47/60 tasks), so no main spec names the old paths and no delta is needed; re-checked at 10.5.
- [x] 0.4 Stop the Gradle daemons (`gradlew --stop` in `bindings/java/`) and close the IDEs, rust-analyzer and Node watchers that hold files in the two trees. Verify with `tasklist` that no `java`, `gradle`, `node`, `rust-analyzer` or `cargo` process is left running
  - Note (2026-12-10): the move is done in the fresh worktree `wacl-worktrees/ports-move`, which no daemon, IDE or watcher has opened.

## 1. Moves

- [x] 1.1 `git mv reimplementations ports/reimplementations` and `git mv bindings ports/bindings` (design D2). Verify that `git status --short` shows only renames (`R`), and that the root holds neither `bindings/` nor `reimplementations/`. Move or delete any ignored leftovers
  - Note (2026-12-10): the index holds 664 renames and nothing else (533 `R`, 131 `RM` once the reference updates are counted); the root holds neither directory. The worktree was fresh, so no ignored leftovers came with it.
- [x] 1.2 `git mv ports/bindings/rust_ffi ports/bindings/native_rust_ffi` and `git mv ports/bindings/golden_cases ports/bindings/golden_parity_cases`, then rename the four files of design D6: `generate_golden_parity_cases.py`, `test_golden_parity_cases_fresh.py`, `golden_parity_case_replay.rs` and `golden_parity_cases.test.ts`. Verify that `git status --short` shows them as renames and that `cases.json` is byte-identical (`git diff --stat -M` shows no content change for it)
  - Note (2026-12-10): all shown as renames; `git diff --cached --stat -M` gives `{bindings/golden_cases => ports/bindings/golden_parity_cases}/cases.json | 0`, and `cmp` with `HEAD:bindings/golden_cases/cases.json` finds no difference.

## 2. C reimplementation

- [x] 2.1 In `ports/reimplementations/c-language/`, add one level to the root lookups (design D3):
  - `build_and_test_all_backends.sh`;
  - `parents[N+1]` in `tests/fuzz/generate_fuzz_seed_corpora.py`, `tests/interop/c_flightbox_interop_support.py`, `tests/interop/device_profile_test_helpers.py` and `tests/unit/generate_wacbor_specification_vectors.py`.

  Verify that each Python helper resolves a root holding `src/wacryptolib/` (a throwaway import that prints the constant), and that the shell expression resolves to the repository root
  - Note (2026-12-10): the two interop helpers, imported in the poetry environment, print the worktree root, which holds `src/wacryptolib/`. `generate_fuzz_seed_corpora.py` (`FUZZ_DIR.parents[4]`) and `generate_wacbor_specification_vectors.py` (`parents[5]`) resolve to the same root. `$SOURCE_DIR/../../..` resolves to the directory holding `tox.ini` for the six build scripts, and `bash -n` passes on each of them.
- [x] 2.2 Update the C entries in `tox.ini` (`c_flightbox`: `WA_BUILD_ROOT`, `WA_FLIGHTBOX_C_BUILD_DIR`, the script and pytest paths) and the `c-flightbox` CI job, plus the paths and `../../docs/` links of the C README (one more `../`). Verify that `git grep -n -P "(?<!ports/)\breimplementations/c-language"` finds nothing in these files
  - Note (2026-12-10): the grep finds nothing in `tox.ini`, `ci.yml` and the C README; the README links resolve (Markdown link check, 10.2).
- [x] 2.3 Build both backends with the MSYS2 helper (`wacl-toolchains/scratch/build_c_flightbox_msys2.sh` on the new C directory), then run `python -m pytest ports/reimplementations/c-language/tests/interop` with `WA_FLIGHTBOX_C_BUILD_DIR` on those builds. Verify it passes as before. The full `tox -e c_flightbox` needs Linux with CMake and Clang and is left to CI (task 11.4)
  - Note (2026-12-10): the GCC mbedTLS and wolfCrypt builds (`wacl-toolchains/c_builds/ports_move/`) pass their 20 unit tests each. The interop suite on both gives 1235 passed and 20 skipped (the Go, Rust and Java host tools were not given), the same 20 skips as the last run on the old layout.

## 3. Rust reimplementation

- [x] 3.1 In `ports/reimplementations/rust/`, add one level to the root lookup of `build_and_test_all_backends.sh`, and update the paths of the README (the `../../docs/` links included) and of `test_vectors/generate_rust_test_vectors.py`, whose sibling path to `c-language/` keeps its depth. Verify by checking each changed path with `test -e`
  - Note (2026-12-10): every relative link of the README exists (`test -e`); the generator keeps `OUTPUT_DIR.parents[1] / "c-language"`, and only its docstring changed. The root lookup of the script resolves to the root (2.1 note).
- [x] 3.2 Update `rust_flightbox` in `tox.ini` and the `rust-flightbox` CI job (`working-directory`, the toolchain comment). Verify that `tox -e rust_flightbox` passes on Windows, interop suite included
  - Note (2026-12-10): on Windows, Git Bash has no `nm`, so the symbol check of `build_and_test_all_backends.sh` stops the run after the builds. The tox comment names Linux or WSL, and the earlier runs were in WSL. In WSL, with `WA_REQUIRE_ALL_STEPS=1`, `tox -e rust_flightbox` passes in 1259 s: "All builds and tests passed", then the interop suite gives 2169 passed and 44 skipped, the counts of the last run before the move (`rust_tox_wsl_2026-12-10c.log`).

## 4. Go reimplementation

- [x] 4.1 Change the module path in `go.mod` to `github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go`, together with the 106 import lines and the comments naming tree paths (design D5). Verify with `go list -m`, which prints the new path, `go build ./...`, `go vet ./...` and an empty `gofmt -l .`, with `GOTOOLCHAIN=local`
  - Note (2026-12-10): 108 substitutions (imports, `go.mod` and comments). With Go 1.27.4 and `GOTOOLCHAIN=local`, `go list -m` prints the new path; `go build ./...` and `go vet ./...` pass and `gofmt -l .` is empty. No `.go` file or `go.mod` names the old module path.
- [x] 4.2 Update the Go README (module path, `cd` commands, interop command, `../../docs/` links), `build_and_test_go.sh` (one more level of root lookup, usage comment) and `check_dependency_allowlist.sh` if it names paths. Also update `go_flightbox` in `tox.ini` and the `go-flightbox` CI job (`cache-dependency-path: ports/reimplementations/go/go.sum`). Verify that `tox -e go_flightbox` passes on Windows, with the allowlist check and the interop suite
  - Note (2026-12-10): `tox -e go_flightbox` passes on Windows in 691 s. gofmt, vet, the dependency allowlist and `go mod verify` all pass, and the script ends with "All builds and tests passed". The interop suite, run on the Go host tools and the Rust build under `ports/reimplementations/rust/target/all/`, gives 1231 passed and 24 skipped. The skipped steps are the Windows ones: race (no cgo), runtime/secret, and the qemu-user tests.

## 5. MicroPython and the Python tests of the root

- [x] 5.1 Update `vendor_dependencies.py` (`../../poetry.lock` becomes `../../../poetry.lock` in its docstring and in any code path), `.gitignore` (`!ports/reimplementations/micropython/lib/`) and the comment in `pyproject.toml`. Verify with `git check-ignore -v ports/reimplementations/micropython/lib/extjson.py`, which reports no ignore rule, and by checking that the lockfile path computed by `vendor_dependencies.py` exists
  - Note (2026-12-10): `REPO_DIR` is `MICROPYTHON_DIR.parent.parent.parent`, and the `poetry.lock` it gives exists. `git check-ignore -v` exits with 1, so no ignore rule applies.
- [x] 5.2 Insert `"ports"` in the paths of `tests/test_micropython_port.py`, `test_micropython_port_aead_ciphers.py`, `test_micropython_port_packaging.py`, `test_micropython_port_text_validation.py`, `test_rust_flightbox_test_vectors.py`, `test_flightbox_device_profile_export.py` and `test_wacryptolib_key_ciphertext_format.py`, docstrings included. Verify that these seven files pass, then that `python -m pytest tests` passes as before
  - Note (2026-12-10): run in the poetry environment, with `PYTHONPATH` on the worktree's `src`. The seven files give 192 passed and 1 skipped (no MicroPython interpreter on Windows). The whole suite gives 1639 passed and 4 skipped, for reasons unrelated to paths: two case-insensitive filesystem cases, the MicroPython interpreter, and pycryptodome ignoring PEM markers.

## 6. Shared binding directories

- [x] 6.1 In `ports/bindings/native_rust_ffi/`:
  - the root lookup of `build_native_libraries.sh` gains one level;
  - its usage comment and its defaults (`build/native`, `target`) name `ports/bindings/native_rust_ffi`;
  - `golden_parity_case_replay.rs` reads `../../golden_parity_cases/cases.json`;
  - `cbindgen.toml` names `ports/bindings/native_rust_ffi/wa_flightbox_ffi/src/c_abi.rs`;
  - `include/wa_flightbox_ffi.h` is regenerated.

  Verify that `check_header_freshness.py` and `check_unsafe_code_placement.py` pass, and that `cargo test --locked --features c-abi,test-support` passes, the golden parity replay included
  - Note (2026-12-10): `check_header_freshness.py` passes in WSL with cbindgen 0.29.4 ("wa_flightbox_ffi.h is fresh"); Windows has no cbindgen. `check_unsafe_code_placement.py` passes: unsafe code only in `src/c_abi.rs` and `src/jni_edge.rs`, 14 files checked. `cargo test --locked --features c-abi,test-support` passes on Windows, `golden_parity_case_replay.rs` included ("every golden case is reproduced byte for byte at every chunk size").
- [x] 6.2 Staged workspace and reproducibility copies of `build_native_libraries.sh`, by design D4:
  - the staging copies from `ports/` and keeps `reimplementations/rust/` and `bindings/native_rust_ffi/` at the staged root;
  - the rebasing self-check expects `members = ["bindings/native_rust_ffi/wa_flightbox_ffi"]`;
  - the remap becomes `$REPOSITORY_ROOT/ports=/wacl`;
  - the `check-reproducibility` copies hold `ports/reimplementations/rust` and `ports/bindings/native_rust_ffi`;
  - the comments follow.

  Verify that `build_native_libraries.sh build --desktop` and `check-reproducibility --desktop` pass on Windows. Then verify that `strings` on a desktop library shows `/wacl/reimplementations/rust/` and `/wacl/bindings/native_rust_ffi/` paths, and no absolute path of the machine
  - Note (2026-12-11):
    - `build --desktop` passes on Windows: windows-x86_64 821,760 bytes, and the release check refuses the test-support library.
    - Path length: `check-reproducibility` from its default work directory first failed on Windows with LNK1104. The path of a build script that MSVC links reached 262 characters, over its limit of 260. The move lengthens that path twice: the build directory and the copy inside it each gain `ports/` and `native_`, 26 characters in all. From the main checkout it would be 260. Fix in `check_reproducibility`: each copy now builds in `build1/` or `build2/` beside the copies, through `WA_NATIVE_BUILD_DIR`, rather than in a `target/` inside the copy. Both build directories are remapped to `/wacl-native-build`. With the fix, `check-reproducibility --android` passes on Windows from the default work directory, the three libraries identical, as recorded by task 3.10 of `add-java-swift-flightbox-bindings`.
    - Windows desktop: `check-reproducibility --desktop` was never claimed there, and it fails before and after the move. The two DLLs differ only in 24 bytes of the RSDS record, the PDB identifier written by the MSVC linker. As task 3.10 of the bindings change did, the desktop library is compared in WSL: `check-reproducibility --desktop` passes there, `linux-x86_64/libwa_flightbox_ffi.so` identical.
    - `strings`: neither library holds an absolute path of the machine. Our crates appear as paths relative to the staged root, which mirrors `ports/` (`reimplementations/rust/` and `bindings/native_rust_ffi/`), as before the move; cargo gives workspace members relative paths, so the `/wacl` remap applies to none of them. Only the cargo home is remapped, to `/cargo-home`.
- [x] 6.3 Make `generate_golden_parity_cases.py`, `test_golden_parity_cases_fresh.py`, `ports/bindings/scripts/compare_locked_crate_versions.py` and `ports/bindings/tests/test_binding_outputs_decryption.py` find the root one level deeper and name the renamed directory, with their docstrings. Verify that `compare_locked_crate_versions.py` passes, and that the freshness test passes with `WA_RUST_TEST_DRIVER` set to the test driver built in 3.2, with `cases.json` unchanged
  - Note (2026-12-10): `compare_locked_crate_versions.py` finds the reference lockfile under `ports/`. It passes on `ports/bindings/typescript/rust/Cargo.lock` (63 common crates, all locked alike). It fails on `ports/bindings/native_rust_ffi/Cargo.lock`, because serde, serde_core and serde_derive are at 1.0.229 there and at 1.0.230 in the Rust library. The two lockfiles of the commit before the move already differ in the same way, so the move does not cause this, and it is left to a separate update of that lockfile. The freshness test passes (3 passed) with `WA_RUST_TEST_DRIVER` set to the Windows test driver under `ports/reimplementations/rust/target/all/rustcrypto/debug/`, and `cases.json` is still identical to `HEAD:bindings/golden_cases/cases.json`.

## 7. TypeScript binding

- [x] 7.1 Update `build_and_test_typescript_bindings.sh`:
  - the root lookup gains one level;
  - `RUST_DIR` becomes `ports/reimplementations/rust`;
  - `stage_module_workspace` copies from the new paths and keeps the staged layout `reimplementations/rust/` and `bindings/typescript/rust/` (design D4);
  - the usage comments and the pytest paths follow.

  Also update `vitest.config.ts` (root URL one level up), `tests/shared/helpers.ts` (`../../../golden_parity_cases/cases.json`), `tests/browser_pages/run_page_scenarios.mjs` (`golden_parity_cases`) and `tests/fixtures/generate_test_profiles.py` (`parents[4]`). Verify that `tsc` type-checks the tests and that `generate_test_profiles.py` reproduces `test_profiles.json` byte for byte
  - Note (2026-12-11): `generate_test_profiles.py --check` reports `test_profiles.json` fresh. The `tsc into dist/ and dist-test/` step of the tox run of 7.2 passes, and so do the Vitest runs that read `golden_parity_cases/cases.json` through `helpers.ts`, and the browser page scenarios.
- [x] 7.2 Set `repository.directory` to `ports/bindings/typescript` in `package.json`, and update the TypeScript README, `typescript_flightbox` in `tox.ini` (pytest paths: `ports/bindings/golden_parity_cases`, `ports/bindings/tests`, the C interop suite) and the `typescript-flightbox` CI job. Verify that `tox -e typescript_flightbox` passes on Windows, with the module size check, the reproducibility check and the interop suite. Also verify that the three release files have the SHA-256 recorded in 0.2; a difference stops the task until it is explained (design D4)
  - Note (2026-12-11): with `WA_CHECK_REPRODUCIBILITY=1`, `tox -e typescript_flightbox` passes on Windows in 783 s: "26 steps run, 0 skipped, 0 failed", among them the module sizes against the README record, the two-directory reproducibility check, tsc, Vitest under Node 26 and 22, the three browsers, the page scenarios, Deno, Bun and the WASI host tools. The golden parity cases, the decryption of the TypeScript outputs and the interop suite give 1236 passed and 26 skipped. The release files under `build/module/release/` have the SHA-256 recorded in 0.2: `wa_flightbox_wasm_bg.wasm` 72d7db39…, `wa_flightbox_wasm.js` f12a6e36…, `wa_flightbox_wasm.d.ts` 50d98e76…. The module is byte-identical to the one built before the move. A first run on 2026-12-10 was stopped by the session for lack of memory; this one ran alone.
- [x] 7.3 Update `docs/audits/wasm_wiping_allocator_removal.md` (paths under `ports/bindings/typescript/`). Verify that every relative link and path it names exists (`test -e` on each)
  - Note (2026-12-10): the five `ports/` paths it names exist (`test -e`), and so does the target of each relative link.

## 8. Java binding

- [x] 8.1 Update the Gradle builds:
  - `build.gradle.kts`: the default `../native_rust_ffi/build/native` and its comments;
  - `flightbox/`, `android-test-app/` and `kotlin-usage-check/`: `../golden_parity_cases/cases.json`;
  - the `../../reimplementations/rust/test_vectors/` lines keep their depth.

  Also update `build_and_test_java_bindings.sh` (one more level of root lookup, the paths to `native_rust_ffi`) and `run_android_emulator_tests.sh` if it names paths. Verify that `gradlew help` configures every module, and that `:android-test-app:assembleRelease` packages `cases.json` and the profile samples (`unzip -l` on the APK)
  - Note (2026-12-11): on Windows with the JBR of Android Studio and `ANDROID_HOME` set:
    - `build_native_libraries.sh build --android` passes: the release and alignment checks, arm64-v8a 873,088, armeabi-v7a 602,628 and x86_64 998,752 bytes.
    - `gradlew projects` and `gradlew help` configure the seven modules.
    - `:android-test-app:assembleRelease` passes, and its APK holds the three native libraries and the generated asset `synthetic_all_payload_algos.cbor`.
    - `cases.json` and the profile samples go to the instrumented test APK (`variant.androidTest` resources), not to the release APK, so this task's check applies to `assembleDebugAndroidTest`. Its APK holds `org/witnessangel/flightbox/golden_cases.json`, byte-identical to `ports/bindings/golden_parity_cases/cases.json`, and `device_profile_samples.json`, taken from `../../reimplementations/rust/test_vectors/`.
- [x] 8.2 Update the Java README, `java_flightbox` in `tox.ini` and the `java-flightbox` and `java-flightbox-hosts` CI jobs (`working-directory`, `run`, `git diff --exit-code -- ports/bindings/java`, the emulator script paths, `WA_RUST_ENCRYPT_FILE_CLI`, the pytest paths). Verify that `tox -e java_flightbox` passes on Linux x86_64 in WSL (`wacl-toolchains/scratch/java/run_tox.sh`, adapted to the new paths), interop and golden parity included
  - Note (2026-12-11): run with `wacl-toolchains/scratch/ports_move/wsl_java_tox.sh`, the copy of `run_tox.sh` for the worktree, with the tox work directory in the WSL home. `tox -e java_flightbox` passes in 794 s. The FFI crate tests pass, and the release check passes on the Linux desktop library. The Kotlin compile-failure check refuses `NullableArgumentRefused.kt` as expected. The decryption of the Java outputs gives 4 passed per output directory. Golden parity and interop give 1021 passed and 237 skipped, the counts of the last run before the move (`java_tox.log`, 2026-12-10).

## 9. Swift binding

- [x] 9.1 Update `Sources/CWAFlightboxFFI/module.modulemap` (`../../../native_rust_ffi/include/wa_flightbox_ffi.h`), `build_and_test_swift_bindings.sh` (one more level of root lookup, the paths to `native_rust_ffi`), `Package.swift` if it names paths, and the Swift README. Also update `swift_flightbox` in `tox.ini` and the `swift-flightbox` CI job (the toolchain comment, `working-directory`, the reproducibility command). Verify that `tox -e swift_flightbox` passes on Linux in WSL, golden parity and the decryption of the binding outputs included
  - Note (2026-12-11): `tox -e swift_flightbox` passes in WSL in 178 s, with Swift 6.4.3. The script reports "8 steps run, 0 skipped, 0 failed": the FFI crate tests, the Rust host tools, the trap lint, `swift build`, and `swift test` (54 tests in 10 suites, golden cases included), also under the Thread Sanitizer. The last tox command, with `WA_BINDING_OUTPUTS_DIR` set, gives 7 passed: the golden parity case freshness and `test_binding_outputs_are_decrypted`. The 3 skips printed in the script's own decryption step come from its run without that variable. The module map finds the header under `ports/bindings/native_rust_ffi/include/`, since the build compiles.

## 10. Shared documentation and OpenSpec

- [x] 10.1 Write `ports/README.md`. It explains the two kinds of port (own reimplementation, or binding over the Rust library of `reimplementations/rust/`). It has a table of every port: language, kind, directory, and the section of the encryptor specification describing it. It links to `bindings/README.md`, to each port README and to `../docs/flightbox_specifications/`. It keeps no status, which stays in each README. Verify that every link resolves (`test -e` on each target)
  - Note (2026-12-10): the table gives §10.1 to §10.5 for MicroPython, C, Rust, Go, and the three bindings. The README also lists the shared binding directories and names the tox environments. A Markdown link check finds every target.
- [x] 10.2 Update `ports/bindings/README.md`: the paths, the `native_rust_ffi` and `golden_parity_cases` names and their anchors, and the link back to `ports/README.md`. Verify that every relative link and anchor resolves
  - Note (2026-12-10): the link and anchor check over the READMEs of `ports/`, `docs/` and `audits/` finds 0 problems, as on the old layout.
- [x] 10.3 Update `docs/flightbox_specifications/flightbox_encryptor_specification.md` (the table of §1, §10, §12) and `flightbox_device_profile_specification.md`, and also `docs/audits/embedded_crypto_libraries_for_flightbox.md`, `docs/audits/flightbox_cryptoconf_storage_format.md` and `audits/rust_crypto_backend_options_2026-11-17.md`. Verify with the D8 grep restricted to `docs/` and `audits/`, which finds nothing
  - Note (2026-12-10): the D8 grep finds nothing in `docs/` and `audits/`.
- [x] 10.4 Update the paths in the entries of the "Development" section of `CHANGELOG`. Leave the released sections untouched (design D7). Verify with `git diff CHANGELOG`, which shows changes above the "Version 0.12" heading only
  - Note (2026-12-10): seven hunks, from line 118 to line 201; the "Version 0.12" heading is at line 216.
- [x] 10.5 Update the path references in the artifacts of every OpenSpec change still open, at least `unify-flightbox-encryptor-apis` and, if not archived, `add-java-swift-flightbox-bindings`. If 0.3 found main spec requirements naming old paths, add `specs/rust-flightbox-ffi/spec.md` to this change with those requirements as MODIFIED, copied as they read with only the paths changed, and remove `skip_specs` from `.openspec.yaml`. Verify that `openspec validate --strict` passes for this change and for each edited change
  - Note (2026-12-10): `add-java-swift-flightbox-bindings` is still open (47/60), so no main spec delta was needed and `skip_specs` stays. Both open changes had their paths swept. `openspec validate --strict` passes for this change, `unify-flightbox-encryptor-apis` and `add-java-swift-flightbox-bindings`. The two INFO lines about MODIFIED deltas on specs not yet archived come from the bindings change and do not depend on this move. The other session keeps ticking the bindings change on `dev`, so its `tasks.md` may conflict when `ports-move` is rebased: take dev's text, then redo the path sweep on it.

## 11. Integration

- [x] 11.1 Run the reference audit of design D8 over the whole repository. Verify that every hit left is history (archived changes, released CHANGELOG sections) or prose naming the concept and not a path, with each one reviewed and listed in this task's note
  - Note (2026-12-10): run outside `openspec/changes/archive/` and this change. The CHANGELOG has no hit left. The remaining hits, each reviewed:
    - the staged workspace of `build_native_libraries.sh` (lines 242 to 263) and of `build_and_test_typescript_bindings.sh` (lines 348 to 370), including `exclude = ["reimplementations"]`: the staged root mirrors `ports/` (design D4);
    - relative paths inside `ports/`, which keep their depth: the `../../reimplementations/rust/` paths of `native_rust_ffi/Cargo.toml` and of the three `build.gradle.kts`; the `../../../reimplementations/rust/` paths of `typescript/rust/Cargo.toml`; the `../../../../reimplementations/rust/` path of `typescript/tests/shared/helpers.ts`; and the test-only `include_str!("../../../../../reimplementations/c-language/...")` of `binding_core/status.rs`;
    - the Python segments `"ports" / "reimplementations"` of the helpers and of the root tests;
    - spec capability names, not paths: `specs/swift-flightbox-bindings/spec.md` (`add-java-swift-flightbox-bindings/design.md:756`, also line 178) and `openspec/specs/swift-flightbox-bindings/` (`unify-flightbox-encryptor-apis/tasks.md:3`);
    - `golden_cases.json`, the classpath resource name that the Gradle builds give to `cases.json` (`flightbox/build.gradle.kts:69`, `android-test-app/build.gradle.kts:83`, `TestData.java:84`): a name inside the jar, not a path, and outside the D6 file list, so it is kept.

    The climbs `../..` and `parents[` were reviewed file by file during the sweep (section 2 to 9 notes).
- [x] 11.2 Run `actionlint` on `.github/workflows/ci.yml`. Verify it reports nothing, and that every `working-directory` and script path of the file exists (`test -e`)
  - Note (2026-12-10): actionlint 1.7.12, built with `go install` into `wacl-toolchains/gopath/bin`, reports nothing on the new file, nor on the file of `HEAD`. Shellcheck is not installed, so its pass on `run:` scripts was skipped. The six `working-directory` and `cache-dependency-path` values exist, and so does every `ports/`, `tests/`, `src/` or `docs/` file path of the workflow.
- [x] 11.3 With the user's go-ahead, make the single commit of design D2: moves and reference updates only, without the untracked `___*` notes. Verify that `git show --stat -M HEAD` lists the moves as renames, and that `git log --follow` on one moved file of each tree reaches its history before the move
  - Note (2026-12-11): committed on `ports-move` with the user's go-ahead, then `dev` fast-forwarded to it. Of the 695 files, 662 are renames and 29 are edits, and `ports/README.md` is new. The other two "added" files are `rustfmt.toml` of `native_rust_ffi` and `typescript/rust`: each is a two-line file whose comment line was updated, which drops its similarity below git's rename threshold, so it shows as deleted and added (its content is the same apart from that comment). `git log --follow` reaches the history before the move for `ports/reimplementations/rust/wa_flightbox/src/lib.rs` (from ac8abf2), `ports/bindings/native_rust_ffi/wa_flightbox_ffi/src/c_abi.rs` (from 7d51d7e) and `ports/bindings/golden_parity_cases/cases.json` (from ac1d9b6).
- [ ] 11.4 After the user pushes, follow the CI run. Verify that the jobs that passed before the move pass, including `c-flightbox` (the full C matrix, not runnable locally). Record any job that was already failing or never run, unchanged by this change, in this task's note
  - Note (2026-12-14): `dev` pushed (6d2fac1..3a19e6a), but no CI run started. GitHub Actions is disabled for the repository (`gh api repos/WitnessAngel/witness-angel-cryptolib/actions/permissions` gives `"enabled": false`), and `ci.yml` has never run: the only runs listed are Dependabot updates. Every job of `ci.yml` is therefore "never run", before and after the move, and this task stays open until Actions is enabled. The local runs of tasks 2 to 9 cover every tox environment except the full `c_flightbox` matrix.

## Workflow follow-up

- Update the local helper scripts of `wacl-toolchains/scratch/` that name the old paths: `bindings/android_env.sh`, `java_env.sh`, `repro_probe.sh`, `run_emulator_o3.sh` and `gen_readme.py`, the `ffi/*.sh` helpers, `java/run_tox.sh`, `build_c_flightbox_msys2.sh`, `compare_driver_subcommands.py` and `export_parity_profiles.py`.
- Re-import the IDE projects (Android Studio on `ports/bindings/java`, rust-analyzer workspaces), and rebase the worktrees listed in 0.1, checking `git status` for files left under the old paths.
- Delete the untracked `___PLAN_RENAME_BINDINGS_DIRS.md`, superseded by this change, once the user confirms.
- Archive the change once the CI run of 11.4 is green.

Done on 2026-12-14: the helper scripts above that named old paths (`bindings/repro_probe.sh`, `run_emulator_o3.sh`, `gen_readme.py`, `java_env.sh`, `java/java_environment.sh`, the `ffi/*.sh` helpers, `compare_driver_subcommands.py`, `export_parity_profiles.py`) were updated; `android_env.sh`, `java/run_tox.sh` and `build_c_flightbox_msys2.sh` named none. The worktrees `flightbox-bindings` and `tmp-pending-fixes-check` were moved to `dev` (the throwaway merge at the head of the latter tagged `old/tmp-pending-fixes-check`), and their ignored build outputs merged into `ports/`; so were those of the main checkout. `___PLAN_RENAME_BINDINGS_DIRS.md` was deleted. The IDE re-import is left to the user.
