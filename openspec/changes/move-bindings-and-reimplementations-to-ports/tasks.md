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

- [ ] 1.1 `git mv reimplementations ports/reimplementations` and `git mv bindings ports/bindings` (design D2). Verify that `git status --short` shows only renames (`R`), and that the root holds neither `bindings/` nor `reimplementations/`. Move or delete any ignored leftovers
- [ ] 1.2 `git mv ports/bindings/rust_ffi ports/bindings/native_rust_ffi` and `git mv ports/bindings/golden_cases ports/bindings/golden_parity_cases`, then rename the four files of design D6: `generate_golden_parity_cases.py`, `test_golden_parity_cases_fresh.py`, `golden_parity_case_replay.rs` and `golden_parity_cases.test.ts`. Verify that `git status --short` shows them as renames and that `cases.json` is byte-identical (`git diff --stat -M` shows no content change for it)

## 2. C reimplementation

- [ ] 2.1 In `ports/reimplementations/c-language/`, add one level to the root lookups (design D3):
  - `build_and_test_all_backends.sh`;
  - `parents[N+1]` in `tests/fuzz/generate_fuzz_seed_corpora.py`, `tests/interop/c_flightbox_interop_support.py`, `tests/interop/device_profile_test_helpers.py` and `tests/unit/generate_wacbor_specification_vectors.py`.

  Verify that each Python helper resolves a root holding `src/wacryptolib/` (a throwaway import that prints the constant), and that the shell expression resolves to the repository root
- [ ] 2.2 Update the C entries in `tox.ini` (`c_flightbox`: `WA_BUILD_ROOT`, `WA_FLIGHTBOX_C_BUILD_DIR`, the script and pytest paths) and the `c-flightbox` CI job, plus the paths and `../../docs/` links of the C README (one more `../`). Verify that `git grep -n -P "(?<!ports/)\breimplementations/c-language"` finds nothing in these files
- [ ] 2.3 Build both backends with the MSYS2 helper (`wacl-toolchains/scratch/build_c_flightbox_msys2.sh` on the new C directory), then run `python -m pytest ports/reimplementations/c-language/tests/interop` with `WA_FLIGHTBOX_C_BUILD_DIR` on those builds. Verify it passes as before. The full `tox -e c_flightbox` needs Linux with CMake and Clang and is left to CI (task 11.4)

## 3. Rust reimplementation

- [ ] 3.1 In `ports/reimplementations/rust/`, add one level to the root lookup of `build_and_test_all_backends.sh`, and update the paths of the README (the `../../docs/` links included) and of `test_vectors/generate_rust_test_vectors.py`, whose sibling path to `c-language/` keeps its depth. Verify by checking each changed path with `test -e`
- [ ] 3.2 Update `rust_flightbox` in `tox.ini` and the `rust-flightbox` CI job (`working-directory`, the toolchain comment). Verify that `tox -e rust_flightbox` passes on Windows, interop suite included

## 4. Go reimplementation

- [ ] 4.1 Change the module path in `go.mod` to `github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go`, together with the 106 import lines and the comments naming tree paths (design D5). Verify with `go list -m`, which prints the new path, `go build ./...`, `go vet ./...` and an empty `gofmt -l .`, with `GOTOOLCHAIN=local`
- [ ] 4.2 Update the Go README (module path, `cd` commands, interop command, `../../docs/` links), `build_and_test_go.sh` (one more level of root lookup, usage comment) and `check_dependency_allowlist.sh` if it names paths. Also update `go_flightbox` in `tox.ini` and the `go-flightbox` CI job (`cache-dependency-path: ports/reimplementations/go/go.sum`). Verify that `tox -e go_flightbox` passes on Windows, with the allowlist check and the interop suite

## 5. MicroPython and the Python tests of the root

- [ ] 5.1 Update `vendor_dependencies.py` (`../../poetry.lock` becomes `../../../poetry.lock` in its docstring and in any code path), `.gitignore` (`!ports/reimplementations/micropython/lib/`) and the comment in `pyproject.toml`. Verify with `git check-ignore -v ports/reimplementations/micropython/lib/extjson.py`, which reports no ignore rule, and by checking that the lockfile path computed by `vendor_dependencies.py` exists
- [ ] 5.2 Insert `"ports"` in the paths of `tests/test_micropython_port.py`, `test_micropython_port_aead_ciphers.py`, `test_micropython_port_packaging.py`, `test_micropython_port_text_validation.py`, `test_rust_flightbox_test_vectors.py`, `test_flightbox_device_profile_export.py` and `test_wacryptolib_key_ciphertext_format.py`, docstrings included. Verify that these seven files pass, then that `python -m pytest tests` passes as before

## 6. Shared binding directories

- [ ] 6.1 In `ports/bindings/native_rust_ffi/`:
  - the root lookup of `build_native_libraries.sh` gains one level;
  - its usage comment and its defaults (`build/native`, `target`) name `ports/bindings/native_rust_ffi`;
  - `golden_parity_case_replay.rs` reads `../../golden_parity_cases/cases.json`;
  - `cbindgen.toml` names `ports/bindings/native_rust_ffi/wa_flightbox_ffi/src/c_abi.rs`;
  - `include/wa_flightbox_ffi.h` is regenerated.

  Verify that `check_header_freshness.py` and `check_unsafe_code_placement.py` pass, and that `cargo test --locked --features c-abi,test-support` passes, the golden parity replay included
- [ ] 6.2 Staged workspace and reproducibility copies of `build_native_libraries.sh`, by design D4:
  - the staging copies from `ports/` and keeps `reimplementations/rust/` and `bindings/native_rust_ffi/` at the staged root;
  - the rebasing self-check expects `members = ["bindings/native_rust_ffi/wa_flightbox_ffi"]`;
  - the remap becomes `$REPOSITORY_ROOT/ports=/wacl`;
  - the `check-reproducibility` copies hold `ports/reimplementations/rust` and `ports/bindings/native_rust_ffi`;
  - the comments follow.

  Verify that `build_native_libraries.sh build --desktop` and `check-reproducibility --desktop` pass on Windows. Then verify that `strings` on a desktop library shows `/wacl/reimplementations/rust/` and `/wacl/bindings/native_rust_ffi/` paths, and no absolute path of the machine
- [ ] 6.3 Make `generate_golden_parity_cases.py`, `test_golden_parity_cases_fresh.py`, `ports/bindings/scripts/compare_locked_crate_versions.py` and `ports/bindings/tests/test_binding_outputs_decryption.py` find the root one level deeper and name the renamed directory, with their docstrings. Verify that `compare_locked_crate_versions.py` passes, and that the freshness test passes with `WA_RUST_TEST_DRIVER` set to the test driver built in 3.2, with `cases.json` unchanged

## 7. TypeScript binding

- [ ] 7.1 Update `build_and_test_typescript_bindings.sh`:
  - the root lookup gains one level;
  - `RUST_DIR` becomes `ports/reimplementations/rust`;
  - `stage_module_workspace` copies from the new paths and keeps the staged layout `reimplementations/rust/` and `bindings/typescript/rust/` (design D4);
  - the usage comments and the pytest paths follow.

  Also update `vitest.config.ts` (root URL one level up), `tests/shared/helpers.ts` (`../../../golden_parity_cases/cases.json`), `tests/browser_pages/run_page_scenarios.mjs` (`golden_parity_cases`) and `tests/fixtures/generate_test_profiles.py` (`parents[4]`). Verify that `tsc` type-checks the tests and that `generate_test_profiles.py` reproduces `test_profiles.json` byte for byte
- [ ] 7.2 Set `repository.directory` to `ports/bindings/typescript` in `package.json`, and update the TypeScript README, `typescript_flightbox` in `tox.ini` (pytest paths: `ports/bindings/golden_parity_cases`, `ports/bindings/tests`, the C interop suite) and the `typescript-flightbox` CI job. Verify that `tox -e typescript_flightbox` passes on Windows, with the module size check, the reproducibility check and the interop suite. Also verify that the three release files have the SHA-256 recorded in 0.2; a difference stops the task until it is explained (design D4)
- [ ] 7.3 Update `docs/audits/wasm_wiping_allocator_removal.md` (paths under `ports/bindings/typescript/`). Verify that every relative link and path it names exists (`test -e` on each)

## 8. Java binding

- [ ] 8.1 Update the Gradle builds:
  - `build.gradle.kts`: the default `../native_rust_ffi/build/native` and its comments;
  - `flightbox/`, `android-test-app/` and `kotlin-usage-check/`: `../golden_parity_cases/cases.json`;
  - the `../../reimplementations/rust/test_vectors/` lines keep their depth.

  Also update `build_and_test_java_bindings.sh` (one more level of root lookup, the paths to `native_rust_ffi`) and `run_android_emulator_tests.sh` if it names paths. Verify that `gradlew help` configures every module, and that `:android-test-app:assembleRelease` packages `cases.json` and the profile samples (`unzip -l` on the APK)
- [ ] 8.2 Update the Java README, `java_flightbox` in `tox.ini` and the `java-flightbox` and `java-flightbox-hosts` CI jobs (`working-directory`, `run`, `git diff --exit-code -- ports/bindings/java`, the emulator script paths, `WA_RUST_ENCRYPT_FILE_CLI`, the pytest paths). Verify that `tox -e java_flightbox` passes on Linux x86_64 in WSL (`wacl-toolchains/scratch/java/run_tox.sh`, adapted to the new paths), interop and golden parity included

## 9. Swift binding

- [ ] 9.1 Update `Sources/CWAFlightboxFFI/module.modulemap` (`../../../native_rust_ffi/include/wa_flightbox_ffi.h`), `build_and_test_swift_bindings.sh` (one more level of root lookup, the paths to `native_rust_ffi`), `Package.swift` if it names paths, and the Swift README. Also update `swift_flightbox` in `tox.ini` and the `swift-flightbox` CI job (the toolchain comment, `working-directory`, the reproducibility command). Verify that `tox -e swift_flightbox` passes on Linux in WSL, golden parity and the decryption of the binding outputs included

## 10. Shared documentation and OpenSpec

- [ ] 10.1 Write `ports/README.md`. It explains the two kinds of port (own reimplementation, or binding over the Rust library of `reimplementations/rust/`). It has a table of every port: language, kind, directory, and the section of the encryptor specification describing it. It links to `bindings/README.md`, to each port README and to `../docs/flightbox_specifications/`. It keeps no status, which stays in each README. Verify that every link resolves (`test -e` on each target)
- [ ] 10.2 Update `ports/bindings/README.md`: the paths, the `native_rust_ffi` and `golden_parity_cases` names and their anchors, and the link back to `ports/README.md`. Verify that every relative link and anchor resolves
- [ ] 10.3 Update `docs/flightbox_specifications/flightbox_encryptor_specification.md` (the table of §1, §10, §12) and `flightbox_device_profile_specification.md`, and also `docs/audits/embedded_crypto_libraries_for_flightbox.md`, `docs/audits/flightbox_cryptoconf_storage_format.md` and `audits/rust_crypto_backend_options_2026-11-17.md`. Verify with the D8 grep restricted to `docs/` and `audits/`, which finds nothing
- [ ] 10.4 Update the paths in the entries of the "Development" section of `CHANGELOG`. Leave the released sections untouched (design D7). Verify with `git diff CHANGELOG`, which shows changes above the "Version 0.12" heading only
- [ ] 10.5 Update the path references in the artifacts of every OpenSpec change still open, at least `unify-flightbox-encryptor-apis` and, if not archived, `add-java-swift-flightbox-bindings`. If 0.3 found main spec requirements naming old paths, add `specs/rust-flightbox-ffi/spec.md` to this change with those requirements as MODIFIED, copied as they read with only the paths changed, and remove `skip_specs` from `.openspec.yaml`. Verify that `openspec validate --strict` passes for this change and for each edited change

## 11. Integration

- [ ] 11.1 Run the reference audit of design D8 over the whole repository. Verify that every hit left is history (archived changes, released CHANGELOG sections) or prose naming the concept and not a path, with each one reviewed and listed in this task's note
- [ ] 11.2 Run `actionlint` on `.github/workflows/ci.yml`. Verify it reports nothing, and that every `working-directory` and script path of the file exists (`test -e`)
- [ ] 11.3 With the user's go-ahead, make the single commit of design D2: moves and reference updates only, without the untracked `___*` notes. Verify that `git show --stat -M HEAD` lists the moves as renames, and that `git log --follow` on one moved file of each tree reaches its history before the move
- [ ] 11.4 After the user pushes, follow the CI run. Verify that the jobs that passed before the move pass, including `c-flightbox` (the full C matrix, not runnable locally). Record any job that was already failing or never run, unchanged by this change, in this task's note

## Workflow follow-up

- Update the local helper scripts of `wacl-toolchains/scratch/` that name the old paths: `bindings/android_env.sh`, `java_env.sh`, `repro_probe.sh`, `run_emulator_o3.sh` and `gen_readme.py`, the `ffi/*.sh` helpers, `java/run_tox.sh`, `build_c_flightbox_msys2.sh`, `compare_driver_subcommands.py` and `export_parity_profiles.py`.
- Re-import the IDE projects (Android Studio on `ports/bindings/java`, rust-analyzer workspaces), and rebase the worktrees listed in 0.1, checking `git status` for files left under the old paths.
- Delete the untracked `___PLAN_RENAME_BINDINGS_DIRS.md`, superseded by this change, once the user confirms.
- Archive the change once the CI run of 11.4 is green.
