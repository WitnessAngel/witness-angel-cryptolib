## Context

See proposal.md for the motivation and the target layout. The current state that shapes the approach:

- **Paths between the two trees** keep their depth, since `reimplementations/` and `bindings/` move together under `ports/`. These are the Cargo path dependencies (`../../reimplementations/rust/...` and `../../../reimplementations/rust/...`), the Gradle files reading `../../reimplementations/rust/test_vectors/`, the `include_str!` of the C status header in `wa_flightbox_ffi`, the TypeScript JSON imports, and the Go tests reading `../rust/test_vectors/`. Only those naming `rust_ffi` or `golden_cases` change.
- **Paths reaching the repository root** break. There are about 15 fixed climbs: `$SOURCE_DIR/../..` in the five `build_and_test_*.sh` scripts and in `build_native_libraries.sh`, and `parents[N]` in the Python helpers of the C tests, the golden case generator, `compare_locked_crate_versions.py`, `test_binding_outputs_decryption.py` and the TypeScript fixture generator. `vitest.config.ts` builds the root URL from `"../.."`. The README links to `../../docs/` also break. `run_page_scenarios.mjs` only climbs to its package and then names `golden_cases`.
- **Paths written from the root** need `ports/` inserted: `tox.ini`, `.github/workflows/ci.yml` (`working-directory`, `run`, `cache-dependency-path`), `.gitignore`, and the Python tests of `tests/` (`REPOSITORY_DIR / "reimplementations" / ...`).
- **Two reproducible Rust builds** copy the sources into a staged workspace and map paths with `--remap-path-prefix` to `/wacl`. They are the TypeScript module (`stage_module_workspace` in `build_and_test_typescript_bindings.sh`) and the native libraries (`stage_workspace` in `build_native_libraries.sh`). The staged workspace has `reimplementations/rust/` and `bindings/<binding>/` at its root, under a generated manifest. Cargo hashes the member and path dependency paths, relative to that root, into crate metadata and symbol hashes. The native check `check-reproducibility` also copies both trees twice (`first/wacl/`, `second/deeper/path/wacl/`) and runs the copied script, which finds the root from its own position.
- **The Go module path** is `github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go`, used by 106 import lines. No build script embeds it (no `-ldflags -X`).
- **No generated fixture embeds a path.** `cases.json`, the TypeScript test profiles, the Rust test vectors and the C unit vectors were checked.
- `core.longpaths` is set. The moved trees get 6 more characters (`ports/`), and the native layer 7 more (`native_` in `native_rust_ffi`).

## Goals / Non-Goals

**Goals:**
- One commit that moves the trees and updates every reference, after which every tox environment and CI job runs as before.
- Proof that the move changes no product bytes. The TypeScript release module is compared byte for byte with a build made before the move. The cryptainers, golden cases and test vectors are unchanged.
- A layout that a later move or rename can follow without guessing: one documented rule for root lookups and for staged workspaces.

**Non-Goals:**
- Renaming code identifiers that say "golden cases": the Python constants, the Java system property `wa.flightbox.golden.cases`, environment variables, test names. "Golden cases" stays the short name; only directory and file names change.
- Renaming tox environments, CI jobs, crates, packages or artifacts.
- Changing the Python package layout (`src/`, `tests/`, `scripts/`, `compatibility/`), or moving the Python flightbox CLI.
- Making the root lookups independent of depth (see D3).
- Updating local helper scripts outside the repository (`wacl-toolchains/scratch/`). They are listed for a follow-up.

## Decisions

### D1. Two levels under `ports/`, not one directory per language
`ports/reimplementations/<language>/` and `ports/bindings/<binding or shared directory>/` keep the distinction that matters to an auditor and to §10 of the encryptor specification: own copy of the algorithm, or wrapper over the Rust library. `ports/bindings/` also holds directories that are not languages (`native_rust_ffi/`, `golden_parity_cases/`, `scripts/`, `tests/`).
- Alternative: flat `ports/c-language/`, `ports/java/`, etc. Rejected: it loses that distinction and leaves the shared binding directories without a natural home.
- Alternative names for the umbrella (`languages/`, `flightbox/`, `implementations/`, `sdks/`): rejected in the prior discussion. `languages/` is vague, `flightbox/` would suggest it holds the Python flightbox, `implementations/` is wrong for bindings, and `sdks/` does not fit the microcontroller code.

### D2. Directory moves with `git mv`, in one commit with the reference updates
`git mv reimplementations ports/reimplementations` and `git mv bindings ports/bindings` rename each directory as a whole, so ignored build outputs move with their sources. The sub-renames (`native_rust_ffi`, `golden_parity_cases`, and the four renamed files) are further `git mv` calls. Afterwards the root must hold neither `bindings/` nor `reimplementations/`, even with ignored content only. Any leftover is moved or deleted.
- The commit holds the moves and the reference updates and nothing else. Git's rename detection pairs each moved file with its source, and the small path edits keep similarity well above the threshold, so `git log --follow` and blame continue.
- Alternative: one commit with the pure move, then one with the fixes. Rejected: the intermediate commit does not build, which breaks bisection, and the prior plan already asked for a single commit.
- On Windows a directory with open handles cannot be renamed. Stop the Gradle daemons (`gradlew --stop`), and close IDE indexers, rust-analyzer and Node watchers first.

### D3. Root lookups stay fixed-depth, one level deeper
Each fixed climb gains one level (`../../..`, `parents[N+1]`, `new URL("../../..", ...)`), and paths built from the root get `ports/` inserted.
- Alternative: `git rev-parse --show-toplevel`. Rejected: the native reproducibility check runs the copied script outside the checkout, where git fails or finds the wrong repository, and source archives have no `.git`.
- Alternative: walk up to a marker file (`pyproject.toml`). Rejected for this change. It would rewrite the logic of about 15 sites instead of a mechanical edit, and it could stop at the wrong marker in the reproducibility copies. It can come later if the layout moves again.
- A wrong depth fails loudly: a missing `src/`, `tox.ini`, script or fixture. Running every entry point (tasks, sections 2 to 9) catches it.

### D4. Staged workspaces stand for `ports/`, and so does `/wacl`
The staged workspace root keeps its current internal layout, `reimplementations/rust/` and `bindings/<binding>/`, so it mirrors `ports/` rather than the repository. The staging copies from the new source paths. The manifest rebasing (`"../../reimplementations/` → `"reimplementations/`) and its self-check are unchanged, except for `bindings/rust_ffi` → `bindings/native_rust_ffi`. The remap of the repository root becomes `$REPOSITORY_ROOT/ports=/wacl`, consistent with the staged root mapped to `/wacl`.
- Consequence for the TypeScript module: rustc sees the same relative paths as today, so the release module should be byte-identical to a build of the same commit's sources before the move. Tasks 0.2 and 7.2 test this. If it differs, the cause is found and explained before going on, and the README size record is re-recorded only if the check requires it.
- Consequence for the native libraries: they change once, because the member path is now `bindings/native_rust_ffi/wa_flightbox_ffi`. No digest of them is recorded. Their check is that two builds in two directories are equal, which must still pass.
- The copies of `check-reproducibility` hold the repository layout, `ports/` included (`<copy>/ports/reimplementations/rust`, `<copy>/ports/bindings/native_rust_ffi`), since the copied script climbs three levels to its root.
- Each copy builds in its own build directory, `build1/` or `build2/` beside the copies in the work directory, rather than in a `target/` inside the copy. Found during apply: with the longer names, the path of a build script that MSVC links passed 260 characters on Windows (LNK1104). The build directories are remapped to `/wacl-native-build`, so where they are does not reach the libraries.
- Alternative: staged workspaces mirroring the repository, with `ports/` inside. Rejected: every staged path changes, the TypeScript module changes, and the byte-identity check is lost.

### D5. Go module path follows the directory
`go.mod`, the 106 import lines and the Go README use `github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go`. `gofmt -l` and `go vet ./...` run afterwards. Every internal import shares the changed prefix, so the import order should not change, but `gofmt` is the check. Future release tags will be `ports/reimplementations/go/vX.Y.Z`.
- Alternative: keep the old module path. Rejected: a module in a subdirectory is only fetchable by `go get` when its path names that subdirectory. The old path would point at a directory that no longer exists, and since nothing is published, nothing depends on it.

### D6. Names of the two renamed binding directories
- `native_rust_ffi/` covers both edges of the `wa_flightbox_ffi` crate, JNI for Java and C ABI for Swift, and matches "the native layer" of the bindings README. `jni_rust_ffi` was rejected as wrong for Swift.
- `golden_parity_cases/` says what the cases prove: byte parity with the Rust library.
- Renamed files: `generate_golden_parity_cases.py`, `test_golden_parity_cases_fresh.py`, `wa_flightbox_ffi/tests/golden_parity_case_replay.rs` and `tests/shared/golden_parity_cases.test.ts`. `cases.json` keeps its name.
- Unchanged: the crate, library, header and Cargo member directory `wa_flightbox_ffi/`. The cbindgen header comment names the source path, so the header is regenerated. The Swift module map climbs to `../../../native_rust_ffi/include/`.

### D7. What is history and what is current
- Updated in place:
  - the artifacts of open OpenSpec changes, since they describe work still to land;
  - the unreleased "Development" section of the CHANGELOG, which describes the coming release, whose tree has `ports/`;
  - the specifications, the audits under `docs/audits/` and `audits/`, and every README.
- Untouched:
  - archived OpenSpec changes and released CHANGELOG sections;
  - the untracked `___*` notes. `___PLAN_RENAME_BINDINGS_DIRS.md` is superseded and is deleted only with the user's confirmation.
- Main specs: none names the old paths today. If `add-java-swift-flightbox-bindings` is archived before this change is applied, its main spec `rust-flightbox-ffi` names `bindings/golden_cases/cases.json` and `reimplementations/rust/`. Then this change adds a `specs/rust-flightbox-ffi/spec.md` delta with those requirements as MODIFIED, copied as they read then with only the paths changed, and drops `skip_specs`.

### D8. Finding every reference
- Old-path hits must be zero outside history. Paths: `git grep -n -P "(?<!ports/)\b(bindings|reimplementations)/"`. Quoted path segments: `git grep -n -E "\"(bindings|reimplementations)\""`. `git grep -n -E "rust_ffi|golden_case"`, minus `native_rust_ffi`, `golden_parity_case` and the `wa.flightbox.golden.cases` property. Climbs to the root: `../..` and `parents[`.
- Each remaining hit is either history (archive, released CHANGELOG) or a word in prose ("bindings over the Rust library"), and is reviewed one by one, not by pattern.
- `actionlint` checks the CI file. The CI jobs that were never run (`java-flightbox-hosts`, `swift-flightbox` on macOS) stay unverified, as before. Only their paths are reviewed.

## Risks / Trade-offs

- [A reference only exercised by a path not run locally: the CI-only jobs, the macOS and iOS parts of Swift, the Android emulator script] → The D8 grep, then actionlint, then a CI run on push. The never-run jobs are as unverified as before.
- [Windows refuses to rename a directory held open by a daemon or IDE] → Stop the daemons first (D2) and retry. Never fall back to a file-by-file copy that leaves a partial tree.
- [Longer paths on Windows: Gradle, Android and NDK intermediates, cargo target directories] → `core.longpaths` is set. Every build that ran on Windows before is run again from the new paths, and `WA_BUILD_ROOT` can still put build outputs on a short path.
- [Unmerged branches and worktrees touching the moved trees] → Rename detection carries their edits across on rebase or merge. Files they add under the old paths must be moved by hand. Merge what is ready before applying, and check `git status` after each later rebase for files left under `bindings/` or `reimplementations/`.
- [Stale caches holding absolute paths: cargo fingerprints, Gradle configuration cache, CMake caches, the CI Go module cache keyed on `go.sum`'s path] → One full rebuild each, and a single cache miss in CI.
- [The TypeScript module is not byte-identical after all] → It is a stop signal, not a size-record update. Find what moved into the module, which D4 says should not happen, before accepting any new bytes.
- [Trade-off: the fixed-depth root lookups (D3) must be edited again by any later move] → Accepted for a mechanical, reviewable diff. A marker lookup can replace them in its own change.

## Migration Plan

1. Before the move, on the same commit, record the SHA-256 of the TypeScript release module. The latest recorded green runs of each tox environment serve as the baseline; re-run one only if its record is stale.
2. Stop the daemons and close the watchers. Do the `git mv` calls (D2). Update the references (D3 to D7). Run the D8 audit.
3. Run every entry point from the new paths (tasks, sections 2 to 9), then commit once.
4. After the commit:
   - update the local helper scripts of `wacl-toolchains/scratch/`;
   - re-import the IDE projects (Android Studio, rust-analyzer workspaces);
   - rebase the remaining worktrees.

Rollback: revert the single commit. The ignored build outputs then sit under `ports/`. Move them back by hand or rebuild them.
