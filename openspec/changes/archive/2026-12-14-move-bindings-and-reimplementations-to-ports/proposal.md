## Why

The flightbox encryptor now exists in seven languages besides Python, spread over two root directories: `reimplementations/` (C, Rust, Go, MicroPython) and `bindings/` (TypeScript, Java, Swift, with their shared native layer, golden cases, scripts and tests). These two directories sit among the Python library's own directories (`src/`, `tests/`, `docs/`, `compatibility/`, `scripts/`). A reader has to know the difference between an independent reimplementation and a binding over the Rust library before finding the port they want. Two directory names inside `bindings/` are also unclear. `rust_ffi/` reads as JNI-only or generic, though it holds the native layer of both Java (JNI edge) and Swift (C ABI edge). `golden_cases/` does not say what the cases are golden for: they prove byte parity with the Rust library.

None of these ports is published yet. C, Rust and Go have no release, the TypeScript package is `private`, the Java artifacts are unpublished and Swift has never run on Apple platforms. Paths, including the Go module path, can therefore still change without breaking any user. Each later change to the ports (`unify-flightbox-encryptor-apis` first) makes the move more expensive.

## What Changes

- `reimplementations/` moves to `ports/reimplementations/`, and `bindings/` moves to `ports/bindings/`. Their contents keep their layout, except for the two renames below.
- `bindings/rust_ffi/` becomes `ports/bindings/native_rust_ffi/`. The crate `wa_flightbox_ffi`, the library file names (`libwa_flightbox_ffi.so`, `wa_flightbox_ffi.dll`, `libwa_flightbox_ffi.dylib`) and the header `wa_flightbox_ffi.h` keep their names, since they are ABI and artifact names.
- `bindings/golden_cases/` becomes `ports/bindings/golden_parity_cases/`, with `generate_golden_parity_cases.py` and `test_golden_parity_cases_fresh.py`; the Rust replay test and the TypeScript test file are renamed the same way. `cases.json` keeps its name and its bytes.
- A short `ports/README.md` lists every port, with its language, kind (reimplementation or binding over the Rust library) and directory. It points to `ports/bindings/README.md`, to each port's README (which keep their status) and to the flightbox encryptor specification.
- **BREAKING** (Go, unpublished): the Go module path becomes `github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go`, since the module path of a module in a subdirectory must name that subdirectory.
- The `repository.directory` field of the TypeScript `package.json` becomes `ports/bindings/typescript`.
- Every reference to the old paths is updated:
  - the tox environments and the CI jobs, whose names stay the same;
  - the build and test scripts, which locate the repository root one directory deeper;
  - the Gradle builds, the Swift module map, the Cargo staged workspaces, and the cbindgen header comment (the header is regenerated);
  - the Python tests of `tests/`, `.gitignore` and the `pyproject.toml` comment;
  - the flightbox specifications, the audits, the READMEs, and the unreleased "Development" section of the CHANGELOG;
  - the artifacts of the OpenSpec changes still open when this change is applied.
- Unchanged:
  - every cryptainer, test vector and golden case byte;
  - the TypeScript release module, expected to be byte-identical because its staged build workspace keeps its internal layout;
  - the package, crate and artifact names;
  - the `wacryptolib` Python package and its published wheel;
  - the archived OpenSpec changes and the released CHANGELOG sections, which are history.
- `___PLAN_RENAME_BINDINGS_DIRS.md`, the untracked plan for the two renames, is superseded by this change.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

None. No main spec names a repository path, the Go module path or a golden case directory. `rust-flightbox-wasm` and `typescript-flightbox-bindings` speak of "the shared bindings golden cases" and "golden parity cases" without a path. The change is a repository layout refactor and declares `skip_specs: true`. One exception may arise at apply time. If `add-java-swift-flightbox-bindings` has been archived by then, its `rust-flightbox-ffi` spec names `bindings/golden_cases/cases.json` and `reimplementations/rust/`. That spec then gets a delta, and `skip_specs` is removed (see design).

## Impact

- Ordering: apply when no branch is actively editing the moved trees, and in one commit holding nothing else, so that it is easy to review and to merge around. It is independent of `unify-flightbox-encryptor-apis` and of `add-java-swift-flightbox-bindings` (46 of 60 tasks done). Whichever of them is still open gets its artifacts' paths updated in place.
- Unmerged branches and worktrees touching `bindings/` or `reimplementations/` (the worktrees under `wacl-worktrees/`, `DONOTPUSH`): git's rename detection carries their edits across the move when they are rebased or merged. Files they add under the old paths land there and must be moved by hand.
- Local state: ignored build outputs (`target/`, `build/`, `node_modules/`, Gradle caches) move with their directories. Cargo, Gradle and CMake caches hold absolute paths and rebuild once. Helper scripts outside the repository that name the old paths (`wacl-toolchains/scratch/`: the Android, Java, FFI and MSYS2 helpers) need the same edit, outside this commit.
- Build artifacts: the native libraries of `native_rust_ffi` change once, since cargo hashes the workspace member path into symbol names. Their reproducibility checks (two builds in two directories) must still pass. No recorded digest of them exists.
- Code and configuration: about 150 tracked files reference `reimplementations` (417 occurrences) and 57 reference `bindings/` (249). Most are prose in READMEs, specifications and OpenSpec artifacts. The functional ones are `tox.ini`, `.github/workflows/ci.yml`, about 15 root computations in build scripts and Python helpers, the 106 Go import lines, 8 Gradle and Cargo path lines, the Swift module map, the TypeScript test helpers, and 7 Python tests under `tests/`.
