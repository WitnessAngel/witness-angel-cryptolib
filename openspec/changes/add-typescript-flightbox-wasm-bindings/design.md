## Context

See proposal.md (Why) for the motivation. The specs `rust-flightbox-wasm` and `typescript-flightbox-bindings` hold the requirements. This document says how they are met.

### Repository facts this design relies on

- **The Rust library.** `reimplementations/rust/` (change `add-rust-flightbox-encryptor`, implemented, not archived) is a cargo workspace. Its parts:
  - `wa_flightbox`: `no_std` with `alloc`, `#![forbid(unsafe_code)]`, generic over a `CryptoBackend`;
  - `wa_flightbox_backend_rustcrypto` (pure Rust) and `wa_flightbox_backend_wolfcrypt`;
  - `wa_flightbox_backend_conformance`, whose `test_support::DeterministicHooks::new(seed)` is the splitmix64 generator of the test drivers, with `DEFAULT_TIME = 17_672_256_000_000` and +1 per clock read;
  - `wa_flightbox_host_tools`, with the test driver and the command-line tool.

  The release profile uses `opt-level = "s"`, LTO, `codegen-units = 1` and `panic = "abort"`. The toolchain is pinned to 1.96.1, with MSRV 1.87.
- **The public API used here:**
  - `DeviceProfile::load_from_cbor(&[u8], &EncryptorLimits)`;
  - `CryptainerEncryptor::<B, S>::create` and `create_offloaded(profile, Option<&Value>, &EncryptorOptions, &mut dyn PlatformHooks, sink)`;
  - `encrypt_payload_chunk(&mut self, &[u8])`, then `finalize(self) -> Result<FinishedCryptainer>`;
  - `FinishedCryptainer::write_cryptainer(&mut impl OutputSink)` and `document_format()`;
  - `OutputSink::write(&[u8]) -> Result<(), SinkError>`, which `Vec<u8>` implements with `try_reserve`, so that a failed reservation becomes the out-of-memory error;
  - `PlatformHooks { fill_random, unix_time_in_ten_thousandths_of_second }`;
  - `ErrorKind` (17 variants, `#[non_exhaustive]`, `ALL`, `status_name()`, `description()`), and `Error` with a location;
  - `EncryptorLimits::new` (nesting 1 to 64, CBOR depth 8 to 64, RSA bits 2048 to 8192 in multiples of 8; defaults 8, 64, 4096);
  - `EncryptorOptions` (document format, slice size 4096 in multiples of 16);
  - `Value` and `decode_document_from_cbor`. The cargo features are `extended-json` and `wa-cbor`.
- **Payload lengths on a 32-bit target.** No payload total is a `usize` in the payload processing:
  - ChaCha20-Poly1305 counts lengths in `u64` (the RFC 8439 limit, `(2^32 - 1) * 64` bytes, is enforced);
  - the AES-CTR counter, which serves EAX, is a 128-bit block;
  - CMAC streams without a total;
  - the pipeline works in slices of at most the processing slice size.

  The inline mode is bounded by linear memory: 4 GiB on wasm32, with allocations capped at `isize::MAX`, so 2 GiB.
- **32-bit code paths.**
  - `curve25519-dalek` 5.0.0 selects its 32-bit field arithmetic from the pointer width (its `build.rs`). `crypto-bigint` 0.7.11 has `target_pointer_width = "32"` limb code.
  - `aes` 0.9.2, the locked version, compiles only its `soft` backend outside x86 and aarch64 (`src/backends.rs`). That backend is the fixslice implementation, with its word width chosen by the `cpubits` crate (`src/backends/soft.rs`). `sha2` 0.11.0 uses its software backend there.

  No native build of the repository runs these paths.
- **The library already builds for the target.** `cargo build --release -p wa_flightbox -p wa_flightbox_backend_rustcrypto --target wasm32-unknown-unknown`, run in `reimplementations/rust`, finishes without any source change (cargo 1.96.1, 2026-11-22, verified by the coordinator in the worktree).
- **Probe build** (2026-11-22, throwaway crate in the system temp folder, not kept). It was a `cdylib` with path dependencies on the two crates, under the Rust workspace's lockfile and release profile, plus `strip = true`. Its two exports ran the whole encryptor API, offloaded in chunks and then inline, with an LCG as the random hook. The results:
  - **Size:** 220,477 bytes raw before `wasm-bindgen` and `wasm-opt`, with both document formats and every cipher; 79,317 bytes with gzip -9; 64,191 bytes with Brotli 11.
  - **Imports and memory:** the module has no imports at all. Its initial memory is 1,114,112 bytes (17 pages).
  - **Parity:** the 143 device profile samples of `reimplementations/rust/test_vectors/device_profile_samples.json`, each in both formats with a 10,007-byte payload in 4099-byte chunks, gave 286 results identical to the same crate built natively for x86_64. That covers 19 accepted profiles, and every rejection with the same error category.
  - **Throughput and memory:** a 64 MiB offloaded payload in 1 MiB chunks, with the `corpus_2026_current_01` profile (`AES_EAX`, `RSA_OAEP`), ran at 21.5 MiB/s under Node.js 25.8.1 against about 200 MiB/s natively (with AES-NI). Its output was identical, and linear memory ended at 2,490,368 bytes.
- **`same-file` 1.0.6** has no WASI implementation: its `unknown` module returns errors. The host tools call `is_same_file(...).unwrap_or(false)`, so a WASI build would never detect an output that is an input.
- **The interoperability suite** is `reimplementations/c-language/tests/interop/`, with `c_flightbox_interop_support.py`:
  - it reads `WA_FLIGHTBOX_C_BUILD_DIR`, a list of directories separated by `os.pathsep`;
  - it finds `name` or `name.exe` in each;
  - it identifies a build by `(implementation, backend)` from `build-info`, keeping the first build of each identity;
  - its parity test compares builds byte for byte on five profiles.

  The tox env `rust_flightbox` runs `build_and_test_all_backends.sh`, then pytest with the directories listed in `$WA_BUILD_ROOT/interop_build_dirs.txt`. The CI job `rust-flightbox` runs on `ubuntu-latest` with Python 3.11 and `WA_REQUIRE_ALL_STEPS=1`.
- **Not in the repository yet:** no `bindings/` directory and no npm manifest. `CHANGELOG` at the root has a "Development" section. Section 10 of the encryptor specification has 10.1 MicroPython, 10.2 C, 10.3 Rust and 10.4, the notes table for new reimplementations.

### External facts, verified on 2026-11-22

| Fact | Source |
|---|---|
| `wasm-bindgen` 0.2.130 (2026-10-30); 0.2.129 (2026-09-25); `js-sys` 0.3.107; `wasm-bindgen-test` 0.3.80 | GitHub releases API of `wasm-bindgen/wasm-bindgen`; crates.io |
| The `rustwasm` org was sunset: `wasm-bindgen` moved to the `wasm-bindgen` org, and `rustwasm.github.io` was archived on 2025-08-25. The guide lives at `wasm-bindgen.github.io/wasm-bindgen` | Inside Rust blog, "Sunsetting the rustwasm GitHub org" (2025-07-21); the archived repositories |
| `wasm-pack` is maintained: v0.15.1 (2026-10-30) at `wasm-bindgen/wasm-pack`, npm `wasm-pack` 0.15.1. It downloads `wasm-bindgen-cli` and `wasm-opt` on demand | GitHub API; npm registry; wasm-pack docs |
| wasm-bindgen changelog: `Symbol.dispose` emitted when available (0.2.104); `--target module` (0.2.102); `panic = "unwind"` with panic catching requires nightly `-Zbuild-std` (0.2.107); "Module terminated" detection (0.2.114); `handler::schedule_reinit()` under `panic = "abort"` (0.2.118); `--force-enable-abort-handler` (0.2.125); `--experimental-reset-state-function` for the web and node targets | `CHANGELOG.md` of `wasm-bindgen/wasm-bindgen` at 0.2.130 |
| wasm-bindgen: without `--debug`, a non-array argument where `&[u8]`/`Vec<u8>` is expected reaches Rust as an empty or zeroed slice; `&mut [u8]` is copied in and back; a returned `Vec<u8>` is copied into a fresh `ArrayBuffer`; an exported struct passed by value is moved, and later use throws "null pointer passed to rust"; dropped objects are freed through `FinalizationRegistry` | wasm-bindgen guide and changelog |
| `--target web` glue: `init(module_or_path)` accepts a URL, `Response`, `BufferSource` or `WebAssembly.Module`. It falls back from `instantiateStreaming`, with a console warning, when the MIME type is not `application/wasm`. `initSync({ module })` exists | wasm-bindgen guide, "Without a bundler"; generated glue of 0.2.130 (read in the changelog's examples) |
| `getrandom` 0.4.3: on `wasm32-unknown-unknown`, the `wasm_js` feature selects `Crypto.getRandomValues` (browsers, workers, Node.js 19+, Deno, Bun). Since 0.3.4 the feature alone suffices, with no `--cfg` flag. WASI targets use `random_get` natively | Context7 `/rust-random/getrandom/v0.4.3`; getrandom CHANGELOG |
| `wasm32-unknown-unknown` is tier 2. Its default features since Rust 1.87 (LLVM 20): `bulk-memory`, `multivalue`, `mutable-globals`, `nontrapping-fptoint`, `reference-types`, `sign-ext`. Its default panic strategy is `abort`; `unwind` needs nightly `-Zbuild-std`, and so does `-Ctarget-cpu=mvp` | rustc book, platform support page `wasm32-unknown-unknown` |
| Minimum engines for those features: reference types in Chrome 96, Firefox 79, Safari 15, Node.js 17.2, Deno 1.16; BigInt integration in Chrome 85, Firefox 78, Safari 15. `memory64`: Chrome 133, Firefox 134, Safari behind a flag only | webassembly.org `features.json` |
| `'wasm-unsafe-eval'`: Chrome 97, Firefox 102, Safari 16. `Symbol.dispose`: Chrome 125, Firefox 141, Safari 27.3, Node.js 24, Deno 1.37. `WebAssembly.instantiateStreaming`: Safari 15, Node.js 18.1. `FinalizationRegistry`: Safari 14.1. `WritableStream`: Firefox 100, Safari 14.1, Node.js 18 | MDN browser-compat-data 8.1.10 (2026-11-19) |
| Node.js 22 is in maintenance until 2027-04-30; 24 in maintenance since 2026-10-20, until 2028-04-30; 26 is active LTS since 2026-10-28; 25 reached end of life on 2026-06-01 | `nodejs/Release` `schedule.json` |
| Latest releases: Deno 2.9.8, Bun 1.4.5, Binaryen `version_133` (2026-09-21), TypeScript 7.0.2, Vitest 5.1.1, `@vitest/browser-playwright` 5.1.1, Playwright 1.65.1, jco 1.42.0 | GitHub releases; npm registry |
| `uniffi-bindgen-react-native` 0.31.0-7 (2026-11-10) can target WebAssembly through wasm-bindgen. Its README says "still in early development, and should not yet be used in production", and generated code depends on its runtime packages | npm registry; project README |
| Node.js 25.8.1 probes (temp folder): `node:wasi` with `version: "preview1"` and preopens runs a WASI module and prints an `ExperimentalWarning`. `memory.grow` detaches existing `Uint8Array` views (length 0), the data being kept. `unreachable` throws `WebAssembly.RuntimeError: unreachable`, and the instance stays callable afterwards with its memory intact | hand-assembled modules, run locally |

### External facts not verified

- **React Native.** Hermes WebAssembly support was announced in February 2026 (Tzvetan Mikov; Callstack newsletter, March 2026). The React Native 0.84 release notes do not mention it, and neither does the Hermes page of the 0.88 docs. Whether a release ships it is unconfirmed.
- **wasm-pack's ownership.** The way `wasm-pack` reached the `wasm-bindgen` org after its 2025 transfer to an individual maintainer is unverified. It does not matter for this design.
- **The release `.wasm` size** after `wasm-bindgen` and `wasm-opt`. The probe gives 220 KB raw and 79 KB gzip without the glue's exports and the metadata builder. The release file is expected between 200 and 300 KB raw, about 70 to 110 KB gzip, but that is not measured. Task 7.3 measures and records it.
- **Throughput** in SpiderMonkey and JavaScriptCore, and on other machines than the probe's: unmeasured, recorded by task 7.3.
- **Resolution conditions.** That Deno (`npm:` specifiers) and Bun resolve the package's `node` export condition, and that Deno's `fetch` reads `file:` URLs: believed true, checked by the runtime tests (task 9.2).
- **Library details to re-read before coding** (task 1.1):
  - whether `std::os::wasi::fs::MetadataExt` (device and inode) is stable;
  - the metadata format of the test driver's `--metadata` file;
  - the integer range of `Value`, signed 64-bit or wider;
  - the nesting limit the Rust library applies to metadata;
  - whether the inline ciphertext buffer of the library is reserved fallibly;
  - whether the generated glue of `getrandom`'s import passes a view of linear memory to `getRandomValues`. Without the `atomics` target feature, `getrandom` 0.4.3 passes the destination slice itself, in pieces of 65,536 bytes (`src/backends/wasm_js.rs`). Only its `atomics` path fills a temporary `Uint8Array` and copies it.
- **The Chromium limit** on synchronous `WebAssembly.Module` compilation on the main thread, said to be 8 MB. The release module is expected below it either way.

### Findings of task 1.1 (2026-11-22)

Each item of the list above, settled before coding:
- **`std::os::wasi::fs::MetadataExt` is unstable** on 1.96.1: a probe crate using `dev()` and `ino()` fails for `wasm32-wasip1` with `E0658: use of unstable library feature wasi_ext`. D11 therefore takes its fallback, the comparison of lexically normalized absolute paths.
- **The `--metadata` file of the test driver** holds raw WA-CBOR, a map, which the driver decodes with `decode_document_from_cbor` under the default limits (`wa_flightbox_host_tools`, `encrypt-cryptainer`). The golden cases store the same bytes (`metadata_cbor_base64`).
- **`Value` integers are `i64`** (`Value::Integer(i64)` in `wa_flightbox::encoding::value_tree`). The signed 64-bit range of D6 is exact, and the builder's `integer` takes an `i64` (`bigint` in the glue).
- **The metadata nesting limit** is the profile's CBOR nesting depth minus one, counted in maps and arrays with the top map at 1 (`check_cryptainer_metadata` in `core/cryptainer_encryptor.rs`, over `check_document_tree_constraints`). It is checked at creation, before any random draw. The TypeScript walk applies the same limit, so its error carries the path; the metadata builder also caps its own stack at `WA_CBOR_MAXIMUM_NESTING_DEPTH` (64).
- **The inline ciphertext buffer is reserved fallibly.** It is a `Vec<u8>` written through `OutputSink`, whose `Vec` implementation uses `try_reserve`. The capped-memory test confirms it (task 5.8): 100 chunks of 1 MiB inline, under a 64 MiB memory maximum, end with the out-of-memory error at 35,454,976 bytes of linear memory, then a profile still loads. Risk R3 did not materialize.
- **The `getrandom` glue passes a view of linear memory.** wasm-bindgen 0.2.130 generates `globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1))`, a `subarray` of `memory.buffer`, so no random byte ever exists in a temporary JavaScript array (D8, "Randomness"). The other copies of the crate's imports are also direct: `Uint8Array.prototype.set.call(getArrayU8FromWasm0(...), source)` copies a chunk piece in, and `target.set(getArrayU8FromWasm0(...), offset)` copies output out.

Task 1.2: the versions of the "External facts" table were re-checked on 2026-11-22 and none moved. Task 1.3: `add-java-swift-flightbox-bindings` has not landed, so this change creates the shared pieces of D3.

### Implementation findings and deviations (2026-11-22)

Where the implementation departs from a decision below, the decision is kept and this list says what was done instead, and why.
- **D2, the error mapping.** `ErrorKind` is `#[non_exhaustive]`, so a `match` over it outside its crate needs a wildcard arm, which would hide a new category. The crate instead declares `ERROR_KINDS: [ErrorKind; 17] = ErrorKind::ALL`: a category added to the library changes the array's type, which breaks the build until the bindings are updated. The getters are snake_case as wasm-bindgen exports them (`kind_index`, `status_name`, `description`, `location`, `instance_terminated`, `cause`). A second free function, `error_kind_descriptions()`, gives the descriptions, from which the build generates `error_kinds.ts` together with the status names.
- **D2, the imports.** Methods of `js_sys::Uint8Array` cannot be redeclared with `catch` in an `extern` block of another crate (E0116). The crate imports a local type, `#[wasm_bindgen(js_name = Uint8Array)] type CheckedUint8Array`, whose constructor, `subarray` and `set` are declared with `catch`, plus `Uint8Array.prototype.set.call` for copies into linear memory.
- **D4 and D6, the randomness error.** `getrandom` 0.4.3 reports a failing `getRandomValues` as its own error code, without the JavaScript exception. A failing generator is therefore the randomness error (`RANDOMNESS_FAILURE`) with no `cause`, not a wrapped exception.
- **D7, stripping.** `strip = true` also removes the `target_features` custom section that `wasm-bindgen` 0.2.130 reads, and it then warns that it assumes the MVP feature set. The release profile uses `strip = "debuginfo"`, and the build script passes `--remove-name-section --remove-producers-section` to `wasm-bindgen`, which removes the names and the toolchain versions instead.
- **D7, reproducibility: a staged workspace.** `--remap-path-prefix` is not enough. Cargo hashes a path dependency into the crate's `-C metadata` relative to the workspace root when it lies under that root, and by its absolute path otherwise. The library crates lie outside `bindings/typescript/rust/`, so their metadata, hence their symbol hashes and the function and type order of the module, changed with the checkout directory: two builds in two directories differed by 285 bytes of the `.wasm` for the same size. The build script therefore builds the release and test modules from a staged copy of the sources, laid out as in the repository, under a workspace manifest generated at the copy's root: the manifest of `bindings/typescript/rust/` with its paths rebased and `exclude = ["reimplementations"]`, the lockfile being the same. The reproducibility check stages two more release builds at paths of different lengths, and compares the `.wasm`, the glue and its declarations with each other and with the release build. Equality is checked between directories of one machine; equality across Windows and Linux builds is neither claimed nor tested.
- **D12, test dependencies.** The `deny.toml` copy adds `include-dev = true` to `[licenses]`: cargo-deny skips the licences of development dependencies by default, while this workspace's tests and test build link them.
- **D3, the lockfile.** The first `Cargo.lock` locked `cc` 1.11.3 against 1.11.2 in the Rust workspace; `compare_locked_crate_versions.py` reported it, and `cargo update -p cc --precise 1.11.2` aligned it.
- **D9, the verdicts test.** The host-target test `native_verdicts` writes the verdicts of the 143 samples to the file named by `WA_NATIVE_PROFILE_VERDICTS`, which the wasm32 test reads through `node:fs` (`process.getBuiltinModule`).
- **D5, the memory bound.** After 1 GiB offloaded with `AES_EAX`, linear memory is 1,703,936 bytes with 64 KiB chunks and with 64 MiB chunks alike. The documented bound is 8 MiB.
- **D8, the memory scan (task 5.6): a finding, reported to the author, fixed on 2026-12-10 in the bindings crate (see "Freed memory" below: a wiping global allocator and a stack scrub; the scan finds nothing, from 24 residues).** The finding, as made: After a deterministic run fed one chunk and closed, the scan finds random draws of the run in linear memory: 16-byte IVs, 32-byte ChaCha20 keys and their 12-byte nonces of `CHACHA20_POLY1305` and `AES_CBC` layers. The Rust library alone shows them too, probed without the bindings (`CryptainerEncryptor` with `RustCryptoBackend` over `corpus_2026_cbor_key_ciphertexts_03`, seed 104, in both formats). Most copies lie in the wasm shadow stack, at offsets 1,014,788 to 1,047,689, just below 1 MiB, left by unwiped stack temporaries such as `Array::from(*key)` and `Array::from(*nonce)` in `ChaCha20Poly1305Stream::new` (`wa_flightbox_backend_rustcrypto/src/chacha20_poly1305_stream.rs`). A few lie in freed heap blocks, around offset 1,388,000. None of these draws appears in the outputs (task 5.7 passes). The test is left failing: the fix belongs to the backend, outside this change (Non-Goals). The scan searches the draws of at least 12 bytes and windows of the plaintext; shards, HPKE shared secrets and serialized key structs, which derive from the draws, are not searched directly.
- **D6, the Web Streams adapter.** `createEncryptionStream` returns a `ReadableWritablePair<Uint8Array, Uint8Array>` built from a `WritableStream` and a `ReadableStream`, not a `TransformStream`: the transformer's `cancel` callback, which is needed to close the encryptor when the writable side is aborted or the readable side cancelled, is a late addition to the streams standard, not available in every runtime (as D6 already notes). The pair is used with `pipeThrough` the same way, with a high-water mark of one chunk on each side, so that backpressure still reaches the source.
- **D6, the errors of `./node`.** Parameters and a payload that cannot be read give the invalid-argument error (the read error as `cause`); an existing output, and any failure to create, write or sync a file, give the sink write failure (the file system error as `cause`, `EEXIST` for an existing output). Existing outputs are checked with `lstat` before any encryption, and `wx` still guards the race.
- **D9, test imports.** The tests import the test build through package `imports` (`#flightbox-test-build`, with `node` and `default` conditions to `dist-test/`), so that each runtime resolves the variant it would resolve for the package, and Deno and Bun take the `node` condition as Node.js does. Deno runs the shared files with `--no-check`, since it does not take declaration files beside local JavaScript files for type checking; `tsc --noEmit` type-checks the same files.
- **D9, the 4 GiB profile.** No device profile sample has `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305` together. `large_payload_reference` gained `--profile-file`, and the build script writes the golden profile `synthetic_all_payload_algos` (three payload layers, one per cipher) for both the reference and the Node.js test.
- **D9, the 4 GiB run (risk R5), measured on 2026-11-22** on the Windows 11 development machine (AMD Ryzen 7 7700X, 16 logical processors): the native reference took 37.6 s (release build), and the Node.js 26 test 419.3 s for 4,294,967,313 bytes through the three layers, about 9.8 MiB/s including the payload generation in JavaScript; the digests and the cryptainer were equal. A second run on 2026-11-23, within the full `tox -e typescript_flightbox` run, took 427.5 s (native reference 36.5 s). The CI duration is not measured yet.
- **Formatting.** The workspace has its own `rustfmt.toml`, a copy of `reimplementations/rust/rustfmt.toml` (`max_width = 120`), so that `cargo fmt --check` applies the Rust workspace's style.
- **D11, Windows launchers.** The launchers also run on Windows: each drive is preopened as `/<letter>` (`/p` to `P:\`), and the arguments that are absolute drive paths, or `@` followed by one, are rewritten into that form; POSIX keeps `/` to `/`. `.` is preopened to the current directory in both cases, so relative paths keep their meaning.
- **D11, the identity.** The interop suite formats a build identity as a pair (`"%s_%s" % c_build.identity` in the parity test), and its tests are not edited by this change. The identity therefore stays `(implementation, backend)`, the implementation being qualified by the target architecture when it is not native: `("rust-wasm32", "RUSTCRYPTO")` for the WASI build, unchanged for native builds. Build names gain the same qualifier (`rust-wasm32-rustcrypto-json+cbor`), so that test identifiers stay distinct.
- **D11, the skips.** The support module skips, for non-native builds, the tests listed by function name in `WASI_UNSUPPORTED_TESTS`, read from `PYTEST_CURRENT_TEST` when a test runs a tool, since the suite's `conftest.py` is not edited. The list holds `test_outputs_being_inputs_refused`, whose hard-link case the lexical check cannot see; its same-spelling and `./` cases were checked by hand against the wasm32 CLI, which refuses them ("is the input file", "is the profile", "is the metadata file"). Under WASI the current directory is `/` for the tool, so a relative and an absolute spelling of the same file differ lexically; such an output is refused as existing without `--force`; with `--force` it is written to a temporary file and moved over the input once complete (on Windows the move fails, "cannot replace", the input being open, and the input is left intact).

### Review of 2026-11-23

An independent review of commit `a1692f8`. Each finding was reproduced before being listed; each fix comes with a test that failed before it and passes after, unless said otherwise.

- **The memory scan (task 5.6), with `fix/rust-backends-zeroization-and-build` merged: still failing; the residues come from the library and its backend.** The branch was merged, uncommitted, into a throwaway worktree. The scan as committed still found 5 draws of `corpus_2026_cbor_key_ciphertexts_03` (json, offloaded, seed 104): the `AES_CBC` payload IV (draw 1), the `CHACHA20_POLY1305` key cipher layer key and nonce (draws 4 and 5), and the `CHACHA20_POLY1305` payload key and nonce (draws 7 and 8). The same run through `CryptainerEncryptor` and `RustCryptoBackend` alone, without the bindings crate, leaves the same values, and so does each of the four runs (23 of the 24 entries of the revised scan below, the 24th being a different window of the same draw), so the bindings crate, the wasm-bindgen glue and the allocator add none of them. Where they lie:
  - On the shadow stack (below 1 MiB): copies of the ChaCha20 keys and nonces, 3 to 9 of each, from moves of the `chacha20` cipher state (the key and nonce words are stored as they are) and of `Result` values, and from the unwiped `chaining_value` and `nonce` arrays of `SymmetricCipherStream::start` (`wa_flightbox/src/primitives/symmetric_cipher_streams.rs`). A deeper call writing zeros over the stack removes them.
  - In the freed buffer of `Vec<PipelineNode<RustCryptoBackend>>` (1,112 bytes per node), freed by `drop_in_place<PayloadEncryptionPipeline>` (`wa_flightbox/src/core/payload_encryption_pipeline.rs`), as a tracing allocator showed: the `AES_CBC` payload IV, the ChaCha20 payload nonce and bytes 24 to 32 of its key, and 720 of the 960 bytes of the fixsliced AES-256 round keys of the `AES_CBC` payload key, from which that key can be computed. The scan does not search round keys, so it reports only the IV. The copies are stale bytes of the enum slots: a `SymmetricCipherStream` is moved into the vector from a stack slot that held the previous node, the bytes beyond a smaller variant are copied too, and the `Drop` of each node wipes its own fields only; the ChaCha20 state taken out of its `Option` at `finish` leaves its bytes in the slot as well.
  - On the stack, 96 bytes of the end of the plaintext of `corpus_2026_current_05` (one `CHACHA20_POLY1305` payload layer): `RustCryptoChaCha20Poly1305::encrypt` alone, through `try_apply_keystream_b2b` of the `chacha20` crate, leaves the last partial blocks of its input on the stack.
  These are left to the author: the code is in the library crates and the backend, outside this change. The test stays failing.
- **The scan itself: three gaps, fixed in the test (`tests/memory_scan.rs`), not weakened.** (1) A secret freed unwiped in a block of its own was not found: the allocator writes its free-list pointers over the first 8 bytes of a freed block and the size over its last 4, so the whole value is gone while the rest remains. Each draw is now also searched by its windows of 8 bytes, at steps of 4. (2) The single search after the four runs missed the stack residues of the first runs, which the later runs overwrote: the search now runs after each run, for the needles of the runs so far; it finds 23 values where the old one found 5. (3) The memory was searched through a view, which a growth during the search would detach, the search then finding nothing: the test now checks that the length did not change. `the_scan_finds_deliberately_left_secrets` checks the search: a key freed in a block of its own (found by windows only, so this test fails with the old whole-value search), a key inside a larger freed block, one in a live block, one in a returned stack frame, a freed plaintext window, and a key never written, which must not be found. IVs and nonces are not public in this format: they are fields of the symkey (encryptor specification, section 3.3), which the key cipher layers encrypt, and the cipherdicts and `payload_macs` hold only ciphertexts and tags; `only_public_data_is_returned` (task 5.7) confirms that no draw appears in the outputs. The scan therefore keeps them. It still does not search derived forms (round keys, ChaCha20 states, shards, shared secrets).
- **`encryptFileToCryptainer` could write a cryptainer without its payload, and report success** (`src/node_files.ts`). It read the options after its first `await`, then again in `CryptainerEncryptor.create`. A getter giving `"inline"` then `"offloaded"`, or a change of the options object while the helper awaited `lstat`, gave an inline file layout and an offloaded encryptor: the payload ciphertext was dropped, and the cryptainer referred to a payload file that was never written (reproduced: `"ciphertext_location": "offloaded"`, no `.payload` file). A format change gave a WA-CBOR cryptainer in a `.crypt.json` file. The helper now reads its parameters and options before its first `await`, and creates the encryptor from that reading (`CryptainerEncryptor.createWithCheckedOptions`, internal). Tests: "creates the encryptor from the same reading of the options as the file names", "follows the options as they were at the call, not as changed while it runs".
- **`encryptPayloadInOneCall` could drop the payload ciphertext the same way** (`src/api.ts`, `src/options.ts`). It checked the options, then created the encryptor from a second reading, and `checkOptions` itself read `ciphertextLocation` twice. A getter giving `undefined` then `"offloaded"` made an offloaded encryptor whose ciphertext the helper discards. `checkOptions` now reads each field once, and the helper creates the encryptor from that reading. Test: "reads the options once, so that a second reading cannot make the encryptor offloaded".
- **Byte arrays crossed the boundary as the caller's objects** (`src/api.ts`, `src/metadata.ts`, `src/options.ts`). The Rust side checks `instanceof Uint8Array`, then calls `length`, `subarray` and `set` on the object. A `Proxy` of a `Uint8Array`, even without traps, passes `instanceof` and then throws from the `length` getter, an import without `catch`: the exception crossed the Rust frames and the layer marked the instance of the realm terminated, for a chunk, a metadata byte string, `metadataCbor`, the one-call payload or the profile bytes. A subclass overriding `length` had 10,000 bytes encrypted for a 100-byte array, the 9,900 others being the zeros of the scratch buffer; one overriding `subarray` gave the internal error. Every byte array now crosses as a plain `Uint8Array` of this realm built from the internal slots of the caller's array (the `%TypedArray%.prototype` accessors); anything without those slots, and an array whose buffer is detached, is the invalid-argument error. A chunk that is refused still fails the encryptor. Behaviour changes: a detached chunk was encrypted as an empty chunk and is now refused; a `Uint8Array` of another realm (an iframe, a `vm` context) was refused and is now accepted. Tests: "reads the bytes of a chunk from the array itself, whatever its class overrides", "refuses a Proxy or a detached array as the invalid-argument error, the instance staying usable".
- **The file helper left its payload source open when the encryption stopped early** (`src/node_files.ts`). On a refused chunk or a write failure, the iterator of `input` was not closed, so a generator's `finally` (closing its file or stream) did not run, as it would after a `for await` loop left early. It is now closed, except when it threw itself. Test: "closes the payload source when the encryption stops early".
- **On Windows, a basename with a colon wrote an alternate data stream** (`src/node_files.ts`). `x:stream` created an empty file `x` and wrote the cryptainer into its stream `stream.crypt.json`, invisible in directory listings; a cleanup after a failure removed the stream and left `x`. Such a basename is now the invalid-argument error on Windows. Test: "refuses a basename with a colon on Windows", run on Windows only.
- **The build script changed its own directory** (`build_and_test_typescript_bindings.sh`). `rust_formatting_and_lints`, `wasm_bindgen_tests` and `capped_memory_test` ran `cd` in the script's shell, so later steps ran from the Rust workspace. No step was found to depend on it; the three now run in subshells, as the other steps do. No test.
- **Left, low.** A `RangeError` from a JavaScript call is reported as the out-of-memory error; the only other `RangeError` found, from `set` with a source longer than the destination, needed a lying array, which the plain views above exclude. The Rust side still trusts the `length` of the object it is given; the TypeScript layer is its only caller. `ArrayBuffer.prototype.detached` is missing before Safari 17.4; there, constructing the plain view over a detached buffer throws, which is reported as the invalid-argument error too.
- **Checked, no finding.** `cases.json` is read by field name in `tests/shared/helpers.ts`, `tests/node/binding_outputs.test.ts`, `tests/browser_pages/run_page_scenarios.mjs` and the build script, and the tests are not type-checked against a closed type, so an added field such as `metadata_description` is ignored. The release module and its glue hold none of the test-support exports (`create_deterministic_encryptor`, `deterministic_random_draws`, `trap_on_next_chunk`), and the release export check refuses the test module. Metadata: `-0` is the integer 0, `NaN` and integers beyond 2^53 as numbers are refused, a JSON-parsed own `__proto__` key is read as the own property, cycles end at the nesting limit, lone surrogates are refused in keys and strings. Chunks over a `SharedArrayBuffer` and length-tracking views of resizable buffers are read as they are at the call.

## Goals / Non-Goals

**Goals:**
- One `.wasm` file and one ES module package for browsers, Node.js, Deno and Bun, with no runtime dependency and no per-target build.
- Every byte the module produces equals what the native Rust library produces for the same randomness. The 32-bit code paths run the whole interop suite.
- Linear memory stays bounded for offloaded encryption whatever the payload and chunk sizes, and traps are reported, never hidden.
- An honest statement of what WebAssembly does and does not protect.

**Non-Goals:**
- Any change to `wa_flightbox`, its backends or its public API. Anything that needs one is reported to the author instead (risk R3).
- Sharing code with the Java and Swift bindings: the two changes share conventions and fixtures only (D3).
- A hand-written TypeScript codec or crypto construction. Even the metadata conversion builds a Rust `Value` (D6).
- Multi-threaded WebAssembly, `SharedArrayBuffer`, SIMD, `wasm64`, the component model.
- Protection against code running in the same JavaScript realm (D8).

## Decisions

### D1. Rust compiled by `wasm-bindgen-cli`, `--target web` glue, Binaryen `wasm-opt`

**Toolchain.** `wa_flightbox_wasm` is compiled with `cargo build --target wasm32-unknown-unknown --release`. The pinned `wasm-bindgen-cli` 0.2.130 then generates the glue with `--target web --out-name wa_flightbox_wasm`. The CLI version must equal the `wasm-bindgen` crate version, and the build script checks it. The pinned Binaryen `version_133` then runs `wasm-opt -Os`, with the feature flags of the target's default set.

**Why not wasm-pack.** It is maintained (0.15.1), but it downloads `wasm-bindgen-cli` and `wasm-opt` at build time, and it generates a `package.json` per target. The build script pins and checks both tools itself (`cargo install --locked`; a Binaryen tarball checked against a committed SHA-256), and the package manifest is hand-written (D7).

**Why `--target web`.** It is the only glue that runs unchanged in browsers, Node.js, Deno and Bun, when the module bytes or a URL are given to `init`. Rejected targets:
- `bundler` needs ES module integration of WebAssembly in every bundler (a plugin in Vite, `asyncWebAssembly` in webpack);
- `nodejs` and `experimental-nodejs-module` are Node.js-only;
- `module` (source phase imports) is too recent for the runtimes listed in D7.

**Alternatives rejected:**
- **Emscripten build of the C library:** it puts memory-unsafe C in the same linear memory as the secrets, and it brings a second toolchain. The Rust library exists to avoid this.
- **`wasm32-wasip1`/`wasip2` with jco** as the shipped module: it needs the `@bytecodealliance/preview2-shim` runtime packages in browsers and brings no benefit, since the encryptor needs no system interface. WASI is used for the interop build only (D11).
- **uniffi-bindgen-react-native:** its README rules out production use, and it adds runtime packages.
- **A generator shared with the Java and Swift bindings:** there is none to share, their FFI layer being redesigned. The wasm-bindgen surface is small enough to write by hand (D2).
- **`wasm64`:** Safari does not ship `memory64`. Payloads beyond 4 GiB work on wasm32 anyway (spec "Payloads beyond 4 GiB").

### D2. The `wa_flightbox_wasm` crate

The crate exports, through `#[wasm_bindgen]`, three objects and a few free functions. Each object holds its Rust state directly. A loaded `DeviceProfile` is kept in an `Rc`, so that closing a profile does not invalidate its encryptors. No `Mutex` is used: a WebAssembly instance without threads runs one call at a time, and no call runs JavaScript code that could re-enter it.

- **`WasmProfile`**: `load(bytes: &Uint8Array, nesting, cbor_depth, rsa_bits)`. It copies the bytes with `Uint8Array::to_vec`; profiles hold public keys only, so the copy is not wiped.
- **`WasmMetadataBuilder`**: a stack machine with `begin_map(len)`, `begin_array(len)`, `end()`, `key(String)`, `text(String)`, `integer(i64)`, `bytes(&Uint8Array)`, `uuid(&Uint8Array)`, `boolean(bool)` and `null()`. It builds a `Value`; the TypeScript layer drives it (D6). A second entry takes WA-CBOR bytes and decodes them with `decode_document_from_cbor`.
- **`WasmEncryptor`**: `create(profile, metadata_builder_or_cbor, format, slice_size, offloaded)`, `encrypt_chunk(&mut self, chunk: JsValue) -> Result<Uint8Array, WasmError>`, `finalize(&mut self) -> Result<WasmFinished, WasmError>` and `close(&mut self)`. The state is an enum: `Open(CryptainerEncryptor)`, `Finished`, `Failed` or `Closed`.
  - All methods take `&mut self`, never `self`, because wasm-bindgen would move the object and the next JavaScript call would throw a glue error, not the wrong-state error.
  - `finalize` takes the encryptor out of the enum with `mem::replace`.
  - Any error moves the state to `Failed` and drops the encryptor, which wipes its secrets.
- **Free functions**: `cryptainer_suffix(format)` and `offloaded_payload_suffix()`. Under the `test-support` feature only, `create_deterministic_encryptor(..., seed: u64, start_time: u64)` (D4).

**The chunk path**, which serves both the memory bound and the argument check:
- `encrypt_chunk` takes a `JsValue` and casts it with `dyn_into::<Uint8Array>()`, an `instanceof` check. Node.js `Buffer`s pass, being `Uint8Array`s. Anything else is the invalid-argument error, never the empty slice that wasm-bindgen would pass for a `&[u8]` argument.
- Rust then reads the chunk in pieces of 64 KiB with `subarray(..).copy_to(&mut scratch)` into one reusable scratch buffer. It feeds each piece to `encrypt_payload_chunk`, and wipes the scratch with `zeroize` after each piece and on every exit path.
- The payload ciphertext produced for the piece goes to a `Vec<u8>` sink. That sink is drained after each piece into one JavaScript `Uint8Array` allocated at the start of the call. Its capacity is the chunk length plus the bytes the pipeline held back from earlier calls, a bound that follows from the prefix property of the spec.
- The call returns a `subarray` of the exact length. Its `ArrayBuffer` belongs to the caller alone.

So linear memory never holds more than one piece of plaintext and one piece of ciphertext, whatever the chunk size. Feeding pieces leaves the output bytes unchanged, since the pipeline's output depends only on the concatenated payload.

**Finalization** returns a `WasmFinished` with three getters: `remaining_payload_ciphertext()`, `cryptainer()` (both copied into fresh `Uint8Array`s), and `document_format()`.

**Catching imports.** Every JavaScript function that Rust calls is declared with `#[wasm_bindgen(catch)]`: the `Uint8Array` constructor, `subarray`, `copy_to`/`copy_from` wrappers and `Date.now`. A JavaScript exception, such as a `RangeError` when the output array cannot be allocated, thus becomes a Rust `Err`, never an exception unwinding through Rust frames. That unwinding would leave the borrow flag of the wasm-bindgen object set, and the state inconsistent. A `RangeError` maps to the out-of-memory error, anything else to the internal error with the exception kept for the TypeScript layer as `cause`.

**The clock** is `js_sys::Date::now()`, multiplied by 10 and floored to a `u64`, or `None` when it is not finite. `std::time::SystemTime::now()` panics on `wasm32-unknown-unknown`, and `std` is used only for the allocator anyway.

**Errors** are returned as `Result<_, WasmError>`, an exported struct with these getters:
- `kind_index`, the index in `ErrorKind::ALL`;
- `status_name` and `description`, from the Rust library;
- `location`;
- `instance_terminated`, always false from Rust.

The glue throws the struct, and the TypeScript layer turns it into a `FlightboxError` (D6). A `match` over every `ErrorKind` with no wildcard arm makes the build fail when the library adds a category.

**Alternative rejected:** returning output through a JavaScript callback sink would let caller code run during a call, re-enter the instance, and see partial state. The pull model of the spec forbids it.

### D3. Location, workspace, and what is shared with `add-java-swift-flightbox-bindings`

```
bindings/
  README.md                          shared: index of the bindings, conventions below
  golden_cases/                      shared
    generate_golden_cases.py
    cases.json
    test_golden_cases_fresh.py
  tests/                             shared
    test_binding_outputs_decryption.py
  scripts/                           shared
    compare_locked_crate_versions.py
  typescript/                        this change only
    package.json  package-lock.json  tsconfig.json  deno.json  deno.lock
    src/  tests/  scripts/  interop/
    build_and_test_typescript_bindings.sh
    README.md
    rust/                            cargo workspace, separate from reimplementations/rust/
      Cargo.toml  Cargo.lock  rust-toolchain.toml  deny.toml
      wa_flightbox_wasm/
      large_payload_reference/       host-only binary for the 4 GiB test (D9)
```

- **Workspace.** The workspace in `bindings/typescript/rust/` depends on `wa_flightbox`, `wa_flightbox_backend_rustcrypto` and, for tests, `wa_flightbox_backend_conformance`, by relative path. Its `rust-toolchain.toml` pins 1.96.1 with the `wasm32-unknown-unknown` and `wasm32-wasip1` targets. Its own `Cargo.lock` keeps `wasm-bindgen` and `js-sys` out of the Rust workspace's lockfile, and `compare_locked_crate_versions.py` keeps the shared crates aligned.
- **Not a member of a shared bindings workspace.** Their FFI crate may change or disappear, and the coordinator asked that this crate be self-sufficient.

**Shared, created by whichever change lands first**, the other one adding its part. The coordinator's plan of 2026-11-22 implements this change first, so its tasks create them:
1. `bindings/README.md`, which lists the bindings and states the conventions:
   - outputs returned by each call;
   - OS randomness, with the deterministic generator in tests only;
   - status names of §5.5;
   - the golden cases;
   - the lockfile comparison.
2. **`bindings/golden_cases/cases.json`.** It is a list of cases, each with these fields:
   - `name` and `profile_cbor_base64`;
   - `payload_base64` and `chunk_sizes`;
   - `metadata_cbor_base64` or `null`;
   - `document_format` (`"json"` or `"cbor"`) and `offloaded`;
   - `seed` and `start_time`;
   - `cryptainer_base64` and `payload_ciphertext_base64`.

   `generate_golden_cases.py` produces it by running the native Rust test driver's `encrypt-cryptainer` with `--seed`. Its inputs are profiles built with the interop suite's helpers:
   - from the corpus `2026_cbor_key_ciphertexts/01_single_layer` and `05_mixable`;
   - plus `synthetic_all_payload_algos`, `synthetic_nested_symmetric_layers`, `current_05_shamir_authenticators` and `post_quantum_07_pq_hybrid_unsigned`, so that every payload cipher, asymmetric cipher, Shamir and nesting are covered.

   Each profile runs in both formats, inline and offloaded, with and without metadata. `chunk_sizes` lists the chunk sizes a binding replays the case with, each giving the same bytes: 0, which means the whole payload in one call as for the driver, and 1, 16, 17 and 4099. `test_golden_cases_fresh.py` regenerates the file into a temporary directory and compares.

   A case may carry further optional fields that a binding ignores when it has no use for them. The Java and Swift change adds `metadata_description`, a JSON description of the metadata tree for its language-side encoders.
3. `bindings/tests/test_binding_outputs_decryption.py`. It takes `WA_BINDING_OUTPUTS_DIR`, a directory with a `manifest.json` listing cryptainer files, optional payload files and the SHA-256 of each expected payload. It decrypts each cryptainer with wacryptolib, with strict validation.
4. `bindings/scripts/compare_locked_crate_versions.py`, which compares `reimplementations/rust/Cargo.lock` with a given lockfile.
5. The cargo feature name **`test-support`** for the deterministic generator. It is off by default, and each binding's release check proves it is absent.
6. The subsection "Bindings over the Rust library" of section 10 of the encryptor specification (no binding uses the C library), with one paragraph per binding. It is inserted after the last implementation profile, before the notes for new reimplementations, and is referred to by title, not by number.

The two changes share no Rust crate, no generated code, no workspace and no CI job.

### D4. Randomness and clock

- **Randomness.** `fill_random` calls `getrandom::fill`, with `getrandom` 0.4 and the `wasm_js` feature (no `--cfg` needed since 0.3.4). On failure, it returns `RandomFailure`, which the library reports as the randomness error before any output. Nothing in the release API takes bytes, a seed or a clock.
- **The deterministic generator** is the `test-support` feature, which adds `wa_flightbox_backend_conformance` and `create_deterministic_encryptor`. The proof that a release artifact lacks it has three parts, all in the build script:
  1. the release build runs `cargo metadata`/`cargo tree -e features`, and fails if `test-support` or `wa_flightbox_backend_conformance` appears;
  2. after `wasm-opt`, `WebAssembly.Module.exports()` of the release file must equal `bindings/typescript/rust/release_exports.txt`, which is committed and reviewed, and a test proves that a `test-support` build fails this check;
  3. the TypeScript layer has no reference to the deterministic export outside `src/testing/`, which is excluded from the package's `files`.
- **Caveat stated in the README.** Any script of the same realm can replace `crypto.getRandomValues` before or after initialization. WebAssembly does not isolate the module from its realm. Pages should load the package from their own origin with Subresource Integrity, under a content security policy, and preferably in a dedicated Worker.

### D5. The boundary: copies, memory, traps

- **Copies per chunk.** One copy into linear memory, piece by piece, wiped (D2). One internal copy from the sink into the scratch output. One copy out into the caller's `Uint8Array`. No other copy is made in JavaScript.
- **Memory growth.** It invalidates every view of linear memory: the probe saw a length of 0 after `memory.grow`. No view of linear memory is ever kept across a call, or exposed by the TypeScript layer. The glue re-reads `memory.buffer` itself.
- **The bound** (spec "Bounded linear memory"). It is the initial memory, plus one piece of plaintext and ciphertext, plus the pipeline state, plus the profile and the cryptainer document. The probe ended at 2.4 MiB after 64 MiB in 1 MiB chunks. Task 5.9 measures the real crate, sets the documented bound with a margin (about 8 MiB is expected), and records it in the README.
- **Inline mode** holds the whole ciphertext and document in linear memory, which never shrinks. The README recommends offloading above a few MiB.
- **Traps.** `panic = "abort"` is kept, because `unwind` needs nightly `-Zbuild-std`. A panic, an infallible allocation failure, or a stack overflow raises `WebAssembly.RuntimeError` in the caller.
  - The probe shows that the instance stays callable after a trap. But Rust state on the stack was abandoned mid-operation: the allocator may be inconsistent, and the borrow flags are set.
  - So the TypeScript layer marks the realm's instance terminated and refuses everything after it (spec "Instance termination").
  - The glue module and its instance are per realm. Re-instantiating would need `--experimental-reset-state-function`, which is experimental and resets every live object. That is out of scope: recovery means a new realm, such as a new Worker.
  - `--force-enable-abort-handler` and `handler::schedule_reinit()` are noted as later options (Open Questions).
- **No trap on malformed input** (spec "Errors across the boundary"). The Rust library already rejects malformed profiles and metadata with errors. The 10,000-mutation test under Node.js checks it across the boundary.
- **Payloads beyond 4 GiB.** Offloaded, nothing holds the payload, and the counters are 64 or 128 bits (Context). The module never sees a total: the TypeScript layer passes chunks, whose lengths are below 2^32 by the `Uint8Array` limits. The 4 GiB + 17 test (D9) checks it.

### D6. The TypeScript API

```ts
export function initFlightbox(source?: URL | string | Response | BufferSource | WebAssembly.Module): Promise<void>;
export function initFlightboxSync(source: BufferSource | WebAssembly.Module): void;

export interface FlightboxLimits { keyCipherNestingDepth?: number; cborNestingDepth?: number; rsaModulusMaxBits?: number }
export class DeviceProfile { static load(bytes: Uint8Array, limits?: FlightboxLimits): DeviceProfile; close(): void; [Symbol.dispose](): void }

export type DocumentFormat = "json" | "cbor";
export interface EncryptorOptions {
  documentFormat?: DocumentFormat;                 // "json" (Extended JSON), as the Rust BuildDefault with both formats
  ciphertextLocation?: "inline" | "offloaded";     // "inline"
  payloadProcessingSliceSize?: number;             // 4096
  metadata?: MetadataMap;                          // exclusive with metadataCbor
  metadataCbor?: Uint8Array;
}
export class CryptainerEncryptor {
  static create(profile: DeviceProfile, options?: EncryptorOptions): CryptainerEncryptor;
  encryptChunk(chunk: Uint8Array): Uint8Array;
  finalize(): FinishedCryptainer;
  close(): void; [Symbol.dispose](): void;
}
export interface FinishedCryptainer {
  remainingPayloadCiphertext: Uint8Array; cryptainer: Uint8Array;
  documentFormat: DocumentFormat; cryptainerSuffix: ".crypt.json" | ".crypt.cbor";
}
export function encryptPayloadInOneCall(profile: DeviceProfile, payload: Uint8Array, options?: Omit<EncryptorOptions, "ciphertextLocation">): Uint8Array;
export const OFFLOADED_PAYLOAD_SUFFIX: ".payload";

export type FlightboxErrorKind = "INVALID_ARGUMENT" | "WRONG_STATE" | /* ...the 17 names of ErrorKind::ALL */ "INTERNAL_ERROR";
export class FlightboxError extends Error {
  readonly kind: FlightboxErrorKind; readonly statusName: `WA_STATUS_${FlightboxErrorKind}`;
  readonly description: string; readonly location: string; readonly instanceTerminated: boolean;
}
export class FlightboxUuid { static fromString(s: string): FlightboxUuid; static fromBytes(b: Uint8Array): FlightboxUuid; toString(): string }
```

The exact category names come from `ErrorKind::ALL` at implementation. The list above shows only its shape.

- **Asynchronous initialization, synchronous calls.** Compiling the module is the only slow step, and every engine offers it asynchronously. After it, each call is bounded work over the bytes given. Promises per chunk would cost a microtask per chunk and complicate the failed state for no gain. Callers who must not block the main thread run the package in a Worker; the README has a tested example (task 9.4). A Worker wrapper is not provided (Open Questions).
- **Instantiation.** `initFlightbox` is idempotent: it returns the same promise when called again, unless that promise rejected, in which case the next call retries. A fetch, compile or instantiate failure, including one caused by a content security policy, is wrapped as `INTERNAL_ERROR` with the engine's error as `cause`. Without a source:
  - the `default` export condition passes `new URL("./wa_flightbox_wasm_bg.wasm", import.meta.url)` to the glue, which fetches it;
  - the `node` condition reads that file with a dynamic `import("node:fs/promises")`.

  `initFlightboxSync` serves Workers and tests. No module-level `await` and no side effect happen at import.
- **Lifecycle.**
  - `close()` frees the wasm-bindgen object, after `WasmEncryptor::close` has dropped and wiped the state. It is idempotent.
  - `[Symbol.dispose]` is defined when `Symbol.dispose` exists, which is the case from Node.js 24, Chrome 125, Firefox 141 and Safari 27.3. On Node.js 22 and older browsers, `close()` remains.
  - Objects not closed are reclaimed through the glue's `FinalizationRegistry`, whose drop wipes. The README says that this timing is up to the garbage collector.
- **One error class, not subclasses.** `kind` is a string union, so `switch (e.kind)` is exhaustive in TypeScript, and the class stays one `instanceof` check across bundles. Seventeen subclasses would add nothing to that, and the §5.5 names are what the C and Rust tools print. Two kinds of error are produced in TypeScript:
  - argument errors from the TypeScript layer: a wrong type, an out-of-range limit, both metadata forms given. Their `location` names the option or the metadata path;
  - wrapped JavaScript exceptions, which keep the original as `cause`.
- **Termination.** Every call into the glue is wrapped. A `WebAssembly.RuntimeError`, or any exception that is not a `WasmError`, sets a module-level `terminated` flag and throws `FlightboxError("INTERNAL_ERROR", instanceTerminated: true, cause)`. Every entry point checks the flag first.
- **Limits and options.** They are checked in TypeScript first: integers within the Rust ranges, the enum strings, the slice size a multiple of 16. The resulting messages name the field. Rust checks again.
- **Metadata conversion.** The TypeScript layer walks the value tree and drives `WasmMetadataBuilder`. TypeScript only checks types and shapes: the CBOR encoding, canonical key order, duplicate keys and the Extended JSON keyword rule stay in Rust.
  - **Integers.** A `number` must be a safe integer, with `-0` becoming 0. A `bigint` must be within the signed 64-bit range, to be re-checked against `Value` (task 1.1).
  - **Strings** are checked for lone surrogates by a code-unit loop, since `String.prototype.isWellFormed` is missing before Safari 16.4. The wasm-bindgen string conversion would replace them silently with U+FFFD.
  - **Containers.** A plain object needs `Object.getPrototypeOf(o) === Object.prototype || === null`. `Map` keys must be strings. Arrays must have no holes, checked with `Object.keys(a).length === a.length`.
  - **Depth.** The walk stops at the library's metadata nesting limit, which also catches cycles.
  - **Paths.** Errors name the path, such as `metadata.sensors[2].ratio`.
  - **The README** warns that a plain object's `__proto__` key cannot be expressed in a literal, and recommends `Map` for keys from untrusted input.

  Key order never matters: Rust sorts the map canonically when encoding.
- **Web Streams adapter** (`./web-streams`). `createEncryptionStream(encryptor)` returns `{ stream: TransformStream<Uint8Array, Uint8Array>, result: Promise<FinishedCryptainer> }` (implemented as a `ReadableWritablePair`, see "Implementation findings and deviations"):
  - `transform` calls `encryptChunk` and enqueues non-empty outputs;
  - `flush` calls `finalize`, enqueues the remaining payload ciphertext and resolves `result`;
  - `cancel` (an option of the streams standard that is not available everywhere) and errors close the encryptor and reject `result`.

  It is a separate entry point, so that the main entry point needs no Web Streams.
- **Node.js files** (`./node`): `encryptFileToCryptainer({ profile, inputPath | input (AsyncIterable<Uint8Array>), outputDirectory, basename, options })`.
  - It normalizes the basename: a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` is stripped case-insensitively, then the lowercase suffix is appended.
  - It opens the payload file with the `wx` flag, writes the chunks, calls `filehandle.sync()`, and closes it. Then it creates the cryptainer file with `wx`, writes it, syncs it and closes it.
  - On any error, it deletes the files it created (`unlink`, errors ignored) and rethrows.

  This follows sections 7.3, 9 and 11.1 rule 14 of the encryptor specification, as the Rust command-line tool does. Its direct use of `node:fs/promises` is the reason for the separate entry point. Deno and Bun run it through their Node.js compatibility.

### D7. Packaging and runtimes

- **Layout.** One ES module build in `dist/`: `tsc` output with `.d.ts` files, the generated glue `wa_flightbox_wasm.js`, and `wa_flightbox_wasm_bg.wasm` beside it. The glue's own `.d.ts` stays private.
- **Exports:**
  ```json
  ".":             { "types": "./dist/index.d.ts", "node": "./dist/index.node.js", "default": "./dist/index.js" },
  "./web-streams": { "types": "./dist/web_streams.d.ts", "default": "./dist/web_streams.js" },
  "./node":        { "types": "./dist/node_files.d.ts", "node": "./dist/node_files.js" },
  "./wasm":        "./dist/wa_flightbox_wasm_bg.wasm"
  ```
  The two variants of `.` differ only in the default loader. The default variant, which bundlers targeting browsers resolve, imports no Node.js built-in module. That is the meaning of the spec's "main entry point".
- **Separate `.wasm`, not inlined as base64.** Inlining would add about a third to the size, prevent streaming compilation and caching, and force `unsafe-eval`-free pages to decode megabytes of base64 in JavaScript. Bundlers that understand `new URL(..., import.meta.url)`, as Vite, webpack 5, Rollup and esbuild do, emit the file as an asset. Only Vite is tested (task 9.3); the others are stated as unverified.
- **Package fields.**
  - No `dependencies`. Development dependencies: TypeScript 7.0, Vitest 5.1 with `@vitest/browser-playwright`, Playwright 1.65, Vite.
  - `"private": true`, `"license": "GPL-2.0-or-later"`, `"type": "module"`, `"sideEffects": false`.
  - The name `@witnessangel/flightbox-wasm` is an assumption (Open Questions).
- **Page requirements.** `script-src` needs `'wasm-unsafe-eval'`, or `'unsafe-eval'`, which the README advises against. The file should be served as `application/wasm`; otherwise the glue falls back to `arrayBuffer()` plus `instantiate`, with a console warning.
- **Runtimes.**
  - Node.js 22 (maintenance until 2027-04-30) and 26 (active LTS) are tested. 24 is covered by the range, not by CI. The minimum is 22, so that the package works on every supported Node.js line.
  - Deno 2.x and Bun 1.4 are tested at their latest release in CI.
  - Browsers: CI runs the current Playwright engines. The README states the derived minimums Chrome/Edge 97, Firefox 102 and Safari 16, set by `'wasm-unsafe-eval'` (the WebAssembly features need Chrome 96, Firefox 79, Safari 15). They are derived from compatibility tables, not tested.
- **Size.** The build records the raw, gzip and Brotli sizes of the `.wasm` file and the sizes of the JavaScript files in the README, between markers. A check fails beyond 10 % growth.
  - Both document formats are always compiled in. The probe, with both, is 79 KB gzip, so the size saved by dropping one is not worth a second artifact.
  - `wasm-opt -Os` was chosen over `-Oz` for speed of the software AES. The task measures both and records them.
- **Reproducibility.** `--remap-path-prefix` for the workspace, `CARGO_HOME` and the toolchain sysroot removes absolute paths from panic locations. `strip = true` and no `--keep-debug` remove names and debug data. The pinned tools then make two builds in different directories byte-identical (spec "WebAssembly module build").

### D8. Secret hygiene and side channels: what holds and what does not

**Holds:**
- The Rust library wipes keys, shards, ephemeral keys and key structs on every path, including drop. That stays true in linear memory.
- The crate wipes its plaintext scratch buffer.
- No secret is returned: only cryptainers and ciphertext cross the boundary.
- `close()` and garbage collection drop and wipe.

**Does not hold:**
- **Freed memory.** The allocator of the module wraps `dlmalloc` and overwrites each block with zeros when it is freed (`wa_flightbox_wasm/src/wiping_allocator.rs`, the only file holding `unsafe` code, since `GlobalAlloc` is an unsafe trait; decision of the author, 2026-12-10, replacing the "no `unsafe`" rule and the report to the author of D8). A reallocation moves the block, so that the old one is wiped. The unused shadow stack is overwritten below the frame of the caller (`stack_scrub.rs`, safe code with `zeroize`, 256 KiB) before an encryptor is created, and after it is closed, finalized or failed. The memory scan test (spec "Secrets wiped after an abandoned encryptor") is the check.
- **Memory never shrinks**, and its pages are never returned.
- **The realm.** Any code of the realm that can reach the glue module or its `memory` export can read the whole linear memory at any time: the glue exports it, and so does `init`'s return value. WebAssembly isolates the module from nothing in its realm. A Worker is the boundary the README recommends.
- **The payload plaintext belongs to the caller.** Its `Uint8Array`s, and any copy the runtime makes (streams, file reads), are outside the package's control. The JavaScript garbage collector may keep or move them.
- **Randomness.** The module is built without `atomics`, so `getrandom` 0.4.3 hands its destination slice to `getRandomValues` (Context). If the generated glue passes a view of linear memory, no random byte exists outside linear memory. If it copies through a temporary array instead (task 1.1 reads the glue), key bytes stay in that array until it is collected. The README states the finding.

**Side channels.** The Rust crypto crates aim at constant-time code: `aes` fixslice, the `chacha20` ARX, `curve25519-dalek` and `crypto-bigint`. But WebAssembly gives no constant-time guarantee:
- the tiered engines (V8 Liftoff and TurboFan, SpiderMonkey baseline and Ion, JavaScriptCore BBQ and OMG) and `wasm-opt` may turn branch-free code into branches or variable-time instructions;
- shared-core co-tenants (Spectre-class) are mitigated, if at all, by the browser's site isolation, not by this package.

The README states this. The RSA and X25519 operations involve only public keys and ephemeral secrets; the symmetric keys exist only for the duration of the cryptainer's creation.

### D9. Tests

**Rust tests.**
- Natively on the host target: the error mapping is exhaustive, the state machine, limits and options mapping, the metadata builder.
- With `wasm-bindgen-test` under Node.js (`wasm-bindgen-test-runner` from `wasm-bindgen-cli` 0.2.130 as the cargo runner):
  - the verdicts on every device profile sample, compared with expected results generated natively by a host-target test into a temporary file;
  - chunk prefix properties, inline output and the memory bound;
  - the 10,000 seeded mutations;
  - the memory scan;
  - the "only public data" search, with the test-support generator logging its draws.
- The out-of-memory test uses a separate test build linked with `-C link-arg=--max-memory=67108864`.

**TypeScript tests.** One Vitest suite:
- in Node.js 22 and 26 (`vitest run`);
- in Chromium, Firefox and WebKit (browser mode with the Playwright provider);
- the part that uses no Node.js-only API, under Deno (`deno test`, through a small `tests/harness.ts` that maps `describe/it/expect` to `jsr:@std/testing/bdd` and `jsr:@std/expect`) and under Bun (`bun test`, which provides them). If one runner cannot run the shared files, that runtime falls back to a framework-free smoke script that runs the golden cases. Which one applies is recorded in the README.

The tests load the test-support build from `dist-test/`, never from `dist/`.

**Golden cases.** `bindings/golden_cases/cases.json` (D3) runs through the TypeScript API of the test build in every runtime and engine. One case per profile is also run with the metadata given as a JavaScript tree rather than as CBOR.

**Decryption by wacryptolib.** The Node.js run writes cryptainers made with platform randomness into `$WA_BINDING_OUTPUTS_DIR`, with a `manifest.json`, through both `encryptChunk` and the Node.js file helper. Then `bindings/tests/test_binding_outputs_decryption.py` decrypts them.

**4 GiB + 17.** `large_payload_reference`, a host-target binary of the workspace, streams a generated payload (byte `i` is `(i * 7 + i / 65521) mod 256`). It goes through the Rust library with `DeterministicHooks`, and the binary prints the SHA-256 of the payload ciphertext and of the cryptainer. The Node.js test does the same through the test build, in 1 MiB chunks, hashing with `node:crypto` and writing nothing to disk. It runs when `WA_RUN_LARGE_PAYLOAD_TESTS=1`, which CI sets. Its duration is measured and recorded (Risk R5).

**Browser-only scenarios** (Playwright with a local static server):
- the CSP pages with and without `'wasm-unsafe-eval'`;
- the wrong MIME type;
- a Vite build of a sample page;
- the Worker example.

### D10. Node.js-only runtimes and React Native

**React Native is out of scope.** Hermes has no shipped WebAssembly support confirmed in any React Native release (Context, unverified facts). The only bridge seen, uniffi-bindgen-react-native, warns against production use. The alternative for React Native is native: the Java and Swift bindings of `add-java-swift-flightbox-bindings` called through a native module. A later change can revisit this when Hermes ships WebAssembly. Nothing in this package is Hermes-specific, so its glue would be the starting point.

### D11. Interop suite: a WASI build of the existing host tools, not TypeScript host tools

**Why TypeScript host tools are rejected.** They would re-implement the command-line protocol in TypeScript to exercise glue that holds no cryptographic logic, at the cost of a third tool implementation. The golden cases and wacryptolib decryption already cover the glue.

**What the interop suite gains instead.** It does not exercise the WebAssembly glue: it exercises the 32-bit RustCrypto code paths (Context), which no native build runs. That is where a wasm-only bug in the cryptography would hide.

**Build.** `reimplementations/rust` is built with `cargo build --release --target wasm32-wasip1 -p wa_flightbox_host_tools`, under the Rust workspace's own lockfile and toolchain. The build script adds the target with `rustup target add --toolchain 1.96.1 wasm32-wasip1`, leaving the Rust workspace's `rust-toolchain.toml` unchanged.

**Launchers.** `bindings/typescript/interop/<tool>.mjs` are copied beside the `.wasm` files into `$WA_BUILD_ROOT/wasi_host_tools/`. Each runs its tool with `node:wasi` (`version: "preview1"`, `args`, `env`, preopens `.` to the current directory, and on POSIX the top-level directory of each absolute argument to itself, `/` itself never being preopened because wasi-libc would then resolve relative paths against it) and exits with its exit code. They also run on Windows, with drive paths rewritten (see "Implementation findings and deviations").

**Changes to `c_flightbox_interop_support.py`:**
- `_find_executable` also accepts `name.mjs`, run as `[node, "--no-warnings", path]`, with `node` from `WA_FLIGHTBOX_NODE` or `PATH`;
- a build's identity becomes `(implementation, backend, target_architecture)`, where `target_architecture` defaults to `"native"` (implemented as a pair with a qualified implementation, see "Implementation findings and deviations");
- no assertion changes.

The same module is edited by `add-go-flightbox-encryptor` (docstrings and messages naming the Go implementation) and by `add-java-swift-flightbox-bindings` (implementation `java`, a `subcommands` list in `build-info` with a skip helper, `.bat` launchers on Windows). The edits are independent, and each change keeps what the others added.

**Changes to `wa_flightbox_host_tools`:**
- `build-info` adds `"target_architecture": "wasm32"` under `cfg(target_family = "wasm")` only;
- under `cfg(target_os = "wasi")`, the output-is-input check uses device and inode from `std::os::wasi::fs::MetadataExt` if that is stable (task 1.1); otherwise it compares lexically normalized absolute paths. Interop tests that rely on hard links or symbolic links are then skipped for the wasm32 build by name, in a list in the support module.

**Alternatives rejected:**
- `wasmtime` as the runner adds a non-npm, non-Python binary to CI, while Node.js is already there.
- Running the interop suite through the `wasm32-unknown-unknown` module would need new host tools (above).

### D12. Supply chain

- **Rust.** `deny.toml` copies the policy of `reimplementations/rust/deny.toml`: the same licence allowlist, bans on `rand`, `openssl-sys` and `ring`, and advisories. `wasm-bindgen`, `js-sys` and `wasm-bindgen-test` are MIT or Apache-2.0. `cargo deny check` and the lockfile comparison run in the build script.
- **npm.** Only development dependencies, locked by `package-lock.json`, installed with `npm ci --ignore-scripts`. Playwright's browser download is a separate pinned step. `npm audit --omit=dev` must report nothing, trivially, and `npm audit` results for development dependencies are printed but not fatal: they do not ship.
- **Build tools.**
  - `wasm-bindgen-cli` is installed with `cargo install --locked --version 0.2.130`.
  - The Binaryen tarball is checked against a SHA-256 committed in the build script.
  - Deno's `jsr:` test imports are locked by `deno.lock`.
  - CI actions are pinned by commit SHA.

### D13. tox and CI

- **The build script.** `bindings/typescript/build_and_test_typescript_bindings.sh` (bash, run from tox) does, in order:
  1. it checks the tools and their versions, and fails with `WA_REQUIRE_ALL_STEPS=1` when one is missing; otherwise it skips the step and says so;
  2. it builds the native Rust host tools;
  3. `cargo deny`, the lockfile comparison, `cargo test` on the host;
  4. `wasm-bindgen-test` under Node.js;
  5. the release and test builds of the module, the export allowlist check, the size check, the reproducibility double build in CI only;
  6. `npm ci`, `tsc`, Vitest on Node.js and in the browsers, Deno and Bun;
  7. the 4 GiB test when enabled;
  8. the WASI host tools build;
  9. it writes `$WA_BUILD_ROOT/interop_build_dirs.txt` with the native Rust and WASI directories, and sets `WA_BINDING_OUTPUTS_DIR`.
- **tox env `typescript_flightbox`.** It runs the script, then pytest on `bindings/golden_cases/`, `bindings/tests/` and `reimplementations/c-language/tests/interop/`, with the listed build directories. Its `allowlist_externals` are `bash`, `cargo`, `rustup`, `node`, `npm`, `npx`, `deno` and `bun`.
- **CI job `typescript-flightbox`**, on `ubuntu-latest` with Python 3.11 and `WA_REQUIRE_ALL_STEPS=1`. It sets up the Rust toolchain with both wasm targets, Node.js 26 (with Node.js 22 installed beside it for the Node.js test pass), Deno, Bun and the Playwright browsers with their system dependencies. Then it runs tox.

### D14. Documentation

- **`bindings/typescript/README.md`:**
  - installation from the repository (no registry);
  - initialization in a browser, Node.js, Deno, Bun and a Worker;
  - the API; the error kinds; metadata mapping and refusals;
  - streams and files;
  - CSP and MIME;
  - runtimes and minimum versions;
  - the recorded sizes, throughput and memory bound;
  - D8 in full; the licence note of D15.
- **`bindings/README.md`**: the shared part of D3.
- **The encryptor specification.** A paragraph in the shared bindings subsection of section 10: what the module is, the outputs returned per call, randomness from `crypto.getRandomValues`, the 32-bit interop build, and the realm caveat.
- **`CHANGELOG`**: an entry under "Development".

### D15. Licence

The package is GPL-2.0-or-later, like the repository, and this change does not alter that. Facts for the author's decision:
- serving the `.wasm` file and the glue to browsers distributes object code to each visitor, so GPL-2.0 section 3 applies, and the corresponding source must be offered;
- the FSF considers that code linked in the same program, which arguably includes the page's scripts calling the module in one realm, forms a combined work, while others argue that a page and a separately loaded module are mere aggregation. This is unsettled, and this design takes no position;
- GPL-2.0 has no network-use clause, so a server-side Node.js service using the package without distributing it has no source obligation toward its network users.

A linking exception or another licence for `bindings/typescript/` is the author's call (Open Questions). The specs only require that the licence be stated.

## Risks / Trade-offs

- **[R1] A trap kills every object of the realm.** → Traps should only come from bugs or infallible allocations. The mutation test hunts the first, and the Worker example shows how to contain the second.
- **[R2] Linear memory never shrinks after a large inline cryptainer.** → The README recommends offloading. The memory bound test covers the offloaded mode, and the out-of-memory test checks that inline exhaustion is an error, not a trap.
- **[R3] The Rust library may allocate infallibly on the inline path**, making the out-of-memory test trap (task 1.1 checks). → If so, the test is marked as a known failure, and the fix in `wa_flightbox` is proposed to the author as a separate change, since this one does not modify the library.
- **[R4] Secret residue in freed allocator blocks or in a temporary JavaScript array of `getrandom`.** → The memory scan test and the task 1.1 read; any finding is documented and reported, not silenced.
- **[R5] The 4 GiB test is long under software AES.** At the probe's 21.5 MiB/s for one `AES_EAX` layer, 4 GiB through three layers is estimated at 8 to 12 minutes, plus the native reference. → It is measured. If it exceeds 20 minutes in CI, it moves to a weekly scheduled job, which the author approves.
- **[R11] Throughput is about a tenth of native** (probe: 21.5 MiB/s against about 200 MiB/s with AES-NI). That is enough for recordings captured in real time, and slow for bulk archives. → The README records the measured figures. A `simd128` build is a later option (Open Questions).
- **[R6] The WASI launchers rely on the `node:wasi` module, which is experimental.** → It is used for tests only, never shipped. Its API is stable across Node.js 22 to 26 as probed (the version option is required).
- **[R7] wasm-opt or engine JITs may break constant-time properties.** → This is stated (D8), not claimed away. The software AES is the constant-time fixslice either way.
- **[R8] Deno or Bun cannot run the shared Vitest files.** → The framework-free golden-case script (D9) still proves the bytes in those runtimes.
- **[R9] The two bindings changes drift on the shared pieces.** → D3 fixes the paths, the file format and the feature name. Whichever change lands second adapts its tasks to what exists.
- **[R10] Browser minimum versions are derived, not tested.** → They are stated as such. CI tests current engines only.

## Migration Plan

The change is additive: new directories, a tox env, a CI job, two small host-tool changes and two small interop-support changes that are inert without a WASI build directory. There is no data migration. Rollback means removing `bindings/typescript/`, the tox env and the CI job; the host-tool and support-module changes are harmless to keep. Landing order with `add-java-swift-flightbox-bindings` is free (D3).

## Open Questions

**Assumptions taken on 2026-11-22 on the author's behalf, to be confirmed.** The implementation was done with these answers, which the author may still change:
- the licence stays GPL-2.0-or-later, with no linking exception;
- the package is named `@witnessangel/flightbox-wasm`, private and not published;
- React Native, a Worker wrapper, a SIMD build and trap recovery stay out of scope;
- every other open point takes the option this design recommends.

- **Consumers.** That a browser or Node.js product will embed the encryptor is an assumption (proposal, Why). If none does, the change can be shelved without affecting the rest of the repository.
- **Licence.** Keep GPL-2.0-or-later as is, add a linking exception, or relicense `bindings/typescript/` (D15).
- **Package name and publishing.** `@witnessangel/flightbox-wasm` is a placeholder, and publishing to npm is out of scope.
- **React Native.** It is revisited when a React Native release ships Hermes WebAssembly (D10).
- **A Worker wrapper**, with an asynchronous API proxying to a dedicated Worker, can be added later over the same package.
- **Trap recovery.** `--force-enable-abort-handler`, `handler::schedule_reinit()` or `--experimental-reset-state-function` could later allow re-instantiation in place, once they leave experimental status (D5).
- **SIMD.** A `simd128` build of the module for throughput, if measurements show a need. It would be a second artifact with its own golden-case run.
- **Section 10 coordination.** Settled by the coordinator on 2026-11-22: the Go profile is §10.4, the shared subsection "Bindings over the Rust library" follows the last implementation profile, and the notes for new reimplementations come last (D3, item 6). This change creates the subsection, and `add-java-swift-flightbox-bindings` adds its paragraphs.
