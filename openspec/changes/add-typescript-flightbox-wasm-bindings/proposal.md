## Why

On 2026-11-22 the author decided that only Go gets a reimplementation of the flightbox encryptor, and that every other language uses a binding to the Rust or C library. This replaces the pure TypeScript route of `add-typescript-flightbox-encryptor`, now abandoned. For JavaScript, the binding is a WebAssembly build. The encryptor specification lists "JS" among its target languages (its introduction). Nothing in the repository lets a browser page, a Node.js service, Deno or Bun create a cryptainer today, short of shelling out to a native tool. The Rust library (`reimplementations/rust/`) already implements steps 1 to 3 in memory-safe code with no operating-system dependency, its RustCrypto backend is pure Rust, and it matches the C library byte for byte. Compiled to `wasm32-unknown-unknown`, it gives JavaScript runtimes the whole encryptor with no third copy of the algorithm, the codecs or the composite constructions. That browser or Node.js products will embed the encryptor is an **assumption of this proposal**: the repository documents no such product.

## What Changes

- Add a Rust crate `wa_flightbox_wasm`. It wraps `wa_flightbox` and its RustCrypto backend and is compiled to `wasm32-unknown-unknown` with `wasm-bindgen` 0.2.130. It lives in its own cargo workspace, `bindings/typescript/rust/`, and uses the public API of the Rust library unchanged. It does not depend on the Java and Swift bindings of `add-java-swift-flightbox-bindings`, whose FFI layer is being redesigned. The two changes share only conventions and test fixtures (design D3).
- Every call returns the bytes it produced: the payload ciphertext so far, then the remaining ciphertext and the cryptainer document. No JavaScript callback runs inside WebAssembly. Payload chunks are copied once into linear memory and wiped there after use, and ciphertext is copied once out of it. Large chunks are cut so that linear memory, which never shrinks, stays bounded whatever the chunk size.
- Randomness comes from the platform's CSPRNG through `getrandom` 0.4 and its `wasm_js` backend (`crypto.getRandomValues`), and the clock from `Date.now()`. The public API takes no randomness, seed or clock. A test-only cargo feature adds the deterministic generator of the test drivers. The release `.wasm` is checked against an exact allowlist of exports, so it cannot carry that feature unnoticed.
- Add a hand-written TypeScript layer over the generated glue, published from `bindings/typescript/` as one private ES module package with zero runtime npm dependencies. It provides:
  - asynchronous instantiation, then synchronous profile, encryptor and finalization calls;
  - `close()` and `Symbol.dispose`;
  - errors as one `FlightboxError` class carrying the status names of §5.5 of the encryptor specification and the error location;
  - limits and options as typed objects;
  - metadata as JavaScript values (`Map` or plain objects, `bigint` or safe integers, `Uint8Array`, a UUID class) or as WA-CBOR bytes;
  - an optional Web Streams adapter;
  - a Node.js file helper with the naming and ordering rules of the command-line tool.
- A WebAssembly trap, from a panic, running out of memory or a stack overflow, leaves the instance unusable. The TypeScript layer reports it as the internal error and refuses every later call on that instance, without pretending to recover.
- Payloads beyond 4 GiB are supported on the 32-bit target when the ciphertext is offloaded. A test compares 4 GiB + 17 bytes with a native 64-bit run.
- Tests:
  - Rust tests of the crate, natively and under Node.js;
  - TypeScript API tests on Node.js 22 and 26, Deno and Bun, and in Chromium, Firefox and WebKit;
  - byte parity with the Rust test driver through golden cases in the shared `bindings/golden_cases/`;
  - decryption by wacryptolib of cryptainers made with real randomness.
- The interoperability suite gains a **wasm32 build of the unchanged Rust host tools** (`wasm32-wasip1`, run by Node.js's WASI). This puts the 32-bit code paths of the RustCrypto stack, which no native build exercises, through every interop test. TypeScript host tools over the bindings are not added: the glue adds no cryptographic logic (design D11).
- Add a `typescript_flightbox` tox environment, a `typescript-flightbox` CI job, a README, a shared `bindings/README.md`, a bindings paragraph in section 10 of the encryptor specification coordinated with the Java and Swift one, and a CHANGELOG entry.

## Capabilities

### New Capabilities
- `rust-flightbox-wasm`: the WebAssembly build of the Rust flightbox library. It covers:
  - the exported surface and its mapping to the Rust API;
  - outputs returned by each call;
  - platform randomness and clock, and the test-only deterministic generator;
  - errors and traps;
  - linear memory bounds and payloads beyond 4 GiB;
  - secrets in linear memory;
  - byte parity through the shared golden cases;
  - the 32-bit interop build of the host tools;
  - reproducible builds and dependency hygiene.
- `typescript-flightbox-bindings`: the TypeScript package. It covers:
  - the API shape and lifecycle, module instantiation and termination;
  - errors, metadata values, limits and options;
  - the Web Streams adapter and the Node.js file helper;
  - packaging (one ES module build and a separate `.wasm` file), supported runtimes and their minimum versions, content security policy;
  - the measured size, and tests in each runtime.

### Modified Capabilities

(none: `rust-flightbox-encryptor` of the open change `add-rust-flightbox-encryptor`, `c-flightbox-encryptor` and `flightbox-device-profile` keep their requirements. The Rust library is consumed through its public API. The host tools gain one build-information field and a WASI file-identity fallback, which are tool details with no requirement change. The CPython library's behaviour, API and wire formats do not change.)

## Impact

- Builds on `add-rust-flightbox-encryptor` (implemented, not archived), whose `wa_flightbox`, `wa_flightbox_backend_rustcrypto`, `wa_flightbox_backend_conformance` and host tools this change uses through path dependencies.
- New tree `bindings/typescript/`: the cargo workspace `rust/` (its own `Cargo.lock`, toolchain pin with `wasm32-unknown-unknown`, `deny.toml`), the npm package (`package.json`, `package-lock.json`, TypeScript sources and tests), and the WASI launchers for the interop suite.
- Shared with `add-java-swift-flightbox-bindings`, created by whichever change lands first:
  - `bindings/README.md`;
  - `bindings/golden_cases/`;
  - the pytest check of binding outputs `bindings/tests/`;
  - the lockfile comparison script `bindings/scripts/`.

  Design D3 lists them exactly.
- New dependencies, for `bindings/typescript/` only:
  - Rust: `wasm-bindgen` 0.2.130 and `js-sys` 0.3.107 (MIT or Apache-2.0), `getrandom` 0.4 with `wasm_js`, `zeroize`, and `wasm-bindgen-test` 0.3.80 for tests;
  - build tools: `wasm-bindgen-cli` 0.2.130 and Binaryen `wasm-opt` version_133;
  - npm development dependencies: TypeScript 7.0, Vitest 5.1 with its Playwright provider, and Playwright 1.65.

  No runtime npm dependency, and nothing is added to wacryptolib or to the Rust workspace.
- `reimplementations/rust/wa_flightbox_host_tools` gains a build-information field for wasm builds and an output-identity check under WASI. `reimplementations/c-language/tests/interop/c_flightbox_interop_support.py` learns to launch `.mjs` tools with Node.js and to tell builds apart by target architecture. No test assertion and no library source changes.
- Licence: the package is GPL-2.0-or-later like the repository. A web application that serves the module to browsers conveys it to its users. What that means for the application's own scripts is stated in design D15, and the author decides.
- `tox.ini` and `.github/workflows/ci.yml` gain one environment and one job on `ubuntu-latest`: the pinned Rust toolchain with `wasm32-unknown-unknown` and `wasm32-wasip1`, `wasm-bindgen-cli`, Binaryen, Node.js 22 and 26, Deno, Bun, and Playwright browsers.
- `docs/flightbox_specifications/flightbox_encryptor_specification.md`: a paragraph on the TypeScript bindings in the bindings subsection of section 10, created by this change or by the Java and Swift one, whichever lands first.
- Out of scope, left to later changes: npm publishing, React Native (Hermes WebAssembly is unconfirmed in React Native 0.88), a Web Worker wrapper, WebAssembly SIMD or `wasm64` builds, a C-library build through Emscripten, decryption, signatures and key generation.
