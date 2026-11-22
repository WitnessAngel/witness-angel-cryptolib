## Why

The flightbox encryptor exists in C and Rust for microcontrollers, but nothing creates cryptainers in a JavaScript runtime, although the encryptor specification names "JS" among its intended reimplementation languages (its introduction) and `flightbox_cli_tutorial.rst` already describes web registries and gateways around trustees. A TypeScript implementation would reach browsers that record and encrypt before uploading, Node.js, Deno and Bun services, and React Native apps; that these products are wanted is an **assumption** given by the author, not something the repository documents. It would also be the first independent reading of the specification: the Rust tree mirrors the C one file by file and was aligned on it (Rust design D5), so a third implementation written from the specifications, and compared byte for byte with both, is the best test yet that the specifications alone are enough to rebuild a compatible encryptor. The device profile, the JSON test vectors of `reimplementations/rust/test_vectors/` and the pytest interoperability suite can all be reused.

## What Changes

- Add an npm package in a new `reimplementations/typescript/` directory that implements the whole flightbox **encryptor** workflow, steps 1 to 3 of the encryptor specification, from a device profile to a `FINISHED` cryptainer, with the feature set of the C and Rust libraries:
  - payload and symmetric key ciphers `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`; asymmetric key ciphers `RSA_OAEP`, `ECIES_X25519` and `ML_KEM_768`; Shamir shared secrets; nested key cipher layers;
  - payload fed by chunks of any size, with an inline or an offloaded ciphertext, in bounded memory when offloaded, including payloads beyond 4 GiB;
  - cryptainers in Extended JSON or WA-CBOR, one format per cryptainer, byte-identical to wacryptolib's default writers for the same tree;
  - no signatures, and a mandatory root `keychain_uid`, as in C and Rust.
- The input is the existing **device profile** (`flightbox-device-profile` capability), unchanged, decoded and validated with the same rules, error categories and error locations as the C and Rust loaders.
- The library is written in TypeScript compiled to ES modules, with no use of runtime-specific APIs (no `node:` imports, no DOM), so that one build runs in browsers, Node.js, Deno, Bun and, as a best-effort target, React Native's Hermes engine. Its public API is asynchronous, with sinks for the outputs and an optional Web Streams adapter.
- The algorithm, both document writers, the WA-CBOR sub-profile decoder and the composite constructions (PKCS#7, CMAC, EAX, the RSA-OAEP SHA-512 encoding and chunking, the raw RSA public operation, HKDF, the HPKE Base-mode seal, Shamir over GF(2^128), UUID0) are written in the package, on top of a small **crypto backend interface**. Two backends implement it:
  - **noble** (default): the audited pure-JavaScript `@noble/ciphers`, `@noble/curves` and `@noble/hashes` libraries, plus `@noble/post-quantum` for ML-KEM-768, usable on every runtime;
  - **WebCrypto**: AES, SHA-2, HMAC and X25519 through the platform's native `crypto.subtle`, the other primitives coming from the noble backend.

  Both are given fully determined inputs only, and produce byte-identical output.
- All randomness and the clock come from caller-provided hooks, drawn in the order and with the sizes of the C and Rust libraries (section 6.8 of the encryptor specification). Under the test drivers' deterministic generator, TypeScript, Rust and C builds therefore produce the same cryptainer bytes, which the interoperability suite checks.
- Add host tools for Node.js (a file encryption CLI and a test driver) following the command-line protocol of the C tools, so that the existing interoperability suite drives the TypeScript build, under Node.js and also under Deno and Bun. The interop support module learns to start script-based tools through a JavaScript runtime.
- Add unit and conformance tests (run under Node.js and, in Chromium, Firefox and WebKit, through Playwright), property-based tests of the decoder and the profile loader, a large-payload test beyond 4 GiB, and dependency checks (lockfile, advisories, licences).
- Add a `typescript_flightbox` tox environment and a `typescript-flightbox` CI job, a `README.md` integration guide, a "TypeScript profile" subsection in section 10 of the encryptor specification with a column in the table of its notes for new reimplementations, and a CHANGELOG entry.

## Capabilities

### New Capabilities
- `typescript-flightbox-encryptor`: the TypeScript flightbox encryptor: supported algorithms and wire compatibility, supported runtimes, the asynchronous streaming API, the crypto backend interface and its two backends, document formats and the value tree, platform hooks and randomness, parity with the C and Rust encryptors, secret hygiene and its limits in JavaScript, error reporting, host tools, and dependency hygiene.

### Modified Capabilities

(none: `flightbox-device-profile` is implemented a third time without any requirement change; `c-flightbox-encryptor`, `cbor-document-format`, `key-ciphertext-format`, `ecies-key-encapsulation`, `post-quantum-key-encapsulation` and `crypto-backends` are untouched. The CPython library's behaviour, API and wire formats do not change.)

## Impact

- Builds on `add-c-flightbox-encryptor` (archived) and on `add-rust-flightbox-encryptor` (implemented, not yet archived), whose implementation-aware interop support module, vector files and parity test this change reuses.
- New tree `reimplementations/typescript/`: the library sources, the two backends, the host tools, the tests and a committed `package-lock.json`. Nothing is published to the npm registry by this change.
- New runtime dependencies, for the TypeScript tree only: `@noble/ciphers`, `@noble/curves`, `@noble/hashes` and `@noble/post-quantum` 2.4.x / 0.7.x, all MIT, pinned to exact versions. Development dependencies: TypeScript, Vitest with its Playwright browser provider, and fast-check. No dependency is added to wacryptolib.
- The package is GPL-2.0-or-later like the rest of the repository. A web application bundling it distributes it to its users, so the GPL then applies to that bundle: an open question for the author (design.md).
- `reimplementations/c-language/tests/interop/c_flightbox_interop_support.py`: build directories may hold `.mjs` tools started through a JavaScript runtime, and a build's identity gains that runtime. Tests and their assertions are unchanged; the C and Rust sources are not modified.
- `tox.ini` and `.github/workflows/ci.yml` gain a TypeScript environment and job, which need Node.js 22 or later, npm, Playwright's browsers, and optionally Deno and Bun.
- `docs/flightbox_specifications/flightbox_encryptor_specification.md`: a new "TypeScript profile" subsection after the Rust one (10.4, unless another profile lands first), the notes for new reimplementations moving down one number with a "TypeScript choice" column in their table; references to the old number elsewhere are updated.
- Out of scope, left to later changes: publishing to npm, a WebAssembly build of the Rust crate (compared in design.md), input from a cryptoconf with keys fetched from trustees, signatures, decryption, and key generation.
