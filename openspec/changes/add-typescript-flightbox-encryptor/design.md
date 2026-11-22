## Context

See proposal.md, "Why", for the motivation. The facts that shape the approach:

- **The normative documents are complete**:
  - `flightbox_encryptor_specification.md`, steps 1 to 3, with draw order (§6.8) and the C and Rust profiles (§10.2, §10.3);
  - `flightbox_device_profile_specification.md`;
  - `wa_cbor_document_format.md`.
- **Two implementations already agree byte for byte** under their test drivers' deterministic generator:
  - the C library (archived change `add-c-flightbox-encryptor`);
  - the Rust workspace (`add-rust-flightbox-encryptor`, implemented, not archived).
  - The Rust tree mirrors the C one (Rust D5), so the specification has never been implemented independently.
- **Reusable test assets**:
  - `reimplementations/rust/test_vectors/*.json` (writer expected outputs, WA-CBOR specification vectors, backend conformance vectors, primitive vectors, device profile samples), generated from wacryptolib and pycryptodome;
  - the pytest interop suite in `reimplementations/c-language/tests/interop/`, which drives builds through two command-line tools (`wa_flightbox_test_driver`, `wa_flightbox_encrypt_file_cli`);
  - its support module finds them as `name` or `name.exe` only, and identifies a build by (implementation, backend).
- **The C driver's deterministic generator makes draw sizes part of parity**:
  - it is splitmix64, the tail of each call's last 64-bit word being discarded;
  - so a port must call its random hook exactly as C does: UUID 10 bytes, then each symkey's key and IV or nonce separately, then one 16-byte call per Shamir coefficient, highest degree first.
  - The clock starts at 17672256000000 (2026-01-01 in 1/10000 s) and increments by 1 per call.
- **JavaScript constraints**:
  - no zeroizable immutable values (strings, bigints);
  - a garbage collector that may move small typed arrays;
  - a JIT that gives no timing guarantee;
  - a maximum string length: 536870888 characters (2^29 - 24) in V8, measured with `buffer.constants.MAX_STRING_LENGTH` on Node.js 25.8.1;
  - Web Cryptography APIs that are asynchronous, one-shot and draw their own randomness for OAEP and ML-KEM.

## Goals / Non-Goals

**Goals:**
- One ES module build that runs unchanged in browsers, Node.js, Deno and Bun.
- Byte parity with C and Rust, checked by the same interop suite.
- An honest statement of what JavaScript can and cannot guarantee about secrets and timing.

**Non-Goals:**
- Constant-time guarantees for JavaScript code.
- A synchronous API.
- A bundler-specific build.
- npm publishing.
- Decryption, signatures and key generation.
- A WebAssembly build of the Rust crate: compared in D2, left to a later change.
- Modifying the C or Rust sources.

## Decisions

### D1. Package layout and naming

`reimplementations/typescript/` is one npm package, `"private": true`, `"type": "module"`, licence `GPL-2.0-or-later`, with one `exports` entry for the library and one for the Web Streams adapter. File names follow the repository's snake_case, as in C and Rust.

```
reimplementations/typescript/
  package.json, package-lock.json, .npmrc (ignore-scripts=true, save-exact=true, engine-strict=true)
  tsconfig.json (strict, target ES2022, module nodenext, declarations), vitest.config.ts
  build_and_test_all.sh            # D11
  src/
    index.ts                       # public API (D6)
    errors.ts, platform_hooks.ts, limits.ts, secret_arena.ts
    value_tree.ts, document_tree_constraints.ts, metadata_conversion.ts
    codecs/  base64_encoder.ts, utf8_codec.ts, extended_json_writer.ts,
             wacbor_deterministic_writer.ts, wacbor_subprofile_decoder.ts, document_serialization.ts
    backend/ crypto_backend.ts (interface), noble_backend.ts, webcrypto_backend.ts
    primitives/ pkcs7.ts, aes_cmac.ts, aes_eax.ts, chacha20_poly1305_stream.ts, raw_rsa_bigint.ts,
             rsa_oaep_sha512.ts, hkdf_sha256.ts, hpke_base_seal.ts, shamir_gf128.ts, uuid0.ts
    device_profile/ device_profile_loader.ts, public_key_constraints.ts, cryptoconf_validation.ts
    encryptor/ cryptainer_encryptor.ts, payload_pipeline.ts, key_cipher_layers.ts, cryptainer_assembly.ts
    web_streams_adapter.ts
  tools/   wa_flightbox_encrypt_file_cli.ts, wa_flightbox_test_driver.ts,
           deterministic_test_hooks.ts (splitmix64 and clock of the C driver), file_outputs.ts
  tests/   unit/, conformance/, property/, large_payload/, browser/
  test_vectors/ generate_typescript_test_vectors.py, typescript_specific_vectors.json
  scripts/ check_dependencies.mjs, check_library_imports.mjs
```

The library sources (`src/`) import only each other and the noble packages: `check_library_imports.mjs` enforces it. The tools may import `node:` modules, which Deno and Bun also provide. Compiled output goes to `dist/` and is not committed.

### D2. Pure TypeScript rather than a WebAssembly build of the Rust crate

The honest comparison, for the same feature set:

| Criterion | Pure TypeScript (chosen) | Rust crate compiled to `wasm32` |
|---|---|---|
| Parity with C and Rust | Must be earned, checked by the interop suite | By construction: same code as Rust |
| Independent reading of the specification | Yes, the first one | No, a third copy of the C design |
| Timing behaviour | noble AES uses T-tables, X25519 and RSA use variable-time BigInt (D9) | RustCrypto `aes` is fixsliced, `crypto-bigint` and `x25519-dalek` aim at constant time; a JIT compiling WASM keeps that mostly, but no engine guarantees it |
| Wiping secrets | Impossible for strings and bigints; typed arrays may be copied by the GC (D8) | `zeroize` works inside linear memory; `memory.grow` may still copy the memory (not verified) |
| Native acceleration | WebCrypto AES and X25519 through a backend (D3) | None from inside WASM; WebCrypto would need calls out of WASM |
| Runtimes | Everything that runs ES2022 with BigInt, including Hermes without WASM | Needs WebAssembly: refused by a strict CSP without `'wasm-unsafe-eval'`, and Hermes support is unconfirmed (below) |
| Toolchain | Node.js and npm | Adds Rust, `wasm32-unknown-unknown`, `wasm-bindgen` or a hand-written ABI, and JS glue for async sinks |
| Maintenance | A third codebase to keep aligned on every spec change | One codebase; the glue is small |
| Size | Library plus noble (not measured) | Not measured |

**Judgement.**
- **WebAssembly is probably the better choice when reach is the only goal.** It costs less, its constant-time posture is stronger, and parity comes for free.
- **Pure TypeScript wins on other goals:**
  - it is an independent test that the specifications are enough to rebuild a compatible encryptor;
  - it runs in environments without WebAssembly;
  - an auditor who reads only JavaScript can review it;
  - it lets integrators plug in native WebCrypto.
- **This change follows the brief and implements TypeScript.** Nothing excludes a later WASM package driven by the same interop suite as one more (implementation, backend) identity.
- **The author should confirm which goal matters** (Open Questions).

**Hermes and WebAssembly.**
- A newsletter announced WebAssembly support in Hermes in early 2026 (Callstack's "React Native newsletter", 2026-03-17).
- The React Native 0.85 release notes (2026-04-07) do not mention it.
- So the brief's belief that "Hermes may not support WASM" is probably outdated, but whether React Native ships it is **not verified**.

### D3. The crypto backend interface

`FlightboxCryptoBackend` is a public TypeScript interface. Every method returns a promise, so that WebCrypto fits; the noble backend resolves immediately, which costs one microtask per 64 KiB slice. Keys go through opaque handles, so that a WebCrypto key is imported once per layer as a non-extractable `CryptoKey`.

The interface:
- `importAes256Key(key)` returns a handle with:
  - `cbcEncryptBlocks(iv, input, output)`: whole blocks, no padding, the caller chaining IVs;
  - `ctrXor(counterBlock, input, output)`: the counter spans all 128 bits and wraps modulo 2^128;
  - `dispose()`.
- `createChaCha20Poly1305(key, nonce)` returns a streaming state with `update(input, output)` and `finish()`, which gives the tag. The length fields are 64-bit, and the state fails with `InvalidArgument` beyond 2^32 - 1 blocks.
- `sha256(data)`, `sha512(data)`, `hmacSha256(key, data)`: one-shot, since they only see small structures.
- `x25519(scalar, uCoordinate)`.
- `rsaPublicRaw(modulusBytes, exponentBytes, input)`: the input is below the modulus.
- `mlKem768Encapsulate(publicKey, m)`: `m` is the 32 bytes of encapsulation randomness.

Contract, as in Rust D3:
- inputs are validated before the call;
- no randomness of the backend's own affects the output;
- every buffer the backend allocates for secrets is wiped where it can be.

The composites are written once, over the interface: PKCS#7, CMAC, EAX, OAEP, HKDF, HPKE seal, Shamir, UUID0. The all-zero X25519 shared secret check is portable code, as in Rust D14.

The **noble backend** (`src/backend/noble_backend.ts`):

| Primitive | Source | Version, licence | Audit | Randomness | Timing (from the libraries' READMEs) |
|---|---|---|---|---|---|
| AES-256 CBC and CTR | `@noble/ciphers` `cbc` with `disablePadding`, `ctr` | 2.4.0, MIT | Cure53, v1.0.0, Sep 2024 | none | T-table AES: "leaks access timings" |
| ChaCha20, Poly1305 | `@noble/ciphers` `chacha20(key, nonce, data, output, counter)` and `poly1305.create(key)`, composed into a stream in `primitives/chacha20_poly1305_stream.ts` | 2.4.0, MIT | same | none | ARX, "algorithmically constant time" |
| SHA-256, SHA-512, HMAC | `@noble/hashes` `sha2`, `hmac` | 2.4.0, MIT | Cure53, v1.0.0, Jan 2022 | none | no secret-dependent branches claimed |
| X25519 | `@noble/curves` `x25519.scalarMult` | 2.4.0, MIT | Trail of Bits with OpenAI, v2.3.0, Aug 2026; Cure53, v1.6.0, Sep 2024 | none | BigInt field arithmetic, not constant time per its README |
| ML-KEM-768 | `@noble/post-quantum` `ml_kem768.encapsulate(publicKey, m)` | 0.7.1, MIT | no independent audit (self-audit of 0.6.1, Apr 2026; ACVP reproducibility study of 0.7.0) | `m` given | no constant-time claim |
| Raw RSA | `primitives/raw_rsa_bigint.ts`, ours | n/a | none | none | BigInt square-and-multiply, variable time |

Versions and licences come from `npm view` on 2026-11-22; audits, APIs and timing claims from the noble READMEs (also through Context7). All four packages are ESM-only, require Node.js 20.19 or later, and depend only on each other.

Two details are **not verified** and are checked by task 4.1:
- whether noble's pure-JavaScript `ctr` carries over all 128 bits of the counter. Its WebCrypto wrapper does. If it does not, the adapter splits the call at the carry boundary, and the `ctr_wraparound` conformance vector catches it either way;
- whether `x25519.scalarMult` throws on a low-order point. The portable all-zero check makes the answer irrelevant to the output.

The **WebCrypto backend** (`src/backend/webcrypto_backend.ts`) uses `crypto.subtle` for the following, and the noble backend for ChaCha20-Poly1305, raw RSA and ML-KEM:
- **AES-CBC.** Full blocks are encrypted with the PKCS#7 block that WebCrypto always appends, and that block is dropped. The IV is chained from the last ciphertext block.
- **AES-CTR** with `length: 128`. A probe on Node.js 25.8.1 showed the counter wrapping from `ff..ff` to `00..00`.
- **SHA-256, SHA-512 and HMAC-SHA256.**
- **X25519.**
  - The private scalar is wrapped in its fixed 16-byte PKCS#8 prefix and imported as non-extractable.
  - The public key is computed as `deriveBits` against the base point u = 9, because the alternative, a JWK export, would put the private key in a base64url string.
  - WebCrypto X25519 is Baseline since 2025-02-06: Chrome and Edge 133, Firefox 130, Safari 17 (MDN and caniuse).
  - Deno and Bun support is **not verified** (neither is installed here): the creation-time probe (spec "Missing native algorithm") and the CI job settle it.

At creation, the backend probes each algorithm with a known-answer test, and fails with `UnsupportedFeature` naming the first one missing.

### D4. Primitives deliberately not taken from WebCrypto

- **RSA-OAEP**:
  - WebCrypto draws the OAEP seed itself, which breaks §6.8 (seeds come from the hook) and therefore parity;
  - importing needs SPKI wrapping;
  - BoringSSL is reported to cap public exponents (around 33 bits, **not verified**), which would refuse some profiles the C loader accepts.
  - Instead, the OAEP encoding (SHA-512, MGF1-SHA-512, 60-byte chunks for 2048-bit keys as wacryptolib does) is ours, over `rsaPublicRaw`. The latter is a BigInt modular exponentiation of about 40 lines: public exponent, public modulus, and a secret but masked input.
  - Bytes are converted to and from BigInt through 32-bit words, never through a hex string, so no string copy of the encoded block is made. The BigInt values themselves cannot be wiped: stated in the README.
- **ML-KEM-768**:
  - a native WebCrypto ML-KEM exists only through the WICG "Modern Algorithms" draft: a Chrome origin trial for versions 151 to 154, then shipping by default in Chrome 155 (Chrome 155 beta blog, chromestatus 5198951632470016), and experimental in Node.js 24.7. There is no Gecko signal;
  - it generates `m` itself, so it cannot be used for parity.
- **ChaCha20-Poly1305**: the same draft, one-shot only, so unusable for streaming; experimental in Node.js (probe on 25.8.1).

### D5. Randomness, clock and parity

- **Hooks.** `PlatformHooks` holds:
  - `fillRandom(buffer: Uint8Array): void | Promise<void>`, called once per value with the sizes of the C library (Context);
  - `clock(): bigint | number | null`, in 1/10000 s, `null` when no clock is available.
- **Both hooks may be async**, for hardware tokens.
- **The library never calls `crypto.getRandomValues` itself.** The README gives the one-line hook for it, and notes its 65536-byte per-call limit, which the library's draws (at most 32 bytes) stay far below.
- **The draw order is the code order of §6.8**, by construction: key layers are processed depth first, in cryptoconf order, as the C library does. Every divergence found by the parity test is either a bug, or an unspecified choice aligned on C and recorded in the D14-like notes of the implementation.
- **`tools/deterministic_test_hooks.ts` reimplements the C driver's generator and clock:**
  - splitmix64 in BigInt (test code only), state increment `0x9e3779b97f4a7c15`, multipliers `0xbf58476d1ce4e5b9` and `0x94d049bb133111eb`, little-endian output, discarded tail, default seed 1;
  - the clock starts at 17672256000000 and adds 1 per call.
- **A unit test checks the generator against a stream** written by a Python transcription of `wa_test_support.c` in `generate_typescript_test_vectors.py`. The parity test checks it end to end against the C driver itself.

### D6. Public API, asynchrony and streaming

```ts
const profile = await loadDeviceProfile(profileBytes, { limits });       // immutable, reusable, concurrent-safe
const encryptor = await createCryptainerEncryptor({
  profile, backend, hooks, format: "json" | "cbor", ciphertextLocation: "inline" | "offloaded",
  metadata,                     // Map, plain object, WA-CBOR bytes, or undefined
  cryptainerSink, payloadSink,  // { write(bytes: Uint8Array): void | Promise<void> }
});
await encryptor.writePayload(chunk);   // any size, including 0
await encryptor.finish();              // writes the cryptainer
await encryptor.abort();               // wipes, refuses further calls
const writable = toWritableStream(encryptor);  // web_streams_adapter.ts
```

- **Profile loading is backend-free.** All key constraints are portable code: the RSA GCD on BigInt, the ML-KEM modulus check on the decoded coefficients, the X25519 checks. Loading returns a promise anyway, so that it can change later without an API break.
- **Pipeline.**
  - Each submitted chunk is cut into slices of at most 64 KiB, and each slice goes through every payload layer in cryptoconf order.
  - CBC keeps back at most 15 bytes, and CTR keeps a partial keystream block.
  - The output of the last layer is handed to the payload sink, or, inline, appended to a list of segments.
  - The encryptor awaits each sink write before going on.
  - The memory retained is therefore one slice per layer plus fixed state, whatever the chunk size, since chunks are only read through `subarray`.
- **Buffers given to sinks are transferred.** The library never touches a buffer again after handing it to a sink, and never hands over a secret buffer.
- **Overlapping calls.** A flag set for the duration of each call makes a second concurrent call reject with `WrongState`.
- **Failed state.** After any rejection the encryptor is in its failed state, its secrets are already wiped, and every further call rejects with `WrongState`.
- **The Web Streams adapter** is a separate export, so that runtimes without Web Streams never load it. Hermes is one: **not verified**, React Native documentation not checked.

Alternative considered: a synchronous API with the noble backend only. It would block browser main threads on large payloads, rule out WebCrypto, and still need async sinks for files and network. Rejected.

### D7. Value tree and codecs

- **The value tree** is a discriminated union with the kinds `null`, `bool`, `int`, `text`, `bytes`, `uuid`, `array` and `map`.
  - Integers are bigints checked to the signed 64-bit range.
  - Maps are JavaScript `Map`s with string keys, so that `"__proto__"`, `"constructor"` and integer-like keys are ordinary keys, which plain objects would turn into prototype changes or reorderings.
  - Secret byte strings are flagged so that wiping can find them.
- **`metadata_conversion.ts`** turns the caller's `Map` or plain object into this tree once, at creation:
  - only own enumerable string keys;
  - numbers must be safe integers;
  - `Date`, symbols, functions, class instances and every other type give `UnsupportedType`, with a location.
- **The decoder** applies the sub-profile classes of the C design (accepted, unsupported, invalid). It decodes UTF-8 with its own strict decoder rather than `TextDecoder`, which Hermes may lack (**not verified**), so that every runtime gives the same verdicts.
- **Writers write bytes, never strings**, which avoids both secret string copies and V8's 2^29 - 24 limit, through growable byte buffers flushed to the sink at 64 KiB:
  - the Extended JSON writer emits ASCII, with lowercase `\uXXXX` escapes and surrogate pairs for code points beyond U+FFFF;
  - the base64 encoder is ours, writing into a byte buffer: `Uint8Array.prototype.toBase64` returns a string, and is missing from Node.js 22;
  - inline ciphertext segments are base64-encoded across segment boundaries.
- **Key order.**
  - Extended JSON sorts keys by comparing their UTF-8 encodings, which is code point order, not JavaScript's default UTF-16 order.
  - WA-CBOR sorts keys by encoded bytes, as its specification requires.
  - Lone surrogates are refused before any sort.

### D8. Secret hygiene

- **Secrets are allocated from a per-encryptor `SecretArena`.**
  - It is one `ArrayBuffer` of a few KiB, grown by allocating, copying and wiping. Every secret is a `subarray` of it, and it is wiped as a whole at `finish`, `abort` or failure.
  - One large buffer keeps the backing store out of the V8 heap. V8 places typed arrays of 64 bytes or less on the heap, where compaction can move and duplicate them (`V8_TYPED_ARRAY_MAX_SIZE_IN_HEAP`, **not verified** for current V8).
  - The random hook receives subarrays of the arena.
- **Wipe lists** follow the spec requirement. Serialized secret structures are written into arena buffers by the writers directly.
- **What cannot be wiped**, listed in the README:
  - BigInt values in RSA and in noble's X25519;
  - noble's internal key schedules and ML-KEM intermediates;
  - copies made by WebCrypto implementations;
  - JIT spills;
  - anything the caller's sinks do.
- **Test**: a recording hook keeps every buffer it filled, and checks they are all zeros when the call settles. It also scans the outputs for each secret and its base64 form.

### D9. Side channels

The README carries the timing column of D3's table.
- **Own code**: no branch or index on secret values.
  - Shamir's GF(2^128) multiplication works on four 32-bit words with masks (`-(bit) >>> 0`), not on BigInt.
  - PKCS#7, CMAC subkey doubling and the tag XORs are written the same way.
  - The base64 encoder of secret structures uses arithmetic, not a lookup table indexed by secret bytes.
- **Backends**: the README recommends the WebCrypto backend wherever it can be created:
  - it keeps AES out of noble's T-tables and X25519 out of variable-time BigInt;
  - it is about 20 to 50 times faster for AES. noble's figures on an Apple M4 with 1 MB inputs: aes-256-ctr 130 MiB/s against 6.91 GiB/s through WebCrypto, aes-256-cbc 117 MiB/s against 1.87 GiB/s; chacha20poly1305 at 336 MiB/s.
- **noble stays the default** because it runs everywhere and is the reference for conformance.
- **Not claimed**: constant-time execution of any JavaScript under a JIT.

### D10. Errors

- **`FlightboxError extends Error`** has:
  - `kind`: one of the 17 kinds named after `WA_STATUS_*` without the prefix, `WRONG_STATE` included;
  - `location`: a path such as `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`;
  - `message`: the C description.
- **Foreign exceptions are wrapped.**
  - Exceptions from the backend or noble become `CRYPTO_BACKEND_FAILURE`, those from the random hook `RANDOMNESS_FAILURE`, and those from a sink `SINK_WRITE_FAILURE`.
  - The original error is kept in `cause`, and its message is never mixed with secret bytes.
- **Out of memory.** `RangeError` from allocations sized by an input becomes `OUT_OF_MEMORY`. A true heap exhaustion kills the runtime, as in any JavaScript program, which the README states.

### D11. Host tools and reuse of the interop suite

- **The two tools** take the C tools' arguments, JSON outputs, exit codes (0, 1 for driver failures, 2 for usage errors), `@FILE` arguments and status names:
  - `wa_flightbox_test_driver`, with the subcommands `build-info`, `symmetric-encrypt`, `hpke-seal`, `ml-kem-encapsulate`, `cbor-decode`, `serialize`, `wrap-key`, `load-profile` and `encrypt-cryptainer`;
  - `wa_flightbox_encrypt_file_cli`, with `-p/--profile`, `-o/--output-basename`, `-m/--metadata`, `--format`, `--chunk-size`, `--bundle`, `--force` and stdin `-`. It names outputs, replaces forced outputs only once complete, refuses outputs that are inputs (by `realpath` and inode), and deletes what a failed run created, like the C tool.
- **`build-info`** reports `"implementation": "typescript"`, the backend (`NOBLE` or `WEBCRYPTO`), `"runtime"` and `"runtime_version"`, and both formats. It does not report the allocator diagnostics, which the suite asserts for C builds only.
- **`build_and_test_all.sh` creates one tool directory per (runtime, backend).** Each holds the compiled `.mjs` launchers and a `wa_flightbox_js_runtime.txt` file with the runtime command:
  - `node`;
  - `deno run --allow-read --allow-write --allow-env`;
  - `bun`.
- **Interop support changes** (`c_flightbox_interop_support.py`):
  - `_find_executable` also accepts `name.mjs` when the runtime file exists, and prefixes the command with the runtime;
  - a build's identity becomes (implementation, backend, runtime), the runtime defaulting to none for native builds;
  - the parity test then also compares Node.js, Deno and Bun among themselves.
  - Neither test assertions nor the C and Rust sources change.
- **The variable keeps its name.** `WA_FLIGHTBOX_C_BUILD_DIR` lists these directories beside the C and Rust ones (as Rust D11 decided), and moving the suite stays an open question.

### D12. Tests

- **Vectors.**
  - The tests read the Rust JSON vector files in place (`../rust/test_vectors/`), in Node.js through `fs` and in browsers through Vite's JSON import, with `server.fs.allow` widened to that directory. No second copy can drift.
  - `test_vectors/generate_typescript_test_vectors.py` adds only what is specific: the splitmix64 stream, the metadata conversion cases, and the large-payload expectations below. A pytest check regenerates it and fails on any difference.
- **Conformance.** One generic suite per backend method runs on both backends with the vectors:
  - SP 800-38A, the counter wraparound, RFC 8439, FIPS 180-4, RFC 4231, RFC 7748, raw RSA and ML-KEM-768;
  - multi-call streaming;
  - a deliberately wrong backend, which must fail every case.
- **Unit tests.**
  - The composites: SP 800-38B, EAX, OAEP, RFC 5869, RFC 9180 A.2.1, Shamir against pycryptodome.
  - The codecs, against the writer expected outputs and every WA-CBOR specification vector.
  - Validation verdicts with their locations, chunking equivalence, failed state, overlapping calls, wiping (D8) and the import check.
- **Property tests** with fast-check 4.11.0:
  - arbitrary and mutated bytes into the decoder and the profile loader, in place of a coverage-guided fuzzer;
  - arbitrary chunkings;
  - arbitrary metadata trees round-tripped through wacryptolib-generated expectations where they exist.
  - CI runs a fixed number of runs with a logged seed.
- **Browsers.** Vitest 5.1.1 browser mode, with `@vitest/browser-playwright` 5.1.1 and `@playwright/test` 1.65.1, runs the unit and conformance suites in Chromium, Firefox and WebKit. A browser test also creates the parity profiles' cryptainers under the deterministic hooks, and compares their SHA-256 with the Node.js output.
- **Large payloads.**
  - The 2 GiB offloaded test runs under `node --max-old-space-size=64`. `ArrayBuffer` storage is outside the V8 heap, so the test also samples `process.memoryUsage().arrayBuffers`, and asserts it stays below the chunk size plus a fixed bound.
  - The 2^32 + 17 test checks ciphertext SHA-256 and both tags against values computed once by pycryptodome, from the same generated stream and symkeys, and stored in the TypeScript vector file. Regenerating that vector is behind a flag, since it streams 4 GiB through Python.
  - The ChaCha limit uses a test-only counter offset.
  - The 768 MiB inline test checks the Extended JSON writer beyond the string limit.
- **Interop.** The pytest suite runs against every tool directory (D11).

### D13. Build, CI and supply chain

- **Toolchain.**
  - TypeScript 7.0.2, with `tsc` for type checking and emission; no bundler.
  - Node.js 22 or later in `engines`, since 22 is the oldest maintained LTS line (nodejs.org, 2026-11-22: 26 and 24 LTS, 22 maintenance LTS, 20 end of life).
  - The local Node.js is 25.8.1, which is end of life: fine for probes, not for CI.
- **Install.**
  - `npm ci --ignore-scripts` from the committed `package-lock.json`.
  - Exact pins via `save-exact`.
  - Runtime dependencies are only the four noble packages.
- **`scripts/check_dependencies.mjs`** fails:
  - if `dependencies` holds anything else;
  - if a locked package's licence is outside the MIT, ISC, BSD-2-Clause, BSD-3-Clause, Apache-2.0 and 0BSD allowlist, for runtime dependencies, and for development dependencies, where the allowlist is wider and they are not distributed;
  - on `npm audit --omit=optional` advisories not waived in a reasoned `advisory_waivers.json`.
- **`build_and_test_all.sh`** runs:
  - install, type check, `check_library_imports`, `check_dependencies`;
  - Vitest in Node.js with each backend;
  - Vitest browser mode (skipped with a message if Playwright's browsers are absent, a failure under `WA_REQUIRE_ALL_STEPS=1`);
  - the large-payload tests;
  - the tool directories for each runtime found.
  - It writes `$WA_BUILD_ROOT/interop_build_dirs.txt` like the Rust script.
- **tox.** A `typescript_flightbox` environment runs the script, then the interop pytest with those directories plus the C and Rust ones when present.
- **CI.** A `typescript-flightbox` job in `.github/workflows/ci.yml`, on `ubuntu-latest` with Python 3.11:
  - Node.js 24 via `actions/setup-node`, Deno and Bun via `denoland/setup-deno` and `oven-sh/setup-bun`, all pinned by commit SHA;
  - `npx playwright install --with-deps chromium firefox webkit`;
  - `tox -e typescript_flightbox` with `WA_REQUIRE_ALL_STEPS=1`;
  - a second Node.js 22 run of the unit tests only.
  - No Hermes job (Open Questions).

### D14. Documentation

- **`reimplementations/typescript/README.md`:**
  - runtimes and versions;
  - an API walkthrough, run as a test;
  - the hook contracts, with the `crypto.getRandomValues` hook and the RNG warnings of the C README;
  - how to write a backend;
  - the per-primitive source, audit and timing table;
  - the secret-hygiene limits of D8;
  - measured throughput with each backend;
  - the licence note on bundling;
  - how to run the tests.
- **Encryptor specification, §10.** A "TypeScript profile" subsection after the Rust one, and a "TypeScript choice" column in the table of the notes for new reimplementations. Its number depends on the order in which the TypeScript and Go changes land (Open Questions). References to the old number are updated.
- **`CHANGELOG`** entry.

## Risks / Trade-offs

- [noble AES T-tables and BigInt X25519 and RSA leak timing] → Stated per primitive; the WebCrypto backend is recommended for AES and X25519; RSA only processes a masked encoding under a public exponent.
- [Secrets survive in bigints, GC copies and dependency internals] → Arena allocation and wiping where possible; the limits are listed in the README, not hidden.
- [`@noble/post-quantum` has no independent audit] → ML-KEM output is compared with the reference library under the same `m` on every run; a WebCrypto ML-KEM with injectable randomness does not exist.
- [Parity fails on an unspecified detail] → The parity test is wired early (task 9); each difference is a bug or a C-aligned choice that is recorded.
- [WebCrypto support differs between runtimes (Deno, Bun, older Safari)] → Known-answer probes at backend creation; the noble backend always works.
- [Throughput with the noble backend, about 60 MiB/s for EAX if the M4 figures carry over] → Measured and documented; WebCrypto backend for bulk.
- [The 4 GiB test is slow in CI] → It uses the WebCrypto backend under Node.js; the noble run of it is optional.
- [GPL-2.0-or-later in web bundles] → Open question; nothing is published.
- [The interop suite and vectors live under the C and Rust trees] → Read in place; a move is an open question.
- [Supply chain of npm development dependencies (Vitest, Playwright)] → Lockfile, install scripts disabled, audit, and no development dependency reaches the library's imports.

## Migration Plan

Purely additive: a new directory, a tox environment, a CI job, documentation, and a backward-compatible extension of the interop support module (C and Rust builds keep their identities). Rollback is a revert. There is no prerequisite beyond the Rust change's vector files and support module being in the tree, which they are.

## Open Questions

- **Motivation (assumption).** The repository names "JS" as an intended language, but documents no browser or Node.js product. If reach is the only goal, a WASM build of the Rust crate is cheaper and safer (D2). Implementing TypeScript assumes that independent verification and WASM-free environments matter.
- **Licence.** Is GPL-2.0-or-later acceptable for a library bundled into web applications, or should this package get a different licence or an exception?
- **Package name and publishing.** For example `@witnessangel/flightbox-encryptor`, together with a versioning policy. Nothing here depends on the answer.
- **Cryptoconf input with keys fetched from trustees** through `jsonrpc_api` in browsers, as the CLI tutorial's web gateways suggest: a later change.
- **Neutral location.** Should the vector files and the interop suite move to a neutral directory, with `WA_FLIGHTBOX_C_BUILD_DIR` renamed, now that three implementations use them?
- **§10 numbering.** It must be coordinated with `add-go-flightbox-encryptor`, which also adds a profile after Rust.
- **Hermes tier.** Is a React Native CI tier (for example a Hermes CLI run of the noble unit tests) wanted? It is best effort here.
- **Minimum Node.js version.** 22 leaves maintenance in April 2027 (date from the Node.js release schedule, not rechecked). Should the floor be 24 from the start?
