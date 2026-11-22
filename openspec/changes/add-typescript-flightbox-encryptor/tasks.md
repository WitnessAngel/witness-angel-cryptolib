## 0. Prerequisite

- [ ] 0.1 Check that the Rust change's vector files (`reimplementations/rust/test_vectors/*.json`) and its implementation-aware interop support module are in the tree, and verify that `tox -e c_flightbox` and `tox -e rust_flightbox` pass. This change reads both in place.

## 1. Package skeleton

- [ ] 1.1 Create `reimplementations/typescript/` as laid out in design D1:
  - `package.json`: private, ESM, GPL-2.0-or-later, `engines.node >= 22`, the two `exports` entries;
  - `.npmrc` with `ignore-scripts`, `save-exact` and `engine-strict`;
  - a strict `tsconfig.json`, SPDX headers, a `.gitignore` for `node_modules/` and `dist/`.

  Install the four noble packages and the development dependencies at exact versions, and commit `package-lock.json`. Verify that `npm ci --ignore-scripts` then `npx tsc --noEmit` succeed on Windows and on Linux.
- [ ] 1.2 Write `scripts/check_library_imports.mjs` (design D1) and `scripts/check_dependencies.mjs`, with `advisory_waivers.json` (design D13). Verify:
  - each passes on the skeleton;
  - the import check fails after adding `import "node:fs"` to a file of `src/`;
  - the dependency check fails after adding a non-noble runtime dependency, naming it.
- [ ] 1.3 Write `test_vectors/generate_typescript_test_vectors.py`. It produces the splitmix64 stream and clock values (a transcription of `wa_test_support.c`), the metadata conversion cases, and the large-payload expectations (behind a flag), and a pytest check regenerates and compares them. Set up Vitest to read these files and the Rust vector files in place. Verify that the check passes, and fails after a hand edit of the file.

## 2. Errors, hooks, arena and value tree

- [ ] 2.1 Implement `errors.ts`, `platform_hooks.ts` and `limits.ts`:
  - `errors.ts`: `FlightboxError`, the 17 kinds named after `WA_STATUS_*`, the C descriptions, locations and `cause`;
  - `limits.ts`: the C default limits, and the refusal of a CBOR depth above 64.

  Verify unit tests on the description of every kind, on the refusal of a depth of 65, and on the wrapping of hook exceptions into `RANDOMNESS_FAILURE`.
- [ ] 2.2 Implement `secret_arena.ts` (design D8). Verify, with a test that keeps references to the old backing buffers, that growth and release leave only zeros behind.
- [ ] 2.3 Implement `value_tree.ts`, `document_tree_constraints.ts` and `metadata_conversion.ts` (design D7). Verify unit tests:
  - conversion of a `Map` and of a plain object;
  - the keys `"10"`, `"9"`, `"__proto__"` and `"constructor"` kept as ordinary keys, with `Object.prototype` unchanged;
  - `1.5`, `2 ** 53`, `NaN`, `Date` and bigints outside int64 rejected with their locations;
  - `-(2n ** 63n)` accepted;
  - keyword maps rejected;
  - the lone surrogate U+D800 rejected;
  - the depth limit;
  - a caller mutation after creation not affecting the tree.

## 3. Codecs

- [ ] 3.1 Implement `utf8_codec.ts` (an encoder, and a strict decoder refusing overlongs, surrogates and truncation) and `base64_encoder.ts`, writing into byte buffers. Verify the RFC 4648 section 10 vectors, encoding across segment boundaries, and decoder rejections on the invalid cases of the WA-CBOR specification vectors.
- [ ] 3.2 Implement `extended_json_writer.ts` (design D7: bytes only, code point key order, `", "` and `": "` separators, lowercase `\uXXXX`, surrogate pairs, `$binary`, `$uuid`, flushing to a sink). Verify:
  - every Extended JSON expected output of `writer_expected_outputs.json`;
  - the keys U+E000 and U+1F600 written `"\ue000"` then `"\ud83d\ude00"`, in that order;
  - the metadata text U+0043 U+0061 U+0066 U+00E9 U+0020 U+2615 written as `"Caf\u00e9 \u2615"`.
- [ ] 3.3 Implement `wacbor_deterministic_writer.ts` and `document_serialization.ts` (dispatch by format, `cryptainerSuffix()`). Verify every WA-CBOR expected output of `writer_expected_outputs.json`, and the deterministic vectors of section 10 of the WA-CBOR specification.
- [ ] 3.4 Implement `wacbor_subprofile_decoder.ts` and the metadata decoding entry (the accepted, unsupported and invalid classes, duplicate keys, keyword maps, the depth limit). Verify every vector of `wacbor_specification_vectors.json` with its expected verdict and category.
- [ ] 3.5 Add fast-check property tests for the decoder: arbitrary bytes, and mutations of the specification vectors. Verify that 100000 runs end only in values or `FlightboxError`s, without a hang, and that a seeded deliberate bug (a missing bounds check) is found.

## 4. Backend interface and conformance suite

- [ ] 4.1 Confirm, from the current noble documentation and sources at the locked versions, the APIs that design D3 assumes:
  - `cbc` with `disablePadding`;
  - the counter width of `ctr`;
  - `chacha20` with its counter argument and its overflow behaviour;
  - `poly1305.create`;
  - `x25519.scalarMult` on low-order points;
  - `ml_kem768.encapsulate(publicKey, m)`.

  Record the answers in the README draft, and update design D3 if an API differs. Verify with a scratch test per item, kept as unit tests.
- [ ] 4.2 Write `backend/crypto_backend.ts` (the interface and contract of design D3, with TSDoc), and the generic conformance suite in `tests/conformance/` (vectors of `backend_conformance_vectors.json`, multi-call streaming, counter wraparound). Verify that the suite compiles, and that a deliberately wrong test backend fails every case.

## 5. noble backend

- [ ] 5.1 Implement `backend/noble_backend.ts`, and `primitives/chacha20_poly1305_stream.ts` with 64-bit length fields and the RFC 8439 limit, testable through a test-only counter offset. Verify:
  - the conformance suite passes;
  - the ChaCha20-Poly1305 output for multi-call inputs equals the RFC 8439 vector;
  - the limit test gives `INVALID_ARGUMENT`.

## 6. WebCrypto backend

- [ ] 6.1 Implement `backend/webcrypto_backend.ts` (design D3):
  - CBC block chaining, with the padding block dropped;
  - CTR with `length: 128`;
  - X25519 through a PKCS#8-wrapped non-extractable key, and `deriveBits` against u = 9 for the public key;
  - known-answer probes at creation.

  Verify:
  - the conformance suite passes under Node.js;
  - the backend is byte-identical to the noble one on the primitive vectors;
  - a stubbed `crypto.subtle` without X25519 makes creation fail with `UNSUPPORTED_FEATURE` naming X25519.

## 7. Composite primitives

- [ ] 7.1 Implement `pkcs7.ts`, `aes_cmac.ts` and `aes_eax.ts` over the backend. Verify SP 800-38B and the EAX vectors of `primitive_vectors.json` on both backends, and equality of the streamed and one-shot outputs for chunkings 1, 15, 16, 17 and 4099.
- [ ] 7.2 Implement `raw_rsa_bigint.ts` (conversion through 32-bit words, no hex strings) and `rsa_oaep_sha512.ts` (chunking, zero left-padding). Verify:
  - the raw RSA vectors;
  - the OAEP vectors under fixed seeds;
  - the 121-byte chunking of the spec;
  - an input not below the modulus refused with `INVALID_ARGUMENT`.
- [ ] 7.3 Implement `hkdf_sha256.ts` and `hpke_base_seal.ts` (X25519 and ML-KEM-768 KEMs, the portable all-zero check). Verify RFC 5869, RFC 9180 A.2.1 at sequence 0, and the HPKE ML-KEM-768 vectors of the vector files, on both backends.
- [ ] 7.4 Implement `shamir_gf128.ts` (masked 32-bit word arithmetic, design D9) and `uuid0.ts`. Verify the shard vectors against pycryptodome, a test-only recombination at threshold 2 of 3, UUID0 with and without a clock, and a grep-based test that the multiplication has no `if` or table index on operand bits.

## 8. Device profile and encryptor core

- [ ] 8.1 Implement `device_profile/` (loader, public key constraints with the RSA GCD on BigInt and the ML-KEM modulus check, cryptoconf validation with its locations and the mandatory root `keychain_uid`, refusal of signatures). Verify:
  - every sample of `device_profile_samples.json` and every corpus profile accepted;
  - every invalid sample rejected with the expected category and location;
  - the missing-public-key location `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`.
- [ ] 8.2 Add fast-check property tests of the profile loader, on mutated corpus profiles. Verify 50000 runs without a foreign exception or a hang.
- [ ] 8.3 Implement `encryptor/` (key cipher layers depth first in section 6.8 order, the payload pipeline in 64 KiB slices, inline segments and offloaded sinks, cryptainer assembly in both formats, the legacy `payload_signatures` rule, the failed state, the overlap flag, wiping into the arena). Verify unit tests:
  - chunking equivalence;
  - an empty payload through `AES_CBC` then `AES_EAX`;
  - overlapping calls giving `WRONG_STATE`;
  - a sink rejection followed by `WRONG_STATE`;
  - a chunk after finalization;
  - the recording hook seeing only zeros after finalization and after an abort;
  - no secret (raw or base64) in the outputs.
- [ ] 8.4 Implement `index.ts` (the API of design D6) and `web_streams_adapter.ts`. Verify:
  - the README walkthrough runs as a test;
  - the adapter gives the same bytes as the chunk API under deterministic hooks;
  - `check_library_imports` still passes.

## 9. Host tools and parity

- [ ] 9.1 Implement `tools/deterministic_test_hooks.ts` and `tools/wa_flightbox_test_driver.ts` (every subcommand, the JSON outputs, exit codes and status names of the C driver, `@FILE` arguments, `build-info` with the implementation, backend, runtime and formats of design D11). Verify against the C driver:
  - each subcommand's output on the same inputs;
  - usage errors with exit code 2.
- [ ] 9.2 Implement `tools/wa_flightbox_encrypt_file_cli.ts` and `file_outputs.ts` (C options, output naming with suffix normalization, `--force` replacing only once complete, refusal of outputs that are inputs, payload file written first, cleanup on failure, stdin). Verify unit tests:
  - `Clip.CRYPT` gives `Clip.crypt.cbor`;
  - an existing output is refused without `--force`;
  - a failure leaves no file behind.
- [ ] 9.3 Write `build_and_test_all.sh` up to the tool directories (one per runtime found and backend, with `wa_flightbox_js_runtime.txt`), writing `$WA_BUILD_ROOT/interop_build_dirs.txt`. Extend `c_flightbox_interop_support.py` (`.mjs` tools started through the runtime file; a build identity of implementation, backend and runtime). Verify that the parity test passes with C, Rust and the Node.js tool directories on the parity profiles, in both formats, inline and offloaded.

## 10. Interoperability suite

- [ ] 10.1 Run the whole interop suite against every TypeScript tool directory, with C and Rust builds present. Verify that every test not about a C-only build option or allocator diagnostics runs and passes, and that `tox -e c_flightbox` and `tox -e rust_flightbox` still pass unchanged.
- [ ] 10.2 Add interop tests specific to this implementation, where the existing ones do not cover a spec scenario:
  - metadata from bigints decoded by wacryptolib as `-9223372036854775808`;
  - conversion of TypeScript cryptainers with `flightbox convert-format`.

  Verify that they pass.

## 11. Runtimes, browsers and large payloads

- [ ] 11.1 Configure Vitest browser mode with `@vitest/browser-playwright` for Chromium, Firefox and WebKit, and run the unit and conformance suites there on both backends. Add the browser parity test (design D12). Verify that it passes in all three engines.
- [ ] 11.2 Run the tool directories under Deno and Bun. Verify:
  - the six cryptainers of the "Same output on every runtime" scenario are byte-identical;
  - the WebCrypto backend is created on each runtime, or the README records which algorithm is missing there.
- [ ] 11.3 Add `tests/large_payload/`. Verify that each passes:
  - 2 GiB offloaded under `--max-old-space-size=64` with 64 KiB and 256 MiB chunks, with the `arrayBuffers` bound;
  - 2^32 + 17 bytes through `CHACHA20_POLY1305` then `AES_EAX`, against the pycryptodome expectations;
  - the 768 MiB inline Extended JSON cryptainer.

## 12. CI, tox and documentation

- [ ] 12.1 Complete `build_and_test_all.sh` (design D13) and add the `typescript_flightbox` tox environment. Verify:
  - `tox -e typescript_flightbox` passes locally;
  - with `WA_REQUIRE_ALL_STEPS=1` and Deno uninstalled, it fails, naming the missing runtime.
- [ ] 12.2 Add the `typescript-flightbox` CI job (design D13, actions pinned by SHA). Verify that it passes on a pushed branch, and that the Node.js 22 unit run passes.
- [ ] 12.3 Write `reimplementations/typescript/README.md` (design D14), with throughput measured on each backend. Verify that its example runs as a test, and that every claim in its timing table cites a source or a measurement.
- [ ] 12.4 Add the "TypeScript profile" subsection to section 10 of the encryptor specification, numbered after whatever profiles have landed. Add the "TypeScript choice" column to the notes for new reimplementations, update references to the renumbered subsection, and add the CHANGELOG entry. Verify, with a grep, that no reference points to the old number.

## 13. Final validation

- [ ] 13.1 Verify that `openspec validate add-typescript-flightbox-encryptor --strict` passes, that every spec scenario maps to a passing test (a checklist in the PR), and that `tox -e c_flightbox`, `tox -e rust_flightbox` and `tox -e typescript_flightbox` pass together.
