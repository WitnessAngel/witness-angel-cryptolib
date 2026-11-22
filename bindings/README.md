# Bindings over the Rust flightbox library

Apart from the Go reimplementation, languages other than C and Rust create cryptainers through a binding to the
Rust library of `reimplementations/rust/`, rather than through their own copy of the algorithm. Each binding wraps
the library's public API unchanged and is tested against the same shared fixtures, so that every binding produces
the bytes of the Rust library and its outputs are decrypted by wacryptolib.

| Binding | Directory | Mechanism | Status |
|---|---|---|---|
| TypeScript (browsers, Node.js, Deno, Bun) | [`typescript/`](typescript/README.md) | the Rust library compiled to WebAssembly (`wasm32-unknown-unknown`, `wasm-bindgen`) | implemented (OpenSpec change `add-typescript-flightbox-wasm-bindings`) |
| Java and Swift | not created yet | a C ABI layer over the Rust library | planned (OpenSpec change `add-java-swift-flightbox-bindings`) |

The encryptor specification describes each binding in its subsection "Bindings over the Rust library"
(`docs/flightbox_specifications/flightbox_encryptor_specification.md`).

## Conventions

Every binding follows these rules, so that they can be compared and tested in the same way:

- **Outputs are returned by each call.** A chunk call returns the payload ciphertext it produced, and finalization
  returns the rest of the payload ciphertext and the cryptainer document. The binding holds no file or stream of the
  caller, apart from optional helpers of its language (such as a file helper) built on top of these calls.
- **Randomness comes from the operating system or the platform**, through the binding's random source (for
  instance `crypto.getRandomValues` in JavaScript). A deterministic generator exists only in a test build, behind
  the cargo feature `test-support`, which is off by default; each binding's release checks prove that its release
  artifact does not contain it.
- **Errors carry the status names of section 5.5** of the encryptor specification ("Error categories"), such as
  `WA_STATUS_INVALID_PROFILE`, with the library's description and error location. Each binding maps every error
  category of the library, and fails to build when the library adds one.
- **The golden cases** of `golden_cases/cases.json` are reproduced byte for byte by every binding, in every
  runtime it supports, with the test build's deterministic generator.
- **The locked crate versions** shared with `reimplementations/rust/Cargo.lock` are the same: a binding with its
  own cargo workspace and lockfile checks them with `scripts/compare_locked_crate_versions.py`.

## Shared files

| Path | Purpose |
|---|---|
| `golden_cases/generate_golden_cases.py` | Generates `cases.json` by running the native Rust test driver (`wa_flightbox_test_driver encrypt-cryptainer --seed ...`, `WA_RUST_TEST_DRIVER`) on device profiles built with the interop suite's helpers |
| `golden_cases/cases.json` | The golden cases, a JSON list: `name`, `profile_cbor_base64`, `payload_base64`, `chunk_sizes`, `metadata_cbor_base64` (or `null`), `document_format` (`"json"` or `"cbor"`), `offloaded`, `seed`, `start_time`, `cryptainer_base64`, `payload_ciphertext_base64`, and optional fields a binding may ignore |
| `golden_cases/test_golden_cases_fresh.py` | Regenerates the cases into a temporary directory and compares them with `cases.json`, case by case |
| `tests/test_binding_outputs_decryption.py` | Decrypts with wacryptolib, under strict validation, the cryptainers that a binding wrote with platform randomness into `WA_BINDING_OUTPUTS_DIR`, as listed by its `manifest.json` (cryptainer file, optional payload file, SHA-256 of the payload) |
| `scripts/compare_locked_crate_versions.py` | Compares the versions of the crates common to `reimplementations/rust/Cargo.lock` and a given lockfile, naming each difference |

The golden cases cover every payload cipher (`AES_CBC`, `AES_EAX`, `CHACHA20_POLY1305`), every asymmetric cipher
(`RSA_OAEP`, `ECIES_X25519`, `ML_KEM_768`), Shamir shared secrets and nested symmetric layers, in both document
formats, inline and offloaded, with and without metadata. Each case lists the chunk sizes to replay it with (0, the
whole payload in one call, then 1, 16, 17 and 4099 bytes), all of which give the same bytes.

To regenerate them, from the repository root, after building the Rust host tools
(`cargo build -p wa_flightbox_host_tools` in `reimplementations/rust`), with wacryptolib importable:

```
PYTHONPATH=src python bindings/golden_cases/generate_golden_cases.py
PYTHONPATH=src python -m pytest bindings/golden_cases bindings/tests
```
