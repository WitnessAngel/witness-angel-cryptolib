## Why

Three review findings on device profiles and cryptoconfs were decided by the maintainer on 2026-12-25, as recommended:

- **C3-4 and RS3-4, RSA exponent.** The C, Rust and Go profile loaders, and the MicroPython port, accept an RSA public exponent of any size below the modulus. A 4096-bit exponent makes each RSA-OAEP chunk cost as much as a private key operation, which is slow on a microcontroller, and no genuine key has one: wacryptolib always generates `e = 65537`. FIPS 186-5 (appendix A.1.1, criterion 1(b)) requires "an odd positive integer such that 2^16 < e < 2^256", and NIST SP 800-56B Rev. 2 (section 6.2.1) requires `65537 <= e < 2^256` for RSA key establishment. The maintainer chose the upper bound: `e < 2^256`, so at most 256 bits.
- **RS3-4, chained `RSA_OAEP` layers.** Each `RSA_OAEP` layer that wraps the output of another one multiplies the key ciphertext size, by about 4 to 12 depending on the modulus size and the key ciphertext format. Section 2.2 of the encryptor specification only notes this growth. The maintainer chose a SHOULD of at most two such layers per chain, with an exporter warning, not a refusal.
- **RS3-6, shards on the same key.** Nothing warns when two shards of one shared secret are protected by the same trustee key. One trustee can then decrypt both shards, and the threshold means less than it says. The CLI's own default cryptoconf does this (`SIMPLE_EXAMPLE_CRYPTOCONF` in `src/wacryptolib/cli.py`). The maintainer chose a recommendation in section 6.4 of the encryptor specification, and warnings in the device profile exporter and the CLI.

## What Changes

- **BREAKING** (unpublished flightbox trees): device profile loaders refuse an `RSA_OAEP` public key whose exponent has more than 256 bits, with the key-constraint error. This covers the C (`wa_public_key_check_rsa`), Rust (`check_rsa_public_key`) and Go (`CheckRSAPublicKey`) ports, hence the TypeScript, Java and Swift bindings, which call the Rust library. The bound is fixed, not configurable. The lower bound stays `e >= 3`, odd.
- **BREAKING** (unpublished): the MicroPython port refuses such keys too, in `_check_rsa_public_numbers()`, with `KeyConstraintError`.
- `scripts/flightbox/export_device_profile.py` refuses such keys, as it refuses every key that embedded encryptors would refuse. The CPython library is unchanged: it still encrypts with any exponent below the modulus.
- The device profile specification states the bound in section 5 and in its CDDL (`public_exponent` of 1 to 32 bytes). Section 11.2 of the encryptor specification refers to it.
- The encryptor specification recommends at most two `RSA_OAEP` layers per chain (a SHOULD, in section 6.2). It defines the count: the `RSA_OAEP` layers that successively wrap the same key bytes, through shards, but not into the sub-chain of a symmetric key layer.
- Section 6.4 of the encryptor specification recommends that exporters and `cryptoconf validate` warn when two shards of one shared secret resolve to the same trustee key. A key is identified by its trustee identity, its resolved `keychain_uid` and its algorithm, as in section 5.3.
- A new library function lists these two warnings for a cryptoconf. The exporter prints each one as a `Warning:` line on stderr, and still writes the profile and exits with status 0. `cryptoconf validate` and `cryptoconf summarize` log each one as a warning, like their authenticity warning, with an unchanged exit code.
- The CLI's default cryptoconf is unchanged. `encrypt` does not run these checks, and already warns that this default is insecure.
- The shared device profile samples change. The valid sample `rsa_large_coprime_exponent` (`e = n - 2`) becomes a rejected one. New samples cover a 256-bit exponent (accepted) and a 257-bit one (rejected). The sample of an exponent sharing a large factor with the modulus gets an exponent of at most 256 bits, so that it still tests the gcd check.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `flightbox-device-profile`: new requirements for the exponent bound, on top of "Public key sanity constraints", whose `3 <= e < n` still holds; for the export script's refusal of keys outside the constraints; and for its warnings. The existing requirements are unchanged.
- `go-flightbox-encryptor`: "RSA public exponents" works with every exponent of up to 256 bits, instead of up to the modulus.
- `cryptostructure-validation`: new requirements for the warnings of `cryptoconf validate` and `cryptoconf summarize`, next to those of `limit-cryptoconf-nesting-and-size`.

`c-flightbox-encryptor` and `rust-flightbox-encryptor` are not touched: their loaders apply every rule of `flightbox-device-profile`, so the bound reaches them through it. The MicroPython port has no capability. Its rules are in section 10.1 of the encryptor specification, which this change updates.

## Impact

- C: `ports/reimplementations/c-language/src/primitives/wa_public_key_constraints.c` and `.h` (`wa_public_key_check_rsa`, a new `WA_MAX_RSA_PUBLIC_EXPONENT_BITS`), and `tests/unit/test_wa_public_key_constraints.c`.
- Rust: `ports/reimplementations/rust/wa_flightbox/src/primitives/public_key_constraints.rs` (`check_rsa_public_key`), and `wa_flightbox/tests/backend_independent_primitives.rs`.
- Go: `ports/reimplementations/go/internal/primitives/public_key_constraints.go` (`CheckRSAPublicKey`), and `asymmetric_primitives_test.go` (`TestRSAPublicKeyConstraints`, `TestRSALargeCoprimeExponentSample`).
- MicroPython: `ports/reimplementations/micropython/src/cryptainer/flightbox_utilities_implementation.py` (`_check_rsa_public_numbers`), and `tests/test_micropython_port.py`, the `rsa_max_exponent` case of the interpreter variant included.
- Shared vectors: `ports/reimplementations/c-language/tests/unit/generate_device_profile_samples.py`, which generates `wa_device_profile_samples.h` and, through `rust/test_vectors/generate_rust_test_vectors.py`, `rust/test_vectors/device_profile_samples.json`, read by the Rust and Go tests. The interop rejection tests (`tests/interop/test_c_flightbox_rejections.py`) run the samples on every build.
- CPython: `src/wacryptolib/cryptainer/_analysis.py` and `cryptainer/__init__.py` (the warning function), `src/wacryptolib/cli.py` (`validate_cryptoconf`, `summarize_cryptoconf`), and `scripts/flightbox/export_device_profile.py` (`check_raw_public_key_constraints`, `main`). Tests: `tests/test_wacryptolib_cli.py`, `tests/test_flightbox_device_profile_export.py`, and a new test module for the warning function.
- Docs: `docs/flightbox_specifications/flightbox_device_profile_specification.md` (sections 3, 5, 7 and 8), `docs/flightbox_specifications/flightbox_encryptor_specification.md` (sections 2.2, 6.2, 6.4, 10.1, 10.6 and 11.2), and `CHANGELOG`.
- Coordination: `limit-cryptoconf-nesting-and-size` adds a size warning to `cryptoconf validate`, and edits sections 5.1, 5.2 and 10.6 of the encryptor specification. This change uses the same output channel, and adds a separate paragraph and table row. Either change can be implemented first.

Out of scope:
- a lower bound `e > 2^16` (design D2);
- refusing long `RSA_OAEP` chains or same-key shards, in any encryptor;
- bounding the exponent in CPython's key import and encryption.
