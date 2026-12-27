## 1. Specification texts

- [x] 1.1 In `docs/flightbox_specifications/flightbox_device_profile_specification.md` (design D11):
  - section 5: the RSA bullet becomes `3 <= e < 2^256` with `e` odd, citing FIPS 186-5, appendix A.1.1, criterion 1(b), and saying that this implies `e < n` for the moduli allowed, and that the lower bound stays 3;
  - section 8: `"public_exponent": bstr .size (1..32)`, with the comment "at most 256 bits";
  - section 7: the script refuses keys breaking section 5, and prints a `Warning:` line on stderr for each warning of the cryptoconf, the profile being written anyway;
  - section 3: a cryptoconf SHOULD follow sections 6.2 (chain length) and 6.4 (shards) of the encryptor specification, and loaders accept it either way.

  Verified by `pytest tests/test_flightbox_device_profile_export.py`, whose CDDL check (`_check_with_pycddl_if_available`, run when `pycddl` is installed) validates the exported profiles against the new CDDL.
- [x] 1.2 In `docs/flightbox_specifications/flightbox_encryptor_specification.md` (design D5, D6, D11):
  - section 6.2: a paragraph "Chain length", with the SHOULD of at most two successive `RSA_OAEP` layers, the counting rule of D5 and one example, and the rule that encryptors MUST NOT refuse a longer chain for this reason alone;
  - section 2.2: after "Each enclosing layer grows the bytes again", the growth factors of an `RSA_OAEP` layer and a reference to section 6.2;
  - section 6.4, "Shared secret" bullet: shards SHOULD be protected by different trustees, and exporters and `cryptoconf validate` SHOULD warn when the keys of a shard are all keys of another shard, keys being identified as in section 5.3;
  - section 10.1: "RSA moduli of 2048 to 4096 bits" becomes "RSA moduli of 2048 to 4096 bits, and public exponents below 2^256";
  - section 10.6, "Public keys" row: the C, Rust and Go cells say "e < 2^256" too;
  - section 11.2, `RSA_OAEP` row: device profiles and the MicroPython port also require `e < 2^256`, while wacryptolib keeps `3 <= e < n`.

  If `limit-cryptoconf-nesting-and-size` is implemented first, add these texts next to its own, without rewriting them. Verified by review against design D11, and by `grep -n "2^256"` in both specifications.

## 2. C port

- [x] 2.1 In `ports/reimplementations/c-language/src/primitives/wa_public_key_constraints.h`, add `WA_MAX_RSA_PUBLIC_EXPONENT_BITS` (`256u`), and make the comment of `wa_public_key_check_rsa` say `3 <= e < 2^256`. In `wa_public_key_check_rsa()` (`wa_public_key_constraints.c`), return `WA_STATUS_KEY_CONSTRAINT_VIOLATION` when `public_exponent_length > WA_MAX_RSA_PUBLIC_EXPONENT_BITS / 8u`, before the `e < n` test (design D1). Verified by 2.2.
- [x] 2.2 In `tests/unit/test_wa_public_key_constraints.c`, replace the `e = n - 2` acceptance by a rejection, and add:
  - `e = 2^256 - 1` (32 bytes `0xff`) accepted with the wacryptolib RSA-2048 modulus of the test, whose prime factors of 1024 bits can't divide it (not with the all-ones modulus, which shares the factors 3, 5, 17 and 257 with it);
  - `e = 2^256 + 1` (33 bytes) rejected;
  - a 33-byte exponent rejected with a 4096-bit modulus.

  Keep the tests of `e > n` and of a longer exponent. Verified by building and running the unit tests with both backends: `ports/reimplementations/c-language/build_and_test_all_backends.sh` in WSL, or `ctest` in a build directory, the new tests failing on the code before 2.1.

## 3. Rust port

- [x] 3.1 In `ports/reimplementations/rust/wa_flightbox/src/primitives/public_key_constraints.rs`, add `MAXIMUM_RSA_PUBLIC_EXPONENT_BITS: usize = 256`, and in `check_rsa_public_key()` return `violation()` when `public_exponent.len() > MAXIMUM_RSA_PUBLIC_EXPONENT_BITS / 8`, before the `e < n` test. Update its doc comment. Verified by 3.2.
- [x] 3.2 In `wa_flightbox/tests/backend_independent_primitives.rs`, turn the `modulus_minus_two` case into a violation, and add the cases of 2.2: 32 bytes of `0xff` accepted with the modulus of `rsa_key()`, `2^256 + 1` rejected, and a 33-byte exponent rejected under `EncryptorLimits::new(8, 64, 8192)`. Verified by `cargo test -p wa_flightbox` on Windows, and by `ports/reimplementations/rust/build_and_test_all_backends.sh` in WSL, the new cases failing on the code before 3.1. Done. Windows: `cargo test -p wa_flightbox` 109 passed, 1 ignored. WSL: `build_and_test_all_backends.sh`, through `tox -e rust_flightbox`, passes at `fd8b9be` (interop 3822 passed, 82 skipped) and again at `84d574d` (3971 passed, 167 skipped). The new cases were not run on the code before 3.1: the `modulus_minus_two` case was asserted as accepted there, so its reversed assertion fails on it (see the implementation notes).

## 4. Go port

- [x] 4.1 In `ports/reimplementations/go/internal/primitives/public_key_constraints.go`, add `maximumRSAPublicExponentBits = 256`, and in `CheckRSAPublicKey()` return `violation()` when `len(publicExponent) > maximumRSAPublicExponentBits/8`, before the `e < n` test. Update its doc comment. Verified by 4.2.
- [x] 4.2 In `internal/primitives/asymmetric_primitives_test.go`, `TestRSAPublicKeyConstraints`: "e = n - 2" expected refused, and the cases of 2.2 added, with the modulus of the primitive vector. Verified by `go test ./internal/primitives/` and `ports/reimplementations/go/build_and_test_go.sh`, the new cases failing on the code before 4.1.

## 5. Shared device profile samples

- [x] 5.1 In `ports/reimplementations/c-language/tests/unit/generate_device_profile_samples.py` (design D4):
  - replace the valid `rsa_large_coprime_exponent` by the rejected `rsa_exponent_of_2048_bits` (`e = n - 2`, `WA_STATUS_KEY_CONSTRAINT_VIOLATION`, at the location of the entry, as for the other key samples);
  - add the valid `rsa_exponent_of_256_bits` and the rejected `rsa_exponent_of_257_bits`, with assertions on their bit lengths, oddness and gcd with the modulus;
  - in `_get_rsa_keys_with_common_factor()`, give `rsa_exponent_sharing_large_factor` a 256-bit exponent, 3 times an odd 254-bit factor of a 2048-bit modulus, and assert `exponent.bit_length() <= 256`.

  Then run `python ports/reimplementations/c-language/tests/unit/generate_device_profile_samples.py` and `python ports/reimplementations/rust/test_vectors/generate_rust_test_vectors.py`. Verified by `pytest tests/test_rust_flightbox_test_vectors.py`, and by `git diff --stat` showing only `wa_device_profile_samples.h` and `device_profile_samples.json` regenerated, besides the generator.
- [x] 5.2 In Go, replace `TestRSALargeCoprimeExponentSample` by `TestRSAExponentOf256BitsSample`: it checks that the exponent of `rsa_exponent_of_256_bits` has 256 bits and passes `CheckRSAPublicKey`, compares `RawPublicOperation` with `math/big`, and wraps 100 bytes into 2 chunks. Also check that `rsa_exponent_of_2048_bits` fails to load with the key-constraint error. Verified by `go test ./...`.
- [x] 5.3 Add `rsa_exponent_of_257_bits` to the names required by `test_samples_cover_the_specified_rejections` (`ports/reimplementations/c-language/tests/interop/test_c_flightbox_rejections.py`). Verified by `tox -e c_flightbox`, `tox -e rust_flightbox` and `tox -e go_flightbox` (C unit tests over `wa_device_profile_samples.h`, Rust `tests/device_profile_samples.rs`, and the interop rejections on each build), and by `tox -e typescript_flightbox`, `tox -e java_flightbox` and `tox -e swift_flightbox` where their toolchains are installed, the bindings refusing the new rejected samples through the Rust library. Done (`77f057f`). In WSL: the C unit tests over `wa_device_profile_samples.h` pass in every build of `build_and_test_all_backends.sh` (run directly, see 10.2); `tox -e rust_flightbox` passes (Rust `tests/device_profile_samples.rs`, and the interop rejections on the Rust and C builds); the interop suite over the Go, Rust and C builds passes (3609 passed), and `build_and_test_go.sh` too, with go1.27.5. Bindings, in WSL on 2026-12-27: `tox -e java_flightbox` OK (Gradle build and tests, then the interop suite, 1356 passed, 298 skipped); `tox -e swift_flightbox` OK (85 Swift tests, interop 297 passed, 651 skipped, after `bcb86db`, which fixed a failure of change 8's new test, not of this change); `tox -e typescript_flightbox`: the native verdict test of the module counted 148 samples, the number before `e041e91` (150), so it failed on the 153 samples; `7602812` makes it expect 153, after which every step passes, the wasm-bindgen-test comparison of the verdicts with the native library and Vitest under Node.js 26 and 22, Deno and Bun included, except the two browser steps (Vitest in Chromium, Firefox and WebKit, and the page scenarios), whose Playwright browsers cannot start in this WSL (`libnspr4.so` missing: the system packages of `playwright install-deps` are not installed). With `WA_BUILD_ROOT` outside the source tree, the tsc step also failed (`Cannot find type definition file for 'node'`), the staged `tsconfig.json` having no `node_modules` above it; it passes with the default in-tree build root.

## 6. MicroPython port

- [x] 6.1 In `ports/reimplementations/micropython/src/cryptainer/flightbox_utilities_implementation.py`, add `MAX_RSA_PUBLIC_EXPONENT_BITS = 256` next to `MAX_RSA_KEY_LENGTH_BITS`, and in `_check_rsa_public_numbers()` raise `KeyConstraintError("RSA public exponent must have at most 256 bits")` when `e >= 1 << MAX_RSA_PUBLIC_EXPONENT_BITS`, after the type checks. Update its docstring: wacryptolib accepts larger exponents, the port does not. Verified by 6.2.
- [x] 6.2 In `tests/test_micropython_port.py`:
  - `_invalid_public_keys()`: add `(n, (1 << 256) + 1)` and `(n, n - 2)`;
  - `test_micropython_flightbox_rejects_invalid_public_keys_before_any_random_draw`: the extreme valid exponent becomes `e = (1 << 256) - 3` with `n = (1 << 2047) + 1` (the largest odd value below 2^256 coprime with that modulus);
  - `test_micropython_flightbox_rejections_are_the_same_under_each_interpreter`: the `rsa_max_exponent` case gets the same values, so that both interpreters accept it.

  Verified by `PYTHONPATH=src .tox/py313/Scripts/python.exe -m pytest tests/test_micropython_port.py`, and by `tox -e micropython_flightbox` for the MicroPython interpreter variant, the new invalid keys being accepted before 6.1.

## 7. Cryptoconf warnings in wacryptolib

- [x] 7.1 Add `get_cryptoconf_structure_warnings(cryptoconf) -> list` and `RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH = 2` to `src/wacryptolib/cryptainer/_analysis.py`, and export both from `wacryptolib.cryptainer` (design D5 to D7). The function runs `ensure_validated_cryptoconf()`, uses `get_trustee_id()`, and returns the shard and chain warnings in walk order. Verified by 7.2.
- [x] 7.2 Add `tests/test_wacryptolib_cryptoconf_warnings.py` with one test per scenario of the "Key identity", "shards sharing their keys" and "long RSA_OAEP chains" requirements of `specs/cryptostructure-validation/spec.md`. Add a test that no valid cryptoconf of `compatibility/cryptoconfs/` gives a warning, and one that an invalid cryptoconf raises `SchemaValidationError`. The tests match the locations, shard names, lengths and keys in the messages, not whole sentences. Verified by `PYTHONPATH=src .tox/py313/Scripts/python.exe -m pytest tests/test_wacryptolib_cryptoconf_warnings.py`.

## 8. CLI

- [x] 8.1 In `src/wacryptolib/cli.py`, `validate_cryptoconf()` and `summarize_cryptoconf()` log each warning of `get_cryptoconf_structure_warnings()` with `logger.warning("Cryptoconf file '%s': %s", ...)`, after the authenticity warning (design D8). `summarize_cryptoconf()` skips them for a non-dict, or when the function raises `SchemaValidationError`. If `limit-cryptoconf-nesting-and-size` is implemented, keep its size warnings before these. Change the comment of `SIMPLE_EXAMPLE_CRYPTOCONF` (design D9). Verified by 8.2.
- [x] 8.2 In `tests/test_wacryptolib_cli.py`, add tests for the scenarios of the "CLI cryptoconf warnings" requirement:
  - `cryptoconf validate` and `cryptoconf summarize` on a file with two shards on one `local_keyfactory` key, and on one with three chained `RSA_OAEP` layers: exit code 0 and one warning naming the file each;
  - an invalid cryptoconf whose shards share a key: exit code 2, and no shard warning;
  - `SIMPLE_EXAMPLE_CRYPTOCONF`, dumped to a file: `cryptoconf validate` logs the shard warning;
  - `encrypt` without a cryptoconf: the "INSECURE" warning and no shard or chain warning.

  Check that no existing test fails on new stderr lines. Verified by `PYTHONPATH=src .tox/py313/Scripts/python.exe -m pytest tests/test_wacryptolib_cli.py`.

## 9. Device profile exporter

- [x] 9.1 In `scripts/flightbox/export_device_profile.py` (design D1, D3, D10):
  - add `RSA_PUBLIC_EXPONENT_MAX_BITS = 256`, and in `check_raw_public_key_constraints()` raise `DeviceProfileExportError("RSA_OAEP public key has a public exponent of %d bits, above the %d bits of device profiles")` for a larger exponent;
  - give `export_device_profile()` the keyword argument `on_warning=None`, called with each warning of `get_cryptoconf_structure_warnings()` after `build_device_profile()` and before the file is written;
  - in `main()`, pass a function printing `Warning: <warning>` to stderr;
  - update the module docstring.

  Verified by 9.2.
- [x] 9.2 In `tests/test_flightbox_device_profile_export.py`:
  - `test_raw_public_key_constraints_of_device_profiles`: a 256-bit exponent is accepted, and a 257-bit one and `n - 2` are refused with "public exponent of";
  - `test_export_refuses_keys_outside_device_profile_constraints`: export from a pool holding a 257-bit exponent fails with status 1, an `Error:` line naming the keychain uid, and no file;
  - `check_device_profile_rules()`: assert `exponent_value.bit_length() <= 256`;
  - `main()` on a cryptoconf with two shards on one authenticator key, and on one with three chained `RSA_OAEP` layers: a `Warning:` line on stderr, status 0, and the same bytes as an export without `on_warning`;
  - the corpus exports of `test_export_cli_behaviour` keep an empty stderr.

  Verified by `PYTHONPATH=src .tox/py313/Scripts/python.exe -m pytest tests/test_flightbox_device_profile_export.py`.

## 10. CHANGELOG and checks

- [x] 10.1 Add to the "Development" section of `CHANGELOG`:
  - a **BREAKING** (unpublished flightbox trees) entry: the C, Rust, Go and MicroPython encryptors, and the TypeScript, Java and Swift bindings, refuse RSA public exponents of more than 256 bits (FIPS 186-5), and the exporter refuses them too;
  - an entry for the new warnings of `cryptoconf validate`, `cryptoconf summarize` and `export_device_profile.py`, and for `get_cryptoconf_structure_warnings()`.

  Verified by review.
- [x] 10.2 Run the whole check: `PYTHONPATH=src .tox/py313/Scripts/python.exe -m pytest tests/test_wacryptolib_cli.py tests/test_flightbox_device_profile_export.py tests/test_micropython_port.py tests/test_rust_flightbox_test_vectors.py tests/test_wacryptolib_cryptoconf_warnings.py`, then `tox -e c_flightbox,rust_flightbox,go_flightbox,micropython_flightbox`. Verified when all pass, and `openspec validate bound-rsa-exponent-and-warn-on-weak-profiles --strict` still passes. Done 2026-12-27. The pytest command passes on Windows (204 passed, 1 skipped). The tox environments were run in WSL (`84d574d`): `c_flightbox` as its `build_and_test_all_backends.sh` run directly, with `CMAKE_PREFIX_PATH` set to a local static utf8proc that tox does not pass (all builds pass); `rust_flightbox` OK; `go_flightbox` passes every step but govulncheck, which reports GO-2026-7038 in Go 1.27.4 (with go1.27.5 the whole `build_and_test_go.sh` passes); `micropython_flightbox` 138 passed, 3 skipped and 1 failure of `test_micropython_vendoring_patches_are_applied`, whose `git apply` cannot read a worktree created from Windows (exit 128), not a failure of the code; on Windows the same environment has only the known `test_micropython_vendored_copies_are_verbatim` failure (stale vendored `lib/hpke_x25519_seal.py`). `openspec validate bound-rsa-exponent-and-warn-on-weak-profiles --strict` passes.
