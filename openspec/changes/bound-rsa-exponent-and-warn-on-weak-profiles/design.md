## Context

See proposal.md (Why) for the three findings.

**RSA public key checks.** Four functions check an RSA public key before any encryption, with the same rules: no leading zero byte, a modulus of 2048 bits to a maximum (4096 by default), odd modulus and exponent, `3 <= e < n`, and `gcd(n, e) = 1`.
- C: `wa_public_key_check_rsa()` (`ports/reimplementations/c-language/src/primitives/wa_public_key_constraints.c:110-139`). It tests `e < n` at lines 131-133 by comparing lengths, then bytes. The device profile loader calls it (`wa_device_profile_decoding.c:148`). The review calls this function `check_rsa_public_key`, which is its Rust name.
- Rust: `check_rsa_public_key()` (`ports/reimplementations/rust/wa_flightbox/src/primitives/public_key_constraints.rs:80-111`), with `e < n` at line 104. The profile loader (`encoding/device_profile.rs:380`) and `internals::check_public_key()` call it. The TypeScript, Java and Swift bindings call the Rust library and have no key checks of their own: nothing under `ports/bindings/` reads a public exponent.
- Go: `CheckRSAPublicKey()` (`ports/reimplementations/go/internal/primitives/public_key_constraints.go:27-58`).
- MicroPython: `_check_rsa_public_numbers(n, e)` (`ports/reimplementations/micropython/src/cryptainer/flightbox_utilities_implementation.py:155-166`), on integers read from its keystore data, next to `MAX_RSA_KEY_LENGTH_BITS = 4096`.

Under these, the crypto backends only require `len(e) <= len(n)` (wolfCrypt, `wa_crypto_backend_wolfcrypt.c:461`, and the Rust wolfCrypt backend), or nothing (mbedTLS, `crypto-bigint`, `math/big`).

**CPython.** `_check_rsa_encryption_key()` (`src/wacryptolib/cipher.py:268-281`) and the fallback backend's `_check_rsa_public_numbers()` accept any odd `e` with `3 <= e < n`. Keys are generated with `e = 65537`. The exporter `scripts/flightbox/export_device_profile.py` loads each PEM key with wacryptolib, then checks its raw form against section 5 of the device profile specification (`check_raw_public_key_constraints()`, lines 123-141), and its docstring promises to refuse "keys that embedded encryptors would refuse". It has no warnings today: it prints `Error: ...` to stderr, or `Device profile written to ...` to stdout (`main()`).

**Tests of large exponents.** Each port tests the largest accepted exponent, `n - 2`:
- C `test_wa_public_key_constraints.c:55-63`, Rust `backend_independent_primitives.rs:343-348`, and Go `TestRSAPublicKeyConstraints` ("e = n - 2");
- the valid shared sample `rsa_large_coprime_exponent` (`generate_device_profile_samples.py:188-191`), run by the C unit tests, the Rust and Go tests through `rust/test_vectors/device_profile_samples.json`, and the interop suite on every build. Go's `TestRSALargeCoprimeExponentSample` also wraps a key with it;
- MicroPython: `e = 2^2047 - 1` with `n = 2^2047 + 1`, in-process and in the `rsa_max_exponent` case of `test_micropython_flightbox_rejections_are_the_same_under_each_interpreter`.

The rejected sample `rsa_exponent_sharing_large_factor` uses an exponent of about 1027 bits (`_get_rsa_keys_with_common_factor()`). The tests of small common factors use exponents of 1 or 2 bytes.

**Cryptoconf analysis.** `cryptainer/_analysis.py` walks cryptoconfs and cryptainers (`gather_trustee_dependencies()`), with `get_trustee_id()` of `_base.py`. The exporter has its own walk (`iter_asymmetric_key_cipher_layers()`) and trustee identity (`get_trustee_identity()`). In `cli.py`, `validate_cryptoconf()` and `summarize_cryptoconf()` log `_get_cryptoconf_authenticity_warning()` with `logger.warning("Cryptoconf file '%s': %s", ...)`. That goes through the root logger, which `click_log` sends to stderr. `encrypt` does not call it.

**The CLI default cryptoconf.** `SIMPLE_EXAMPLE_CRYPTOCONF` (`cli.py:125-155`) has one `RSA_OAEP` layer, then a shared secret of threshold 1 with two shards. Each shard has one `RSA_OAEP` layer of the `local_keyfactory` trustee, without `keychain_uid`. Both shards are thus on the same key, which the comment "Beware, same trustee for the 2 shards, for now" admits. `encrypt` uses it when no cryptoconf is given, after logging "No cryptoconf provided, defaulting to simple and INSECURE example cryptoconf".

**Corpus.** A probe over the 62 valid cryptoconfs of `compatibility/cryptoconfs/` (the D5 count, and the D6 inclusion rule) found none with more than two chained `RSA_OAEP` layers, nor with shards sharing their keys.

## Goals / Non-Goals

**Goals:**
- One exponent bound, the same in every port and in the exporter, so that all of them still accept exactly the same keys.
- Warnings computed once, in the library, and shown by the exporter and the CLI.
- No warning for the corpus and the cryptoconfs of the test suite, so that warnings stay meaningful.

**Non-Goals:**
- Refusing long chains or same-key shards anywhere, as the maintainer decided.
- Changing what CPython encrypts or decrypts.
- Warnings in `cryptoconf generate-simple` and in `encrypt`.

## Decisions

### D1. The bound: `e < 2^256`, at most 32 bytes

FIPS 186-5, appendix A.1.1, criterion 1(b): "The exponent e shall be an odd positive integer such that: 2^16 < e < 2^256." NIST SP 800-56B Rev. 2, section 6.2.1, which covers RSA key establishment, hence RSA-OAEP: "65,537 <= e < 2^256". Both have the same upper bound, which this change takes.

Leading zero bytes are already refused, so `e < 2^256` is the same as `len(public_exponent) <= 32`. Each port tests the length, before the `e < n` test:
- C: `WA_MAX_RSA_PUBLIC_EXPONENT_BITS` (`256u`) in `wa_public_key_constraints.h`, and `if (public_exponent_length > WA_MAX_RSA_PUBLIC_EXPONENT_BITS / 8u)` in `wa_public_key_check_rsa()`;
- Rust: `const MAXIMUM_RSA_PUBLIC_EXPONENT_BITS: usize = 256` next to `MINIMUM_RSA_MODULUS_BITS`, and `public_exponent.len() > MAXIMUM_RSA_PUBLIC_EXPONENT_BITS / 8`;
- Go: `maximumRSAPublicExponentBits = 256` next to `minimumRSAModulusBits`;
- MicroPython: `MAX_RSA_PUBLIC_EXPONENT_BITS = 256`, and `e < (1 << MAX_RSA_PUBLIC_EXPONENT_BITS)` in `_check_rsa_public_numbers()`, after its type checks. The message is "RSA public exponent must have at most 256 bits", with `KeyConstraintError`;
- exporter: `RSA_PUBLIC_EXPONENT_MAX_BITS = 256`, and `DeviceProfileExportError("RSA_OAEP public key has a public exponent of %d bits, above the %d bits of device profiles")`.

The error is the existing key-constraint error, with the existing location of the entry. The `e < n` test stays. The 2048-bit minimum modulus makes it redundant, but it costs nothing and states the rule. The doc comments that say `3 <= e < n` now say `3 <= e < 2^256`. The comment of `WA_RSA_LIMB_COUNT` ("enough for any modulus or exponent accepted (e < n)") stays true. The gcd buffers keep the size of the modulus.

The bound is a constant, not a limit of `EncryptorLimits` like the maximum modulus size. The modulus limit exists because a device may not afford RSA-4096. No device needs exponents above 256 bits, and a configurable bound would let ports accept different keys.

Alternatives:
- 64 bits, the review's other option. Rejected by the maintainer. It has no standard behind it, and some HSMs and libraries allow larger random exponents within FIPS.
- `e <= 65537` or `e` in {3, 65537}. Rejected: FIPS allows random exponents, and such keys are valid.

### D2. No lower bound `e > 2^16`

The checks keep `e >= 3`, odd. Recommended, and not part of the decision:
- the FIPS and SP 800-56B lower bounds are criteria for key generation. These checks validate public keys made elsewhere;
- with OAEP, a small exponent has no known weakness. The small-exponent attacks target textbook RSA and PKCS#1 v1.5;
- `e = 3` is in the tests of every port (`odd_modulus(...)` with `[3]` in Rust and Go, the sample `rsa_2048_bits_exponent_3`, the backend conformance vector `wa-flightbox-rsa-2048`, MicroPython's `rsa_max_modulus`). A lower bound would change all of them, and refuse keys that wacryptolib encrypts with.

wacryptolib only generates `e = 65537`, so a later change can still add the lower bound at little cost.

### D3. Scope across ports

- C, Rust and Go, and through Rust, the TypeScript, Java and Swift bindings: the bound of D1.
- MicroPython: the same bound, as the caller chose. The port reads `(n, e)` integers from its own keystore data, not device profiles. Its RSA operation is the slowest of all ports, on microcontrollers. It already caps the modulus at 4096 bits like device profiles. Section 10.1 of the encryptor specification lists the bound with the modulus range.
- Exporter: refuses such keys. Recommended: the script's rule is to refuse at export what embedded encryptors refuse, so that a bad key is found by the person exporting, not in the field. A warning would let it write a profile that every embedded encryptor rejects.
- CPython library: unchanged. It runs on machines where a large exponent costs milliseconds. Refusing such keys at encryption or at `foreign-keystore import` would break keystores that work today, for no security gain. Section 11.2 keeps `3 <= e < n` for wacryptolib, and says that device profiles and the MicroPython port also require `e < 2^256`.

### D4. Shared vectors

In `generate_device_profile_samples.py`:
- the valid `rsa_large_coprime_exponent` (`e = n - 2`) becomes the rejected `rsa_exponent_of_2048_bits`, with `WA_STATUS_KEY_CONSTRAINT_VIOLATION` at the location of the entry;
- new valid sample `rsa_exponent_of_256_bits`: the 2048-bit modulus of `make_rsa_public_key(2048)`, and the largest odd integer below 2^256 coprime with it, from `2^256 - 1` down;
- new rejected sample `rsa_exponent_of_257_bits`: the same modulus, and the first odd integer from `2^256 + 1` up coprime with it. Only the bound is then broken;
- `rsa_exponent_sharing_large_factor` gets an exponent of 256 bits, so that it still fails on the gcd and not on the bound. It is 3 times an odd 254-bit factor, and the modulus is that factor times an odd factor sized for a 2048-bit product. The assertions of `_get_rsa_keys_with_common_factor()` add `exponent.bit_length() <= 256`.

Then `wa_device_profile_samples.h` and `rust/test_vectors/device_profile_samples.json` are regenerated. `test_samples_cover_the_specified_rejections` requires `rsa_exponent_of_257_bits`. The backend conformance vectors (`e = 65537` and `e = 3`) do not change. MicroPython has no shared vectors for keys: its tests build their own.

### D5. RSA_OAEP chains: what is counted

Two layers compound when one wraps the output of the other. In a `key_cipher_layers` list, layer *k* encrypts the serialization of layer *k - 1* (encryptor specification, section 6.2). A shared secret splits its input into shards of about the same size, and each shard's chain continues from there. A symmetric key layer returns a one-shot cipherdict of its input, so the count goes on in the list holding it. Its own sub-chain wraps a fresh 32-byte symkey, so it starts from zero. The count is thus a walk with a counter: `+1` per `RSA_OAEP` layer, the current value passed into each shard, and `0` passed into the sub-chain of a symmetric layer.

Only `RSA_OAEP` counts. One RSA-OAEP layer turns each 60-byte chunk into a `k`-byte chunk: a factor of about 4.3 (RSA-2048) to 8.5 (RSA-4096) in WA-CBOR, and 5.7 to 11.4 in Extended JSON, with its 4/3 expansion. `ECIES_X25519` adds 48 bytes, and `ML_KEM_768` 1104 bytes, plus the 4/3 expansion in Extended JSON. These grow slowly, and the size bound of `limit-cryptoconf-nesting-and-size` covers them.

The maximum is 2, the "one or two" of the decision. With two layers, the sizes measured in that change stay below 2.1 MB for RSA-4096 and 1 KB of metadata. The CLI default reaches 2.

One warning is given per layer bringing the count to 3, so a long chain gives one warning, and each shard of a shared secret placed after two layers gives its own. The warning names the length of the longest chain through that layer, found by the same walk.

### D6. Shards sharing their keys

A key is (trustee identity, resolved `keychain_uid`, `key_cipher_algo`). This is the lookup key of section 5.3 of the encryptor specification, `get_trustee_id()` in the library, and the entry identity of device profiles:
- `authenticator`: its `keystore_uid`, with the layer's `keychain_uid`, else the root one;
- `local_keyfactory`: the trustee type alone, so two shards on the local keyfactory differ only by their keychain uid or algorithm;
- `jsonrpc_api`: its `jsonrpc_url`;
- without a root `keychain_uid` (allowed outside device profiles), layers without their own fall back to one value drawn at encryption. They get a single placeholder, so they have the same key.

The keys of a shard are the keys of every asymmetric layer of its chain, nested symmetric layers and shared secrets included. Two shards share their keys when the keys of one are all keys of the other. Whoever holds the keys of the larger set can then decrypt both shards, and the threshold counts that trustee twice. For a shard with a single asymmetric layer, the usual case, which `cryptoconf generate-simple add-key-shard` builds, this is "the same key". Inside one shared secret, shard *j* is reported with the first shard *i* < *j* it shares its keys with, so *n* shards on one key give *n - 1* warnings, not *n(n - 1)/2*. Nested shared secrets are checked the same way, each on its own shards.

For a nested shared secret inside a shard, the rule is conservative: its threshold may let fewer keys than the whole set open it. This can miss a weakness, but does not report one that is not there.

Alternatives:
- Any key in common. Rejected: shards "A then B" and "A then C" share a custodian on purpose, and no trustee alone can decrypt both.
- Equal sets only. Rejected: it misses shard "A" next to shard "A then B", whose holders can decrypt both.
- Same trustee, whatever the keychain uid and algorithm. The trustee is the real holder: an authenticator holds every keypair of its keystore, under one passphrase. But the decision is about keys, and this would flag cryptoconfs that use per-recording keychains of one authenticator on purpose. Left as an open question.

### D7. One library function

`get_cryptoconf_structure_warnings(cryptoconf) -> list[str]`, in `src/wacryptolib/cryptainer/_analysis.py`, exported by `wacryptolib.cryptainer`. It runs `ensure_validated_cryptoconf()` first, so it raises `SchemaValidationError` on an invalid cryptoconf, and it validates nothing twice for a tagged one. It returns the warnings in walk order, depth first in cryptoconf order: for each payload cipher layer, the chain warnings and the shard warnings as their layers come. `RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH = 2` is exported with it.

Locations are relative to the cryptoconf root, written like the error locations of the C, Rust and Go loaders without their `cryptoconf.` prefix: `payload_cipher_layers[0].key_cipher_layers[1].key_shared_secret_shards[0].key_cipher_layers[0]`. Keys are written as `<key_cipher_algo> key of keychain <uid> of trustee <get_trustee_id()>`, with `the cryptainer's keychain` when the uid is drawn at encryption. The messages:
- `key_shared_secret_shards[1] of the shared secret at payload_cipher_layers[0].key_cipher_layers[1] only uses keys that key_shared_secret_shards[0] uses too (RSA_OAEP key of keychain ... of trustee local_keyfactory), so whoever can decrypt one of these shards can decrypt both`;
- `3 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[2], more than the recommended maximum of 2, and each one multiplies the size of its key ciphertext by 4 to 12`.

The text is not normative: the specs fix what each warning names, not its wording.

The exporter imports this function, as it imports `check_cryptoconf_sanity()` today. Its own `get_trustee_identity()` and walk stay, for the entries it writes. Alternatives: two functions returning structured findings, formatted by each caller. Rejected: both callers want the same text, and a structured API would be public for no user.

### D8. CLI output

`validate_cryptoconf()` calls the function after `check_cryptoconf_sanity()` succeeds, and after the authenticity warning. It logs each warning with the same call as the authenticity warning: `logger.warning("Cryptoconf file '%s': %s", cryptoconf_file_name, warning)`. `summarize_cryptoconf()` does the same after printing the summary, for a dict, and logs nothing more when the function raises `SchemaValidationError`, since `summarize` has never validated. Exit codes do not change.

This is the channel of the size warnings of `limit-cryptoconf-nesting-and-size` (its design D9: logged at warning level by `cryptoconf validate`, the exit code not affected). Implemented after it, `validate_cryptoconf()` logs in this order: valid file, authenticity warning, size warnings, then these warnings. Implemented first, this change adds its call after the authenticity warning, and the other change adds its own before it. The two warnings overlap little: the size estimate depends on key sizes and formats, and the chain count only on the structure. A cryptoconf with 3 chained `RSA_OAEP` layers can give both.

`encrypt` does not compute them: the other change gives it hard limits, and these are advice for whoever writes cryptoconfs.

### D9. The CLI default cryptoconf

`SIMPLE_EXAMPLE_CRYPTOCONF` stays as it is, and nothing is suppressed for the local keyfactory. Recommended:
- `encrypt` does not compute these warnings (D8), so its default gives no new output. It keeps its single "INSECURE" warning, which says more: everything there is on the local machine;
- the warning is right about that cryptoconf. Two shards on the same local key protect nothing more than one. A user cryptoconf with two shards on the local keyfactory, and the same keychain, is the same mistake, and should be reported;
- changing the default would change the cryptainers that `encrypt` writes without a cryptoconf, and the tests that summarize them, to fix a sample flagged as insecure already. Two keychain uids on one machine would silence the warning without making the cryptoconf safer.

Its comment changes from "Beware, same trustee for the 2 shards, for now" to say that both shards use the same key, and that `cryptoconf validate` would warn about it. A CLI test runs `cryptoconf validate` on it, dumped to a file, and checks the shard warning: the warning then guards its own example.

### D10. Exporter output

`export_device_profile()` gets a keyword argument `on_warning=None`, a callable. After `build_device_profile()` succeeds, and before the output file is written, it calls it with each warning of D7. `main()` passes a function that prints `Warning: <warning>` to stderr. A warning changes neither the bytes written nor the exit status. On a later error, such as an existing output, the warnings are already printed and the `Error:` line follows: they are true of the cryptoconf anyway. Without `on_warning`, callers get no warnings, as today.

### D11. Specification texts

- Encryptor specification, section 6.2: a paragraph "Chain length". A cryptoconf SHOULD NOT have more than two `RSA_OAEP` layers that successively wrap the same key bytes, counted as in D5. Exporters and validators SHOULD warn above it, and encryptors MUST NOT refuse it for this reason alone. Section 2.2, after "Each enclosing layer grows the bytes again", refers to it with the factors of D5.
- Section 6.4, "Shared secret" bullet: shards SHOULD be protected by different trustees. Exporters and `cryptoconf validate` SHOULD warn when the keys of one shard are all keys of another shard, keys being identified as in section 5.3 (D6).
- Section 10.1: the MicroPython port refuses RSA exponents of more than 256 bits. Section 10.6, "Public keys" row: the C, Rust and Go choices add "e < 2^256". Section 11.2, `RSA_OAEP` row: device profiles and the MicroPython port also require `e < 2^256` (device profile specification, section 5). wacryptolib keeps `3 <= e < n`.
- Device profile specification, section 5: the RSA bullet becomes `3 <= e < 2^256`, with `e` odd, citing FIPS 186-5, appendix A.1.1, and saying that this implies `e < n` for the moduli allowed. Section 8: `"public_exponent": bstr .size (1..32)`. Section 7: the exporter refuses keys breaking section 5, and prints the warnings. Section 3: a cryptoconf SHOULD follow sections 6.2 and 6.4 of the encryptor specification. Loaders accept it either way.

## Risks / Trade-offs

- [A key with an exponent above 256 bits, accepted until now by an embedded encryptor, is refused after an upgrade.] → No known generator makes such keys, and wacryptolib makes `e = 65537`. The trees are unpublished. The exporter refuses them, so no new profile can hold one. The CHANGELOG entry is marked BREAKING.
- [MicroPython refuses keys that CPython encrypts with.] → The same holds for moduli above 4096 bits already. Section 10.1 lists both.
- [The shard rule misses weaknesses inside nested shared secrets, or when one trustee holds several keychains.] → These are warnings. D6 states the rule, and the open question covers the second case.
- [Logs get new warning lines.] → Only for cryptoconfs with the weaknesses. The corpus has none, and the CLI tests that read stderr are checked by a task.
- [Warning texts become an implicit API.] → The specs fix only what a warning names. Tests match these parts, not the whole sentence.

## Migration Plan

None for data. Integrators of the embedded encryptors who provision keys with exponents above 256 bits must replace those keys. The exporter tells them at export. The device profile format keeps its version, `flightbox_device_profile_1.0`: no profile exported by wacryptolib changes.

## Open Questions

- Should a later change also warn when two shards use the same trustee with different keys? An authenticator holds all its keypairs under one passphrase, so it can decrypt both. This would be a new warning, with no effect on the bound nor on the warnings of this change.

## Implementation notes

- D4: besides the three samples of D4, a fourth one, `unused_entry_rsa_exponent_of_257_bits`, covers the scenario
  "Large exponent in an unused entry" (an extra local keyfactory entry, rejected at `trustee_public_keys[1]`). The
  samples go from 150 to 153, and the Go `TestEveryVectorFileLoads`, the Java `DeviceProfileTest` and the Swift
  `ProfileAndOptionsTests`, which count them, expect 153. The 256-bit exponent of `rsa_exponent_sharing_large_factor`
  is 3 times the odd 254-bit factor `(3 << 252) | 0x5A...5A | 1`, the other factor of the modulus being
  `(3 << 1792) | 1`. The interop suite requires both `rsa_exponent_of_257_bits` and `rsa_exponent_of_2048_bits`.
- Task 5.2: the primitives package of the Go port can't load a whole profile, so the refusal of
  `rsa_exponent_of_2048_bits` is checked there on its key entry, with the key-constraint error; the loading of every
  sample, with its error location, stays checked by the tests of `internal/core`.
- Tasks 2.2, 3.2 and 4.2: the new cases were run against the code before the bound for Go only (they fail there:
  `e = n - 2` and the 256-bit sample). For C and Rust, `e = n - 2` was asserted as accepted before, so the reversed
  assertion fails on the former code too.
- D1, exporter: the bound is checked after the former range check, so an exponent not below its modulus keeps the
  former message, and `n - 2` gets "public exponent of 2048 bits, above the 256 bits of device profiles".
- D5, after a shared secret: the design does not say how the count goes on after a shared secret layer. The layers
  that follow wrap the serialized shard ciphertexts, so the count goes on from the longest chain of its shards. The
  count followed is thus the longest one: a layer after a shared secret is reported only when this longest count
  reaches 3 there. A shorter chain through another shard that reaches 3 further down is not reported again, the
  longer one having already been, and the warning naming the longest length.
- D6: a shard *j* is reported with the first shard *i* < *j* such that the keys of either one are all keys of the
  other. The message names first the shard whose keys are all used by the other one, then that other shard, whose
  holders can decrypt both, and lists the shared keys (those of the first one), in walk order.
- D7: the root keychain uid and the layers' own ones are resolved with `or`, as the encryptor does; a nil UUID is a
  value, since UUID objects are always true.
- D8: `summarize_cryptoconf()` catches `ValidationError`, the parent of `SchemaValidationError`, to log nothing more
  for any cryptoconf that fails validation. The CLI names the file by the path given, as for its other messages.
- Task 7.2: `test_no_warning_for_valid_corpus_cryptoconfs` checks every fixture whose sidecar has
  `fixture_kind: cryptoconf` and `expected_valid`, through the corpus helpers: 45 of them when it was written, not the
  62 of the probe of D5, which must have counted differently (e.g. both assets of the pairs); the test requires at
  least 45.
- Task 9.2: the export of two shards on one authenticator key copies shard 0 of `02_shared_secret` of the
  `2026_cbor_key_ciphertexts` corpus, with its own `keychain_uid`, since the pool holds no key of that authenticator
  for the root keychain uid; another `keystore_owner` is set on the copy, which the warning ignores. `pycddl` is not
  installed in the test environments, so the CDDL check of task 1.1 was skipped.
