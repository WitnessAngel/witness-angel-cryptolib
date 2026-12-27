## Context

See proposal.md for why. Current state on `dev`, in `src/wacryptolib/cryptainer/`:

- `_validation.py`: `check_cryptoconf_sanity()` validates the grammar with python-schema, recursively, and turns a
  `RecursionError` into a `SchemaValidationError`. It has no depth limit. `ensure_validated_cryptoconf()` tags a
  snapshot as `ValidatedCryptoconf`. `check_cryptoconf_fits_cryptainer_file_format()` runs `check_document_tree()`
  (`utilities/wacbor.py`, `MAX_NESTING_DEPTH = 64`) on the cryptoconf for `"cbor"`, and does nothing for `"json"`.
- `_encryptor.py`: `CryptainerEncryptor(cryptainer_file_format=None)`. `_generate_cryptainer_base_and_secrets()`
  validates the cryptoconf, refuses a `local_keyfactory` trustee without a keystore pool, refuses algos the backend
  lacks, runs the fit check when a format was given, checks the metadata, then prefetches local public keys and calls
  the flightbox core. Everything before the prefetch draws no random byte and resolves no key.
- `_encryption_pipeline.py` passes `get_cryptainer_document_format(_get_written_cryptainer_file_format(path))` to the
  encryptor, then dry-runs the dump before creating any file (`dd13f19`). `_storage.py` runs the fit check in
  `_resolve_cryptoconf()`, in the caller's thread, for `encrypt_file()`, `enqueue_file_for_encryption()` and
  `create_cryptainer_encryption_stream()`. It validates `default_cryptoconf` at construction, without the fit check.
- `_shortcuts.py`: `encrypt_payload_and_stream_cryptainer_to_filesystem()` goes through the pipeline, so it already
  has the fit check. `encrypt_payload_into_cryptainer()` has no file, hence no fit check.
- `_flightbox.py`: the core is recursive (`_encrypt_key_through_multiple_layers()` and
  `_encrypt_key_through_single_layer()`). Each asymmetric layer serializes a key struct holding the key bytes and a
  copy of the metadata. Each layer's cipherdict is serialized again as the input of the next layer. A shared secret
  splits its input into shards of `16 * (n // 16 + 1)` bytes, each going through its own chain. `RSA_OAEP` cuts its
  input into 60-byte chunks (`RSA_OAEP_CHUNKS_SIZE`), each giving a chunk of the modulus size. All these lengths
  depend only on the input lengths and on the RSA modulus size.
- `cli.py`: `cryptoconf validate` runs `check_cryptoconf_sanity()` and reports errors as a `UsageError` (exit code 2).
  `encrypt` calls `ensure_validated_cryptoconf()` without catching anything, so an invalid cryptoconf gives a traceback
  and exit code 1 (checked on `dev`).
- The other encryptors count levels the same way, and refuse a list whose level is above the cap:
  `wa_validate_key_cipher_layers()` in C (`WA_MAX_KEY_CIPHER_NESTING_DEPTH`, 8, 1 to 64, compile time),
  `validate_key_cipher_layers()` in Rust (`EncryptorLimits::DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH`), Go
  (`DefaultMaxKeyCipherNestingDepth`), and MicroPython (`MAX_KEY_CIPHER_NESTING` in `input_validation.py`). The
  payload layer's list is level 1, and a symmetric key layer's list or a shard's list is one level deeper than the
  list holding the layer.

Measured on `dev` (sum of all `key_ciphertext` lengths, one `AES_CBC` payload layer, payload `b"hello"`), J for
Extended JSON key ciphertexts, C for WA-CBOR, "md" for the metadata `{"x": "a" * 1000}`:

| Key cipher layers | RSA-2048, J | RSA-4096, J | RSA-4096, J, md | RSA-4096, C | RSA-4096, C, md |
|---|---|---|---|---|---|
| 1 `RSA_OAEP` | 2,363 | 4,403 | 16,813 | 1,050 | 9,805 |
| 2 chained `RSA_OAEP` | 21,083 | 73,023 | 286,183 | 9,805 | 93,236 |
| 3 chained `RSA_OAEP` | 183,323 | 1,186,273 | 4,655,963 | 84,481 | 809,602 |
| shared secret, 30 shards of 1 `RSA_OAEP` | 127,163 | 236,003 | 732,323 | 31,611 | 294,261 |
| shared secret, 5 shards of 2 chained `RSA_OAEP` | n/a | 642,813 | 2,068,753 | 49,060 | 466,225 |

With RSA-2048, J, 4 chained layers give 1,589,663 bytes, and 6,486,893 with the metadata.

## Goals / Non-Goals

**Goals:**
- Every limit is checked before the first random draw, key resolution or file creation, from the cryptoconf, the
  metadata and the encryption arguments only.
- The CPython nesting count is exactly that of the other encryptors, so that a cryptoconf of depth 8 is accepted
  everywhere and one of depth 9 refused everywhere, with the default limits.
- The cost of checking a limit is bounded, whatever the cryptoconf.

**Non-Goals:**
- Making the limits part of the grammar: `check_cryptoconf_sanity()` and `ValidatedCryptoconf` are unchanged.
- Limits on decryption or on reading cryptainers. Readers keep accepting any depth and size (§5.2).
- Changing the other encryptors.

## Decisions

### D1. How a level is counted

A new function `get_key_cipher_nesting_depth(cryptoconf)` returns the level of the deepest `key_cipher_layers` list.
The lists of payload cipher layers are level 1. The list of a symmetric key layer (`key_cipher_layers` inside a layer
whose algo is symmetric) and the list of each shard of a shared secret layer are one level deeper than the list
holding that layer. An asymmetric layer adds nothing. Layers chained in one list add nothing either: they grow the
key ciphertexts, not the nesting, and the size bound (D4) covers them. A cryptoconf is accepted when its depth is at
most the cap, which is what C, Rust, Go and MicroPython do (they refuse a list whose level is above the cap).

The walk is iterative, like `_check_shared_secret_thresholds_of_extjson_tree()`. It runs on the validated cryptoconf,
so it needs no type checks. Under this count, `check_cryptoconf_fits_cryptainer_file_format()` accepts up to 30
levels, or 15 when each level but the last is a shared secret (rechecked on `dev`). The default cap of 8 is below
both, so with the default limits every accepted cryptoconf also fits WA-CBOR. The fit check matters only for a cap
raised above 15 or disabled.

The tests reuse the cryptoconf shapes of the Rust test `key_cipher_nesting_depth_is_limited`
(`ports/reimplementations/rust/wa_flightbox/tests/cryptoconf_validation.rs`), so that the counts are compared on the
same inputs.

### D2. API of the nesting cap: an argument, with a module constant as its default

`DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH = 8` is defined in the new `_limits.py` and exported by
`wacryptolib.cryptainer`. `max_key_cipher_nesting_depth: Optional[int] = DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH` is a
keyword argument of `CryptainerEncryptor`, `CryptainerEncryptionPipeline`, `encrypt_payload_into_cryptainer()`,
`encrypt_payload_and_stream_cryptainer_to_filesystem()` and `CryptainerStorage.__init__()`. A positive `int` replaces
the cap, `None` disables it, and anything else (0, negative, `bool`, float) raises `ValueError` in the constructor or
at the start of the function, before any work.

The constant is read at definition time, as the default of the argument. It documents the default, and tests and the
CLI refer to it. It is not a switch: rebinding it changes nothing.

Alternatives:
- A module-level setting read at each encryption. Rejected: it is global state, shared by every library and thread of
  the process (storages run thread pools), and a caller's intent would be hidden from the call.
- A check inside `check_cryptoconf_sanity()`. Rejected: the grammar would then depend on a parameter, and
  `ValidatedCryptoconf` would have to record the cap it was checked with. Decryption-side tools that validate
  cryptoconfs would also start refusing deep cryptoconfs which readers must accept.
- A range of 1 to 64, like the other encryptors. Rejected: CPython writes Extended JSON, which has no bound of its own,
  and `None` gives back the behaviour of 0.11 in one argument. Very deep cryptoconfs still meet the `RecursionError`
  handling of `check_cryptoconf_sanity()`, as today.

`CryptainerStorage` takes both limits at construction, not per call. They express how far the storage trusts the
cryptoconfs it is given, like its `cryptainer_file_format`, and its sensors and CLI callers don't choose cryptoconfs
per call. `create_cryptainer_encryption_stream()` passes the limits to a custom stream class only when they differ
from the defaults, as it does for `key_ciphertext_format`, so that custom classes written before this change keep
working (they subclass `CryptainerEncryptionPipeline`, so they get its defaults).

### D3. File format fit: complete what `dd13f19` did

The pipeline and the storage already pass their format. This change adds `cryptainer_file_format: Optional[str] =
None` to `encrypt_payload_into_cryptainer()`, which passes it to `CryptainerEncryptor`. `None` keeps today's
behaviour (no file, no check). Its docstring says that a caller who will dump the result with
`dump_cryptainer_to_filesystem()` to a `.crypt.cbor` or `.flightbox` path should pass it. `CryptainerStorage` also
runs the fit check on its `default_cryptoconf` at construction, together with the nesting cap. `CryptainerStorage`
keeps `_resolve_cryptoconf()` for per-call cryptoconfs.

### D4. What the size bound bounds: the total of the key ciphertexts of one cryptainer

The bounded quantity is the sum of `len(key_ciphertext)` over every payload cipher layer and every symmetric key layer
of the cryptainer, in the chosen key ciphertext format. Every byte that the key encryption produces ends up in one of
these fields, and every layer's input is smaller than its output. So the total bounds the memory used, the cryptainer
document size beyond the metadata and the payload, and the work: RSA work is proportional to the chunk count, and the
number of trustee calls to the number of asymmetric layers, each giving at least one cipherdict.

Alternatives:
- A bound per `key_ciphertext`. Rejected: several payload layers and symmetric key layers each get one, so the
  cryptainer would still grow with the layer count.
- A bound on the number of asymmetric encryptions (leaves of the shard tree). Rejected: it misses the geometric growth
  of chained `RSA_OAEP` layers within one list, and the metadata copies, which the size captures.
- A cap on the number of `RSA_OAEP` layers per chain. Left to the encryptor specification, as a recommendation, by the
  separate RS3-4 decision. The size bound already refuses the chains that cost too much.

### D5. The estimate: an arithmetic walk, with RSA keys of 4096 bits

`estimate_total_key_ciphertext_size(cryptoconf, *, key_ciphertext_format, cryptainer_metadata, limit=None)` walks the
cryptoconf like the flightbox core, but with byte lengths instead of bytes. For each structure that the core
serializes (symkey, sub-symkey, key struct, shard, cipherdict of each algo, `{"shard_ciphertexts": [...]}`), the
serialized size is computed from the lengths of its byte strings. That is base64 lengths and `$binary` wrappers for
Extended JSON, and CBOR head lengths for WA-CBOR. The fixed part of each structure is measured once, by serializing
it with the real dump functions, so that the estimate follows the serializers if they change. The serialized metadata
is measured once per call. Asymmetric outputs use fixed sizes: ECIES and ML-KEM ciphertexts are the plaintext plus a
constant, and `RSA_OAEP` gives `ceil(n / 60)` chunks of 512 bytes, the modulus size of RSA-4096.

Every length the core produces depends only on input lengths and on the RSA modulus size, so the estimate is exact
for RSA-4096 keys. It is an overestimate for smaller moduli, and an underestimate for larger ones, which D6 catches.
The tests assert equality with RSA-4096 keys, which detects any drift between the estimate and the core. When `limit`
is given, the walk stops as soon as its running total exceeds it. Each intermediate length is at most a final one, and
each asymmetric layer adds at least a few dozen bytes to the total. So the walk visits a number of layers at most
proportional to the limit, even for a 30-by-30 tree of shared secrets. The walk recurses like the core, its depth being
the nesting depth, which the cap bounds by default.

`check_cryptoconf_encryption_limits(cryptoconf, *, key_ciphertext_format, cryptainer_metadata,
cryptainer_file_format=None, max_key_cipher_nesting_depth=..., max_total_key_ciphertext_size=...)` runs, in order: the
nesting cap, the file format fit, then the size estimate. `CryptainerEncryptor._generate_cryptainer_base_and_secrets()`
calls it after `check_cryptainer_metadata_sanity()`, since the estimate needs valid metadata, and before
`prefetch_local_public_keys()`. The nesting cap and the fit check thus move after the metadata check. Which error is
reported first for an input with several defects stays implementation-defined (encryptor specification §5.5).

Alternatives:
- Resolving every public key first, to use the real moduli. Rejected: `jsonrpc_api` keys are remote calls, and
  `local_keyfactory` keys may be generated on demand. §5.2 keeps both lazy, after the validation.
- A dry run of the core with placeholder bytes. Rejected: it allocates as much as the real run, up to the bound, and
  would need a fake backend for every algo.
- Assuming 8192-bit RSA moduli, the largest accepted by C and Rust. Rejected: it overestimates usual RSA-2048 chains
  by a factor of 4 per chained layer, and would refuse 2-layer chains with modest metadata. RSA-4096 is the default
  maximum of the other encryptors, and D6 keeps the bound exact anyway.

### D6. Exact check on the built key ciphertexts

After `self._flightbox.generate_cryptainer_base_and_secrets()` returns, the encryptor sums the actual
`key_ciphertext` lengths of the cryptainer and raises the same `SchemaValidationError` if the bound is exceeded. This
happens before the pipeline creates any file and before `encrypt_data()` encrypts the payload, so no output exists
yet. It only triggers for RSA keys above 4096 bits, which CPython accepts (it only requires at least 2048 bits). It
fails after random draws and trustee calls, but without output, as §5.2 allows for lazily resolved keys.

### D7. Errors

Both limits raise `SchemaValidationError`, the exception of the fit check and of other invalid cryptoconfs, so that
callers need no new `except` clause. The messages name the found value, the limit and the argument to change. For
example: "Cryptoconf key cipher nesting depth 9 exceeds the limit of 8 (max_key_cipher_nesting_depth)". And:
"Cryptoconf would give key ciphertexts of 4655963 bytes (estimated for RSA keys of 4096 bits), above the limit of
4194304 (max_total_key_ciphertext_size)". When the estimate stops early, the message says "more than" the limit
instead of a total. These are `raise` statements, not `assert`s, which vanish under `python -O`.

### D8. Default size bound: 4 MiB

In the measurements above, the shapes with one or two `RSA_OAEP` layers per chain stay below 2.1 MB in Extended JSON
with RSA-4096 keys and 1 KB of metadata. The cryptoconfs of the corpus and of the test suite are of these shapes or
smaller, and a task checks that none is refused. The first measured shape refused is 3 chained `RSA_OAEP` layers in Extended JSON with 1 KB of metadata (4.6 MB estimated, 0.75 MB actual
with RSA-2048), which the RS3-4 decision discourages anyway. The same cryptoconf is accepted with WA-CBOR key
ciphertexts. 4 MiB of RSA-4096 work takes about 2 s on the development host. It is also well below the 16 MiB limit of
a flightbox file's documents (`MAX_FLIGHTBOX_DOCUMENT_SIZE`). `DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE = 4 * 1024**2` is
exported next to the nesting constant. The argument follows D2 (positive `int`, `None` to disable both the estimate and
the exact check).

### D9. CLI

`cryptoconf validate` gets `--max-key-cipher-nesting-depth` (default: the constant). After `check_cryptoconf_sanity()`,
it checks the depth and reports a deeper cryptoconf through the existing `UsageError` path. It then logs, at info
level, the estimates for both key ciphertext formats without metadata, and warns for each format whose estimate
exceeds the default bound. The exit code is not affected, since the format and the metadata are chosen at encryption.

`encrypt` gets `--max-key-cipher-nesting-depth` and `--max-total-key-ciphertext-size` (`click.IntRange(min=1)`),
passed to `_get_cryptainer_storage()`. It catches `SchemaValidationError` around `ensure_validated_cryptoconf()` and
`encrypt_file()`, and raises `click.UsageError("Cryptoconf file '...' is invalid: ...")`, as `cryptoconf validate`
does. The limits are checked by `encrypt_file()` before any file is created, so no cleanup is needed. There is no
option to disable a limit from the CLI: a large value does the same.

### D10. Documentation

In `docs/flightbox_specifications/flightbox_encryptor_specification.md`:
- §5.1: "without depth limit in wacryptolib" becomes a reference to the nesting cap of §5.2.
- §5.2, "Nesting depth": wacryptolib caps the nesting at 8 by default (overridable, or disabled), counted as stated
  there. It keeps the WA-CBOR bound (30 levels, 15 with shared secrets), checked before any random draw for WA-CBOR and
  flightbox files.
- §5.2, new "Key ciphertext size" paragraph: an encryptor accepting untrusted cryptoconfs SHOULD bound the total key
  ciphertext size before any random draw. wacryptolib bounds it at 4 MiB by default, estimated for RSA keys of 4096
  bits and checked again on the result.
- §10.6 table: a "Key ciphertext size" row (required: nothing; allowed: a bound checked before any random draw;
  C, Rust and Go: none, their device profiles being provisioned by the owner).

## Risks / Trade-offs

- [Cryptoconfs accepted by 0.11 are refused (BREAKING)] → The error names the argument to change. `None` restores the
  old behaviour, and the CLI has options. The corpus and test cryptoconfs reach level 3 and stay far below the bound,
  which a task checks.
- [The estimate drifts from the core when a serializer or a cipherdict changes] → The tests assert equality with
  RSA-4096 keys over many shapes, in both formats, and the fixed parts are measured with the real serializers.
  The exact check of D6 keeps the guarantee anyway.
- [RSA keys above 4096 bits are only caught after random draws and trustee calls] → No output exists at that point.
  This is the case §5.2 already describes for lazily resolved keys. A maximum RSA size in CPython is out of scope.
- [The 4 MiB default is too low for some integrator] → They pass a larger bound. The default only refuses shapes the
  specification will discourage.
- [Extra cost on every encryption: one walk of the cryptoconf and a few small serializations] → Microseconds to
  milliseconds per cryptainer, negligible next to one RSA encryption.

## Migration Plan

No format change, and decryption is unchanged. Callers that encrypt with cryptoconfs deeper than 8 levels or with
larger key ciphertexts pass `max_key_cipher_nesting_depth` and `max_total_key_ciphertext_size`, or `None`, to the
encryption functions or to `CryptainerStorage`. CLI users pass the matching options. Rollback is reverting the change.

This change touches the same signatures as `refuse-cryptainer-overwrite` (`overwrite`) and
`keep-unfinished-cryptainers-for-recovery` (`sync_interval`). All are keyword arguments with defaults, and each change
forwards its own argument to custom stream classes only when it differs from the default. They can land in any
order. The pipeline's target check of `refuse-cryptainer-overwrite` stays the first step of its constructor. The limits
of this change run next, inside `CryptainerEncryptor`. Both run before any random draw and any file creation.

## Implementation notes

- Early stop of the estimate (D5, D7): the running total is compared with the limit before each layer is walked,
  not after each addition. The work beyond the limit stays bounded (one layer), and a walk whose last layer only
  crosses the limit gives its exact total, so that the message names the estimate, as in the D7 example (4655963
  bytes for 3 chained `RSA_OAEP` layers with 1 KB of metadata). When the walk stops early, the message says "more
  than 4194304 bytes", the limit, since the partial total is only a lower bound. `estimate_total_key_ciphertext_size()`
  then returns this partial total, above the limit.
- `CryptainerEncryptionPipeline` refuses invalid limit values with `ValueError` before its target check, like its
  other invalid arguments (see the implementation notes of `refuse-cryptainer-overwrite`); the limits themselves are
  checked inside `CryptainerEncryptor`, after the target check, as planned in the migration plan.
- `CryptainerStorage._resolve_cryptoconf()` now takes the call's metadata and runs
  `check_cryptoconf_encryption_limits()` in the caller's thread. If the metadata is invalid, it skips the size
  estimate there, and leaves the metadata error to the encryption, as before (raised by `encrypt_file()` and
  `create_cryptainer_encryption_stream()`, logged by background encryptions), instead of failing in the estimate.
- The overridable hooks `_encrypt_payload_into_cryptainer()` and `_encrypt_payload_and_stream_cryptainer_to_filesystem()`
  keep their signatures and read the limits from the storage, so that overrides in applications keep working.
  `_encrypt_payload_into_cryptainer()` also passes the storage's `cryptainer_file_format` (D3).
- At construction, `CryptainerStorage` checks its `default_cryptoconf` against the nesting cap and the file format
  fit only, its size estimate depending on the metadata of each call. The `dd13f19` test giving a too deep default
  cryptoconf to a WA-CBOR storage now expects the refusal at construction, instead of at `encrypt_file()`.
- `COMPLEX_SHAMIR_CRYPTOCONF` of `tests/test_wacryptolib_cryptainer.py` reaches level 4, not 3 (the corpus does reach
  at most 3); it is far below the cap. The check that the corpus cryptoconfs reach at most level 3 is in
  `tests/test_compatibility_fixtures.py`, with the test of task 3.5, which already loads the corpus.
- The estimate tests serve RSA public keys built from a fixed modulus of 2048, 4096 or 8192 bits (not a product of
  primes, encryption only), instead of generating keypairs: their ciphertexts have the sizes of real keys of these
  sizes, and generating an 8192-bit keypair would take minutes on the fallback backend.
- In `encrypt` without `--cryptoconf`, usage errors name the cryptoconf `<example cryptoconf>`. `cryptoconf validate`
  bounds its estimates by the default bound too, and reports a format above it as "would exceed the default bound".
- The argument checkers `check_max_key_cipher_nesting_depth()` and `check_max_total_key_ciphertext_size()` stay in
  `_limits.py`, not exported.
- `test_cli_encrypt_validates_cryptoconf_once` of `tests/test_wacryptolib_validation_tokens.py` expected an invalid
  cryptoconf to end `encrypt` with a raw `SchemaValidationError`; it now expects the usage error of D9 (exit code 2).
- The limit checks take below 0.1 ms per encryption for the cryptoconfs of `tests/test_wacryptolib_cryptainer.py`
  (`COMPLEX_SHAMIR_CRYPTOCONF` included), against more than a second for one encryption with key generation, so the
  sensor and storage tests are not slowed by them.
