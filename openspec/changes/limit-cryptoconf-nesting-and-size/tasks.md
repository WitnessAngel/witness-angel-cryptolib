## 1. Key cipher nesting cap (D1, D2, D7)

- [x] 1.1 Create `src/wacryptolib/cryptainer/_limits.py` with `DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH = 8`,
  `get_key_cipher_nesting_depth()` (iterative walk, D1), a helper checking a limit argument (positive `int` or `None`,
  `bool` refused, `ValueError` otherwise), and `check_cryptoconf_key_cipher_nesting_depth()` raising the
  `SchemaValidationError` of D7. Export the constant and the public functions from `cryptainer/__init__.py`, and check
  that `import wacryptolib.cryptainer` still works under `tox -e py311-fallback`
- [x] 1.2 Unit tests in `tests/test_wacryptolib_cryptainer.py`: the depth of the shapes of the Rust test
  `key_cipher_nesting_depth_is_limited` (symmetric layers, shared secrets, mixes) from 1 to 10, and of the corpus
  cryptoconfs (at most 3); 12 chained asymmetric layers give depth 1; a shared secret adds one level; the check accepts
  depth 8, and refuses depth 9 with a message naming 9, 8 and the argument; invalid limit values (0, -1, `True`, 2.0)
  raise `ValueError`

## 2. Encryptor and entry points (D2, D3)

- [x] 2.1 Add `max_key_cipher_nesting_depth` to `CryptainerEncryptor`, validated in `__init__()`. Add
  `check_cryptoconf_encryption_limits()` to `_limits.py`, for now with the nesting cap and the fit check
  (`check_cryptoconf_fits_cryptainer_file_format()`). Call it in `_generate_cryptainer_base_and_secrets()` after
  `check_cryptainer_metadata_sanity()` and before `prefetch_local_public_keys()`, replacing the current fit check call
  (D5 order)
- [x] 2.2 Forward the argument from `CryptainerEncryptionPipeline`, `encrypt_payload_into_cryptainer()` and
  `encrypt_payload_and_stream_cryptainer_to_filesystem()`. Add `cryptainer_file_format: Optional[str] = None` to
  `encrypt_payload_into_cryptainer()`, passed to the encryptor (D3), and document both in the docstrings
- [x] 2.3 `CryptainerStorage`: take `max_key_cipher_nesting_depth` at construction, validated there. Check
  `default_cryptoconf` against the cap and the fit check at construction. Check per-call cryptoconfs in the caller's
  thread, in `_resolve_cryptoconf()`. Pass the limit to `_encrypt_payload_into_cryptainer()`,
  `_encrypt_payload_and_stream_cryptainer_to_filesystem()`, and to stream classes in
  `create_cryptainer_encryption_stream()` only when it is not the default (D2). Update the class docstring
- [x] 2.4 Tests in `tests/test_wacryptolib_cryptainer.py`, the scenarios of the `cryptostructure-validation` delta:
  depth 9 refused by each entry point before any random draw and without keypair generation (monkeypatched
  `generate_symkey` and keystore `generate_keypair` counters); depth 12 accepted with the cap raised; depth 20 accepted
  in Extended JSON with `None`; a validated cryptoconf of depth 9 still refused; `enqueue_file_for_encryption()`
  refusing in the caller's thread with nothing enqueued; a deep `default_cryptoconf` refused at construction; a custom
  stream class without the new argument still working with default limits
- [x] 2.5 Update the existing fit tests of `dd13f19` (they use cryptoconfs deeper than 8, which now need the cap
  disabled), and add: 30 symmetric levels and 15 shared secret levels accepted in WA-CBOR, 31 and 16 refused before any
  random draw by the pipeline, the flightbox storage and `encrypt_payload_into_cryptainer(cryptainer_file_format="cbor")`,
  and 31 levels accepted in Extended JSON

## 3. Key ciphertext size bound (D4, D5, D6, D8)

- [x] 3.1 In `_limits.py`, add `DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE = 4 * 1024**2` and
  `estimate_total_key_ciphertext_size()` (D5): per-structure sizes from byte lengths, fixed parts measured once with
  `dump_to_json_bytes()` and `dump_to_cbor_bytes()`, serialized metadata measured once per call, `RSA_OAEP` at 512
  bytes per 60-byte chunk, early stop beyond `limit`. Export both
- [x] 3.2 Add the size estimate to `check_cryptoconf_encryption_limits()` and `max_total_key_ciphertext_size` to
  `CryptainerEncryptor`. Add the exact check after `generate_cryptainer_base_and_secrets()` (D6). Forward the argument
  through the pipeline, both shortcuts and `CryptainerStorage`, as in 2.2 and 2.3; the storage checks the estimate
  in the caller's thread, with the call's metadata
- [x] 3.3 Estimate tests in `tests/test_wacryptolib_key_ciphertext_format.py`: with one pre-generated RSA-4096 key
  served for every `RSA_OAEP` layer (monkeypatched `FlightboxUtilitiesImpl.get_public_key()`), the estimate equals
  the actual total for chains of 1 to 3 `RSA_OAEP` layers, `ECIES_X25519` chains, symmetric key layers, shared
  secrets of 1 to 30 shards, nested shared secrets, `COMPLEX_CRYPTOCONF` and `COMPLEX_SHAMIR_CRYPTOCONF`, in both
  formats, with no metadata and with 1 KB of metadata; `ML_KEM_768` shapes skipped on the fallback backend; with
  RSA-2048 keys the actual total is below the estimate
- [x] 3.4 Bound tests: the scenarios of the `key-ciphertext-format` delta. The 3-chained `RSA_OAEP` cryptoconf with
  1 KB of metadata is refused in Extended JSON before any random draw and accepted in WA-CBOR. The 30-by-30 nested
  shared secrets are refused in under a second. An 8192-bit key with a bound just above the estimate is refused by
  the exact check, and the pipeline leaves no file. A raised bound and `None` are accepted, and -1 raises `ValueError`
- [x] 3.5 Check that every cryptoconf of the compatibility corpus, the CLI's `SIMPLE_EXAMPLE_CRYPTOCONF` and the
  cryptoconfs of `tests/test_wacryptolib_cryptainer.py` pass the default limits in both formats, as a test in
  `tests/test_compatibility_fixtures.py`

## 4. CLI (D9)

- [x] 4.1 `cryptoconf validate`: add `--max-key-cipher-nesting-depth`, refuse a deeper cryptoconf as a `UsageError`,
  log both estimates without metadata, and warn for a format above the default bound
- [x] 4.2 `encrypt`: add `--max-key-cipher-nesting-depth` and `--max-total-key-ciphertext-size`
  (`click.IntRange(min=1)`), passed to the storage; report `SchemaValidationError` from validation and from the limits
  as `click.UsageError` naming the cryptoconf file
- [x] 4.3 Tests in `tests/test_wacryptolib_cli.py`: the CLI scenarios of the `cryptostructure-validation` delta (exit
  codes, messages, no file written, raised limits), an invalid cryptoconf in `encrypt` now giving exit code 2 without
  traceback, and the warning of `cryptoconf validate` for a cryptoconf above the bound in Extended JSON only; update
  the CLI documentation, if `docs/` describes these commands' options

## 5. Specification and changelog (D10)

- [x] 5.1 Update `docs/flightbox_specifications/flightbox_encryptor_specification.md` §5.1, the "Nesting depth"
  paragraph of §5.2 (keeping the WA-CBOR bound of 30 and 15 levels), a new "Key ciphertext size" paragraph in §5.2, and
  the §10.6 table row, as in D10; check that no other sentence still says that wacryptolib has no nesting limit
  (`grep -n "no limit\|without depth limit"`)
- [x] 5.2 CHANGELOG, Development section: a **BREAKING** entry for the nesting cap and the size bound (defaults,
  arguments, `None`, CLI options, decryption unchanged), and an entry for `cryptainer_file_format` of
  `encrypt_payload_into_cryptainer()` and the `encrypt` usage errors
- [x] 5.3 Mark CPY-7 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md`, noting that its "Now" line was out of date
  since `dd13f19`; leave the Rust twin RS3-4 to `bound-rsa-exponent-and-warn-on-weak-profiles`

## 6. Verification

- [x] 6.1 Run `tox -e py313` and `tox -e py311-fallback`, and check that the sensor and storage tests are not slowed
  noticeably by the per-encryption checks. Done 2026-12-27 on Windows at `84d574d`: py313 2065 passed, 7 skipped; py311-fallback 1671 passed, 71 skipped, 330 deselected; in both, the only failure is the known `test_micropython_vendored_copies_are_verbatim` (stale vendored `lib/hpke_x25519_seal.py`, not part of this change); the limit checks take below 0.1 ms per encryption (see the implementation notes), and the sensor and storage tests pass in their usual times.
- [x] 6.2 Run `openspec validate limit-cryptoconf-nesting-and-size --strict`
