## 1. Strict Extended JSON reader

- [x] 1.1 In `src/wacryptolib/utilities/document_utils.py`, add `ExtendedJsonDecodingError(ValueError)` and
  `_load_from_strict_json_bytes()`, which passes the `object_pairs_hook` and `parse_constant` hooks of D1 to
  `extjson`'s `load_from_json_bytes()`, with the messages of D3; export the error from `utilities/__init__.py`. Tests
  in `tests/test_wacryptolib_utilities.py`: a duplicate key at the root, in a nested object, in an object inside an
  array, and inside a `$binary` wrapper, is refused; bare `NaN`, `Infinity` and `-Infinity` are refused; the
  `$numberDouble` wrappers of NaN and of both infinities, and the strings `"NaN"` and `"Infinity"`, load; a leading
  UTF-8 byte order mark is still skipped; the message names the key, cuts it after 64 characters, and quotes no value;
  the error is a `ValueError`; the same inputs still load with `load_from_json_bytes()` (last value kept)
- [x] 1.2 Add the keyword-only `strict_json=False` argument to `load_from_document_bytes()` and
  `load_from_document_file()`, and read strictly in `convert_document_bytes()` (D2); update their docstrings. Tests: the
  strict mode refuses an Extended JSON file with a duplicate key, the default mode loads it, a WA-CBOR document with a
  duplicate key raises `WaCborDecodingError` in both modes, and `convert_document_bytes()` refuses a duplicate key and
  a bare constant
- [x] 1.3 List `ExtendedJsonDecodingError` in the Serialization section of `docs/api/utilities.rst`, and check that
  the documentation builds without warning for it

## 2. Compatibility corpus gate (D5)

- [x] 2.1 In `tests/_compatibility_corpus.py`, add a check loading with `_load_from_strict_json_bytes()` every
  Extended JSON document asset (recognized by its first significant byte, as in `_sniff_document_format()`) and every
  readable Extended JSON key ciphertext of every cryptainer asset, in Extended JSON, WA-CBOR and flightbox files
  (`read_flightbox_file()`, skipping files refused as such); call it from a test of
  `tests/test_compatibility_fixtures.py`, which asserts that nothing is refused, and that cryptoconf and cryptainer
  assets of every generation were read
- [x] 2.2 Run that test (`tox -e py313 -- tests/test_compatibility_fixtures.py -k strict`). If any asset is refused,
  stop the change here and report the asset, the key or constant, and the generation to the maintainer, without
  modifying the fixture
- [x] 2.3 Make `load_document_asset()` pass `strict_json=True`, and `check_key_ciphertext_formats()` parse Extended
  JSON key ciphertexts strictly; add the "Refused fixture detected" scenario as a test on `corpus_copy_dir`, with a
  cryptainer asset holding a key twice and its sidecar digest updated

## 3. Strict cryptainer reading

- [x] 3.1 `load_cryptainer_from_filesystem()` passes `strict_json=True`; state it in its docstring. Tests in
  `tests/test_wacryptolib_cryptainer.py`: `x.crypt.json`, legacy `x.crypt` and temporary `x.crypt.json~` cryptainers
  whose metadata holds a key twice are refused by `load_cryptainer_from_filesystem()`, by
  `CryptainerStorage.load_cryptainer_from_storage()` and by `decrypt_cryptainer_from_storage()`; the WA-CBOR form of
  the same tree is refused too; a cryptainer whose metadata holds a NaN float is written and loads back with a NaN
- [x] 3.2 `load_key_structure_bytes()` reads `"json"` structures strictly (D2); state it in its docstring. Tests: a
  cryptainer whose readable Extended JSON cipherdict holds a key twice fails `check_cryptainer_sanity()` with a
  `SchemaValidationError` naming the key; a cryptainer whose inner key struct holds a key twice (made by
  monkeypatching the key struct serialization at encryption) gives a decryption error for that layer; the trustee
  check of key struct metadata (`trustee.py`) raises `DecryptionIntegrityError` for such a key struct
- [x] 3.3 `___decrypt_payload_from_bytes()` in `operations.py` reads its cryptainer with
  `load_from_document_bytes(..., format="json", strict_json=True)`
- [x] 3.4 Check with `grep -rn "load_from_json_\|load_from_document_" src/wacryptolib` that the only lax readers left
  are those of D4 (`keystore.py`, `jsonrpc_client.py`)

## 4. CLI

- [x] 4.1 `_load_document_from_click_file()` and `convert_format()` read strictly; update the comment of
  `_DOCUMENT_LOADING_ERRORS` and the docstring of `convert-format`. Tests in `tests/test_wacryptolib_cli.py`: the three
  scenarios of the spec "CLI reads cryptoconfs, cryptainers and converted documents strictly" (exit status, file name
  and key or constant in the output, no cryptainer in the storage, no target file)
- [x] 4.2 `validate_cryptainer()` and `summarize_cryptainer()` report `_DOCUMENT_LOADING_ERRORS` as in D7. Tests: the
  two scenarios of the spec "Cryptainer commands report unparseable cryptainers", checking that `result.exception` is a
  `SystemExit`, and `cryptainer decrypt` of a cryptainer with a duplicate key

## 5. Documentation

- [x] 5.1 Section 2 of `docs/flightbox_specifications/flightbox_encryptor_specification.md`: after the paragraph on
  canonical forms, state that decoders of cryptainers and cryptoconfs MUST refuse an object holding a key twice and the
  bare constants `NaN`, `Infinity` and `-Infinity`, that encoders MUST NOT write them (NaN and infinities being
  `$numberDouble` wrappers), and that wacryptolib does not yet check base64 and integer wrappers strictly
- [x] 5.2 Section 7 of `docs/specifications/wa_cbor_document_format.md`: state that wacryptolib refuses a cryptainer or
  a cryptoconf holding a key twice in Extended JSON as in WA-CBOR (section 5), and that conversions read Extended JSON
  strictly
- [x] 5.3 CHANGELOG, Development section: a **BREAKING** entry for the strict reading of cryptainers, cryptoconfs and
  conversions, the new `ExtendedJsonDecodingError` and `strict_json` argument, what stays lax, and the CLI cryptainer
  commands no longer ending with a traceback on unparseable cryptainers
- [x] 5.4 Mark CPY-16 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md`, base64 and integer strictness being left
  upstream

## 6. Verification

- [x] 6.1 Run `tox -e py313` and `tox -e py311-fallback` on Windows, and check that the corpus test of 2.1 and the
  whole of `tests/test_compatibility_fixtures.py` pass in both. Done 2026-12-27 on Windows at `84d574d`: py313 2065 passed, 7 skipped; py311-fallback 1671 passed, 71 skipped, 330 deselected; in both, the only failure is the known `test_micropython_vendored_copies_are_verbatim` (stale vendored `lib/hpke_x25519_seal.py`, not part of this change); the corpus test of 2.1 and `tests/test_compatibility_fixtures.py` pass in both.
- [x] 6.2 Run `openspec validate strict-extended-json-reading --strict`
