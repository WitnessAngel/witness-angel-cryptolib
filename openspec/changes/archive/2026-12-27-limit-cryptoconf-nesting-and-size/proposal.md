## Why

Review finding CPY-7 (Rust twin RS3-4): the CPython encryptor puts no limit of its own on what a cryptoconf costs. Key
cipher layers nest without a cap. Chained `RSA_OAEP` layers and nested shared secrets make the key ciphertexts grow
geometrically: each RSA-OAEP chunk wraps 60 bytes, each Extended JSON layer adds a base64 expansion, every shard has
its own chain, and the metadata is copied into every key struct. Measured on `dev`, with RSA-4096 keys and Extended
JSON key ciphertexts, one `AES_CBC` payload layer under 3 chained `RSA_OAEP` layers and 1 KB of metadata gives 4.6 MB
of key ciphertext, and each further layer multiplies it by about 16. A cryptoconf from an untrusted source can thus
exhaust memory and CPU, while the C, Rust, Go and MicroPython encryptors all cap the nesting at 8.

The maintainer decided on 2026-12-25, as recommended: the target file format is given to the fit check before any
encryption work, a default key cipher nesting cap of 8 is set, overridable, a key ciphertext size bound protects
against untrusted cryptoconfs, and the encryptor specification §5.2 states the WA-CBOR bound.

Part of this is already done on `dev`, and the review's description is out of date there. Since `dd13f19`,
`CryptainerEncryptionPipeline` (hence `encrypt_payload_and_stream_cryptainer_to_filesystem()`) and `CryptainerStorage`
give their file format to the encryptor, which runs `check_cryptoconf_fits_cryptainer_file_format()` before any random
draw. And §5.2 of `docs/flightbox_specifications/flightbox_encryptor_specification.md` already gives the WA-CBOR
bound: 30 levels, 15 when each level but the last is a shared secret. Both numbers were checked again against
`check_document_tree()` and the 64-level limit of `docs/specifications/wa_cbor_document_format.md`: 30 and 15 levels
fit, 31 and 16 are refused. What is left is the nesting cap, the size bound, the in-memory shortcut, the CLI, and the
§5.2 text, which still says that "wacryptolib has no limit of its own".

## What Changes

- **BREAKING**: by default, encryption refuses a cryptoconf whose key cipher nesting depth is above 8, with a
  `SchemaValidationError`, before any random draw, key generation, trustee call or output. Levels are counted as in
  the C, Rust, Go and MicroPython encryptors: the `key_cipher_layers` list of a payload layer is level 1, and the
  list of a symmetric key layer or of a shard is one level deeper than the list holding that layer. The cap is the
  `max_key_cipher_nesting_depth` argument of the encryption functions, `CryptainerEncryptor`,
  `CryptainerEncryptionPipeline` and `CryptainerStorage`. Its default is the constant
  `DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH`, and `None` disables it.
- **BREAKING**: by default, encryption refuses, before any random draw, a cryptoconf whose estimated total key
  ciphertext size is above 4 MiB. The total is the sum of the lengths of every `key_ciphertext` of the cryptainer.
  It is estimated from the cryptoconf, the key ciphertext format and the metadata, assuming RSA keys of 4096 bits.
  After the key ciphertexts are built, and before any output, the actual total is checked again against the same
  bound, for larger RSA keys. The bound is the `max_total_key_ciphertext_size` argument, with
  `DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE` as default and `None` to disable it.
- `encrypt_payload_into_cryptainer()` gets an optional `cryptainer_file_format`, so that a caller who will write the
  result as WA-CBOR gets the fit check before any random draw, like the pipeline and the storage.
- `CryptainerStorage` checks these limits in the caller's thread, also for background encryptions. It checks its
  default cryptoconf against the nesting cap and its file format at construction.
- CLI: `cryptoconf validate` refuses a cryptoconf above the nesting cap. It warns when the estimated key ciphertext
  size, without metadata, exceeds the default bound in a key ciphertext format. `encrypt` gets
  `--max-key-cipher-nesting-depth` and `--max-total-key-ciphertext-size`. It reports a refused cryptoconf as a usage
  error instead of a traceback, which is also what it does today for any invalid cryptoconf.
- Encryptor specification: §5.1 and §5.2 state the cap and the size bound of wacryptolib, and keep the WA-CBOR bound.
  The table of §10.6 gets a key ciphertext size row.

Compatibility: PyPI's latest release is 0.11 (0.12 is only a git tag), and both accept any nesting and any size. A
cryptoconf accepted by them may now be refused. Callers who trust their cryptoconfs pass a larger value or `None`,
and CLI users pass the two options. Decryption is unchanged: readers still accept any nesting depth and any key
ciphertext size, within the limits of their document format.

Out of scope:

- The C, Rust, Go and MicroPython encryptors already cap the nesting at 8. They read owner-provisioned device profiles,
  so they get no size bound here.
- A maximum RSA modulus size in CPython, and the RSA exponent bound and chain-length recommendation of the separate
  decision for RS3-4 (`bound-rsa-exponent-and-warn-on-weak-profiles`).
- Bounding the metadata size by itself. It counts in the estimate, through its copies in the key structs.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `cryptostructure-validation`: adds the default key cipher nesting cap and its override, the file-format fit check
  before any random draw, the rule that limits are checked by every encryption whatever the validation tag, and
  their CLI side (`cryptoconf validate`, `encrypt`).
- `key-ciphertext-format`: adds the bound on the total key ciphertext size, its upfront estimate, the check of the
  actual total before output, and its override.

## Impact

- Code: `src/wacryptolib/cryptainer/_limits.py` (new: constants, depth count, size estimate, combined check),
  `_validation.py` (the existing fit check, reused), `_encryptor.py` (`CryptainerEncryptor` arguments and checks),
  `_encryption_pipeline.py`, `_shortcuts.py`, `_storage.py`, `cryptainer/__init__.py` (exports), `cli.py`
  (`encrypt`, `cryptoconf validate`).
- Callers outside this repository, such as the Authenticator and Revelation Station apps and other integrators, which
  encrypt with deeper or larger cryptoconfs, must pass the new arguments. The CHANGELOG entry is marked BREAKING.
- Docs: `docs/flightbox_specifications/flightbox_encryptor_specification.md` §5.1, §5.2, §10.6.
- Tests: `tests/test_wacryptolib_cryptainer.py`, `tests/test_wacryptolib_key_ciphertext_format.py`,
  `tests/test_wacryptolib_cli.py`, `tests/test_compatibility_fixtures.py`.
- Coordination: `refuse-cryptainer-overwrite` and `keep-unfinished-cryptainers-for-recovery` add other keyword
  arguments (`overwrite`, `sync_interval`) to the same pipeline, shortcut and storage signatures. Nothing here
  contradicts them, and they can be implemented in any order. The target check of `refuse-cryptainer-overwrite`
  stays the first step of the pipeline's constructor, and the limits of this change follow it, inside the encryptor,
  still before any random draw or file creation.
