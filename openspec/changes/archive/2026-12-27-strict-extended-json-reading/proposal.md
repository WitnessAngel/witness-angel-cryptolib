## Why

Review finding CPY-16: the Extended JSON reader of the library is lax. `load_from_json_bytes()`, which wacryptolib
takes from the `extjson` package, keeps the last value of a duplicate key (`{"a": 1, "a": 2}` loads as `{"a": 2}`),
and accepts the non-standard constants `NaN`, `Infinity` and `-Infinity`, which RFC 8259 does not allow. A cryptainer
or a cryptoconf holding a duplicate key means one thing to this reader and maybe another to a reader keeping the first
value, or refusing it. The WA-CBOR reader already refuses duplicate map keys (section 5 of
`docs/specifications/wa_cbor_document_format.md`), so the same tree can be refused in WA-CBOR and accepted in Extended
JSON.

The maintainer decided on 2026-12-25, as recommended: refuse duplicate keys and these constants when reading
cryptainers and cryptoconfs only, after checking the compatibility corpus, and leave base64 and integer strictness to
an upstream change of `extjson`.

## What Changes

- Cryptainers and cryptoconfs read from Extended JSON are refused when an object holds the same key twice, at any
  depth, or when the text holds a bare `NaN`, `Infinity` or `-Infinity`. This covers cryptainer files (`.crypt.json`,
  legacy `.crypt`, temporary `~` files), cryptainers of storages, the structures serialized in their key ciphertexts,
  cryptoconf files given to the CLI, and the conversions of `convert-format`.
- The refusal is a new `ExtendedJsonDecodingError`, a `ValueError` like `WaCborDecodingError`. Its message names the
  duplicate key, or the constant. The CLI reports it as it reports other malformed documents.
- The document reading functions `load_from_document_bytes()` and `load_from_document_file()` get an optional strict
  Extended JSON mode, off by default. The Extended JSON functions `load_from_json_*()` keep their behaviour.
- NaN and infinite floats stay part of the data model: their Extended JSON form, `{"$numberDouble": "NaN"}`, which is
  the only one the writers of the library ever produced, is still accepted.
- `cryptainer validate` and `cryptainer summarize` report a cryptainer that can't be parsed as an error message,
  instead of a traceback, as `cryptainer decrypt` already does.
- The change is gated on the compatibility corpus: every document of `compatibility/` must load with the strict
  reader. A probe run while writing this change refused none of them.

Compatibility: PyPI's latest release is 0.11 (0.12 is only a git tag). Every release wrote Extended JSON with
pymongo's `bson.json_util` in CANONICAL mode, and the current library writes it with `extjson`. Both write NaN and
infinities as `$numberDouble` wrappers, never as bare constants, and they write Python dicts, which cannot hold a key
twice. So cryptainers written by these releases keep loading. Only hand-written or foreign documents can be refused.

Out of scope:

- Base64 strictness (`$binary` with base64 `"!!!!"` loads as `b""`) and integer and number strictness (`$numberInt`
  ranges, `$numberDouble` text, `1e400` loading as an infinity): left to an upstream change of `extjson`.
- Other Extended JSON documents: keystore and authenticator metadata, JSON-RPC answers of gateways, and any document
  read through `load_from_json_*()`, stay lax.
- The flightbox encryptors in other languages: they read no Extended JSON (C, Rust and Go read device profiles in
  WA-CBOR, and the MicroPython port reads no document).

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `cbor-document-format`: adds the strict Extended JSON reading of cryptainers and cryptoconfs, its error, what stays
  lax, and the strict mode of the document reading functions.
- `cli-format-conversion`: the CLI reads cryptoconfs, cryptainers and converted documents strictly, and its cryptainer
  commands report unparseable cryptainers without a traceback.
- `compatibility-fixtures`: every document of the corpus loads with the strict reader.

## Impact

- Code: `src/wacryptolib/utilities/document_utils.py` (the strict reader, the error, the `strict_json` argument,
  `convert_document_bytes()`), `utilities/__init__.py` (export), `cryptainer/_filesystem.py`
  (`load_cryptainer_from_filesystem()`), `cryptainer/_base.py` (`load_key_structure_bytes()`), `cli.py`
  (`_load_document_from_click_file()`, `convert_format()`, `validate_cryptainer()`, `summarize_cryptainer()`),
  `operations.py` (`___decrypt_payload_from_bytes()`).
- Specifications: section 2 of `docs/flightbox_specifications/flightbox_encryptor_specification.md` (the Extended JSON
  dialect), and section 7 of `docs/specifications/wa_cbor_document_format.md`.
- Tests: `tests/test_wacryptolib_utilities.py`, `tests/test_wacryptolib_cryptainer.py`, `tests/test_wacryptolib_cli.py`,
  `tests/_compatibility_corpus.py`, `tests/test_compatibility_fixtures.py`.
- Dependencies: none. The standard `json` hooks are passed through `extjson`'s `load_from_json_bytes()`.
- CHANGELOG: a **BREAKING** entry, since documents accepted today may be refused.
