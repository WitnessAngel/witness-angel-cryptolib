## Context

See proposal.md for why. Current state:

- The Extended JSON functions of `wacryptolib.utilities` (`load_from_json_str()`, `load_from_json_bytes()`,
  `load_from_json_file()`) are the functions of the `extjson` package (`^0.2.1` in `pyproject.toml`), re-exported
  as they are by `src/wacryptolib/utilities/__init__.py`. They are not in `utilities.py` any more, and pymongo's
  `bson.json_util` is no longer used: it was, up to the 0.12 tag. `extjson.loads()` calls `json.loads(s, **kwargs)`,
  then `convert_from_extjson()` over the whole tree, and its loading functions forward their keyword arguments to
  it. So the standard `object_pairs_hook` and `parse_constant` hooks of `json.loads()` reach the parser without any
  change to `extjson`.
- `load_from_document_bytes()` in `src/wacryptolib/utilities/document_utils.py` calls `load_from_json_bytes()` for
  Extended JSON, and `load_from_cbor_bytes()` for WA-CBOR, whose decoder already refuses duplicate map keys.
- Extended JSON cryptainers and cryptoconfs are parsed at these places:
  - `load_cryptainer_from_filesystem()` (`cryptainer/_filesystem.py`), through `load_from_document_bytes()`. It is
    used by `ReadonlyCryptainerStorage.load_cryptainer_from_storage()`, hence by `decrypt_cryptainer_from_storage()`,
    `check_cryptainer_sanity()` of storages, and the CLI commands `cryptainer validate`, `summarize` and `decrypt`.
  - `load_key_structure_bytes()` (`cryptainer/_base.py`), for the structures serialized in key ciphertexts (symkeys,
    cipherdicts, shards, key structs). Its callers are the decryptor (`_load_untrusted_document_bytes()`,
    `_load_key_cipherdict()`), the validation (`_load_and_check_key_cipherdict()`), the analysis (`_analysis.py`), the
    trustee check of key struct metadata (`trustee.py`), and `get_revelation_request_data()`.
  - `_load_document_from_click_file()` (`cli.py`), used only for cryptoconfs: `encrypt -c`, `cryptoconf validate`,
    `cryptoconf summarize`.
  - `convert_format()` (`cli.py`), which reads any document, and `convert_document_bytes()`, its library counterpart.
  - `___decrypt_payload_from_bytes()` (`operations.py`), an obsolete helper calling `load_from_json_bytes()`.
- Flightbox files hold WA-CBOR documents only (section 3 of `docs/specifications/flightbox_file_format.md`). The key
  ciphertexts of their cryptainers go through `load_key_structure_bytes()` like the others.
- Other Extended JSON reading: keystore and authenticator metadata (`_load_keystore_metadata_file()` in
  `keystore.py`, through `load_from_json_file()`), JSON-RPC answers (`JsonRpcProxy`, `jsonrpc_client.py`), and the
  corpus generation scripts (`scripts/compatibility/`).
- `cryptainer validate` and `cryptainer summarize` only catch `ValidationError` and `AmbiguousCryptainerNameError`: a
  cryptainer file that can't be parsed ends today with a `JSONDecodeError` traceback (checked with `CliRunner` on a
  truncated `x.crypt.json`). `cryptainer decrypt` already catches `_DOCUMENT_LOADING_ERRORS`.

## Goals / Non-Goals

**Goals:**
- No cryptainer or cryptoconf is read from Extended JSON with a value silently chosen among duplicates.
- One rule for both formats: a tree with a duplicate key is refused in Extended JSON as in WA-CBOR.

**Non-Goals:**
- Base64 strictness of `$binary`, and integer and number strictness (`$numberInt` ranges, the text of
  `$numberDouble`, `1e400` loading as an infinity): left to an upstream `extjson` change.
- Refusing the NaN and infinite floats of the data model: the `$numberDouble` wrappers stay accepted.
- Strictness for other documents (D4).

## Decisions

### D1. A strict reader in `document_utils`, built on the standard hooks

`document_utils.py` gets a private `_load_from_strict_json_bytes(data)`, which calls `extjson`'s
`load_from_json_bytes()` with:

- `object_pairs_hook`: builds the dict from the pairs, and raises `ExtendedJsonDecodingError` on the first key seen
  twice. `json` calls it for every object, innermost first, before `convert_from_extjson()` looks at `$`-wrappers, so
  `{"$binary": ..., "$binary": ...}` is refused too.
- `parse_constant`: raises `ExtendedJsonDecodingError` for `NaN`, `Infinity` and `-Infinity`, the only values `json`
  gives to this hook.

The UTF-8 byte order mark handling of `load_from_json_bytes()` is kept. The hooks are module-level functions, so the
strict reader costs one Python call per object, which is small for cryptainers and cryptoconfs.

Alternatives:
- A `strict` argument on `load_from_json_*()`: these are `extjson`'s functions, re-exported as they are. Wrapping them
  changes their identity and their documentation, for a policy that belongs to wacryptolib and not to `extjson`, and
  the other readers (D4) would not use it.
- An upstream `extjson` strict mode: not needed for these two checks, which the standard hooks do, and it would wait
  for an `extjson` release. When `extjson` gets a strict mode for base64 and integers, the helper can delegate to it.

### D2. Plumbing: a `strict_json` argument, off by default, and strict call sites

- `load_from_document_bytes()` and `load_from_document_file()` get a keyword-only `strict_json: bool = False`. With
  it, an Extended JSON document is read with D1. WA-CBOR documents are not affected.
- `convert_document_bytes()` always reads strictly (spec "Conversions read Extended JSON strictly").
- These call sites pass the strict mode:
  - `load_cryptainer_from_filesystem()`: every cryptainer file, final or temporary, `.crypt.json` or legacy `.crypt`,
    hence every storage and CLI cryptainer command;
  - `load_key_structure_bytes()`: always strict for `"json"`, since its structures only come from cryptainers. This
    covers the readable cipherdicts checked by `_load_and_check_key_cipherdict()`, the structures revealed by
    decryption, and the key structs checked by trustees;
  - `_load_document_from_click_file()`: cryptoconfs of the CLI;
  - `convert_format()`, for any source document;
  - `___decrypt_payload_from_bytes()`, through `load_from_document_bytes(..., format="json", strict_json=True)`.
- The public `load_from_json_*()` functions stay lax.

A default of `strict_json=True` was rejected: these functions also read other documents, and the decision limits the
strictness to cryptainers and cryptoconfs. Dedicated functions (`load_cryptainer_document()`...) were rejected too:
the call sites are few, and one argument keeps one reading path.

`convert_format()` reads strictly whatever the document. Its sources are mostly cryptainers and cryptoconfs, a
duplicate key would be lost in the target (WA-CBOR cannot even hold it), and a lax conversion would turn a document
refused by strict readers into one they accept. For keystore metadata, this is the only strict reading, which is
acceptable for a conversion.

### D3. Error: `ExtendedJsonDecodingError(ValueError)`

A new `ExtendedJsonDecodingError(ValueError)` is defined in `document_utils.py` and exported by
`wacryptolib.utilities`, like `WaCborDecodingError`. Messages:

- `Duplicate key 'device' in an Extended JSON object`, the key given by `repr()`, cut after 64 characters with `...`;
- `Non-standard constant NaN in Extended JSON (NaN and infinite floats are written as {"$numberDouble": "NaN"} and the
  like)`.

No value of the document is quoted, and no position is given, since the `json` hooks don't receive one. The hooks
raise it inside `json.loads()`, which lets it through unchanged.

Being a `ValueError`, it is already handled wherever malformed documents are: `_DOCUMENT_LOADING_ERRORS` of the CLI,
`_load_and_check_key_cipherdict()` (a `SchemaValidationError` quoting the message), `_load_untrusted_document_bytes()`
(a `DecryptionError` with its fixed message, giving only the class name), and the `ValueError` handler of
`trustee.py`. Callers of `load_cryptainer_from_filesystem()` get it raw, as they get `JSONDecodeError` today.

Alternatives: a `JSONDecodeError` subclass (rejected: its constructor needs a position, and a made-up one would
mislead); `SchemaValidationError` (rejected: this is a parsing error, and handlers of malformed documents catch
`ValueError`, not `ValidationError`).

### D4. What stays lax, and why

- Keystore and authenticator metadata: written by this library and by Authenticator apps whose installed releases
  are not under our control, validated by `validate_keystore_metadata()`, and not read by other implementations. A
  refusal there could lock a user out of their keys, for no gain on the cryptainer format.
- JSON-RPC answers of gateways: written by the gateway's JSON writer. Their validation is the subject of CPY3-9.
- `load_from_json_*()`, and `load_from_document_*()` without `strict_json`: kept for compatibility (spec "Library API
  for both formats": the Extended JSON functions keep their behaviour).
- Sigainers are not implemented (`__wip_sign_payload_into_sigainer()`), so nothing reads them.

### D5. Gate on the compatibility corpus

Task group 1 runs before any code change of the readers:

1. A test strictly loads every Extended JSON document asset of `compatibility/` (detected by its first significant
   byte), and every readable Extended JSON key ciphertext of every cryptainer asset (Extended JSON, WA-CBOR and
   flightbox files). It stays in the test suite.
2. With the strict call sites in place, the whole compatibility suite (`tests/test_compatibility_fixtures.py`) runs.
   It decrypts every cryptainer generation, so it also reads strictly the key structures revealed by decryption, which
   the first test cannot reach.

If any fixture is refused, the work stops and is reported to the maintainer, with the asset, the key or constant, and
the release that wrote it. The fixture is not modified (spec "Fixtures are frozen and append-only"), and no lax
fallback is added without a new decision.

A probe of the first kind was run while writing this change, on `dev_windows` at `86c46b5`, with the hooks of D1 and
the asset listing of `tests/_compatibility_corpus.py`. Nothing was refused: 257 Extended JSON document assets (45
cryptoconfs, 46 cryptainers, 139 cipherdicts, 27 signatures), and 101 readable Extended JSON key ciphertexts found in
these cryptainers, in 31 WA-CBOR assets and in 12 readable flightbox files. The 336 sidecars also passed, and no NaN
float was found. The encrypted key structures were not reached: that is step 2.

### D6. Old writers

All releases from 0.1 to 0.12 wrote Extended JSON with `bson.json_util.dumps()`, in CANONICAL mode
(`CANONICAL_JSON_OPTIONS` up to 0.7, `JSONOptions(json_mode=JSONMode.CANONICAL)` from 0.8), with `sort_keys=True`.
The current library writes it with `extjson`, whose `_encode_float()` gives `{"$numberDouble": "NaN"}`,
`"Infinity"` and `"-Infinity"`. The MicroPython port writes with the same `extjson` code, and the C, Rust and Go
encryptors write metadata of their sub-profile only. So:

- no bare constant: CANONICAL mode writes every float, NaN and infinities included, as a `$numberDouble` wrapper
  (MongoDB Extended JSON), and only pymongo's LEGACY mode, never used, leaves floats to `json.dumps()`;
- no duplicate key: the writers serialize dicts, whose keys are unique. The only way to get the same JSON key twice
  is two dict keys with the same text form, e.g. several NaN float keys. Mixed key types make `sort_keys=True` raise
  `TypeError`, and metadata keys must be text since `check_cryptainer_metadata_sanity()`.

The pymongo source was not available locally, and the Context7 documentation of pymongo did not cover the float
encoding, so the first point rests on the MongoDB Extended JSON specification and on the corpus, whose generations
include cryptainers of the releases 0.9, 0.10 and 0.11.

### D7. CLI reporting

- Cryptoconfs: `_load_document_from_click_file()` already turns `_DOCUMENT_LOADING_ERRORS` into a usage error
  `Couldn't load document file 'conf.json': Duplicate key ...` (exit status 2).
- `convert-format`: already a `ClickException` `Couldn't load document file ...` (exit status 1), before any target
  is written.
- `cryptainer decrypt`: already `Couldn't decrypt cryptainer 'x': ...`.
- `cryptainer validate`: `_DOCUMENT_LOADING_ERRORS` joins `ValidationError` in its handler, giving
  `Cryptainer file 'x' is invalid: ...`. `cryptainer summarize` gets a handler giving
  `Couldn't load cryptainer 'x': ...`. This also fixes the traceback of truncated cryptainers.

## Risks / Trade-offs

- [A hand-written cryptoconf, or a cryptainer edited by hand or by another tool, with a duplicate key, is now refused]
  → This is the goal. The message names the key, and the user can fix the file. Callers needing the old behaviour can
  load the document with `load_from_json_bytes()` and validate it themselves.
- [Keystore metadata stays lax in Extended JSON while WA-CBOR keystore metadata is strict] → Accepted by the decision,
  see D4.
- [Key ciphertexts written by some foreign encryptor with duplicate keys become undecryptable] → No known writer does
  it (D6), and the corpus gate covers every implementation that has fixtures.
- [A strict reader slows down the loading of big cryptainers] → One hook call per object. The payload ciphertext is a
  single string, so the cost does not grow with the payload.

## Migration Plan

No format change, and no writer change. Documents written by any release keep loading (D5, D6). Rollback is
reverting the change.

## Implementation notes

- Corpus gate (D5, tasks 2.1 and 2.2): nothing was refused, so the change went on. The check of
  `tests/_compatibility_corpus.py` (`check_strict_extended_json_reading()`) strictly loaded the 257 Extended JSON
  document assets (45 cryptoconfs, 46 cryptainers, 139 cipherdicts, 27 signatures) and the 75 readable Extended JSON
  key ciphertexts of the cryptainer assets, and read cryptoconfs and cryptainers of all 10 generations. The probe of
  D5 counted 101 key ciphertexts, by a counting not given; the corpus holds 116 key ciphertexts in all, the 41 others
  being WA-CBOR ones. The check skips WA-CBOR assets refused by their own decoder (the invalid cryptoconfs of
  `cryptoconfs/2026_cbor_pairs/invalid/`, e.g. `duplicate_key.cryptoconf.cbor`), and flightbox files refused as
  such. With the strict call sites in place, the whole of `tests/test_compatibility_fixtures.py` passes, decryption of
  every generation included.
- `check_key_ciphertext_formats()` of the corpus module parses Extended JSON key ciphertexts with the private
  `_load_from_strict_json_bytes()`, like `load_key_structure_bytes()` does, rather than through
  `load_from_document_bytes()`, since key ciphertexts are not documents with a filename.
- `cryptainer validate` reports parsing errors with `%s`, giving the message of the error, whereas validation errors
  keep their `%r`. The existing test `test_cli_cryptainer_validate`, which expected a traceback (exit status 1) for a
  payload file given as a cryptainer, now expects this usage error (exit status 2), which is the fix of D7; and
  `test_key_ciphertext_format_contradicting_the_content` patches `_load_from_strict_json_bytes` instead of
  `load_from_json_bytes` in `cryptainer/_base.py`, which no longer imports the latter.
- Temporary `x.crypt.json~` cryptainers are tested through `load_cryptainer_from_filesystem()` only, since storages
  don't serve them by name.
- The documentation build (`sphinx -W`) gives no warning for the new entry of `docs/api/utilities.rst`. Run outside
  tox, it gives 24 warnings of the CLI tutorial, whose `flightbox` commands were not in the `PATH`; they are unrelated.
