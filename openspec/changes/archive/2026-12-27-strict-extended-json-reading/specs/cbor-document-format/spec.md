## ADDED Requirements

### Requirement: Strict Extended JSON reading of cryptainers and cryptoconfs
When the system reads a cryptainer or a cryptoconf in Extended JSON, including the structures serialized in the key
ciphertexts of a cryptainer, it SHALL refuse the whole document if an object holds the same key twice, at any depth,
`$`-wrapper objects included, or if the text holds one of the constants `NaN`, `Infinity` and `-Infinity` outside a
string. The wrappers `{"$numberDouble": "NaN"}`, `"Infinity"` and `"-Infinity"` SHALL still be accepted.

#### Scenario: Duplicate key in a cryptainer file
- **WHEN** a storage holds `x.crypt.json` whose `cryptainer_metadata` object holds the key `device` twice, and
  `x.crypt.json` is loaded from the storage
- **THEN** loading fails with an error naming the key `device`, and no cryptainer is returned

#### Scenario: Bare constant in a cryptoconf
- **WHEN** an Extended JSON cryptoconf file holds the bare constant `-Infinity` as a value, and it is read as a
  cryptoconf
- **THEN** reading fails with an error naming `-Infinity`

#### Scenario: NaN wrapper accepted
- **WHEN** an Extended JSON cryptainer whose metadata holds `{"$numberDouble": "NaN"}` is loaded
- **THEN** it loads, and the metadata value is a NaN float

#### Scenario: Duplicate key in a readable key ciphertext
- **WHEN** a cryptainer is validated, and the Extended JSON cipherdict serialized in one of its key ciphertexts holds
  a key twice
- **THEN** validation fails with a schema validation error naming that key ciphertext and the duplicate key

#### Scenario: Duplicate key in a decrypted key structure
- **WHEN** a cryptainer is decrypted, and an Extended JSON key struct revealed by the decryption of one of its key
  cipher layers holds a key twice
- **THEN** that key cipher layer fails with a decryption error, as for any unparseable key struct

#### Scenario: Same refusal in both formats
- **WHEN** the same cryptainer, holding a key twice in one of its maps, is read once as Extended JSON and once as
  WA-CBOR
- **THEN** both readings fail

### Requirement: Error of the strict Extended JSON reading
A document refused by the strict Extended JSON reading SHALL raise `ExtendedJsonDecodingError`, a `ValueError` exported
by the utilities of the library, like `WaCborDecodingError`. Its message SHALL name the duplicate key, shortened when
longer than 64 characters, or the refused constant, and SHALL quote no other content of the document.

#### Scenario: Message of a duplicate key
- **WHEN** the Extended JSON document `{"a": {"keychain_uid": 1, "keychain_uid": 2}}` is read strictly
- **THEN** an `ExtendedJsonDecodingError` is raised, which is a `ValueError`, and its message names `keychain_uid` and
  holds neither `1` nor `2`

#### Scenario: Message of a constant
- **WHEN** the Extended JSON document `[NaN]` is read strictly
- **THEN** an `ExtendedJsonDecodingError` is raised, whose message names `NaN`

### Requirement: Other Extended JSON documents are read as before
Extended JSON documents other than cryptainers and cryptoconfs, such as keystore and authenticator metadata and answers
of JSON-RPC servers, and any document read with the Extended JSON functions of the library, or with the document
reading functions without their strict mode, SHALL be read as before: the last value of a duplicate key is kept, and
the bare constants load as floats.

#### Scenario: Keystore metadata with a duplicate key
- **WHEN** a keystore whose Extended JSON metadata file holds an unknown key twice is loaded
- **THEN** it loads as before, and its metadata is validated as before

#### Scenario: Extended JSON function unchanged
- **WHEN** `{"a": 1, "a": 2}` is loaded with the Extended JSON loading function of the library
- **THEN** it loads as `{"a": 2}`

### Requirement: Strict mode of the document reading functions
The library functions loading a document from bytes or from a file, in either format, SHALL accept an optional strict
Extended JSON mode, off by default, which applies the strict reading rules of cryptainers and cryptoconfs to an
Extended JSON document. The mode SHALL have no effect on WA-CBOR documents, whose decoding rules already refuse
duplicate map keys.

#### Scenario: Strict mode requested
- **WHEN** an Extended JSON file holding a key twice is loaded with the generic document function, with the strict
  mode
- **THEN** loading fails with an `ExtendedJsonDecodingError`

#### Scenario: Default mode
- **WHEN** the same file is loaded with the generic document function, without the strict mode
- **THEN** it loads, the last value of the key being kept

### Requirement: Conversions read Extended JSON strictly
When converting a document from Extended JSON to WA-CBOR or to Extended JSON, the system SHALL read the source with the
strict reading rules, whatever the kind of the document, so that a conversion never drops the value of a duplicate key,
nor turns a document refused by strict readers into one they accept.

#### Scenario: Duplicate key in a converted document
- **WHEN** Extended JSON bytes holding a key twice are converted to WA-CBOR with the library conversion function
- **THEN** the conversion fails with an `ExtendedJsonDecodingError`, and no bytes are returned
