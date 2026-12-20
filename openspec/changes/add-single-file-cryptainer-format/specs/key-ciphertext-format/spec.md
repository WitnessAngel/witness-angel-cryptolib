## ADDED Requirements

### Requirement: Default key ciphertext format
The default `key_ciphertext_format` SHALL be `"json"`, except for `CryptainerStorage`, where it SHALL be the storage's cryptainer file format, `"cbor"` for a storage set to the flightbox format, whose documents are WA-CBOR.

#### Scenario: Flightbox storage default
- **WHEN** a `CryptainerStorage` with `cryptainer_file_format="flightbox"` and no `key_ciphertext_format` encrypts a file
- **THEN** the `.flightbox` cryptainer has `key_ciphertext_format: "cbor"` on every payload layer and symmetric key layer

### Requirement: Errors before encryption with a key ciphertext format
An unknown `key_ciphertext_format` value SHALL raise an error before any key is generated. Metadata that the chosen format can't encode inside a key struct SHALL make encryption fail before anything is written.

#### Scenario: Unknown key ciphertext format
- **WHEN** a payload is encrypted with `key_ciphertext_format="yaml"`
- **THEN** an error is raised before any key is generated

## MODIFIED Requirements

### Requirement: Encryption with a chosen key ciphertext format
The encryption functions, `CryptainerEncryptor`, `CryptainerEncryptionPipeline` and `CryptainerStorage` SHALL accept a `key_ciphertext_format` parameter, `"json"` or `"cbor"`. One format SHALL be used for a whole cryptainer. With `"cbor"`, every payload cipher layer and every symmetric key cipher layer SHALL get `key_ciphertext_format: "cbor"`. With `"json"`, no `key_ciphertext_format` field SHALL be written, so that the cryptainer has exactly the form produced before this change.

#### Scenario: JSON mode unchanged
- **WHEN** a payload is encrypted with the default `key_ciphertext_format`
- **THEN** the cryptainer has no `key_ciphertext_format` field, and its key ciphertexts are Extended JSON, as before this change

#### Scenario: Storage default follows the file format
- **WHEN** a `CryptainerStorage` with `cryptainer_file_format="cbor"` and no `key_ciphertext_format` encrypts a file
- **THEN** the `.crypt.cbor` cryptainer has `key_ciphertext_format: "cbor"` on every payload layer and symmetric key layer

#### Scenario: Smaller key ciphertexts
- **WHEN** the same payload is encrypted with a cryptoconf of one `AES_CBC` payload layer wrapped by one `RSA_OAEP` layer of a 2048-bit key, once per format
- **THEN** the WA-CBOR `key_ciphertext` holds 2 RSA-OAEP chunks, and the Extended JSON one holds 6

### Requirement: CLI key ciphertext format option
`flightbox encrypt` SHALL accept a long-only `--key-ciphertext-format json|cbor` option, defaulting to the value of its `--format` option, and to `cbor` for `--format flightbox`. Its `--help` text SHALL state that it governs the encrypted key structures, while `--format` governs the cryptainer file. `convert-format` SHALL leave key ciphertexts and their `key_ciphertext_format` fields unchanged.

#### Scenario: CBOR file, default key ciphertext format
- **WHEN** `flightbox encrypt video.mp4 --format cbor` is run
- **THEN** `video.mp4.crypt.cbor` has `key_ciphertext_format: "cbor"` on every payload layer

#### Scenario: JSON file with WA-CBOR key ciphertexts
- **WHEN** `flightbox encrypt video.mp4 --key-ciphertext-format cbor` is run
- **THEN** `video.mp4.crypt.json` is an Extended JSON file whose payload layers have `key_ciphertext_format: "cbor"`, and `flightbox cryptainer decrypt` restores the video

#### Scenario: Conversion keeps key ciphertexts
- **WHEN** a `.crypt.cbor` cryptainer with WA-CBOR key ciphertexts is converted to `.crypt.json`
- **THEN** its `key_ciphertext` bytes and `key_ciphertext_format` fields are unchanged, and it still decrypts

#### Scenario: Flightbox file, default key ciphertext format
- **WHEN** `flightbox encrypt video.mp4 --format flightbox` is run without `--key-ciphertext-format`
- **THEN** the key ciphertexts of `video.mp4.flightbox` are WA-CBOR

#### Scenario: Flightbox file with JSON key ciphertexts
- **WHEN** `flightbox encrypt video.mp4 --format flightbox --key-ciphertext-format json` is run
- **THEN** the flightbox file is written, its documents hold no `key_ciphertext_format` field, and it decrypts to the content of `video.mp4`
