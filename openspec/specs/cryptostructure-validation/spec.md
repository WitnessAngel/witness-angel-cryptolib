## Purpose

Defines when cryptoconfs and cryptainers are validated, so that each structure is validated once at its point of entry in a process, and the knowledge is remembered afterwards instead of being re-derived by every layer.

## Requirements

### Requirement: Validate once at ingress, remember in-process
The system SHALL validate a cryptoconf or cryptainer when it enters an encryption, decryption, analysis or storage operation as an untagged dict, and SHALL remember that validation by tagging a snapshot of it as a validated structure. A structure already tagged as validated, with sufficient strictness, SHALL NOT be validated again by any later step of the same operation chain. Public functions SHALL keep accepting plain dicts, and the explicit `check_cryptoconf_sanity()` / `check_cryptainer_sanity()` functions SHALL always validate.

#### Scenario: Raw cryptoconf is validated exactly once per encryption
- **WHEN** a plain cryptoconf is passed to `encrypt_payload_into_cryptainer` or to the CLI `encrypt` command
- **THEN** the cryptoconf schema validation runs one time in total

#### Scenario: Default cryptoconf of a storage is validated once
- **WHEN** a `CryptainerStorage` is created with a `default_cryptoconf` and several files are then encrypted or enqueued without their own cryptoconf
- **THEN** the default cryptoconf is validated once, at construction, and not again for any file

#### Scenario: Invalid input is still refused at the entry point
- **WHEN** an invalid cryptoconf or cryptainer is passed as a plain dict to an encryption, decryption or storage operation
- **THEN** a `SchemaValidationError` is raised to the caller before any key generation, trustee access or cipher operation

### Requirement: Tags do not survive deep-copying or serialization
The system SHALL NOT propagate a validation tag to derived or reloaded data. Deep-copying a tagged structure SHALL yield a plain dict, and data loaded from Extended JSON, from WA-CBOR or from the filesystem SHALL be untagged and therefore validated at ingress.

#### Scenario: Cryptainer derived from a cryptoconf is not a validated cryptoconf
- **WHEN** a validated cryptoconf is deep-copied, as the flightbox does to build a cryptainer base
- **THEN** the copy is a plain dict, and carries neither the cryptoconf nor the cryptainer tag

#### Scenario: Loaded cryptainer is validated
- **WHEN** a cryptainer is dumped to JSON or to the filesystem and loaded back
- **THEN** the loaded object is a plain dict, and is validated when it enters decryption or analysis

#### Scenario: Cryptainer loaded from WA-CBOR is validated
- **WHEN** a validated cryptainer is dumped to WA-CBOR and loaded back
- **THEN** the loaded object is a plain dict, and is validated when it enters decryption or analysis

### Requirement: Trust of tags inside a process
The system SHALL trust a validation tag without re-validating the structure, since protection against in-process tampering is out of scope. A cryptainer returned by in-memory encryption from a validated cryptoconf SHALL be tagged as strictly validated without being validated again.

#### Scenario: Encrypt then decrypt in the same process
- **WHEN** a cryptainer returned by `encrypt_payload_into_cryptainer` is passed directly to `decrypt_payload_from_cryptainer`
- **THEN** no cryptainer schema validation runs

### Requirement: Strictness is part of the cryptainer tag
A validated cryptainer SHALL record whether its payload ciphertext was required to be inline. A strictly validated cryptainer SHALL satisfy a lenient requirement, but a leniently validated cryptainer SHALL NOT satisfy a strict one, and SHALL be re-validated strictly when a strict check is requested.

#### Scenario: Lenient token used for decryption
- **WHEN** a cryptainer loaded without its payload ciphertext and validated with `ensure_validated_cryptainer(..., require_inline_payload=False)` is passed to payload decryption
- **THEN** it is validated strictly before use, and refused with a `SchemaValidationError` since its payload ciphertext is not inline bytes

#### Scenario: Strict token used for analysis
- **WHEN** a strictly validated cryptainer is passed to `gather_decryptable_symkeys`
- **THEN** it is accepted without any further validation

### Requirement: Default key cipher nesting cap
Encryption SHALL refuse a cryptoconf whose key cipher nesting depth is above 8 with a `SchemaValidationError`, before any random draw, key generation, trustee call or output. The `key_cipher_layers` list of a payload cipher layer SHALL be at level 1. The list of a symmetric key layer or of a shard SHALL be one level deeper than the list holding that layer. The depth SHALL be the level of the deepest list.

#### Scenario: Eight levels accepted
- **WHEN** a cryptoconf nests symmetric key layers and shared secrets so that its deepest `key_cipher_layers` list is at level 8, and is encrypted with the default limits
- **THEN** the encryption succeeds

#### Scenario: Nine levels refused
- **WHEN** a cryptoconf whose deepest `key_cipher_layers` list is at level 9 is given to `encrypt_payload_into_cryptainer()` with the default limits
- **THEN** a `SchemaValidationError` naming the depth 9 and the limit 8 is raised, no random byte was drawn, and the `local_keyfactory` trustee generated no keypair

#### Scenario: Chained layers are not nested
- **WHEN** a payload cipher layer has 12 asymmetric key cipher layers in its `key_cipher_layers` list, one after the other
- **THEN** the key cipher nesting depth of the cryptoconf is 1, and the nesting cap does not refuse it

#### Scenario: A shared secret adds one level
- **WHEN** the `key_cipher_layers` list of a payload cipher layer holds a shared secret layer, whose shards hold asymmetric layers only
- **THEN** the key cipher nesting depth of the cryptoconf is 2

### Requirement: Overriding the key cipher nesting cap
The cap SHALL be the `max_key_cipher_nesting_depth` argument of `CryptainerEncryptor`, `CryptainerEncryptionPipeline`, `CryptainerStorage`, `encrypt_payload_into_cryptainer()` and `encrypt_payload_and_stream_cryptainer_to_filesystem()`. Its default SHALL be the constant `DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH`, 8. A positive integer SHALL replace the cap, and `None` SHALL disable it. Any other value SHALL raise a `ValueError` before any work.

#### Scenario: Raised cap
- **WHEN** a cryptoconf of depth 12 is encrypted with `max_key_cipher_nesting_depth=12`
- **THEN** the encryption succeeds

#### Scenario: Cap disabled
- **WHEN** a cryptoconf of depth 20 is encrypted into an Extended JSON cryptainer with `max_key_cipher_nesting_depth=None`
- **THEN** the encryption succeeds, as with wacryptolib 0.11

#### Scenario: Invalid cap
- **WHEN** a `CryptainerStorage` is created with `max_key_cipher_nesting_depth=0`, or with `True`
- **THEN** a `ValueError` is raised, and no cryptainer is written

### Requirement: Fit for the cryptainer file format checked before any random draw
When the cryptainer will be written as a WA-CBOR or flightbox file, encryption SHALL refuse, with a `SchemaValidationError` and before any random draw, a cryptoconf nesting maps and arrays more than 64 levels deep, which WA-CBOR can't hold. This SHALL hold for `CryptainerEncryptionPipeline`, `CryptainerStorage`, and `encrypt_payload_into_cryptainer()` given `cryptainer_file_format`. Extended JSON SHALL have no such bound.

#### Scenario: Deepest cryptoconfs that fit
- **WHEN** a cryptoconf of 30 nested symmetric key layer levels, or of 15 levels each a shared secret but the last, is encrypted into a WA-CBOR cryptainer with the nesting cap disabled
- **THEN** the encryption succeeds

#### Scenario: Too deep for WA-CBOR
- **WHEN** a cryptoconf of 16 levels, each a shared secret but the last, is given with the nesting cap disabled to a `CryptainerStorage` writing flightbox files
- **THEN** a `SchemaValidationError` is raised before any random draw, and no file is created

#### Scenario: In-memory encryption for a WA-CBOR file
- **WHEN** `encrypt_payload_into_cryptainer()` is called with `cryptainer_file_format="cbor"`, the nesting cap disabled, and a cryptoconf of 31 nested symmetric key layer levels
- **THEN** a `SchemaValidationError` is raised before any random draw

#### Scenario: No bound for Extended JSON
- **WHEN** the same cryptoconf of 31 levels is encrypted into an Extended JSON cryptainer with the nesting cap disabled
- **THEN** the encryption succeeds

### Requirement: Encryption limits are checked by every encryption
The nesting cap, the file format fit and the key ciphertext size bound SHALL be checked by each encryption, even for a cryptoconf already tagged as validated, since they depend on the arguments of that encryption. `CryptainerStorage` SHALL check them in the caller's thread, background encryptions included. It SHALL check its default cryptoconf against its nesting cap and file format at construction.

#### Scenario: Validated cryptoconf above the cap
- **WHEN** a cryptoconf of depth 9 is validated with `ensure_validated_cryptoconf()`, then encrypted with the default limits
- **THEN** the encryption raises a `SchemaValidationError` before any random draw

#### Scenario: Background encryption refused in the caller's thread
- **WHEN** a cryptoconf of depth 9 is given to `CryptainerStorage.enqueue_file_for_encryption()` with the default limits
- **THEN** the call raises a `SchemaValidationError`, and nothing is enqueued

#### Scenario: Default cryptoconf above the cap
- **WHEN** a `CryptainerStorage` is created with a `default_cryptoconf` of depth 9 and the default limits
- **THEN** its construction raises a `SchemaValidationError`

### Requirement: CLI cryptoconf validation applies the nesting cap
`cryptoconf validate` SHALL report as invalid, with exit code 2, a cryptoconf above the nesting cap: 8, or the value of its `--max-key-cipher-nesting-depth` option. It SHALL warn, without failing, when the estimated total key ciphertext size without metadata exceeds the default bound in a key ciphertext format, naming that format.

#### Scenario: Too deep cryptoconf file
- **WHEN** `cryptoconf validate` is run on a cryptoconf file of depth 9
- **THEN** it exits with code 2 and an error naming the file, the depth 9 and the limit 8

#### Scenario: Large key ciphertexts in Extended JSON only
- **WHEN** `cryptoconf validate` is run on a cryptoconf whose estimate exceeds the default bound in Extended JSON but not in WA-CBOR
- **THEN** it exits with code 0, and logs a warning naming the Extended JSON key ciphertext format

### Requirement: CLI encryption limits
`encrypt` SHALL apply the default nesting cap and key ciphertext size bound. Its `--max-key-cipher-nesting-depth` and `--max-total-key-ciphertext-size` options, positive integers, SHALL replace them. A cryptoconf refused by validation or by a limit SHALL be reported as a usage error naming the cryptoconf file, with exit code 2 and no traceback, and no file SHALL be written.

#### Scenario: Refused cryptoconf
- **WHEN** `encrypt` is run with a cryptoconf file of depth 9
- **THEN** it exits with code 2, prints an error naming the cryptoconf file and the limit, and writes no cryptainer nor payload file

#### Scenario: Raised limits
- **WHEN** `encrypt` is run with the same cryptoconf file and `--max-key-cipher-nesting-depth 9`
- **THEN** the cryptainer is written
