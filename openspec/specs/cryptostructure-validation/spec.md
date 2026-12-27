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

### Requirement: Key identity of an asymmetric key cipher layer
For the cryptoconf warnings, the key of an asymmetric key cipher layer SHALL be identified by three values: the trustee identity, the resolved `keychain_uid` and the `key_cipher_algo`. The trustee identity SHALL be `trustee_type` plus `keystore_uid` for `authenticator` trustees, plus `jsonrpc_url` for `jsonrpc_api` trustees, and `trustee_type` alone for `local_keyfactory`, `keystore_owner` being ignored. The resolved `keychain_uid` SHALL be the layer's own one, else the root one.

#### Scenario: Owner names differ
- **WHEN** two layers name the same `authenticator` `keystore_uid` with different `keystore_owner` values, the same algorithm, and no `keychain_uid` of their own
- **THEN** they have the same key

#### Scenario: Keychain uids differ
- **WHEN** two `local_keyfactory` layers have the same algorithm and different `keychain_uid` values
- **THEN** they have different keys

#### Scenario: No root keychain uid
- **WHEN** a cryptoconf has no root `keychain_uid`, and two layers of the same trustee and algorithm have no `keychain_uid` of their own
- **THEN** they have the same key, since both fall back to the keychain uid drawn at encryption

### Requirement: Warning on shards sharing their keys
The library SHALL return a warning, naming both shards, the shared secret's location and the shared keys, when two shards of one shared secret layer share their keys: the set of keys of one is included in the set of keys of the other. The set of keys of a shard SHALL hold the key of every asymmetric layer of its chain, nested symmetric layers and shared secrets included. Each shard SHALL be reported once at most, with the first earlier shard it shares its keys with.

#### Scenario: Two shards on one key
- **WHEN** a shared secret has two shards, each with one `RSA_OAEP` layer of the `local_keyfactory` trustee and no `keychain_uid` of its own
- **THEN** one warning is returned, naming `key_shared_secret_shards[0]` and `key_shared_secret_shards[1]` and the location of the shared secret layer

#### Scenario: Shard keys included in another shard's keys
- **WHEN** shard 0 has one `RSA_OAEP` layer of authenticator A, and shard 1 has an `RSA_OAEP` layer of authenticator A then one of authenticator B, with the same keychain uid
- **THEN** one warning is returned, since whoever can decrypt shard 1 can decrypt shard 0

#### Scenario: Shards with a common custodian
- **WHEN** shard 0 chains the keys of authenticators A and B, and shard 1 those of authenticators A and C
- **THEN** no warning is returned

#### Scenario: Same trustee, other keychain uids
- **WHEN** both shards use the same `authenticator` trustee and algorithm with different `keychain_uid` values
- **THEN** no warning is returned

#### Scenario: Thirty shards on one key
- **WHEN** a shared secret has 30 shards with the same single key
- **THEN** 29 warnings are returned, each naming one shard from index 1 to 29 and shard 0

### Requirement: Warning on long RSA_OAEP chains
The library SHALL return a warning when more than two `RSA_OAEP` layers successively wrap the same key bytes. The count SHALL go along the `key_cipher_layers` list of a payload cipher layer, in order, and continue into each shard. A symmetric key layer SHALL NOT change it, and its own sub-chain SHALL start again from zero. One warning SHALL be given per layer bringing the count to 3, naming its location, the length of the longest chain through it, and the recommended maximum 2.

#### Scenario: Three chained layers
- **WHEN** a payload cipher layer has three `RSA_OAEP` layers in its `key_cipher_layers` list
- **THEN** one warning is returned, naming the length 3 and the location `payload_cipher_layers[0].key_cipher_layers[2]`

#### Scenario: Four chained layers
- **WHEN** a payload cipher layer has four `RSA_OAEP` layers in its `key_cipher_layers` list
- **THEN** one warning is returned, naming the length 4 and the location `payload_cipher_layers[0].key_cipher_layers[2]`

#### Scenario: Chain continued into shards
- **WHEN** a payload cipher layer has two `RSA_OAEP` layers, then a shared secret whose two shards each have one `RSA_OAEP` layer
- **THEN** one warning is returned for each shard, naming the length 3

#### Scenario: Symmetric layer sub-chain
- **WHEN** a payload cipher layer has two `RSA_OAEP` layers, then an `AES_EAX` key cipher layer whose own `key_cipher_layers` list has two `RSA_OAEP` layers
- **THEN** no warning is returned

#### Scenario: Other asymmetric algorithms
- **WHEN** a payload cipher layer has an `RSA_OAEP` layer, then two `ECIES_X25519` layers, then an `RSA_OAEP` layer
- **THEN** no warning is returned, only `RSA_OAEP` layers being counted

### Requirement: CLI cryptoconf warnings
`cryptoconf validate` and `cryptoconf summarize` SHALL log each warning of the cryptoconf, at warning level, as `Cryptoconf file '<name>': <warning>`, like their authenticity warning. They SHALL keep their exit code. `encrypt` SHALL NOT compute these warnings, so that the default cryptoconf, used when none is given, keeps its single warning that it is insecure.

#### Scenario: Validation of shards on one key
- **WHEN** `cryptoconf validate` is run on a valid cryptoconf file whose two shards use the same `local_keyfactory` key
- **THEN** it exits with code 0, logs that the file is valid, and logs one warning naming the file and both shards

#### Scenario: Summary of a long chain
- **WHEN** `cryptoconf summarize` is run on a cryptoconf file with three chained `RSA_OAEP` layers
- **THEN** it prints the summary, exits with code 0, and logs one warning naming the file and the length 3

#### Scenario: Invalid cryptoconf
- **WHEN** `cryptoconf validate` is run on a cryptoconf file that fails the schema validation, and whose shards share a key
- **THEN** it exits with code 2 and the validation error, and logs no cryptoconf warning

#### Scenario: Encryption with the default cryptoconf
- **WHEN** `encrypt` is run without a cryptoconf
- **THEN** it logs the warning that the example cryptoconf is insecure, and no shard or chain warning
