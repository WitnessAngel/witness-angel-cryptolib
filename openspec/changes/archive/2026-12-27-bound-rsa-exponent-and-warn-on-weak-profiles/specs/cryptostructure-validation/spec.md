## ADDED Requirements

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
