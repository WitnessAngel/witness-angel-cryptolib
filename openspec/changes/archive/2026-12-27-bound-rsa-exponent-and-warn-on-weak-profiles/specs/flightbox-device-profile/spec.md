## ADDED Requirements

### Requirement: RSA public exponent of at most 256 bits
On top of the public key sanity constraints, the public exponent `e` of an `RSA_OAEP` entry SHALL be below 2^256, the upper bound of FIPS 186-5, appendix A.1.1, criterion 1(b). Without leading zero bytes, its `public_exponent` byte string SHALL thus hold 1 to 32 bytes. A longer exponent SHALL be rejected with the key-constraint error, whatever the modulus. The bound SHALL NOT be configurable. The lower bound SHALL stay `e >= 3`, with `e` odd.

#### Scenario: RSA exponent of 256 bits
- **WHEN** an `RSA_OAEP` entry holds a 2048-bit modulus and an odd exponent of exactly 256 bits, coprime with the modulus
- **THEN** the profile is accepted, and a cryptainer is created with it

#### Scenario: RSA exponent above 256 bits
- **WHEN** an `RSA_OAEP` entry holds an odd exponent of 257 bits coprime with its modulus, or the exponent `n - 2` of its 2048-bit modulus
- **THEN** the profile is rejected with a key-constraint error, and the error location identifies the entry

#### Scenario: Large exponent in an unused entry
- **WHEN** an entry that no layer uses holds an odd exponent of 257 bits
- **THEN** the profile is rejected with a key-constraint error, like any entry breaking the constraints

#### Scenario: Exponent 3 still accepted
- **WHEN** an `RSA_OAEP` entry holds a 2048-bit modulus not divisible by 3, and the exponent 3
- **THEN** the profile is accepted

### Requirement: Export refuses keys outside the public key constraints
The export script SHALL refuse every public key that breaks the public key sanity constraints of this capability, the RSA exponent bound included. It SHALL then exit with a non-zero status and an error naming the key, its keychain uid and its keystore, and write no file. The CPython library SHALL keep encrypting with such keys.

#### Scenario: Key with a 257-bit exponent in the pool
- **WHEN** the export script runs on a cryptoconf whose `RSA_OAEP` layer resolves to a pool key with a 257-bit public exponent
- **THEN** it exits with status 1, prints an `Error:` line naming the public exponent, its size and the keychain uid, and writes no file

#### Scenario: Key with a 256-bit exponent in the pool
- **WHEN** the pool key has a public exponent of exactly 256 bits instead
- **THEN** the profile is written, and its entry holds the 32 bytes of that exponent

### Requirement: Export warnings on weak cryptoconfs
The export script SHALL print a line starting with `Warning: ` on stderr for each weakness that the cryptoconf warnings of the `cryptostructure-validation` capability report. It SHALL print them before writing the profile. A warning SHALL NOT change the profile written nor the exit status.

#### Scenario: Two shards on the same key
- **WHEN** the export script runs on a cryptoconf whose shared secret has two shards, each with one `RSA_OAEP` layer of the same `authenticator` trustee and no `keychain_uid` of its own
- **THEN** it prints one `Warning:` line naming the shared secret's location and both shards, writes the profile, and exits with status 0

#### Scenario: Three chained RSA_OAEP layers
- **WHEN** the export script runs on a cryptoconf whose payload cipher layer has three `RSA_OAEP` layers in its `key_cipher_layers` list
- **THEN** it prints one `Warning:` line naming the chain length 3 and the recommended maximum 2, writes the profile, and exits with status 0

#### Scenario: No warning for the corpus
- **WHEN** the export script runs on a signature-free cryptoconf of the compatibility corpus with its keystore pool
- **THEN** its stderr is empty
