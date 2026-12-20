## ADDED Requirements

### Requirement: Flightbox file fixtures
The corpus SHALL contain a generation of flightbox files, named with the `.flightbox` suffix: streamed in several chunks, written in one call, with an empty payload, with an amendment adding a signature, and unfinished (cut inside a chunk, and inside the tail). Each sidecar SHALL give the expected state and load findings, and decryption scenarios when the cryptainer is finished. The compatibility test suite SHALL load each one with the standard loader and check these expectations.

#### Scenario: Finished flightbox file decrypted
- **WHEN** a finished flightbox file fixture is decrypted with the passphrases of a scenario expecting success
- **THEN** the decrypted payload equals the original plaintext, and the report holds no entry of the flightbox file type

#### Scenario: Amended flightbox file
- **WHEN** the fixture with an amendment is loaded
- **THEN** the cryptainer returned holds the signature added by the amendment, and no finding is reported

#### Scenario: Unfinished flightbox file
- **WHEN** a fixture cut inside a chunk is loaded
- **THEN** it loads in state `STARTED`, with the ciphertext size given by its sidecar, and with the warnings its sidecar expects

### Requirement: Equivalent two-file and flightbox fixtures
For at least one flightbox file fixture written in one call, the corpus SHALL hold the same cryptainer in the two-file WA-CBOR layout, the sidecar of each declaring its equivalent. The compatibility test suite SHALL check that both load to equal cryptainers, that unpacking the flightbox file reproduces the two-file assets byte for byte, and that packing the two-file assets reproduces the flightbox file byte for byte.

#### Scenario: Pair equivalence
- **WHEN** the compatibility test suite converts each asset of the pair into the layout of the other, in a temporary directory
- **THEN** the files written are identical to the committed assets of the other layout, and the corpus is left untouched

### Requirement: Inconsistent and damaged flightbox fixtures
The corpus SHALL contain flightbox files whose documents disagree (other metadata in the tail, other key ciphertext in the tail, amendment replacing a signature, two `STARTED` documents) and damaged ones (garbage after the chunks, chunk after the tail), whose sidecar gives the findings expected. It SHALL also contain files to refuse (other label, cut inside the head, chunk before the head). The library SHALL keep giving these outcomes.

#### Scenario: Inconsistent flightbox file decrypted with an error entry
- **WHEN** the fixture whose tail holds other metadata than its head is decrypted
- **THEN** decryption gives the outcome stated by its sidecar, and the report holds the error entry of the flightbox file type which its sidecar expects

#### Scenario: Flightbox file refused
- **WHEN** a flightbox file fixture whose sidecar expects rejection is loaded
- **THEN** loading fails, as its sidecar expects

### Requirement: Cryptainer fixtures named by format and generation
Cryptainer assets SHALL be named with the suffix the library uses for their format and generation: `.crypt` for generations produced before the WA-CBOR change, `.crypt.json` or `.crypt.cbor` afterwards, and `.flightbox` for flightbox files.

#### Scenario: Suffixes of cryptainer fixtures
- **WHEN** the cryptainer assets of the corpus are listed
- **THEN** those of generations produced before the WA-CBOR change end with `.crypt`, the later Extended JSON and WA-CBOR ones with `.crypt.json` and `.crypt.cbor`, and flightbox files with `.flightbox`

### Requirement: Cryptainer fixtures with WA-CBOR key ciphertexts
Among its cryptainer generations, the corpus SHALL contain cryptainers with WA-CBOR key ciphertexts (`key_ciphertext_format: "cbor"`) in both file formats, covering every asymmetric cipher algorithm, a shared secret and a nested symmetric key layer, and cryptainers mixing Extended JSON and WA-CBOR key ciphertexts in one cryptainer.

#### Scenario: Coverage of WA-CBOR key ciphertexts
- **WHEN** the cryptainer fixtures having `key_ciphertext_format: "cbor"` are listed
- **THEN** they include Extended JSON and WA-CBOR files, every asymmetric cipher algorithm, a shared secret and a nested symmetric key layer, and a cryptainer mixing Extended JSON and WA-CBOR key ciphertexts

### Requirement: Decryption scenarios of cryptainer fixtures
Each cryptainer sidecar SHALL reference its keystore pool and its original plaintext (or carry it inline when small), and SHALL list decryption scenarios, except for unfinished cryptainers and fixtures expected to be refused. A scenario gives a set of trustee passphrases and an expected outcome: success with the expected plaintext, possibly with expected non-fatal warnings, or failure.

#### Scenario: Sidecar of a finished cryptainer
- **WHEN** the sidecar of a finished cryptainer fixture which is not expected to be refused is read
- **THEN** it references its keystore pool and its original plaintext, or carries the plaintext inline, and lists decryption scenarios, each giving trustee passphrases and an expected outcome

### Requirement: Threshold scenarios of shared-secret cryptainer fixtures
Cryptainers using a Shamir shared secret SHALL include both a threshold-satisfying scenario and a below-threshold scenario.

#### Scenario: Scenarios of a shared-secret cryptainer
- **WHEN** the sidecar of a cryptainer fixture using a Shamir shared secret is read
- **THEN** it lists a scenario whose passphrases satisfy the threshold, and a scenario whose passphrases are below the threshold

## MODIFIED Requirements

### Requirement: Fixtures use the library's own wire formats
Each fixture asset SHALL be stored exactly in the form wacryptolib reads or writes it: raw bytes for plaintexts, extended-JSON or WA-CBOR files for cipherdicts, signatures, cryptoconfs and cryptainers (with the offloaded payload file next to its cryptainer when the payload is offloaded), flightbox files, PEM files inside keystore directory trees laid out as a filesystem keystore pool. Assets SHALL NOT be wrapped, re-encoded or normalized for the corpus.

#### Scenario: Cryptainer fixture loads with the standard loader
- **WHEN** a cryptainer fixture is loaded with the library's filesystem cryptainer loader
- **THEN** it loads without any corpus-specific conversion, including its offloaded payload if it has one

#### Scenario: CBOR cryptainer fixture loads with the standard loader
- **WHEN** a `.crypt.cbor` cryptainer fixture with an offloaded payload is loaded with the library's filesystem cryptainer loader
- **THEN** it loads from WA-CBOR without any corpus-specific conversion, with its payload read from its `.crypt.cbor.payload` file

#### Scenario: Keystore pool fixture opens as a pool
- **WHEN** a keystore pool fixture directory (copied elsewhere) is opened as a filesystem keystore pool
- **THEN** its local keyfactory and its imported authenticator keystores are listed with their keypairs

#### Scenario: Flightbox file fixture loads with the standard loader
- **WHEN** a `.flightbox` fixture whose sidecar expects no rejection is loaded with the library's filesystem cryptainer loader
- **THEN** it loads without any corpus-specific conversion, and without any payload file

### Requirement: Cryptainer generations stay decryptable
The corpus SHALL contain cryptainers of several generations, at least: produced by wacryptolib releases 0.9, 0.10 and 0.11; using the legacy `payload_signatures` field name; serialized in CANONICAL and in RELAXED extended JSON; serialized in WA-CBOR; named with the legacy `.crypt` suffix and with the `.crypt.json`, `.crypt.cbor` and `.flightbox` suffixes; with inline and with offloaded payload; with cryptainer metadata; with plaintext signatures; protected by the post-quantum hybrid stack.

#### Scenario: Cryptainer passes validation
- **WHEN** a finished cryptainer fixture whose sidecar expects neither rejection nor load error is loaded and validated
- **THEN** it passes the library's cryptainer validation

#### Scenario: Successful decryption scenario
- **WHEN** a cryptainer is decrypted with the passphrases of a scenario expecting success
- **THEN** the decrypted payload equals the original plaintext, and the decryption report contains exactly the expected warnings and no error

#### Scenario: Below-threshold scenario
- **WHEN** a shared-secret cryptainer is decrypted with fewer authenticator passphrases than its threshold
- **THEN** no payload is returned, and the decryption report contains errors

#### Scenario: Cryptainer metadata preserved
- **WHEN** a cryptainer fixture declares cryptainer metadata in its sidecar
- **THEN** the metadata extracted from the cryptainer equals the declared metadata

#### Scenario: WA-CBOR key ciphertexts decrypted
- **WHEN** a cryptainer fixture of the `2026_cbor_key_ciphertexts` generation is decrypted with the passphrases of a scenario expecting success
- **THEN** the decrypted payload equals the original plaintext, and every `key_ciphertext` governed by `key_ciphertext_format: "cbor"` loads with `load_from_cbor_bytes()`
