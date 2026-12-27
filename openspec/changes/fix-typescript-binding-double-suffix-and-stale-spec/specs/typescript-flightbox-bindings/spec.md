## ADDED Requirements

### Requirement: Node.js helper file names
The Node.js helper SHALL name its files as the exported name functions name them for the basename it is given: one trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` is removed after the NFC conversion, and never a second one. It SHALL check that what is left is a file name, and SHALL build the file names from that same string.

#### Scenario: Two typed suffixes, cryptainer layouts
- **WHEN** the helper encrypts with the basename `clip.crypt.json.crypt`, inline in Extended JSON, then offloaded in WA-CBOR
- **THEN** it writes `clip.crypt.json.crypt.json`, then `clip.crypt.json.crypt.cbor` and `clip.crypt.json.crypt.cbor.payload`, the names that the name function gives for that basename

#### Scenario: Two typed suffixes, flightbox layout
- **WHEN** the helper encrypts with the basename `clip.crypt.crypt` in the flightbox layout
- **THEN** it writes `clip.crypt.flightbox`, the name that the flightbox name function gives for that basename

#### Scenario: Stem left after one suffix
- **WHEN** the helper encrypts inline with the basename `.crypt.crypt`
- **THEN** it writes `.crypt.crypt.json`, and no file named `.crypt.json`

### Requirement: Colons in Node.js basenames on Windows
On Windows, the Node.js helper SHALL refuse a basename that still holds `:` after the NFC conversion and the removal of a typed suffix, with the invalid-argument error at `basename`, before creating any file, so that it never writes an NTFS alternate data stream. On other systems, such a basename SHALL be used as given.

#### Scenario: Colon on Windows
- **WHEN** the helper is called on Windows with the basename `x:stream`, in each layout
- **THEN** it throws the invalid-argument error at `basename`, and the output directory stays empty

#### Scenario: Colon on POSIX systems
- **WHEN** the helper is called on Linux with the basename `rec_20:43`, inline
- **THEN** it writes `rec_20:43.crypt.json`

## MODIFIED Requirements

### Requirement: Metadata as JavaScript values
Creation calls and the one-call helper SHALL take the metadata as an optional `CryptainerMetadata` argument, built from a JavaScript value tree or from WA-CBOR bytes, and not as an option. Any other value, and the removed `metadata` and `metadataCbor` options, SHALL be the invalid-argument error. Key order SHALL NOT affect the output.

#### Scenario: Metadata tree in the cryptainer
- **WHEN** a cryptainer is created with the metadata `{device_id: "fb-07", sequence: 42, counter: 2n ** 40n, session: <UUID>}` and one `RSA_OAEP` layer
- **THEN** wacryptolib reads the same map, with integer and UUID values, from `cryptainer_metadata` and from the decrypted key struct

#### Scenario: Map and object give the same bytes
- **WHEN** the same metadata is given once as a `Map` with keys inserted in reverse order and once as a plain object, under deterministic randomness
- **THEN** the two cryptainers are byte-identical

#### Scenario: Metadata from WA-CBOR bytes
- **WHEN** the WA-CBOR bytes of a metadata map are given through the WA-CBOR form of the metadata argument, under deterministic randomness
- **THEN** the cryptainer is byte-identical to the one created from the same map given as a tree

#### Scenario: Metadata as an option
- **WHEN** an encryptor is created with a `metadata` or `metadataCbor` field in its options
- **THEN** creation throws the invalid-argument error at that option

### Requirement: Limits as a typed object
Limits SHALL be given as an object with optional fields: key cipher nesting depth, CBOR nesting depth, largest RSA modulus in bits. Omitted fields SHALL take the defaults of the Rust library: 8, 64 and 4096.

#### Scenario: Defaults
- **WHEN** a profile is loaded and an inline encryptor created without limits nor options
- **THEN** they behave as with 8, 64, 4096 bits, Extended JSON and 4096-byte slices

### Requirement: Options as a typed object
Options SHALL be given as an object with two optional fields: document format (`"json"` or `"cbor"`) and payload processing slice size. Omitted fields SHALL take the defaults of the Rust library: Extended JSON and 4096. No option SHALL select the ciphertext location, which the creation call chooses; the removed `ciphertextLocation` option SHALL be the invalid-argument error.

#### Scenario: Omitted options
- **WHEN** an encryptor is created with no options
- **THEN** it uses Extended JSON and a slice size of 4096

#### Scenario: Removed location option
- **WHEN** an inline encryptor is created with the option `ciphertextLocation: "offloaded"`
- **THEN** creation throws the invalid-argument error at `options.ciphertextLocation`
