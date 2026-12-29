# go-flightbox-encryptor Specification

## Purpose

Provides a Go implementation of the flightbox encryptor workflow for Linux hosts and other platforms that Go targets. From a device profile, it turns a payload into a finished cryptainer, in Extended JSON or WA-CBOR, that the reference wacryptolib decryptor accepts unchanged, byte-identical to the C and Rust encryptors under the same randomness.

## Requirements

### Requirement: End-to-end cryptainer creation
The Go encryptor SHALL implement steps 1, 2 and 3 of the encryptor specification (`docs/flightbox_specifications/flightbox_encryptor_specification.md`), referred to below as "the encryptor specification": from a validated device profile and optional cryptainer metadata, it SHALL produce a cryptainer in the chosen document format, with a fresh `cryptainer_uid` and the cryptoconf's root `keychain_uid`.

#### Scenario: Fresh secrets for every cryptainer
- **WHEN** the same payload is encrypted twice with the same profile and the default operating-system randomness
- **THEN** the two cryptainers have different `cryptainer_uid`, different `key_ciphertext` values and different payload ciphertexts

### Requirement: Finished cryptainer content
The produced cryptainer SHALL have state `FINISHED`, format `cryptainer_1.0`, a `key_ciphertext` in every payload layer and in every symmetric key layer, `payload_macs` in every payload layer, and a non-null `payload_ciphertext_struct`.

#### Scenario: Fields of a finished cryptainer
- **WHEN** a cryptainer is finalized from a profile with a payload layer wrapped by a symmetric key layer
- **THEN** its state is `FINISHED`, its format is `cryptainer_1.0`, both layers have a `key_ciphertext`, the payload layer has `payload_macs`, and `payload_ciphertext_struct` is not null

### Requirement: Acceptance by wacryptolib
Given the trustees' private keys, the produced cryptainer SHALL pass wacryptolib's strict cryptainer validation, in Python and JSON-Schema modes, once loaded from the filesystem when its ciphertext is offloaded, and wacryptolib's decryption SHALL recover the original payload with no error entry in the operation report.

#### Scenario: Single-layer cryptainer decrypted by wacryptolib
- **WHEN** the Go encryptor encrypts a 4099-byte payload with a profile made of one `CHACHA20_POLY1305` payload layer wrapped by one `ECIES_X25519` layer for an authenticator trustee, once in each document format
- **THEN** wacryptolib decrypts both cryptainers with that authenticator's private key, returns the exact payload, and reports no error

#### Scenario: Nested key layers decrypted by wacryptolib
- **WHEN** the profile has two payload layers, and the key of one of them goes through `RSA_OAEP`, then a shared secret of threshold 2 out of 3 whose shards use `ECIES_X25519`, `ML_KEM_768` and an `AES_EAX` symmetric layer wrapped by `RSA_OAEP`
- **THEN** wacryptolib decrypts the cryptainer with all keys available
- **AND** for each of the three shards in turn, wacryptolib still decrypts it with that shard's private key withheld, with error entries only about the withheld key

### Requirement: Supported algorithms
The Go encryptor SHALL support `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305` as payload ciphers and as symmetric key cipher layers; `RSA_OAEP`, `ECIES_X25519` and `ML_KEM_768` as asymmetric key cipher layers; and `[SHARED_SECRET]` layers.

#### Scenario: Symmetric vectors from the compatibility corpus
- **WHEN** the Go symmetric ciphers encrypt the plaintext referenced by each symmetric cipherdict fixture of `compatibility/cipherdicts/`, with the key and IV/nonce of that fixture
- **THEN** the resulting ciphertext and tag are byte-identical to the fixture

#### Scenario: HPKE X25519 test vector
- **WHEN** the HPKE base-mode seal behind `ECIES_X25519` is run with the receiver public key, ephemeral private key, info, AAD (`Count-0`) and plaintext of RFC 9180 Appendix A.2.1 (sequence number 0)
- **THEN** the encapsulated key equals the RFC's `enc` and the sealed output equals the RFC's sequence-0 ciphertext, while cryptainer key wrapping itself always uses empty info and AAD

#### Scenario: HPKE seals opened by an independent implementation
- **WHEN** key structs are sealed with `ECIES_X25519` and with `ML_KEM_768` to freshly generated keypairs, with empty info and AAD
- **THEN** an independent HPKE implementation using KEM identifiers `0x0020` and `0x0041`, KDF `0x0001` and AEAD `0x0003` opens each seal to the original key struct

### Requirement: Cipherdict shapes and sizes
Each algorithm SHALL produce the exact cipherdict shape, key sizes and parameters of sections 3.3 to 3.5 and 11.2 of the encryptor specification, on every supported platform: symmetric keys of 32 bytes, AES-CBC IVs of 16 bytes, AES-EAX nonces of 16 bytes, ChaCha20-Poly1305 nonces of 12 bytes, and tags of 16 bytes.

#### Scenario: RSA-OAEP chunking
- **WHEN** a 121-byte plaintext is wrapped with a 2048-bit `RSA_OAEP` key
- **THEN** the cipherdict is `{"ciphertext_chunks": [c1, c2, c3]}` with three 256-byte chunks covering 60, 60 and 1 plaintext bytes, and wacryptolib decrypts it with SHA-512 OAEP and MGF1-SHA-512

#### Scenario: ML-KEM-768 interoperability
- **WHEN** a key struct is wrapped with an `ML_KEM_768` public key exported from a wacryptolib keystore
- **THEN** `kem_ciphertext` is 1088 bytes, `ciphertext` is the plaintext length plus 16 bytes, and wacryptolib decrypts it with the matching private key
- **AND** with the same 32 bytes of encapsulation randomness, the KEM ciphertext and shared secret are byte-identical to pycryptodome's ML-KEM-768 encapsulation

### Requirement: RSA public exponents
`RSA_OAEP` SHALL work with every public exponent that the device profile capability accepts, up to 256 bits, not only with exponents that fit in a machine word.

#### Scenario: RSA public exponent larger than a machine word
- **WHEN** a key struct is wrapped with the valid sample profile key whose public exponent is a 256-bit integer coprime with the modulus
- **THEN** the wrapping succeeds, and each chunk is the raw RSA operation of its OAEP encoding, computed with `math/big` over the same modulus and exponent

#### Scenario: RSA public exponent above 256 bits
- **WHEN** the rejected sample profile whose key has the exponent `n - 2` of its 2048-bit modulus is loaded
- **THEN** loading fails with the key-constraint error, before any key struct is wrapped

### Requirement: Device profile input
The Go encryptor SHALL take its cryptoconf and trustee public keys from a device profile, as defined by the `flightbox-device-profile` capability and by `docs/flightbox_specifications/flightbox_device_profile_specification.md`. Its loader SHALL apply every rule of that capability, including the mandatory root `keychain_uid` of the cryptoconf.

#### Scenario: Corpus profiles accepted
- **WHEN** profiles are exported by `scripts/flightbox/export_device_profile.py` from every corpus cryptoconf that is signature-free and has a root keychain uid
- **THEN** the Go loader accepts each of them with the default limits

### Requirement: Loader agreement with the C loader
For any input bytes, the Go loader and the C loader of the `c-flightbox-encryptor` capability, used with the same limits, SHALL agree on acceptance, on the error category of a rejection, and on its error location.

#### Scenario: Same verdicts as the C loader
- **WHEN** the valid and invalid test vectors of section 10 of the WA-CBOR specification, the device profile samples, the invalid corpus cryptoconfs and the mutated profiles of the interoperability suite are given to both loaders
- **THEN** each input is accepted by both or rejected by both, with the same error category and the same error location

### Requirement: Loader robustness
No input, however malformed, SHALL make the loader panic, exhaust memory beyond a bound proportional to the input size, or recurse beyond the configured nesting limit. A loaded profile SHALL be immutable and reusable for any number of cryptainers.

#### Scenario: Arbitrary bytes never crash the loader
- **WHEN** the profile loader and the metadata decoder are fuzzed with arbitrary and mutated inputs
- **THEN** every input ends in a loaded profile or an error value, never in a panic

### Requirement: WA-CBOR decoding cost
WA-CBOR decoding SHALL take time O(n log n) in the input size n, whatever the order of map keys, and the capacity a container reserves before its items are read SHALL NOT grow with the count it claims.

#### Scenario: Map keys in descending order
- **WHEN** a WA-CBOR map of 100,000 entries whose keys come in descending order is decoded
- **THEN** it decodes in well under a second, into the same sorted map as the same entries in ascending order, and a duplicate key is still reported as a decoding error before its value is decoded

#### Scenario: Nested containers claiming the whole input
- **WHEN** 63 nested maps, or arrays, each claim as many entries as the rest of a 1 MiB input allows, and the innermost fails at its first item
- **THEN** decoding fails with the decoding error after allocating less than the size of the input

### Requirement: Randomness under caller control
Every random value that affects a cryptainer SHALL be drawn from the platform hook of the encryptor, including inside the asymmetric constructions: OAEP seeds, X25519 ephemeral scalars and ML-KEM encapsulation randomness. No cryptographic function used by the library SHALL draw randomness from another source in a way that affects the output, so that a deterministic hook fully determines the cryptainer.

#### Scenario: Deterministic test randomness
- **WHEN** two encryptions are run with the same deterministic test random hook and fixed clock, in the same process or in two processes
- **THEN** they produce byte-identical cryptainers and payload ciphertexts

### Requirement: Order and sizes of random draws
The random draws SHALL follow the order of section 6.8 of the encryptor specification, with the draw sizes of the C library: 10 bytes per UUID0, the key then the IV or nonce of each symkey, one 64-byte seed per OAEP chunk in chunk order, 32 bytes per X25519 ephemeral key, 32 bytes per ML-KEM encapsulation, and Shamir coefficients highest degree first for each chunk.

#### Scenario: Draws counted
- **WHEN** a cryptainer is created from a profile with one `AES_CBC` payload layer wrapped by `RSA_OAEP` with a 2048-bit key, in WA-CBOR without metadata, with a recording random hook
- **THEN** the hook was called for exactly 10, 32, 16, 64 and 64 bytes, in that order

### Requirement: Streaming payload encryption
The Go encryptor SHALL accept the payload as a sequence of writes of arbitrary sizes, including empty writes and a zero-length payload, through the standard writer interface of the language, and SHALL pass it through all payload cipher layers in cryptoconf order. `AES_CBC` layers SHALL apply PKCS#7 padding once, at finalization.

#### Scenario: Empty payload
- **WHEN** a zero-length payload is encrypted through `AES_CBC` then `AES_EAX`
- **THEN** the cryptainer is `FINISHED`, and wacryptolib decrypts it to an empty payload

### Requirement: Chunking independence
The resulting ciphertext and MAC tags SHALL be byte-identical to a one-shot encryption with the same symkeys, regardless of chunking.

#### Scenario: Chunking does not change the output
- **WHEN** the same payload is encrypted with deterministic test randomness, once in a single write and once in writes of 1, 15, 16, 17 and 4099 bytes
- **THEN** both cryptainers have identical payload ciphertexts and `payload_macs`

### Requirement: Bounded memory when offloaded
When the ciphertext is offloaded, the memory the library holds SHALL depend neither on the payload size nor on the size of the writes, and a write SHALL allocate no memory once the encryptor is created. Payload lengths and per-layer counters SHALL be 64-bit on every platform, 32-bit ones included.

#### Scenario: Large offloaded payload in bounded memory
- **WHEN** a 64 MiB payload is encrypted with an offloaded ciphertext, once in 4 KiB writes and once in a single 64 MiB write
- **THEN** no write allocates memory, and the memory allocated from creation to finalization is the same as for a 4 KiB payload, within a small constant margin

### Requirement: ChaCha20-Poly1305 message limit
A `CHACHA20_POLY1305` layer SHALL refuse, with an invalid-argument error, data beyond the RFC 8439 limit of one message rather than reuse its keystream.

#### Scenario: ChaCha20-Poly1305 message limit
- **WHEN** a `CHACHA20_POLY1305` payload layer that has already processed (2^32 - 1) × 64 bytes, a state reached in tests by presetting its byte count, is given one more byte
- **THEN** the write fails with the invalid-argument error, and the encryptor refuses every further call

### Requirement: Ciphertext location
When creating a cryptainer, the caller SHALL choose among an inline ciphertext, an offloaded one and a flightbox file. With an inline ciphertext, the cryptainer gets `{"ciphertext_location": "inline", "ciphertext_value": <bytes>}`, and the whole ciphertext is held in memory until serialization.

#### Scenario: Inline cryptainer
- **WHEN** a 255-byte payload is encrypted with an inline ciphertext, once in each document format
- **THEN** the Extended JSON cryptainer embeds the ciphertext as a `$binary` value, the WA-CBOR one as a byte string, and wacryptolib decrypts both

#### Scenario: Flightbox file cryptainer
- **WHEN** a payload is encrypted into a flightbox file, and the host tool writes `rec.flightbox`
- **THEN** no payload file exists, and wacryptolib loads `rec.flightbox` with no finding and decrypts the payload

### Requirement: Offloaded ciphertext
With an offloaded ciphertext, the cryptainer SHALL get exactly `{"ciphertext_location": "offloaded"}`, and the raw final ciphertext bytes SHALL be delivered progressively to a caller-provided payload writer, to be stored as the `<cryptainer filename>.payload` sibling file.

#### Scenario: Offloaded cryptainer
- **WHEN** a payload is encrypted with an offloaded ciphertext in WA-CBOR, and the host tool writes `rec.crypt.cbor` and `rec.crypt.cbor.payload`
- **THEN** `rec.crypt.cbor` contains the offloaded marker only, and wacryptolib loads both files from the filesystem and decrypts the payload

### Requirement: Cryptainer file suffixes
The library SHALL provide the lowercase cryptainer suffix of each document format (`.crypt.json`, `.crypt.cbor`), so that integrators name files as section 9 of the encryptor specification requires.

#### Scenario: Suffix constants
- **WHEN** an integrator reads the cryptainer suffix of each document format from the library
- **THEN** they are `.crypt.json` for Extended JSON and `.crypt.cbor` for WA-CBOR, in lowercase

### Requirement: Document formats
Every build SHALL support both the Extended JSON and the WA-CBOR formats. The caller SHALL choose one format per cryptainer, Extended JSON by default. The chosen format SHALL govern every structure serialized and then encrypted (as defined by the `key-ciphertext-format` capability and `S_F` in section 2 of the encryptor specification) and the cryptainer document.

#### Scenario: Both formats in every build
- **WHEN** the same profile and payload are encrypted once with the default format and once with WA-CBOR chosen
- **THEN** the first cryptainer is in Extended JSON and the second in WA-CBOR, and wacryptolib decrypts both

### Requirement: Key ciphertext format field
In WA-CBOR, every payload cipher layer and every symmetric key cipher layer SHALL get `key_ciphertext_format: "cbor"`. In Extended JSON, no `key_ciphertext_format` field SHALL be written. Shards SHALL NOT get the field.

#### Scenario: JSON mode matches the reference form
- **WHEN** a cryptainer is created in Extended JSON
- **THEN** it has no `key_ciphertext_format` field, and its bytes equal `dump_to_json_bytes(load_from_json_bytes(bytes))`

#### Scenario: CBOR mode matches the reference form
- **WHEN** a cryptainer is created in WA-CBOR
- **THEN** every payload layer and symmetric key layer carries `key_ciphertext_format: "cbor"`, and its bytes equal `dump_to_cbor_bytes(load_from_cbor_bytes(bytes))`

### Requirement: Byte-identical serialization
Every serialized structure, intermediate or cryptainer, SHALL be byte-identical to the serialization of the same tree by wacryptolib's default writer of its format (`dump_to_json_bytes()` or `dump_to_cbor_bytes()`): relaxed Extended JSON as defined by section 2.1 of the encryptor specification, with keys sorted by Unicode code point, or the core deterministic encoding of the WA-CBOR specification.

#### Scenario: Non-ASCII and non-BMP metadata
- **WHEN** cryptainer metadata contains the text `"Café ☕"` and the two keys U+E000 and U+1F600, in an Extended JSON cryptainer
- **THEN** the cryptainer file contains `"Caf\u00e9 \u2615"`, the key `"\ue000"` is written before `"\ud83d\ude00"` (code point order, not UTF-16 order), and wacryptolib reads the metadata back unchanged

#### Scenario: Same serialization as the reference for intermediate structures
- **WHEN** a symkey `{"key": K, "iv": IV}` with fixed bytes is serialized by the Go library and by wacryptolib, in each format
- **THEN** both byte sequences are identical

### Requirement: Convertible cryptainers
Every cryptainer SHALL be a valid WA-CBOR tree, so that `flightbox convert-format` converts it to the other format. The cryptainer document SHALL be delivered progressively to a caller-provided writer.

#### Scenario: Conversion of Go cryptainers
- **WHEN** a Go-made cryptainer of either format, with an offloaded payload, is converted to the other format with `flightbox convert-format`
- **THEN** wacryptolib decrypts the converted cryptainer to the original payload

### Requirement: Cryptainer metadata
The caller SHALL be able to attach metadata to each cryptainer, or none, either as a tree of native values of the language or as a WA-CBOR document within the sub-profile of the device profile capability. Metadata SHALL appear unencrypted in the cryptainer's `cryptainer_metadata` and in every key struct.

#### Scenario: Metadata copied into key structs
- **WHEN** a cryptainer is created with metadata `{"device_id": "fb-07", "sequence": 42}` and one `RSA_OAEP` layer
- **THEN** `cryptainer_metadata` equals that map, and the trustee-side decryption of the key struct exposes the same metadata

### Requirement: Metadata value types
Metadata SHALL be a map of text keys whose values are null, booleans, signed 64-bit integers, text strings, byte strings, UUIDs, arrays or maps, with valid UTF-8 text and no cycle. Floating-point numbers, datetimes, decimals, integers outside the signed 64-bit range and any other type SHALL be rejected with an unsupported-type error.

#### Scenario: Float metadata rejected
- **WHEN** native metadata contains a floating-point value, or CBOR metadata contains a float or a tag 0 datetime
- **THEN** cryptainer creation fails with an unsupported-type error before any random draw

### Requirement: Metadata checks before any random draw
Metadata SHALL be checked before any random draw: it SHALL be nested at most one level less than the configured CBOR nesting depth, since it sits at depth 2 in cryptainers and key structs, and it SHALL contain no single-key map whose key is an Extended JSON keyword (`$binary`, `$uuid`, `$date`, `$numberInt`, `$numberLong`, `$numberDouble`, `$numberDecimal`, `$undefined`).

#### Scenario: Extended JSON keyword map rejected
- **WHEN** native metadata contains the map `{"$uuid": "0123"}`
- **THEN** cryptainer creation fails with an invalid-input error before any random draw

### Requirement: Metadata size bound
Metadata SHALL have at most 2^20 nodes (scalars, arrays and maps), a map or array referenced several times counting at each reference, beyond which creation SHALL fail with the out-of-memory error, so that the copy stays linear in the size of its result.

#### Scenario: Shared sub-trees bounded
- **WHEN** native metadata holds a slice containing twice the same slice, nested 40 times (41 objects standing for 2^40 nodes)
- **THEN** cryptainer creation fails with the out-of-memory error, within a fraction of a second and before any random draw, while metadata of exactly 2^20 nodes is accepted

### Requirement: Metadata copy
The library SHALL copy the metadata at creation, so that later changes by the caller do not affect the cryptainer; a map or array referenced several times is copied at each reference. A nil value of the native map type SHALL mean no metadata, like an absent value; nested nil maps, arrays and byte strings SHALL be empty ones.

#### Scenario: Null metadata
- **WHEN** no metadata is given, or a nil `map[string]any`
- **THEN** `cryptainer_metadata` is `null` in the cryptainer and in every key struct, and both give the same bytes under the same deterministic hooks

#### Scenario: Caller mutation after creation
- **WHEN** the caller modifies its metadata map after the encryptor is created and before finalization
- **THEN** the finished cryptainer holds the metadata as it was at creation

### Requirement: Signatures are not supported yet
The Go encryptor SHALL reject any cryptoconf that has a non-empty `payload_plaintext_signatures` list, or a non-empty `payload_ciphertext_signatures` (or legacy `payload_signatures`) list, when the profile is loaded, with an unsupported-signature error. Absent or empty signature lists SHALL be accepted. An empty legacy `payload_signatures` list SHALL be written into the cryptainer as an empty `payload_ciphertext_signatures` list.

#### Scenario: Cryptoconf with a ciphertext signature
- **WHEN** a profile's cryptoconf has a payload layer with one `RSA_PSS` signature conf
- **THEN** loading the profile fails with an unsupported-signature error

#### Scenario: Legacy empty signature list
- **WHEN** a payload layer has `payload_signatures: []` and no `payload_ciphertext_signatures`
- **THEN** the cryptainer's payload layer has `payload_ciphertext_signatures: []` and no `payload_signatures` key, and wacryptolib decrypts it without signature errors

### Requirement: Platform hooks
Random byte generation and the wall clock SHALL be provided per encryptor through a caller-implementable interface, with a default implementation using the operating system's cryptographically secure generator and the system clock. The library SHALL have no other operating-system access and no global mutable state of its own.

#### Scenario: Hooks belong to one encryptor
- **WHEN** two encryptors are created with different random and clock hooks
- **THEN** each draws only from its own hooks, and neither changes the behavior of the other

### Requirement: Random hook failure
The random hook SHALL be documented as requiring a cryptographically secure generator. A failure reported by the random hook SHALL abort the creation with a randomness error, never fall back to another source. The documentation SHALL state that the default implementation cannot report a failure, the language runtime terminating the program when the operating system's generator fails.

#### Scenario: Random hook failure
- **WHEN** the random hook reports a failure while a symkey is being generated
- **THEN** cryptainer creation fails with a randomness error, and nothing is written to the writers

### Requirement: Clock hook
The clock hook SHALL return the Unix time in units of 1/10000 second, as an unsigned 64-bit integer, or report that no clock is available. Without a clock, UUID0 time prefixes SHALL be zero, and the 80 random bits SHALL be kept.

#### Scenario: No clock
- **WHEN** a cryptainer is created with a clock hook reporting that no clock is available
- **THEN** the first 6 bytes of its `cryptainer_uid` are zero, and its other 10 bytes come from the random hook

### Requirement: Parity with the C and Rust encryptors
For the same device profile, payload, chunking, metadata, document format and ciphertext location, a Go build, a C build of the `c-flightbox-encryptor` capability and a Rust build, all fed by the deterministic random generator and clock of their test drivers with the same seed and time, SHALL produce byte-identical cryptainers and payload ciphertexts. The Go host tools SHALL follow the command-line protocol of the C host tools, so that one interoperability test suite drives every implementation.

#### Scenario: Same bytes as the C and Rust libraries
- **WHEN** the nested corpus profile `2026_cbor_key_ciphertexts/05_mixable` is used by the Go, C and Rust test drivers with the same seed and time, in each document format, inline and offloaded
- **THEN** the cryptainers and payload ciphertexts of all implementations are byte-identical

#### Scenario: One suite for all implementations
- **WHEN** the interoperability suite is run with a Go build beside C and Rust builds
- **THEN** every test that does not concern an option specific to another implementation runs against the Go build, and passes

### Requirement: FIPS 140-only mode
The library SHALL make no FIPS 140-3 claim. When the program runs in the Go runtime's FIPS 140-only enforcement mode, profile loading SHALL still work, and cryptainer creation SHALL fail with an unsupported-feature error stating that FIPS 140-only mode is not supported, before any random draw and before anything is written. In the non-enforcing FIPS 140-3 mode, the library SHALL work as in the default mode, and the test driver SHALL report whether FIPS 140-3 mode is enabled.

#### Scenario: FIPS 140-only mode refused up front
- **WHEN** the test driver is run with `GODEBUG=fips140=only` and asked to create a cryptainer
- **THEN** it reports the unsupported-feature error, its random hook was never called, and no output file exists

#### Scenario: FIPS 140-3 mode reported
- **WHEN** the test driver is run with `GODEBUG=fips140=on` and asked for its build information
- **THEN** it reports that FIPS 140-3 mode is enabled, and a cryptainer it creates is decrypted by wacryptolib

### Requirement: Secret hygiene
The following SHALL be overwritten with zeros in every buffer the library owns, as soon as they are no longer needed and at the latest when the encryptor is finalized or closed, on success and error paths alike: symkeys and sub-symkeys; Shamir shards and coefficients; HPKE ephemeral private keys, DH outputs, shared secrets, keys and nonces; OAEP seeds and encoded blocks; intermediate plaintext key structs and their serializations.

#### Scenario: Owned buffers wiped
- **WHEN** a cryptainer is finalized, or creation is aborted by a random hook failure midway, under deterministic randomness
- **THEN** a white-box test finds no byte of a symkey, sub-symkey, shard, coefficient or HPKE ephemeral key of that run left in any buffer the encryptor or its key wrapping still references

### Requirement: Secret handling rules
Buffers holding secrets SHALL NOT be grown in place, so that no unwiped copy is left by a reallocation. Secrets SHALL never be written to the cryptainer or payload writers, nor appear in error messages. Closing an encryptor SHALL be possible at any point and idempotent.

#### Scenario: Secrets absent from errors
- **WHEN** every error path of the key wrapping is triggered under deterministic randomness
- **THEN** no error message contains a hex, base64 or raw rendering of a secret of that run

### Requirement: Documented wiping limits
The library documentation SHALL state which copies it cannot wipe (internal states of the cryptographic functions it calls, stack copies, memory released to the garbage collector), and how a build with the Go runtime's secret-erasure experiment reduces them.

#### Scenario: Wiping limits documented
- **WHEN** the library documentation is read
- **THEN** it lists the copies the library cannot wipe and states the effect of the Go runtime's secret-erasure experiment

### Requirement: Error reporting
Every fallible operation SHALL return an error value, never panic on any input or hook behaviour. Errors SHALL carry a kind from a single documented set, comparable with the standard error-matching functions of the language.

#### Scenario: Nil and zero values
- **WHEN** `Close`, `Write`, `ReadFrom` or `FinalizeCryptainer` is called on a nil `*Encryptor` (as `NewInlineEncryptor` and `NewOffloadedEncryptor` return with an error) or a zero `Encryptor`, or an accessor on a nil or zero `FinishedCryptainer` or `DeviceProfile`
- **THEN** `Close` returns nil, the other encryptor methods and `WriteTo` the wrong-state error, the accessors zero values, and nothing panics

#### Scenario: Shard sizes beyond the int range
- **WHEN** a Shamir split is asked for more shards of a secret than an `int` can address, on a 32-bit or a 64-bit platform
- **THEN** it fails with the invalid-argument error before any allocation or random draw, instead of a wrapped size making it panic

### Requirement: Error kinds
The error kinds SHALL distinguish at least: unsupported format; decoding error; invalid profile or cryptoconf; unsupported algorithm, type or feature (including signatures and FIPS 140-only mode); missing public key; key constraint violation; nesting too deep; randomness failure; crypto failure; writer failure; invalid argument; a call made in the wrong state or on a failed encryptor.

#### Scenario: Write after finalization
- **WHEN** a program writes a payload chunk to an encryptor it has already finalized
- **THEN** the write returns the wrong-state error and nothing is written to the payload writer

### Requirement: Error status names and descriptions
Each kind SHALL map to the status name of the C library (for instance `WA_STATUS_INVALID_PROFILE`). A human-readable description SHALL be available for each error, and writer failures SHALL wrap the writer's own error.

#### Scenario: Status names and descriptions
- **WHEN** each error kind is looked up
- **THEN** it maps to the status name of the C library and has a human-readable description

### Requirement: Error locations
Profile and metadata errors SHALL carry the location of the faulty item, as a path such as `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`. An empty list of shards SHALL be reported at the list itself, whatever the threshold.

#### Scenario: Error location
- **WHEN** a profile's second key cipher layer of the first payload layer references a trustee without public key
- **THEN** loading returns the missing-public-key error, with the location `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

#### Scenario: Empty shard list
- **WHEN** a shared secret layer has an empty list of shards, with a threshold of 0, 1 or 2
- **THEN** loading returns the invalid-profile error, with the location `cryptoconf.payload_cipher_layers[0].key_cipher_layers[0].key_shared_secret_shards`

### Requirement: Location escaping
A location SHALL be printable ASCII without spaces, as in the C library: in a map key, every byte outside the printable ASCII range, and the space, `.`, `[`, `]` and backslash characters, SHALL be written `\xNN` with two uppercase hexadecimal digits.

#### Scenario: Escaped location key
- **WHEN** a cryptoconf holding the unknown key `x.y` followed by a newline is validated
- **THEN** validation returns the invalid-profile error, with a location ending in `x\x2Ey\x0A`

### Requirement: Failed encryptor state
After a failed call, an encryptor SHALL refuse every further operation with the wrong-state error, and write nothing more.

#### Scenario: Failed encryptor
- **WHEN** the payload writer fails during a chunk, and another chunk is then written
- **THEN** the first call returns the writer-failure error wrapping the writer's error, and the second the wrong-state error

### Requirement: Concurrency
A loaded device profile SHALL be safe for concurrent use by any number of goroutines. An encryptor SHALL be used by one goroutine at a time, as documented. Encryptors created concurrently from one profile SHALL NOT share mutable state.

#### Scenario: Parallel encryptors on one profile
- **WHEN** 16 goroutines each create, feed and finalize a cryptainer from the same profile, under the race detector
- **THEN** no data race is reported, and wacryptolib decrypts every cryptainer

### Requirement: Limits
Three limits SHALL be options with the defaults of the C library, and inputs beyond them SHALL be rejected at profile load with an error:
- the key cipher nesting depth, default 8, from 1 to 64, counted as in the `c-flightbox-encryptor` capability;
- the CBOR item nesting depth, default 64, which applies to profiles and metadata, may be lowered, and SHALL be refused above 64, the maximum of WA-CBOR;
- the largest RSA modulus, default 4096 bits, from 2048 to 8192 bits.

#### Scenario: Excessive key cipher nesting
- **WHEN** a profile nests shared secret layers so that the key cipher nesting depth is one above the configured maximum
- **THEN** profile loading fails with a nesting-depth error

#### Scenario: CBOR depth above the format maximum
- **WHEN** limits with a CBOR nesting depth of 65 are requested
- **THEN** they are refused with an invalid-argument error before any profile is loaded

### Requirement: Portability
The library and the host tools SHALL build without cgo, as static executables, for at least `linux/amd64`, `linux/arm64`, `linux/arm` (ARMv7), `linux/386`, `linux/riscv64`, `windows/amd64` and `darwin/arm64`, and SHALL produce the same bytes on each under the same deterministic randomness. The library SHALL run its tests on `linux/amd64`, and on at least one 32-bit platform.

#### Scenario: Cross-compilation without a C toolchain
- **WHEN** the host tools are built with `CGO_ENABLED=0` for each listed `GOOS`/`GOARCH` pair, on a machine without any C compiler
- **THEN** every build succeeds

#### Scenario: Same bytes on a 32-bit platform
- **WHEN** the test driver built for `linux/arm` or `linux/386` creates a cryptainer with the deterministic generator
- **THEN** its bytes equal those of the `linux/amd64` build with the same seed and time

### Requirement: Host command-line tools
The Go module SHALL provide two host tools taking the same arguments, producing the same outputs and exit statuses, and reporting the same status names as the C tools of the `c-flightbox-encryptor` capability: a file encryption tool, and a test driver for the interoperability suite.

#### Scenario: Encrypt a file from the command line
- **WHEN** the tool is run with a device profile exported from the compatibility corpus and a payload file, in offloaded mode with 4096-byte chunks, once per document format
- **THEN** it writes `<output>.crypt.json` and `<output>.crypt.json.payload`, or `<output>.crypt.cbor` and `<output>.crypt.cbor.payload`, exits with status 0, and wacryptolib decrypts each result with the corpus keystore pool

### Requirement: File encryption tool inputs
The file encryption tool SHALL use the operating system's randomness, and take a device profile, a payload file, an optional WA-CBOR metadata file, an output basename, a document format, an inline or offloaded choice and a chunk size.

#### Scenario: Metadata file attached
- **WHEN** the tool is run with a WA-CBOR metadata file
- **THEN** `cryptainer_metadata` of the cryptainer holds that metadata

### Requirement: Test driver
The test driver SHALL expose the primitives, the codecs, profile loading and deterministic cryptainer creation to the interoperability suite, and report its implementation (`go`), its crypto provider, its document formats and whether FIPS 140-3 mode is enabled.

#### Scenario: Driver identifies its build
- **WHEN** the test driver of a Go build is asked for its build information
- **THEN** it reports the Go implementation, its crypto provider, both document formats and its FIPS 140-3 mode

### Requirement: Output file names
The file encryption tool SHALL name its outputs like `flightbox encrypt`: a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped; the lowercase suffix of the chosen format is then appended, plus a `.payload` file named after the cryptainer when offloaded.

#### Scenario: Typed suffix normalized
- **WHEN** the tool is run with the output basename `Clip.CRYPT` and the WA-CBOR format
- **THEN** it writes `Clip.crypt.cbor`

### Requirement: Output overwrite protection
The file encryption tool SHALL refuse to overwrite existing output files unless a `--force` option is given, replace forced outputs only once their new versions are complete, refuse outputs that are one of its inputs, write the payload file before the cryptainer file, and on error exit with a non-zero status, print the error description and location, and leave no file it created behind.

#### Scenario: Existing output refused
- **WHEN** `<output>.crypt.json` already exists and the tool is run without `--force`
- **THEN** it exits with a non-zero status before encrypting anything, and leaves the existing file unchanged

### Requirement: Forced replacement
With `--force`, the previous payload file SHALL be moved aside and put back if the cryptainer cannot be replaced; if it cannot be put back, nothing is deleted and the files are listed. Replaced outputs SHALL keep their permission bits on POSIX systems, and read-only outputs SHALL be refused on Windows before anything is moved.

#### Scenario: Previous payload put back
- **WHEN** the tool is run with `--force` over previous outputs, and the cryptainer file cannot be replaced
- **THEN** it exits with a non-zero status, the previous payload and cryptainer files are as they were, and no temporary or moved-aside file is left

### Requirement: Bundle outputs
With `--bundle`, an existing `<cryptainer file>.payload` SHALL be refused, or deleted with `--force`, and an input file SHALL never be deleted.

#### Scenario: Previous payload beside a bundled cryptainer
- **WHEN** `<output>.crypt.json.payload` already exists and the tool is run with `--bundle`
- **THEN** it exits with a non-zero status without `--force`, and with `--force` it writes the bundled cryptainer and deletes that payload file

### Requirement: Output durability and file names
The payload file SHALL be created only once the encryptor exists, so that a refused profile or metadata leaves no file. Each output SHALL be flushed to its storage device before it is renamed or reported, and on POSIX systems the directory synchronized once the outputs are in place, unless its permissions forbid opening it (`EACCES`, `EPERM`). File names may hold any Unicode characters, also on Windows; an argument that is not valid Unicode is a usage error.

#### Scenario: Directory that cannot be synchronized
- **WHEN** the synchronization of the directory of the outputs fails once they are in place, for another reason than the permissions of the directory
- **THEN** the tool exits with a non-zero status, reports that it cannot synchronize the directory, and keeps the outputs

#### Scenario: Write-only drop-box directory
- **WHEN** a user other than root runs the tool with `-o box/out`, `box` having the permissions `0300`, once per format (`json`, `cbor`, `flightbox`), with and without `--force`
- **THEN** each run exits with status 0, prints the paths of its outputs, and the outputs are complete

#### Scenario: Refused metadata leaves no file
- **WHEN** the tool is run with a metadata file that the encryptor refuses
- **THEN** it exits with a non-zero status, reports the metadata error, and no output file is created

### Requirement: Dependency hygiene
The Go module SHALL depend only on the Go standard library and on an explicit allowlist of modules, each with a licence compatible with GPL-2.0-or-later, at exact versions whose checksums are committed. The automated checks SHALL fail when the module graph contains a module outside the allowlist, or when a known vulnerability affects code that the library or the tools reach, unless explicitly waived with a written reason.

#### Scenario: Unlisted module added
- **WHEN** a module outside the allowlist is added to the module graph
- **THEN** the dependency check fails, naming that module

#### Scenario: Known vulnerability
- **WHEN** the vulnerability check runs while a reachable function of a dependency or of the standard library version in use has a published, unwaived vulnerability
- **THEN** the check fails, naming the vulnerability

### Requirement: Flightbox file destination in Go
The flightbox file encryptor SHALL write to a destination that implements `io.Writer` and `Sync() error`, so that an `*os.File` is one. A `Sync` error SHALL be reported like a failed write, and leave the encryptor failed.

#### Scenario: File as destination
- **WHEN** a program passes an `*os.File` to `NewFlightboxFileEncryptor`, writes a payload and finalizes the cryptainer
- **THEN** the file holds a flightbox file that wacryptolib loads with no finding

#### Scenario: Sync failure
- **WHEN** the destination's `Sync` returns an error at finalization
- **THEN** `FinalizeCryptainer` returns the sink write failure error, and every later call returns the wrong state error

### Requirement: Go flightbox file helper
The public file helper of the Go library SHALL write the flightbox layout with the rules of `flightbox-file-format`: temporary file `~` created exclusively, commit after the head and after the tail, rename without replacing an existing file, directory sync on POSIX systems, and deletion of the temporary file on failure.

#### Scenario: Rename without replacement
- **WHEN** `clip.flightbox` is created by another process while the helper writes `clip.flightbox~`
- **THEN** the helper returns an error matching `fs.ErrExist`, the other file is unchanged, and `clip.flightbox~` is deleted

### Requirement: Flightbox file output of the Go host tools
The Go `wa_flightbox_encrypt_file_cli` SHALL accept `--format flightbox`, and the `encrypt-cryptainer` subcommand of its test driver `--output-flightbox FILE`, as sections 3 and 4.5 of the command-line specification state.

#### Scenario: Encrypt a file into a flightbox file
- **WHEN** the Go tool is run with a corpus device profile, a payload file and `--format flightbox`
- **THEN** it writes `<output>.flightbox` and nothing else, and wacryptolib loads it with no finding and decrypts it

#### Scenario: Parity with C and Rust
- **WHEN** the C, Rust and Go test drivers run `encrypt-cryptainer --output-flightbox` with the same arguments
- **THEN** the three files are identical

### Requirement: Outputs written through temporary files
For the cryptainer formats, with or without `--force`, the file encryption tool SHALL write the payload file and the cryptainer file to new files `<final path>.tmp-NNN`, next to their final paths, and rename them only once complete and flushed, the payload file first. Without `--force`, a rename SHALL NOT replace a file. An output that appeared during the run SHALL be left unchanged, and the run SHALL fail with `Error: <path> already exists (use --force to overwrite it)`.

#### Scenario: Successful run without --force
- **WHEN** the tool is run without `--force` in a directory holding neither output, once per document format
- **THEN** it exits with status 0, and the directory holds the cryptainer file and the payload file of that format, and no `.tmp-NNN` file

#### Scenario: Output appearing during the run
- **WHEN** the tool is run without `--force`, and another process creates `<output>.crypt.json` while the tool reads its input
- **THEN** it exits with status 1 and the error `Error: <output>.crypt.json already exists (use --force to overwrite it)`
- **AND** that file is unchanged, and neither `<output>.crypt.json.payload` nor any `.tmp-NNN` file is left

#### Scenario: Cryptainer that cannot be renamed
- **WHEN** the tool is run without `--force`, the payload file is renamed, and the rename of the cryptainer file then fails
- **THEN** it exits with a non-zero status, and neither output nor any `.tmp-NNN` file is left

#### Scenario: No free temporary name
- **WHEN** the names `.tmp-000` to `.tmp-999` of the payload file are all taken, and the tool is run without `--force`
- **THEN** it exits with status 1, prints `Error: cannot create <payload file> (temporary file)` and the hint that the `.tmp-NNN` files left by interrupted runs can be deleted, and creates no file

### Requirement: Interrupted runs
A run of the file encryption tool interrupted at any point (Ctrl-C, SIGTERM, a kill, a power loss) SHALL NOT leave a partially written file at the path of the cryptainer file, of the payload file or of the flightbox file. It can leave `<final path>.tmp-NNN` files, a `<flightbox file>~` file, and with `--force` a `<payload file>.old-NNN` file. The tool SHALL install no signal handler to delete them.

#### Scenario: Run killed while reading its input
- **WHEN** the tool, run without `--force` on an input read from a pipe that stays open, is killed once its payload temporary file exists, once per document format
- **THEN** neither the cryptainer file nor the payload file exists, and every new file is named `<final path>.tmp-NNN`

#### Scenario: Flightbox file killed while written
- **WHEN** the tool, run with `--format flightbox` on such an input, is killed once `<output>.flightbox~` exists
- **THEN** no `<output>.flightbox` exists, and `<output>.flightbox~` is the only new file

### Requirement: Search for free sibling names
When the file encryption tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails because the name exists, whatever that name is (a symbolic link to nothing or a directory included, on every system), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.json.tmp-000` and `<output>.crypt.json.payload.old-000` are symbolic links to nothing, both outputs exist, and the tool is run with `--force` on a POSIX system
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

#### Scenario: Directories at the first names
- **WHEN** `<output>.crypt.cbor.tmp-000`, `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are empty directories, the payload file exists, and the tool is run with `--format cbor --force`, on Windows as on POSIX systems
- **THEN** it exits with status 0, uses the names numbered `001`, and the three directories are unchanged and still empty

#### Scenario: Unwritable directory
- **WHEN** a user other than root runs the tool on a POSIX system with `-o box/out --format cbor`, `box` having the permissions `0500`
- **THEN** it exits with status 1 and `Error: cannot create box/out.crypt.cbor.payload (temporary file)` followed by the hint, and creates no file

### Requirement: Read-only leftover temporary flightbox file
On Windows, with `--force --format flightbox`, the file encryption tool SHALL refuse a leftover `<flightbox file>~` that has the read-only attribute with `Error: cannot replace <flightbox file>~ (read-only file)` and exit status 1, before writing anything, and SHALL leave it unchanged.

#### Scenario: Read-only unfinished recording
- **WHEN** `<output>.flightbox~` exists with the read-only attribute, and the tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 1 and that error line, and `<output>.flightbox~` is unchanged

### Requirement: Output basenames naming a data stream on Windows
On Windows, the file encryption tool SHALL refuse an output basename whose last component, after the NFC conversion and the removal of a typed suffix, holds `:`, with `Error: invalid output basename` and exit status 1, before reading its input or creating any file, also for a basename taken from `INPUT_FILE`. `flightbox.EncryptToFiles` SHALL refuse such a basename with `ErrInvalidArgument` at the location `basename`, creating no file.

#### Scenario: Colon in the file name given to the tool
- **WHEN** the tool is run on Windows with `-o existing:hidden`, `existing` being a file, once per format
- **THEN** it exits with status 1 and `Error: invalid output basename`, creates no file, and `existing` is unchanged, with no new data stream

#### Scenario: Colon in the basename given to the library
- **WHEN** `EncryptToFiles` is called on Windows with the basename `input.bin:hidden`, `input.bin` existing, for each layout
- **THEN** it returns `ErrInvalidArgument` at `basename`, and `input.bin` has no new data stream

#### Scenario: Colon on POSIX systems
- **WHEN** the tool is run on Linux with `-o rec_20:43`
- **THEN** it writes `rec_20:43.crypt.json` and its payload file, as before

### Requirement: Cost of writing metadata and loading profiles
The Go port SHALL write the canonical WA-CBOR form of a map of n entries in O(n log n) time, whatever the number of distinct key lengths, and SHALL detect duplicate key entries of a device profile of n entries in O(n) expected time. The bytes written, the errors and their locations SHALL be unchanged.

#### Scenario: Metadata with many distinct key lengths
- **WHEN** an inline cryptainer is written in WA-CBOR with metadata of N keys of one length plus several thousand keys of distinct lengths
- **THEN** it takes at most twice the time of metadata with the same number of keys, all of one length, and its bytes are those of the previous writer

#### Scenario: Profile with many key entries
- **WHEN** device profiles of 12,500, 25,000 and 50,000 distinct X25519 key entries are loaded
- **THEN** each doubling of the entry count at most triples the load time

#### Scenario: Duplicate key entry
- **WHEN** a device profile holds a key entry equal to an earlier one by algorithm, keychain uid and trustee identity
- **THEN** the load fails with the same status and location as before

### Requirement: Flightbox suffix stripped from tool basenames
Besides the `.crypt`, `.crypt.json` and `.crypt.cbor` suffixes of requirement "Output file names", the file encryption tool SHALL strip a trailing `.flightbox` suffix of the output basename, in any letter case, whatever the chosen format, before it appends the suffix of that format. It SHALL strip at most one typed suffix.

#### Scenario: Flightbox suffix stripped for another format
- **WHEN** the tool is run with the output basename `clip.FLIGHTBOX` and the WA-CBOR format, offloaded
- **THEN** it writes `clip.crypt.cbor` and `clip.crypt.cbor.payload`, and no file whose name holds `.flightbox`

#### Scenario: Cryptainer suffix stripped for the flightbox format
- **WHEN** the tool is run with the output basename `clip.crypt.json` and `--format flightbox`
- **THEN** it writes `clip.flightbox`

### Requirement: Read-only test of the link itself on Windows
On Windows, when the file encryption tool checks with `--force` whether an output, or a leftover `<flightbox file>~`, has the read-only attribute, it SHALL read the attributes of that name itself, a symbolic link not being followed, and SHALL not see a directory, or a link to one, as read-only. A symbolic link whose own attributes are not read-only SHALL be replaced or removed, its target being left unchanged.

#### Scenario: Link to a read-only file at the cryptainer path
- **WHEN** on Windows `<output>.crypt.cbor` is a symbolic link to a read-only file, and the tool is run with `-o <output> --format cbor --bundle --force`
- **THEN** it exits with status 0, `<output>.crypt.cbor` is a regular file holding the new cryptainer, and the target of the former link is unchanged and still read-only

#### Scenario: Link to a read-only file at the leftover temporary flightbox file
- **WHEN** on Windows `<output>.flightbox~` is a symbolic link to a read-only file, and the tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 0, writes `<output>.flightbox`, leaves no `<output>.flightbox~`, and the target of the former link is unchanged and still read-only
