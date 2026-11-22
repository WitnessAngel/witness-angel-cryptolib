## Purpose

Provides a TypeScript implementation of the flightbox encryptor workflow for JavaScript runtimes (browsers, Node.js, Deno, Bun, React Native). From a device profile, it turns a payload into a finished cryptainer, in Extended JSON or WA-CBOR, that the reference wacryptolib decryptor accepts unchanged, byte-identical to the C and Rust encryptors under the same random inputs.

## ADDED Requirements

### Requirement: End-to-end cryptainer creation
The TypeScript encryptor SHALL implement steps 1, 2 and 3 of the encryptor specification (`docs/flightbox_specifications/flightbox_encryptor_specification.md`), referred to below as "the encryptor specification". From a validated device profile and optional cryptainer metadata, it SHALL produce a cryptainer, in the document format chosen for it, with:
- state `FINISHED` and format `cryptainer_1.0`;
- a fresh `cryptainer_uid`;
- the cryptoconf's root `keychain_uid`;
- a `key_ciphertext` in every payload layer and in every symmetric key layer;
- `payload_macs` in every payload layer;
- a non-null `payload_ciphertext_struct`.

Given the trustees' private keys, the produced cryptainer SHALL pass wacryptolib's strict cryptainer validation, once loaded from the filesystem when its ciphertext is offloaded. wacryptolib's decryption SHALL recover the original payload with no error entry in the operation report.

#### Scenario: Single-layer cryptainer decrypted by wacryptolib
- **WHEN** the TypeScript encryptor encrypts a 4099-byte payload with a profile made of one `CHACHA20_POLY1305` payload layer wrapped by one `ECIES_X25519` layer for an authenticator trustee, once in each document format
- **THEN** wacryptolib decrypts both cryptainers with that authenticator's private key, returns the exact payload, and reports no error

#### Scenario: Nested key layers decrypted by wacryptolib
- **WHEN** the profile has two payload layers, and the key of one of them goes through `RSA_OAEP`, then a shared secret of threshold 2 out of 3 whose shards use `ECIES_X25519`, `ML_KEM_768` and an `AES_EAX` symmetric layer wrapped by `RSA_OAEP`
- **THEN** wacryptolib decrypts the cryptainer with all keys available
- **AND** for each of the three shards in turn, wacryptolib still decrypts it with that shard's private key withheld, with error entries only about the withheld key

#### Scenario: Fresh secrets for every cryptainer
- **WHEN** the same payload is encrypted twice with the same profile and the runtime's cryptographic random generator
- **THEN** the two cryptainers have different `cryptainer_uid`, different `key_ciphertext` values and different payload ciphertexts

### Requirement: Supported algorithms
The TypeScript encryptor SHALL support:
- `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`, both as payload ciphers and as symmetric key cipher layers;
- `RSA_OAEP`, `ECIES_X25519` and `ML_KEM_768` as asymmetric key cipher layers;
- `[SHARED_SECRET]` layers.

Each algorithm SHALL produce the exact cipherdict shape, key sizes and parameters of sections 3.3 to 3.5 and 11.2 of the encryptor specification, with every crypto backend and on every supported runtime. Sizes SHALL be:
- symmetric keys: 32 bytes;
- AES-CBC IVs: 16 bytes;
- AES-EAX nonces: 16 bytes;
- ChaCha20-Poly1305 nonces: 12 bytes;
- tags: 16 bytes.

#### Scenario: Symmetric vectors from the compatibility corpus
- **WHEN** the TypeScript symmetric ciphers encrypt the plaintext referenced by each symmetric cipherdict fixture of `compatibility/cipherdicts/`, with the key and IV or nonce of that fixture
- **THEN** the resulting ciphertext and tag are byte-identical to the fixture

#### Scenario: AES counter wrapping around 2^128
- **WHEN** AES-256-CTR encrypts three blocks from the initial counter block `ff...fe`
- **THEN** the keystream blocks are those of the counter blocks `ff...fe`, `ff...ff` and `00...00`, as in the wraparound vector of the backend conformance vectors

#### Scenario: HPKE X25519 test vector
- **WHEN** the HPKE base-mode seal behind `ECIES_X25519` is run with the receiver public key, ephemeral private key, info, AAD (`Count-0`) and plaintext of RFC 9180 Appendix A.2.1 (sequence number 0)
- **THEN** the encapsulated key equals the RFC's `enc` and the sealed output equals the RFC's sequence-0 ciphertext, while cryptainer key wrapping itself always uses empty info and AAD

#### Scenario: RSA-OAEP chunking
- **WHEN** a 121-byte plaintext is wrapped with a 2048-bit `RSA_OAEP` key
- **THEN** the cipherdict is `{"ciphertext_chunks": [c1, c2, c3]}` with three 256-byte chunks covering 60, 60 and 1 plaintext bytes, each left-padded with zero bytes to 256 bytes when the integer is shorter, and wacryptolib decrypts it with SHA-512 OAEP and MGF1-SHA-512

#### Scenario: ML-KEM-768 interoperability
- **WHEN** a key struct is wrapped with an `ML_KEM_768` public key exported from a wacryptolib keystore
- **THEN** `kem_ciphertext` is 1088 bytes, `ciphertext` is the plaintext length plus 16 bytes, and wacryptolib decrypts it with the matching private key
- **AND** with the same 32 bytes of encapsulation randomness, the KEM ciphertext and shared secret are byte-identical to the reference library's ML-KEM-768 encapsulation

### Requirement: Device profile input
The TypeScript encryptor SHALL take its cryptoconf and trustee public keys from a device profile, as defined by the `flightbox-device-profile` capability and by `docs/flightbox_specifications/flightbox_device_profile_specification.md`. Its loader SHALL apply every rule of that capability: the WA-CBOR sub-profile, the document structure, the trustee public key entries, the public key constraints, and the cryptoconf validation with its mandatory root `keychain_uid`.

For any input bytes, the TypeScript loader and the C loader of the `c-flightbox-encryptor` capability, used with the same limits, SHALL agree on acceptance, on the error category of a rejection, and on its error location. No input, however malformed, SHALL make the loader throw anything other than the library's own error type, hang, or recurse beyond the configured nesting limits. A loaded profile SHALL be immutable and reusable for any number of cryptainers, including concurrent ones.

#### Scenario: Corpus profiles accepted
- **WHEN** profiles are exported by `scripts/flightbox/export_device_profile.py` from every corpus cryptoconf that is signature-free and has a root keychain uid
- **THEN** the TypeScript loader accepts each of them with the default limits

#### Scenario: Same verdicts as the C loader
- **WHEN** the valid and invalid test vectors of section 10 of the WA-CBOR specification, the invalid corpus cryptoconfs and the mutated profiles of the interoperability suite are given to both loaders
- **THEN** each input is accepted by both or rejected by both, with the same error category and the same error location

#### Scenario: Arbitrary bytes never escape the error type
- **WHEN** the profile loader and the metadata decoder are given generated and mutated inputs by a property-based test
- **THEN** every input ends in a loaded profile or a library error, never in another exception, a stack overflow or a hang

#### Scenario: Integer-like and prototype keys in decoded maps
- **WHEN** a WA-CBOR document holds a map with the text keys `"10"`, `"9"`, `"__proto__"` and `"constructor"`
- **THEN** the decoder returns all four as ordinary keys, without altering any object prototype, and the writers order them as wacryptolib does

### Requirement: Supported runtimes
The library SHALL be distributed as ECMAScript modules with TypeScript type declarations, and SHALL use only language features and global APIs available in every supported runtime: no module of a specific runtime (such as `node:` modules), no DOM API, and no global mutable state. The supported runtimes SHALL be:
- Node.js 22 or later;
- the current stable Deno and Bun releases;
- the current stable Chromium, Firefox and WebKit engines, through the versions bundled with the Playwright release used by the tests.

React Native with the Hermes engine SHALL be a best-effort target: with the default backend, the library SHALL NOT require WebAssembly, `crypto.subtle`, Web Streams nor `TextDecoder`, and the README SHALL state that it is not tested in CI. Each other supported runtime SHALL be exercised by the automated tests.

#### Scenario: Same output on every runtime
- **WHEN** the test driver creates a cryptainer from the same profile, payload, seed and time under Node.js, Deno and Bun, with each backend
- **THEN** the six cryptainers and payload ciphertexts are byte-identical

#### Scenario: Browser engines
- **WHEN** the unit and conformance tests run in Chromium, Firefox and WebKit
- **THEN** they pass in each engine with each backend, and produce the same cryptainer bytes as under Node.js for the same deterministic inputs

#### Scenario: No runtime-specific import
- **WHEN** the library modules of the package are scanned for imports
- **THEN** they import only each other and the noble packages

### Requirement: Asynchronous streaming payload encryption
The public API SHALL be asynchronous: every operation that encrypts, writes or may call a crypto backend SHALL return a promise. The encryptor SHALL accept the payload as a sequence of chunks of arbitrary sizes, including empty chunks and a zero-length payload, and SHALL pass it through all payload cipher layers in cryptoconf order. The resulting ciphertext and MAC tags SHALL be byte-identical to a one-shot encryption with the same symkeys, regardless of chunking. `AES_CBC` layers SHALL apply PKCS#7 padding once, at finalization.

The encryptor SHALL wait for each write to a sink to complete before writing more, so that a slow sink slows the encryption down instead of buffering output. When the ciphertext is offloaded, the memory the encryptor retains SHALL depend neither on the payload size nor on the size of the chunks submitted. The library SHALL NOT keep a reference to a chunk once the promise of its submission is settled. A call made while a previous call of the same encryptor is still pending SHALL be rejected with the wrong-state error, without affecting the pending call. A Web Streams adapter SHALL be provided, exposing an encryptor as a `WritableStream` of `Uint8Array` chunks, for runtimes that have Web Streams.

#### Scenario: Chunking does not change the output
- **WHEN** the same payload is encrypted with deterministic test randomness, once in a single chunk and once in chunks of 1, 15, 16, 17 and 4099 bytes
- **THEN** both cryptainers have identical payload ciphertexts and `payload_macs`

#### Scenario: Empty payload
- **WHEN** a zero-length payload is encrypted through `AES_CBC` then `AES_EAX`
- **THEN** the cryptainer is `FINISHED`, and wacryptolib decrypts it to an empty payload

#### Scenario: Large offloaded payload in a small heap
- **WHEN** a 2 GiB generated payload is encrypted with an offloaded ciphertext under Node.js with a JavaScript heap limited to 64 MiB, once in 64 KiB chunks and once in 256 MiB chunks
- **THEN** both encryptions complete, and their payload ciphertexts are identical

#### Scenario: Overlapping calls
- **WHEN** a second chunk is submitted before the promise of the first chunk has settled
- **THEN** the second call is rejected with the wrong-state error, and the first one completes normally

#### Scenario: Web Streams adapter
- **WHEN** a `ReadableStream` of a payload is piped into the adapter of an offloaded encryptor whose payload sink is a `WritableStream`
- **THEN** the finished cryptainer and the payload stream are identical to those of the chunk-by-chunk API with the same deterministic inputs

### Requirement: Payloads beyond 4 GiB
Payload sizes and cipher counters SHALL be handled without 32-bit overflow: the encryptor SHALL produce correct ciphertexts and tags for payloads longer than 2^32 bytes, with the AES counter spanning the whole 128-bit block and the 64-bit length field of ChaCha20-Poly1305. A ChaCha20-Poly1305 layer fed more than the RFC 8439 limit of one message (2^32 - 1 blocks of 64 bytes) SHALL fail with an invalid-argument error, never reuse keystream.

#### Scenario: Payload of 4 GiB plus 17 bytes
- **WHEN** a generated payload of 2^32 + 17 bytes is encrypted through `CHACHA20_POLY1305` then `AES_EAX` in 1 MiB chunks
- **THEN** the payload ciphertext and both tags equal those computed by an independent implementation of the same ciphers with the same symkeys

#### Scenario: ChaCha20-Poly1305 message limit
- **WHEN** a `CHACHA20_POLY1305` payload layer is fed one byte more than 2^32 - 1 blocks of 64 bytes, with a test-only counter offset so that the test stays short
- **THEN** the chunk fails with the invalid-argument error, and the encryptor enters its failed state

### Requirement: Ciphertext location
When creating a cryptainer, the caller SHALL choose between an inline ciphertext and an offloaded one:
- inline: the cryptainer gets `{"ciphertext_location": "inline", "ciphertext_value": <bytes>}`, and the whole ciphertext is held in memory until serialization;
- offloaded: the cryptainer gets exactly `{"ciphertext_location": "offloaded"}`, and the raw final ciphertext bytes are delivered progressively to a caller-provided payload sink, to be stored as the `<cryptainer filename>.payload` sibling file.

The library SHALL provide the lowercase cryptainer suffix of each document format (`.crypt.json`, `.crypt.cbor`), so that integrators name files as section 9 of the encryptor specification requires. A cryptainer SHALL be serialized to its sink in pieces, so that its size is not bounded by the runtime's maximum string length.

#### Scenario: Offloaded cryptainer
- **WHEN** a payload is encrypted with an offloaded ciphertext in WA-CBOR, and the host tool writes `rec.crypt.cbor` and `rec.crypt.cbor.payload`
- **THEN** `rec.crypt.cbor` contains the offloaded marker only, and wacryptolib loads both files from the filesystem and decrypts the payload

#### Scenario: Inline cryptainer
- **WHEN** a 255-byte payload is encrypted with an inline ciphertext, once in each document format
- **THEN** the Extended JSON cryptainer embeds the ciphertext as a `$binary` value, the WA-CBOR one as a byte string, and wacryptolib decrypts both

#### Scenario: Inline Extended JSON beyond the maximum string length
- **WHEN** an inline Extended JSON cryptainer is created under Node.js for a 768 MiB payload, whose base64 text is longer than V8's maximum string length
- **THEN** the cryptainer is written to its sink without error, and its bytes equal those of a reference base64 encoding of the same ciphertext inside the same document

### Requirement: Document formats
Both the Extended JSON and the WA-CBOR formats SHALL be supported in every build. The caller SHALL choose one format per cryptainer, Extended JSON being the default.

The chosen format SHALL govern both:
- every structure serialized and then encrypted (symkeys, sub-symkeys, cipherdicts, shards, key structs), as defined by the `key-ciphertext-format` capability and by `S_F` in section 2 of the encryptor specification;
- the cryptainer document.

In WA-CBOR, every payload cipher layer and every symmetric key cipher layer SHALL get `key_ciphertext_format: "cbor"`. In Extended JSON, no `key_ciphertext_format` field SHALL be written. Shards SHALL NOT get the field.

Every serialized structure, intermediate or cryptainer, SHALL be byte-identical to the serialization of the same tree by wacryptolib's default writer of its format (`dump_to_json_bytes()` or `dump_to_cbor_bytes()`): relaxed Extended JSON written as section 2.1 of the encryptor specification states, with keys sorted by Unicode code point and not by UTF-16 code unit, and the core deterministic encoding of the WA-CBOR specification. Every cryptainer SHALL be a valid WA-CBOR tree, so that `flightbox convert-format` converts it to the other format. Output SHALL be delivered progressively to a caller-provided sink.

#### Scenario: JSON mode matches the reference form
- **WHEN** a cryptainer is created in Extended JSON
- **THEN** it has no `key_ciphertext_format` field, and its bytes equal `dump_to_json_bytes(load_from_json_bytes(bytes))`

#### Scenario: CBOR mode matches the reference form
- **WHEN** a cryptainer is created in WA-CBOR
- **THEN** its bytes equal `dump_to_cbor_bytes(load_from_cbor_bytes(bytes))`

#### Scenario: Code point key order
- **WHEN** metadata holds two keys, each made of one code point, U+E000 and U+1F600, in an Extended JSON cryptainer
- **THEN** the key written `"\ue000"` comes before the key written `"\ud83d\ude00"`, as CPython orders them, although UTF-16 code unit order (0xD83D before 0xE000) would put it after

#### Scenario: Non-ASCII metadata
- **WHEN** cryptainer metadata contains the text made of the code points U+0043, U+0061, U+0066, U+00E9, U+0020 and U+2615 ("Cafe" with an acute accent, a space and a hot beverage sign), in an Extended JSON cryptainer
- **THEN** the cryptainer file contains the ASCII text `"Caf\u00e9 \u2615"`, and wacryptolib reads the metadata back as the original text

#### Scenario: Same serialization as the reference for intermediate structures
- **WHEN** each sample tree of the writer expected outputs (symkeys, key structs, shards, nested cipherdicts) is serialized by the TypeScript library, in each format
- **THEN** the bytes are identical to those wacryptolib wrote for the vector file

#### Scenario: Conversion of TypeScript cryptainers
- **WHEN** a TypeScript-made cryptainer of either format, with an offloaded payload, is converted to the other format with `flightbox convert-format`
- **THEN** wacryptolib decrypts the converted cryptainer to the original payload

### Requirement: Cryptainer metadata
The caller SHALL be able to attach metadata to each cryptainer, or none, either as a WA-CBOR document within the sub-profile of the device profile capability, or as an in-memory tree. An in-memory tree SHALL be a `Map` with string keys, or a plain object whose own enumerable string-keyed properties are taken as its entries, and its values SHALL be null, booleans, integers (safe-integer numbers, or bigints within the signed 64-bit range), strings, `Uint8Array` byte strings, values of the library's UUID type, arrays, `Map`s or plain objects. The library SHALL convert it into its own representation when the encryptor is created, so that later changes by the caller do not affect the cryptainer.

Whether built or decoded, metadata SHALL be checked before any random value is drawn:
- it SHALL be nested at most one level less than the configured CBOR nesting depth, since it sits at depth 2 in cryptainers and key structs;
- it SHALL contain no single-key map whose key is an Extended JSON keyword (`$binary`, `$uuid`, `$date`, `$numberInt`, `$numberLong`, `$numberDouble`, `$numberDecimal`, `$undefined`);
- its strings and keys SHALL be well-formed Unicode, a lone surrogate being an invalid-profile error, the kind the C library gives to metadata that breaks a rule.

Metadata SHALL appear unencrypted in the cryptainer's `cryptainer_metadata` and in every key struct. Numbers that are not safe integers (fractions, NaN, infinities, integers beyond 2^53 - 1 given as numbers), bigints outside the signed 64-bit range, `Date` objects and every other type SHALL be rejected with an unsupported-type error, the error location naming the faulty item.

#### Scenario: Metadata copied into key structs
- **WHEN** a cryptainer is created with metadata `{device_id: "fb-07", sequence: 42}` given as a plain object and one `RSA_OAEP` layer
- **THEN** `cryptainer_metadata` equals that map, the integer being an integer in both formats, and the trustee-side decryption of the key struct exposes the same metadata

#### Scenario: Null metadata
- **WHEN** no metadata is given
- **THEN** `cryptainer_metadata` is `null` in the cryptainer and in every key struct

#### Scenario: Non-integer number rejected
- **WHEN** metadata contains the number `1.5`, or the number `2 ** 53`
- **THEN** cryptainer creation fails with an unsupported-type error before any random value is drawn

#### Scenario: Large integer as bigint
- **WHEN** metadata contains the bigint `-(2n ** 63n)`
- **THEN** the cryptainer holds that integer, and wacryptolib reads it back as `-9223372036854775808`

#### Scenario: Extended JSON keyword map rejected
- **WHEN** metadata built in memory contains the map `{"$uuid": "0123"}`
- **THEN** cryptainer creation fails with an invalid-profile error before any random value is drawn

#### Scenario: Lone surrogate rejected
- **WHEN** a metadata string contains the lone code unit U+D800
- **THEN** cryptainer creation fails with an invalid-profile error before any random value is drawn

### Requirement: Signatures are not supported yet
The TypeScript encryptor SHALL reject any cryptoconf that has a non-empty `payload_plaintext_signatures` list, or a non-empty `payload_ciphertext_signatures` (or legacy `payload_signatures`) list. The rejection SHALL happen when the profile is loaded, and the error SHALL state that signatures are unsupported. Absent or empty signature lists SHALL be accepted. An empty legacy `payload_signatures` list SHALL be written into the cryptainer as an empty `payload_ciphertext_signatures` list, as in section 6.1 of the encryptor specification.

#### Scenario: Cryptoconf with a ciphertext signature
- **WHEN** a profile's cryptoconf has a payload layer with one `RSA_PSS` signature conf
- **THEN** loading the profile fails with an unsupported-signature error

#### Scenario: Legacy empty signature list
- **WHEN** a payload layer has `payload_signatures: []` and no `payload_ciphertext_signatures`
- **THEN** the cryptainer's payload layer has `payload_ciphertext_signatures: []` and no `payload_signatures` key, and wacryptolib decrypts it without signature errors

### Requirement: Pluggable crypto backends
The encryptor SHALL obtain its cryptographic primitives from a crypto backend given by the caller, through a documented public interface that integrators can implement themselves. That interface SHALL be limited to primitives fully determined by their inputs: AES-256 in CBC and CTR modes over bulk data, ChaCha20-Poly1305 streaming encryption, SHA-256, SHA-512, HMAC-SHA256, X25519 scalar multiplication, the raw RSA public operation, and ML-KEM-768 encapsulation from given randomness. A backend SHALL NOT draw randomness of its own that affects the output.

Two backends SHALL be provided:
- a default backend in pure JavaScript, usable on every supported runtime;
- a backend using the runtime's native Web Cryptography API for AES, SHA-2, HMAC and X25519, and the default backend for the other primitives.

Creating the Web Cryptography backend on a runtime that lacks one of the algorithms it uses SHALL fail with an unsupported-feature error naming that algorithm, before any cryptainer is created. Both backends SHALL pass the same conformance suite, accept exactly the same device profiles, and produce byte-identical cryptainers for identical random inputs.

#### Scenario: Backend parity
- **WHEN** the same profile and payload are encrypted with the same deterministic random generator and fixed clock with each backend, in each document format
- **THEN** the cryptainers and payload ciphertexts are byte-identical

#### Scenario: Integrator-provided backend
- **WHEN** a backend defined outside the library delegates every primitive to the default backend while counting the AES calls, and is used to create a cryptainer
- **THEN** the cryptainer is created without modifying the library, wacryptolib decrypts it, and the bulk AES primitives were called once per processing slice, not once per 16-byte block

#### Scenario: Missing native algorithm
- **WHEN** the Web Cryptography backend is created on a runtime whose `crypto.subtle` does not support X25519
- **THEN** creation fails with an unsupported-feature error naming X25519

### Requirement: Platform hooks and randomness
The library SHALL call no operating-system or runtime API for randomness or time. Random byte generation and the wall clock SHALL be provided by the caller through platform hooks, given per encryptor.

All secrets SHALL come from the random hook:
- symmetric keys, IVs and nonces;
- Shamir coefficients;
- HPKE ephemeral keys and ML-KEM encapsulation randomness;
- RSA-OAEP seeds;
- UUID random bits.

The random hook SHALL receive a `Uint8Array` to fill in place, and SHALL be documented as requiring a cryptographically secure generator, such as `crypto.getRandomValues()`. Random values SHALL be drawn in the order of section 6.8 of the encryptor specification, with one hook call per value and the value sizes of the C and Rust libraries. A failure of the random hook SHALL abort the operation with the randomness-failure error, never fall back to another source.

The clock hook SHALL return the Unix time in units of 1/10000 second, as a non-negative integer, or report that no clock is available. Without a clock, UUID0 time prefixes SHALL be zero, and the 80 random bits SHALL be kept.

#### Scenario: Random hook failure
- **WHEN** the random hook throws while a symkey is being generated
- **THEN** cryptainer creation fails with the randomness-failure error, and nothing is written to the sinks

#### Scenario: Deterministic test randomness
- **WHEN** two encryptions are run with the same deterministic test random hook and fixed clock
- **THEN** they produce byte-identical cryptainers

#### Scenario: No clock
- **WHEN** a cryptainer is created with a clock hook reporting that no clock is available
- **THEN** the first 6 bytes of its `cryptainer_uid` are zero, and its other 10 bytes come from the random hook

### Requirement: Parity with the C and Rust encryptors
For the same device profile, payload, chunking, metadata, document format and ciphertext location, a TypeScript build and a build of the C encryptor of the `c-flightbox-encryptor` capability, or of the Rust encryptor, all fed by the deterministic random generator and clock of their test drivers with the same seed and time, SHALL produce byte-identical cryptainers and payload ciphertexts. The TypeScript host tools SHALL follow the command-line protocol of the C host tools, so that one interoperability test suite drives every implementation.

#### Scenario: Same bytes as the C and Rust libraries
- **WHEN** the parity profiles of the interoperability suite are used by the TypeScript, Rust and C test drivers with the same seed and time, in each document format, inline and offloaded
- **THEN** the cryptainers and payload ciphertexts of the three implementations are byte-identical

#### Scenario: One suite for every implementation
- **WHEN** the interoperability suite is run with a C build, a Rust build and the TypeScript tools
- **THEN** every test that does not concern a C-only build option or allocator diagnostics runs against the TypeScript tools too, and passes

### Requirement: Secret hygiene
Secrets SHALL be held only in `Uint8Array` buffers owned by the library, never in strings nor in values of JavaScript's immutable types, except where a dependency's interface requires otherwise, which the README SHALL list (the RSA encoded block as a bigint, the native key objects of the Web Cryptography API). The following buffers SHALL be overwritten with zeros once no longer needed, on success and error paths alike:
- symkeys and sub-symkeys, and their serializations;
- Shamir shards and coefficients;
- HPKE ephemeral private keys, shared secrets and derived keys;
- intermediate plaintext key structs and serialized cipherdicts.

Writers SHALL serialize structures holding secrets into byte buffers directly, without building intermediate strings. Secrets SHALL never be written to the cryptainer or payload sinks, nor included in error messages. The README SHALL state what JavaScript runtimes do not allow to guarantee: copies made by garbage collectors and by native APIs, and timing behaviour.

#### Scenario: Random buffers wiped after finalization
- **WHEN** a cryptainer is finalized, or creation is aborted midway, under a deterministic random hook that keeps a reference to every buffer it filled
- **THEN** every such buffer holds only zeros when the call settles

#### Scenario: No secret in the outputs
- **WHEN** a cryptainer is created under deterministic randomness, in each format
- **THEN** none of the symkeys, sub-symkeys, shards or ephemeral keys of that run appears in the cryptainer nor in the payload file, as raw bytes nor in base64

### Requirement: Side-channel posture
The README SHALL describe, per primitive and per backend, which code runs on secret data and its known timing behaviour, without claiming constant-time execution for JavaScript code. The library's own code SHALL NOT branch on secret values, nor index memory with them, the Shamir field multiplication included. The Web Cryptography backend SHALL be documented as the choice that keeps AES keys out of JavaScript lookup tables.

#### Scenario: Shamir multiplication without secret-dependent branches
- **WHEN** the GF(2^128) multiplication is reviewed and tested
- **THEN** it uses masks rather than branches or tables indexed by operand bits, and its results match pycryptodome's on the shard vectors

### Requirement: Error reporting
Every failure SHALL be reported by rejecting the returned promise, or by throwing from a synchronous function, with an instance of the library's error class, never another exception type, from a single documented set of kinds named after the C status codes. Errors SHALL distinguish at least:
- unsupported format;
- decoding error;
- invalid profile, cryptoconf or metadata;
- unsupported algorithm, type or feature, including signatures;
- missing public key;
- key constraint violation;
- nesting too deep;
- out of memory;
- randomness failure;
- crypto backend failure;
- sink write failure;
- invalid argument;
- wrong state, including a call on a failed or finished encryptor;
- internal error.

A human-readable description SHALL be available for each error, and profile and metadata errors SHALL carry the location of the faulty item, as a path such as `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`. After a failed call, an encryptor SHALL refuse every further operation, and SHALL NOT produce a finished cryptainer.

#### Scenario: Error location
- **WHEN** a profile's second key cipher layer of the first payload layer references a trustee without public key
- **THEN** loading rejects with the missing-public-key error, with the location `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

#### Scenario: Chunk after finalization
- **WHEN** a program submits a payload chunk to an encryptor it has already finalized
- **THEN** the call rejects with the wrong-state error, and nothing is written

#### Scenario: Failed encryptor
- **WHEN** the payload sink rejects during a chunk, and another chunk is then submitted
- **THEN** the first call rejects with the sink-write error, and the second with the wrong-state error

### Requirement: Host command-line tools
The TypeScript package SHALL provide two host tools, run by Node.js and also runnable by Deno and Bun, taking the same arguments, producing the same outputs and exit statuses, and reporting the same status names as the C tools of the `c-flightbox-encryptor` capability:
- a file encryption tool, using the runtime's cryptographic randomness, taking a device profile, a payload file, an optional WA-CBOR metadata file, an output basename, a document format, an inline or offloaded choice and a chunk size;
- a test driver exposing the primitives, the codecs, profile loading and deterministic cryptainer creation to the interoperability suite, and reporting its implementation, crypto backend, runtime and document formats.

The file encryption tool SHALL name its outputs like `flightbox encrypt`:
- a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped;
- the lowercase suffix of the chosen format is then appended, plus a `.payload` file named after the cryptainer when offloaded.

It SHALL refuse to overwrite existing output files unless a `--force` option is given, and SHALL refuse output files that are one of its inputs. It SHALL write the payload file before the cryptainer file. On error, it SHALL exit with a non-zero status, print the error description and error location, and leave no file it created behind.

#### Scenario: Encrypt a file from the command line
- **WHEN** the tool is run with a device profile exported from the compatibility corpus and a payload file, in offloaded mode with 4096-byte chunks, once per document format
- **THEN** it writes `<output>.crypt.json` and `<output>.crypt.json.payload`, or `<output>.crypt.cbor` and `<output>.crypt.cbor.payload`, exits with status 0, and wacryptolib decrypts each result with the corpus keystore pool and the passphrases documented in its sidecar

#### Scenario: Typed suffix normalized
- **WHEN** the tool is run with the output basename `Clip.CRYPT` and the WA-CBOR format
- **THEN** it writes `Clip.crypt.cbor`

#### Scenario: Existing output refused
- **WHEN** `<output>.crypt.json` already exists and the tool is run without `--force`
- **THEN** it exits with a non-zero status before encrypting anything, and leaves the existing file unchanged

#### Scenario: Driver identifies its build
- **WHEN** the test driver is asked for its build information
- **THEN** it reports the TypeScript implementation, its crypto backend, the runtime and its version, and both document formats

### Requirement: Dependency hygiene
The exact versions of every dependency of the TypeScript package, direct and transitive, runtime and development, SHALL be locked in the repository, and installed from the lockfile without running package install scripts. Runtime dependencies SHALL be limited to the noble packages. The automated checks SHALL fail when a locked dependency has a known security advisory that is not explicitly waived with a written reason, or when a runtime dependency has a licence incompatible with GPL-2.0-or-later.

#### Scenario: Advisory on a dependency
- **WHEN** the dependency check runs while a locked dependency has a published security advisory that is not waived
- **THEN** the check fails, naming the dependency and the advisory

#### Scenario: New runtime dependency
- **WHEN** a package other than the noble packages is added to the runtime dependencies
- **THEN** the dependency check fails, naming that package
