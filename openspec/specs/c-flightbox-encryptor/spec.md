## Purpose

Provides a portable C implementation of the flightbox encryptor workflow for embedded devices. From a device profile, it turns a payload into a finished cryptainer, in Extended JSON or WA-CBOR, that the reference wacryptolib decryptor accepts unchanged.

## Requirements

### Requirement: End-to-end cryptainer creation
The C encryptor SHALL implement steps 1, 2 and 3 of the encryptor specification (`docs/flightbox_specifications/flightbox_encryptor_specification.md`), referred to below as "the encryptor specification". From a validated device profile and optional cryptainer metadata, it SHALL produce a cryptainer, in the document format chosen for it, with:
- state `FINISHED` and format `cryptainer_1.0`;
- a fresh `cryptainer_uid`;
- the cryptoconf's root `keychain_uid`;
- a `key_ciphertext` in every payload layer and in every symmetric key layer;
- `payload_macs` in every payload layer;
- a non-null `payload_ciphertext_struct`.

Given the trustees' private keys, the produced cryptainer SHALL pass wacryptolib's strict cryptainer validation, once loaded from the filesystem when its ciphertext is offloaded. wacryptolib's decryption SHALL recover the original payload with no error entry in the operation report.

#### Scenario: Single-layer cryptainer decrypted by wacryptolib
- **WHEN** the C encryptor encrypts a 4099-byte payload with a profile made of one `CHACHA20_POLY1305` payload layer wrapped by one `ECIES_X25519` layer for an authenticator trustee, once in each document format
- **THEN** wacryptolib decrypts both cryptainers with that authenticator's private key, returns the exact payload, and reports no error

#### Scenario: Nested key layers decrypted by wacryptolib
- **WHEN** the profile has two payload layers, and the key of one of them goes through `RSA_OAEP`, then a shared secret of threshold 2 out of 3 whose shards use `ECIES_X25519`, `ML_KEM_768` and an `AES_EAX` symmetric layer wrapped by `RSA_OAEP`
- **THEN** wacryptolib decrypts the cryptainer with all keys available
- **AND** for each of the three shards in turn, wacryptolib still decrypts it with that shard's private key withheld, with error entries only about the withheld key

#### Scenario: Fresh secrets for every cryptainer
- **WHEN** the same payload is encrypted twice with the same profile
- **THEN** the two cryptainers have different `cryptainer_uid`, different `key_ciphertext` values and different payload ciphertexts

### Requirement: Supported algorithms
The C encryptor SHALL support:
- `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`, both as payload ciphers and as symmetric key cipher layers;
- `RSA_OAEP`, `ECIES_X25519` and `ML_KEM_768` as asymmetric key cipher layers;
- `[SHARED_SECRET]` layers.

Each algorithm SHALL produce the exact cipherdict shape, key sizes and parameters of sections 3.3 to 3.5 and 11.2 of the encryptor specification. Every build SHALL support all of these algorithms, whichever backend it uses. Sizes SHALL be:
- symmetric keys: 32 bytes;
- AES-CBC IVs: 16 bytes;
- AES-EAX nonces: 16 bytes;
- ChaCha20-Poly1305 nonces: 12 bytes;
- tags: 16 bytes.

#### Scenario: Symmetric vectors from the compatibility corpus
- **WHEN** the C symmetric ciphers encrypt the plaintext referenced by each symmetric cipherdict fixture of `compatibility/cipherdicts/`, with the key and IV/nonce of that fixture
- **THEN** the resulting ciphertext and tag are byte-identical to the fixture

#### Scenario: HPKE X25519 test vector
- **WHEN** the HPKE base-mode seal behind `ECIES_X25519` is run with the receiver public key, ephemeral private key, info, AAD (`Count-0`) and plaintext of RFC 9180 Appendix A.2.1 (sequence number 0)
- **THEN** the encapsulated key equals the RFC's `enc` and the sealed output equals the RFC's sequence-0 ciphertext, while cryptainer key wrapping itself always uses empty info and AAD

#### Scenario: RSA-OAEP chunking
- **WHEN** a 121-byte plaintext is wrapped with a 2048-bit `RSA_OAEP` key
- **THEN** the cipherdict is `{"ciphertext_chunks": [c1, c2, c3]}` with three 256-byte chunks covering 60, 60 and 1 plaintext bytes, and wacryptolib decrypts it with SHA-512 OAEP and MGF1-SHA-512

#### Scenario: ML-KEM-768 interoperability
- **WHEN** a key struct is wrapped with an `ML_KEM_768` public key exported from a wacryptolib keystore
- **THEN** `kem_ciphertext` is 1088 bytes, `ciphertext` is the plaintext length plus 16 bytes, and wacryptolib decrypts it with the matching private key
- **AND** with the same 32 bytes of encapsulation randomness, the KEM ciphertext and shared secret are byte-identical to the reference library's ML-KEM-768 encapsulation

### Requirement: Compile-time crypto backend selection
The library SHALL be buildable against exactly one cryptographic backend, chosen at compilation time:
- Mbed TLS 3.6 LTS, with a vendored ML-KEM-768 implementation since Mbed TLS has none;
- or wolfCrypt.

Compilation SHALL fail with an explicit message in each of these cases:
- zero or two backends are selected;
- the selected backend's configuration lacks a required feature (the message names that feature).

Both backend builds SHALL pass the same test suite and accept exactly the same device profiles. Hardware acceleration SHALL NOT be required. A backend's own accelerated implementations SHALL be used transparently when its configuration enables them.

#### Scenario: Both backends pass the same tests
- **WHEN** the library is built once with the Mbed TLS backend and once with the wolfCrypt backend
- **THEN** both builds pass the whole C unit test suite and the whole interoperability test suite

#### Scenario: No backend selected
- **WHEN** the library is compiled without selecting a backend
- **THEN** compilation stops with an error explaining how to select one

#### Scenario: Missing backend feature
- **WHEN** the library is compiled against an Mbed TLS configuration without ChaCha20-Poly1305 support
- **THEN** compilation stops with an error naming the missing Mbed TLS option

### Requirement: Streaming payload encryption
The C encryptor SHALL accept the payload as a sequence of chunks of arbitrary sizes, including empty chunks and a zero-length payload, and SHALL pass it through all payload cipher layers in cryptoconf order. When the ciphertext is offloaded, its memory use SHALL depend neither on the payload size nor on the size of the chunks submitted by the caller. The resulting ciphertext and MAC tags SHALL be byte-identical to a one-shot encryption with the same symkeys, regardless of chunking. `AES_CBC` layers SHALL apply PKCS#7 padding once, at finalization.

#### Scenario: Chunking does not change the output
- **WHEN** the same payload is encrypted with deterministic test randomness, once in a single chunk and once in chunks of 1, 15, 16, 17 and 4099 bytes
- **THEN** both cryptainers have identical payload ciphertexts and `payload_macs`

#### Scenario: Empty payload
- **WHEN** a zero-length payload is encrypted through `AES_CBC` then `AES_EAX`
- **THEN** the cryptainer is `FINISHED`, and wacryptolib decrypts it to an empty payload

#### Scenario: Large offloaded payload in bounded memory
- **WHEN** a 1 MiB payload is encrypted with an offloaded ciphertext, once in 4 KiB chunks and once in a single 1 MiB chunk
- **THEN** in both cases the peak memory allocated by the library is the same as for a 4 KiB payload, within a small constant margin

### Requirement: Ciphertext location
When creating a cryptainer, the caller SHALL choose between an inline ciphertext and an offloaded one:
- inline: the cryptainer gets `{"ciphertext_location": "inline", "ciphertext_value": <bytes>}`, and the whole ciphertext is held in memory until serialization;
- offloaded: the cryptainer gets exactly `{"ciphertext_location": "offloaded"}`, and the raw final ciphertext bytes are delivered progressively to a caller-provided payload sink, to be stored as the `<cryptainer filename>.payload` sibling file.

The library SHALL provide the lowercase cryptainer suffix of each document format (`.crypt.json`, `.crypt.cbor`), so that integrators name files as section 9 of the encryptor specification requires.

#### Scenario: Offloaded cryptainer
- **WHEN** a payload is encrypted with an offloaded ciphertext in WA-CBOR, and the host tool writes `rec.crypt.cbor` and `rec.crypt.cbor.payload`
- **THEN** `rec.crypt.cbor` contains the offloaded marker only, and wacryptolib loads both files from the filesystem and decrypts the payload

#### Scenario: Inline cryptainer
- **WHEN** a 255-byte payload is encrypted with an inline ciphertext, once in each document format
- **THEN** the Extended JSON cryptainer embeds the ciphertext as a `$binary` value, the WA-CBOR one as a byte string, and wacryptolib decrypts both

### Requirement: Document formats
Each build SHALL enable the Extended JSON format, the WA-CBOR format, or both, through compile-time macros. Compilation SHALL fail with an explicit message when neither is enabled. The code of a disabled format, the base64 encoder included for Extended JSON, SHALL NOT be part of the build. The caller SHALL choose one enabled format per cryptainer, the default being the only enabled format, or Extended JSON when both are. Requesting a format that is not enabled SHALL fail at creation with an unsupported-feature status.

The chosen format SHALL govern both:
- every structure serialized and then encrypted (symkeys, sub-symkeys, cipherdicts, shards, key structs), as defined by the `key-ciphertext-format` capability and by `S_F` in section 2 of the encryptor specification;
- the cryptainer document.

In WA-CBOR, every payload cipher layer and every symmetric key cipher layer SHALL get `key_ciphertext_format: "cbor"`. In Extended JSON, no `key_ciphertext_format` field SHALL be written. Shards SHALL NOT get the field, since their chains use the format of their enclosing chain.

The documents SHALL be written as follows:
- Extended JSON: UTF-8, relaxed mode, as defined by section 2 of the encryptor specification:
  - bytes as `{"$binary": {"base64": ..., "subType": "00"}}`, UUIDs as `{"$uuid": "<32 lowercase hex>"}`, integers as plain numbers;
  - keys sorted by code point, separators `", "` and `": "`;
  - ASCII-only output, with lowercase `\uXXXX` escapes and surrogate pairs beyond the BMP.
- WA-CBOR: the core deterministic encoding of the WA-CBOR specification (`docs/specifications/wa_cbor_document_format.md`), with byte strings, tag 37 UUIDs, and map keys sorted by their encoded bytes.

Every serialized structure, intermediate or cryptainer, SHALL be byte-identical to the serialization of the same tree by wacryptolib's default writer of its format (`dump_to_json_bytes()` or `dump_to_cbor_bytes()`). Every cryptainer SHALL be a valid WA-CBOR tree, so that `flightbox convert-format` converts it to the other format. Output SHALL be delivered progressively to a caller-provided sink, without requiring the whole document in memory.

#### Scenario: CBOR-only build
- **WHEN** the library is built with only the WA-CBOR format enabled
- **THEN** it contains no Extended JSON writer nor base64 encoder, its cryptainers carry `key_ciphertext_format: "cbor"` on every payload layer and symmetric key layer, and wacryptolib decrypts them

#### Scenario: No format enabled
- **WHEN** the library is compiled with both document formats disabled
- **THEN** compilation stops with an error explaining how to enable one

#### Scenario: Disabled format requested
- **WHEN** a JSON-only build is asked to create a WA-CBOR cryptainer
- **THEN** creation fails with the unsupported-feature status, before any key is generated

#### Scenario: JSON mode matches the reference form
- **WHEN** a cryptainer is created in Extended JSON
- **THEN** it has no `key_ciphertext_format` field, and its bytes equal `dump_to_json_bytes(load_from_json_bytes(bytes))`

#### Scenario: CBOR mode matches the reference form
- **WHEN** a cryptainer is created in WA-CBOR
- **THEN** its bytes equal `dump_to_cbor_bytes(load_from_cbor_bytes(bytes))`

#### Scenario: Non-ASCII metadata
- **WHEN** cryptainer metadata contains the text `"Café ☕"`, in an Extended JSON cryptainer
- **THEN** the cryptainer file contains `"Caf\u00e9 \u2615"`, and wacryptolib reads the metadata back as `"Café ☕"`

#### Scenario: Same serialization as the reference for intermediate structures
- **WHEN** a symkey `{"key": K, "iv": IV}` with fixed bytes is serialized by the C library and by wacryptolib, in each format
- **THEN** both byte sequences are identical

#### Scenario: Conversion of C cryptainers
- **WHEN** a C-made cryptainer of either format, with an offloaded payload, is converted to the other format with `flightbox convert-format`
- **THEN** wacryptolib decrypts the converted cryptainer to the original payload

### Requirement: Cryptainer metadata
The caller SHALL be able to attach metadata to each cryptainer, or none. Metadata SHALL be a map of text keys whose values are null, booleans, signed 64-bit integers, text strings, byte strings, UUIDs, arrays or maps. When provided as CBOR, metadata SHALL be a WA-CBOR document within the sub-profile of the device profile capability. Whether built or decoded, metadata SHALL be checked before any key is generated:
- it SHALL be nested at most one level less than the configured CBOR nesting depth, since it sits at depth 2 in cryptainers and key structs;
- it SHALL contain no single-key map whose key is an Extended JSON keyword (`$binary`, `$uuid`, `$date`, `$numberInt`, `$numberLong`, `$numberDouble`, `$numberDecimal`, `$undefined`).

Metadata SHALL appear unencrypted in the cryptainer's `cryptainer_metadata` and in every key struct, as the encryptor specification requires. Floating-point numbers, datetimes, decimals and integers outside the signed 64-bit range SHALL be rejected with an unsupported-type error.

#### Scenario: Metadata copied into key structs
- **WHEN** a cryptainer is created with metadata `{"device_id": "fb-07", "sequence": 42}` and one `RSA_OAEP` layer
- **THEN** `cryptainer_metadata` equals that map, and the trustee-side decryption of the key struct exposes the same metadata

#### Scenario: Null metadata
- **WHEN** no metadata is given
- **THEN** `cryptainer_metadata` is `null` in the cryptainer and in every key struct

#### Scenario: Float metadata rejected
- **WHEN** CBOR metadata contains a floating-point value or a tag 0 datetime
- **THEN** cryptainer creation fails with an unsupported-type error before any key is generated

#### Scenario: Extended JSON keyword map rejected
- **WHEN** metadata built with the value tree builder contains the map `{"$uuid": "0123"}`
- **THEN** cryptainer creation fails with a validation error before any key is generated, since wacryptolib would read that map back as a UUID

### Requirement: Signatures are not supported yet
The C encryptor SHALL reject any cryptoconf that has a non-empty `payload_plaintext_signatures` list, or a non-empty `payload_ciphertext_signatures` (or legacy `payload_signatures`) list. The rejection SHALL happen when the profile is loaded, and the error SHALL state that signatures are unsupported. Absent or empty signature lists SHALL be accepted. An empty legacy `payload_signatures` list SHALL be written into the cryptainer as an empty `payload_ciphertext_signatures` list, as in section 6.1 of the encryptor specification.

#### Scenario: Cryptoconf with a ciphertext signature
- **WHEN** a profile's cryptoconf has a payload layer with one `RSA_PSS` signature conf
- **THEN** loading the profile fails with an unsupported-signature error

#### Scenario: Empty signature lists
- **WHEN** a payload layer has `payload_ciphertext_signatures: []`
- **THEN** the cryptainer keeps `payload_ciphertext_signatures: []` and is decrypted by wacryptolib without signature errors

#### Scenario: Legacy empty signature list
- **WHEN** a payload layer has `payload_signatures: []` and no `payload_ciphertext_signatures`
- **THEN** the cryptainer's payload layer has `payload_ciphertext_signatures: []` and no `payload_signatures` key

### Requirement: Platform hooks and randomness
The library SHALL perform no operating-system call. Memory allocation, random byte generation and the wall clock SHALL be provided by the caller through platform hooks, given per instance.

All secrets SHALL come from the random hook:
- symmetric keys, IVs and nonces;
- Shamir coefficients;
- HPKE ephemeral keys and ML-KEM encapsulation randomness;
- RSA-OAEP seeds;
- UUID random bits.

That hook SHALL be documented as requiring a cryptographically secure generator. A failure of the random hook SHALL abort the operation with an error, never fall back to another source.

The clock hook SHALL return the Unix time in units of 1/10000 second, as an unsigned 64-bit integer, or report that no clock is available. Without a clock, UUID0 time prefixes SHALL be zero, and the 80 random bits SHALL be kept.

#### Scenario: Random hook failure
- **WHEN** the random hook reports a failure while a symkey is being generated
- **THEN** cryptainer creation fails with a randomness error, and nothing is written to the sinks

#### Scenario: Deterministic test randomness
- **WHEN** two encryptions are run with the same deterministic test random hook and fixed clock
- **THEN** they produce byte-identical cryptainers, on either backend

### Requirement: Embedded portability
The library SHALL be written in ISO C99. Its sources SHALL use only freestanding-compatible headers plus `string.h`. It SHALL avoid variable-length arrays, unaligned memory access, byte-order assumptions, and global mutable state of its own. It SHALL compile without warnings at high warning levels on GCC and Clang, for host targets and for at least one 32-bit ARM Cortex-M target.

Two compile-time configurable limits SHALL bound recursion, and deeper inputs SHALL be rejected at profile load with a nesting-depth error rather than overflowing the stack:
- the key cipher nesting depth, default 8: a payload layer's `key_cipher_layers` list is level 1, and each shard or symmetric key layer containing `key_cipher_layers` adds one level;
- the CBOR item nesting depth, default 64, which applies to profiles and metadata. It MAY be lowered, but compilation SHALL fail if it is set above 64, the maximum of WA-CBOR.

Public identifiers SHALL share a single library prefix. File and function names SHALL describe their role explicitly.

#### Scenario: Cross-compilation for Cortex-M
- **WHEN** the library and its Mbed TLS backend are compiled for a Cortex-M4 target with warnings treated as errors, once with only WA-CBOR and once with only Extended JSON enabled
- **THEN** both compilations succeed

#### Scenario: Excessive key cipher nesting
- **WHEN** a profile nests shared secret layers so that the key cipher nesting depth is one above the configured maximum
- **THEN** profile loading fails with a nesting-depth error

#### Scenario: Corpus-sized nesting accepted
- **WHEN** a profile is exported from `compatibility/cryptoconfs/2026_current/05_shamir_authenticators.cryptoconf`
- **THEN** it is accepted with the default limits

### Requirement: Secret hygiene
The following SHALL be overwritten with zeros before their memory is released or goes out of scope, on success and error paths alike, in a way that the compiler cannot optimize away:
- symkeys and sub-symkeys;
- Shamir shards and coefficients;
- HPKE ephemeral private keys and shared secrets;
- intermediate plaintext key structs.

Secrets SHALL never be written to the cryptainer or payload sinks.

#### Scenario: Secrets wiped after finalization
- **WHEN** a cryptainer is finalized, or creation is aborted midway, with a test allocator that records released blocks
- **THEN** every released block that held secret material contains only zeros at release time

### Requirement: Error reporting
Every public library function that can fail SHALL return a status code from a single documented enumeration. Errors SHALL distinguish at least:
- unsupported format;
- invalid profile or cryptoconf;
- unsupported algorithm, type or feature, including signatures;
- missing public key;
- key constraint violation;
- nesting too deep;
- out of memory;
- randomness failure;
- crypto backend failure;
- sink write failure;
- a call made in the wrong encryptor state.

A human-readable description SHALL be available for each status. Profile loading errors SHALL also report the location of the faulty item in the profile, as a path such as `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`, written into an optional caller-provided buffer.

A failed creation SHALL return no instance, and destroying a null instance SHALL be a no-op. After an error, an existing encryptor instance SHALL only accept being destroyed.

#### Scenario: Out of memory
- **WHEN** the allocator hook returns no memory at any allocation of a profile load or cryptainer creation, tested for each allocation index in turn
- **THEN** the call returns the out-of-memory status, provides no instance, and leaks nothing

#### Scenario: Error location
- **WHEN** a profile's second key cipher layer of the first payload layer references a trustee without public key
- **THEN** loading returns the missing-public-key status, and the location buffer holds `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

#### Scenario: Wrong state
- **WHEN** a payload chunk is submitted after finalization
- **THEN** the call returns the wrong-state status, nothing more is written to the payload sink, and the finished cryptainer can still be written

#### Scenario: Wrong state after a failure
- **WHEN** a payload chunk is submitted, or finalization is requested, after a call of the instance failed
- **THEN** the call returns the wrong-state status, and the instance can only be destroyed

### Requirement: Host command-line tool
The C tree SHALL provide a host command-line tool, built only for host targets, using operating-system randomness. It SHALL take:
- a device profile file and a payload file;
- an optional WA-CBOR metadata file;
- an output basename, a document format among those of the build, an inline or offloaded choice, and a chunk size.

It SHALL name its outputs like `flightbox encrypt`:
- a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped;
- the lowercase suffix of the chosen format is then appended, plus a `.payload` file named after the cryptainer when offloaded.

It SHALL refuse to overwrite existing output files unless a `--force` option is given; with `--force`, existing outputs SHALL only be replaced once the new ones are complete. It SHALL write the payload file before the cryptainer file. On error, it SHALL exit with a non-zero status, print the status description and error location, leave no file it created behind, and leave existing outputs unchanged. It SHALL refuse an output file that is one of its input files, whatever the path used, and SHALL read at most one of its inputs from stdin.

#### Scenario: Encrypt a file from the command line
- **WHEN** the tool is run with a device profile exported from the compatibility corpus and a payload file, in offloaded mode with 4096-byte chunks, once per document format
- **THEN** it writes `<output>.crypt.json` and `<output>.crypt.json.payload`, or `<output>.crypt.cbor` and `<output>.crypt.cbor.payload`, exits with status 0, and wacryptolib decrypts each result with the corpus keystore pool and the passphrases documented in its sidecar

#### Scenario: Typed suffix normalized
- **WHEN** the tool is run with the output basename `Clip.CRYPT` and the WA-CBOR format
- **THEN** it writes `Clip.crypt.cbor`

#### Scenario: Existing output refused
- **WHEN** `<output>.crypt.json` already exists and the tool is run without `--force`
- **THEN** it exits with a non-zero status before encrypting anything, and leaves the existing file unchanged

#### Scenario: Failed forced run
- **WHEN** the outputs already exist and the tool, run with `--force`, fails while reading the payload
- **THEN** the existing outputs are unchanged, and no temporary file is left

#### Scenario: Output being an input
- **WHEN** the payload output file is the input file, under another path or through a hard link, and `--force` is given
- **THEN** the tool exits with a non-zero status, and the input file is unchanged

### Requirement: Flightbox file location
Besides the inline and offloaded ciphertexts of requirement "Ciphertext location", the caller SHALL be able to create a cryptainer as a flightbox file: the documents get the offloaded marker, and the label, the head, the ciphertext chunks and the tail are delivered progressively to a caller-provided committing sink, to be stored as `<basename>.flightbox` (capability `flightbox-file-format`). The library SHALL provide the `.flightbox` suffix.

#### Scenario: Flightbox file cryptainer
- **WHEN** a payload is encrypted into a flightbox file, and the host tool writes `rec.flightbox`
- **THEN** no payload file exists, and wacryptolib loads `rec.flightbox` with no finding and decrypts the payload

### Requirement: Committing sink of the C library
The C library SHALL take the destination of a flightbox file encryptor as a sink with a write callback and a commit callback, both required. A commit callback reporting a failure SHALL be handled like a failed write: the sink write failure status, then the failed state of the encryptor.

#### Scenario: Missing commit callback
- **WHEN** a flightbox file encryptor is created with a sink whose commit callback is NULL
- **THEN** the creation fails with the invalid argument status, before any random draw

#### Scenario: Failing commit at finalization
- **WHEN** the commit callback fails after the tail is written
- **THEN** finalization returns the sink write failure status, and every later call returns the wrong state status

### Requirement: Flightbox file framing within the memory budget
The C flightbox file writer SHALL frame chunks without allocating a buffer of the chunk size, and SHALL encode the head and the tail through the existing streaming WA-CBOR writer. Its peak heap use SHALL not depend on the payload size.

#### Scenario: Peak heap of a long recording
- **WHEN** the instrumented allocator of the test driver measures a flightbox file encryption of 1 MiB and one of 64 MiB, both in 4 KiB chunks
- **THEN** both report the same peak of allocated bytes

### Requirement: Flightbox file output of the host tool
The host tool SHALL accept `--format flightbox` in builds that have WA-CBOR. It SHALL then write `<basename>.flightbox` through the temporary file `<basename>.flightbox~`, and no payload file. `--bundle` SHALL have no effect, as section 3 of the command-line specification states.

#### Scenario: Encrypt a file into a flightbox file
- **WHEN** the tool is run with a device profile exported from the compatibility corpus, a payload file, `--format flightbox` and 4096-byte chunks
- **THEN** it writes `<output>.flightbox` and nothing else, prints its path, exits with status 0, and wacryptolib loads the file with no finding and decrypts it

#### Scenario: Typed flightbox suffix normalized
- **WHEN** the tool is run with the output basename `Clip.FLIGHTBOX` and `--format flightbox`
- **THEN** it writes `Clip.flightbox`

#### Scenario: Build without WA-CBOR
- **WHEN** a build with Extended JSON only is run with `--format flightbox`
- **THEN** it prints `Error: this build does not support the flightbox format` and exits with status 1, before reading anything

### Requirement: Existing flightbox outputs of the host tool
Without `--force`, the host tool SHALL refuse an existing `<basename>.flightbox` and an existing `<basename>.flightbox~`. With `--force`, it SHALL replace them, an existing final file being replaced only by the rename of the finished temporary file.

#### Scenario: Leftover recording refused
- **WHEN** only `<output>.flightbox~` exists and the tool is run with `--format flightbox`, without `--force`
- **THEN** it exits with status 1, the error names `<output>.flightbox~` and mentions `--force`, and the file is unchanged

#### Scenario: Failed forced run
- **WHEN** `<output>.flightbox` exists and the tool, run with `--format flightbox` and `--force`, fails while reading the payload
- **THEN** `<output>.flightbox` is unchanged, and no `<output>.flightbox~` is left

### Requirement: Flightbox output of the test driver
The `encrypt-cryptainer` subcommand of the test driver SHALL accept `--output-flightbox FILE` instead of `--output-cryptainer` and `--output-payload`. It SHALL write the flightbox file of the deterministic platform, giving the payload in chunk calls of `--chunk-size` bytes.

#### Scenario: Flightbox output under a seed
- **WHEN** the driver runs `encrypt-cryptainer` with `--output-flightbox`, a seed, a time and a chunk size
- **THEN** it writes the flightbox file, and prints the status, the location and the random call count of an offloaded WA-CBOR run with the same arguments

### Requirement: Outputs of the host tool written through temporary files
For the cryptainer formats, with or without `--force`, the host tool SHALL write the payload file and the cryptainer file to new files `<final path>.tmp-NNN`, next to their final paths, and rename them only once complete and flushed, the payload file first. Without `--force`, a rename SHALL NOT replace a file. An output that appeared during the run SHALL be left unchanged, and the run SHALL fail with `Error: <path> already exists (use --force to overwrite it)`.

#### Scenario: Successful run without --force
- **WHEN** the tool is run without `--force` in a directory holding neither output, once per document format
- **THEN** it exits with status 0, and the directory holds `<output>.crypt.json` and `<output>.crypt.json.payload`, or `<output>.crypt.cbor` and `<output>.crypt.cbor.payload`, and no `.tmp-NNN` file

#### Scenario: Output appearing during the run
- **WHEN** the tool is run without `--force`, and another process creates `<output>.crypt.json` while the tool reads its input
- **THEN** it exits with status 1 and the error `Error: <output>.crypt.json already exists (use --force to overwrite it)`
- **AND** that file is unchanged, and neither `<output>.crypt.json.payload` nor any `.tmp-NNN` file is left

#### Scenario: Dangling symbolic link at the cryptainer path
- **WHEN** `<output>.crypt.cbor` is a symbolic link to nothing, and the tool is run without `--force`
- **THEN** it exits with status 1, the error names `<output>.crypt.cbor` and mentions `--force`, the link is unchanged, and no other file is left

#### Scenario: Leftover temporary file
- **WHEN** `<output>.crypt.json.payload.tmp-000` exists, and the tool is run without `--force`
- **THEN** it exits with status 0, writes both outputs, and `<output>.crypt.json.payload.tmp-000` is unchanged

#### Scenario: No free temporary name
- **WHEN** the names `.tmp-000` to `.tmp-999` of the payload file are all taken, and the tool is run without `--force`
- **THEN** it exits with status 1, prints `Error: cannot create <payload file> (temporary file)` and the hint that the `.tmp-NNN` files left by interrupted runs can be deleted, and creates no file

### Requirement: Interrupted runs of the host tool
A run of the host tool interrupted at any point (Ctrl-C, SIGTERM, a kill, a power loss) SHALL NOT leave a partially written file at the path of the cryptainer file, of the payload file or of the flightbox file. It can leave `<final path>.tmp-NNN` files, a `<flightbox file>~` file, and with `--force` a `<payload file>.old-NNN` file. The tool SHALL install no signal handler to delete them.

#### Scenario: Run killed while reading its input
- **WHEN** the tool, run without `--force` on an input read from a pipe that stays open, is killed once its first temporary file exists, once per document format
- **THEN** neither `<output>.crypt.json` nor `<output>.crypt.json.payload` exists (or their `.crypt.cbor` counterparts), and every new file is named `<final path>.tmp-NNN`

#### Scenario: Forced run killed while reading its input
- **WHEN** both outputs exist, and the tool run with `--force` is killed in the same way
- **THEN** both outputs are unchanged, and every new file is named `<final path>.tmp-NNN`

#### Scenario: Flightbox file killed while written
- **WHEN** the tool, run with `--format flightbox` on such an input, is killed once `<output>.flightbox~` exists
- **THEN** no `<output>.flightbox` exists, and `<output>.flightbox~` is the only new file

### Requirement: Directory that the host tool cannot open for its synchronization
On POSIX systems, when the directory of the outputs cannot be opened to synchronize it because of its permissions (`EACCES`, `EPERM`), the host tool SHALL take it as nothing to synchronize, as with `EINVAL`, and succeed. Any other failure to synchronize that directory SHALL still give `Error: cannot synchronize the directory of <file>` and exit status 1, the outputs being kept.

#### Scenario: Write-only drop-box directory
- **WHEN** a user other than root runs the tool with `-o box/out`, `box` having the permissions `0300`, once per format (`json`, `cbor`, `flightbox`), with and without `--force`
- **THEN** each run exits with status 0, prints the paths of its outputs, and the outputs are complete

### Requirement: Search for free sibling names of the host tool
When the host tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails because the name exists, whatever that name is (a symbolic link to nothing or a directory included, on every system), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are symbolic links to nothing, the payload file exists, and the tool is run with `--force`
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

#### Scenario: Directories at the first names
- **WHEN** `<output>.crypt.cbor.tmp-000`, `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are empty directories, the payload file exists, and the tool is run with `--format cbor --force`, on Windows as on POSIX systems
- **THEN** it exits with status 0, uses the names numbered `001`, and the three directories are unchanged and still empty

#### Scenario: Unwritable directory
- **WHEN** a user other than root runs the tool on a POSIX system with `-o box/out`, `box` having the permissions `0500`
- **THEN** it exits with status 1 and `Error: cannot create box/out.crypt.cbor.payload (temporary file)` followed by the hint, and creates no file

### Requirement: Read-only leftover temporary flightbox file
On Windows, with `--force --format flightbox`, the host tool SHALL refuse a leftover `<flightbox file>~` that has the read-only attribute with `Error: cannot replace <flightbox file>~ (read-only file)` and exit status 1, before writing anything, and SHALL leave it unchanged.

#### Scenario: Read-only unfinished recording
- **WHEN** `<output>.flightbox~` exists with the read-only attribute, and the tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 1 and that error line, and `<output>.flightbox~` is unchanged

### Requirement: Output basenames naming a data stream on Windows
On Windows, the host tool SHALL refuse an output basename whose last component, after the NFC conversion and the removal of a typed suffix, holds `:`, with `Error: invalid output basename` and exit status 1, before reading its input or creating any file. A basename taken from `INPUT_FILE` SHALL follow the same rule. A colon in the directory part SHALL be left to the system.

#### Scenario: Colon in the file name
- **WHEN** the tool is run on Windows with `-o existing:hidden`, `existing` being a file, once per format
- **THEN** it exits with status 1 and `Error: invalid output basename`, creates no file, and `existing` is unchanged, with no new data stream

#### Scenario: Drive in the directory part
- **WHEN** the tool is run on Windows with `-o <drive>:\<directory>\clip`, the directory existing
- **THEN** it writes its outputs in that directory, as before

### Requirement: Flightbox suffix stripped from host tool basenames
Besides the `.crypt`, `.crypt.json` and `.crypt.cbor` suffixes of requirement "Host command-line tool", the host tool SHALL strip a trailing `.flightbox` suffix of the output basename, in any letter case, whatever the chosen format, before it appends the suffix of that format. It SHALL strip at most one typed suffix.

#### Scenario: Flightbox suffix stripped for another format
- **WHEN** the tool is run with the output basename `clip.FLIGHTBOX` and the WA-CBOR format, offloaded
- **THEN** it writes `clip.crypt.cbor` and `clip.crypt.cbor.payload`, and no file whose name holds `.flightbox`

#### Scenario: Cryptainer suffix stripped for the flightbox format
- **WHEN** the tool is run with the output basename `clip.crypt.json` and `--format flightbox`
- **THEN** it writes `clip.flightbox`
