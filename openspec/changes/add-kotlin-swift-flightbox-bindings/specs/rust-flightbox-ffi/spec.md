## Purpose

Exposes the Rust flightbox encryptor to other languages through one language-neutral foreign function interface, from which the Kotlin and Swift libraries are generated, with the behaviour and the output bytes of the Rust library and without letting secrets or randomness choices cross the boundary.

## ADDED Requirements

### Requirement: Encryptor operations over the Rust library
The FFI layer SHALL expose the encryptor workflow of the `rust-flightbox-encryptor` capability, referred to below as "the Rust library":
- loading a device profile from WA-CBOR bytes, with given limits;
- creating an encryptor from a loaded profile, optional metadata and options, with an inline or an offloaded payload ciphertext;
- encrypting payload chunks of any length, including empty ones;
- finalizing the encryptor, which yields the finished cryptainer serialized in the document format chosen at creation;
- the lowercase cryptainer suffix of each document format and the offloaded payload suffix.

It SHALL implement them by calling the public API of the Rust library, with its default crypto backend, and SHALL NOT reimplement any part of the algorithm, the codecs or the cryptographic constructions. For any input, an operation through the FFI layer SHALL accept or reject exactly what the Rust library accepts or rejects, with the same error category and error location, and SHALL produce the same bytes for the same randomness and clock. Both document formats SHALL be available in every build.

A loaded profile SHALL be immutable and usable by any number of encryptors, from any thread.

#### Scenario: Same verdicts as the Rust library
- **WHEN** every device profile sample of the shared test vectors, valid or invalid, is loaded through the FFI layer and through the Rust library
- **THEN** each is accepted by both or rejected by both, with the same error category and the same error location

#### Scenario: Cryptainer decrypted by wacryptolib
- **WHEN** a payload of 4099 bytes is encrypted through the FFI layer with a profile exported from the compatibility corpus, offloaded, once in each document format
- **THEN** wacryptolib loads the cryptainer and its payload file, validates the cryptainer strictly, and decrypts the original payload with no error in the operation report

#### Scenario: One profile, many encryptors
- **WHEN** one loaded profile is used to create several encryptors, on several threads at the same time
- **THEN** every encryptor produces a valid cryptainer, and the profile is unchanged

### Requirement: Outputs returned to the caller
The FFI layer SHALL return to the caller every byte it produces, and SHALL NOT call code of the foreign language during an operation. With an offloaded ciphertext:
- each chunk call SHALL return the payload ciphertext bytes that became available during that call, possibly none;
- finalization SHALL return the remaining payload ciphertext bytes and the serialized cryptainer, as two separate byte sequences.

With an inline ciphertext, chunk calls SHALL return nothing, and finalization SHALL return the serialized cryptainer holding the ciphertext. The concatenation of the payload bytes returned by the chunk calls and by finalization SHALL be the offloaded payload ciphertext of the Rust library, whatever the chunk sizes. The memory held by an offloaded encryptor between calls SHALL NOT grow with the payload size.

#### Scenario: Chunked payload output
- **WHEN** a payload is fed in chunks of 1, 15, 16, 17 and 4099 bytes to an offloaded `AES_CBC` encryptor under deterministic randomness
- **THEN** after each chunk call, the bytes returned so far are a prefix of the payload ciphertext that the Rust library writes to its payload sink for the same randomness, at most as long as the payload submitted so far, and the concatenation with what finalization returns equals that ciphertext

#### Scenario: Inline output
- **WHEN** an inline encryptor is fed a 255-byte payload and finalized
- **THEN** the chunk call returns no bytes, and finalization returns a cryptainer whose `payload_ciphertext_struct` holds the ciphertext inline, and no separate payload bytes

#### Scenario: Bounded memory for a long recording
- **WHEN** 1 GiB of payload is fed in 64 KiB chunks to an offloaded encryptor
- **THEN** the memory held by the encryptor between calls stays below a fixed bound independent of the payload size

### Requirement: Operating-system randomness and clock
In every build, the FFI layer SHALL take all randomness of a cryptainer from the cryptographically secure generator of the operating system, and the clock from the system wall clock, through the platform hooks of the Rust library. The public interface of a release build SHALL NOT let the caller supply randomness, a seed or a clock. A failure of the operating-system generator SHALL abort the creation with the randomness error, without falling back to another source and without returning any output.

#### Scenario: Fresh secrets per cryptainer
- **WHEN** the same payload is encrypted twice through the FFI layer with the same profile
- **THEN** the two cryptainers have different `cryptainer_uid`, different `key_ciphertext` values and different payload ciphertexts

#### Scenario: No randomness parameter in release builds
- **WHEN** the exported interface of a release build of the native library is inspected
- **THEN** it has no function, method or type taking a seed, a random source or a time

### Requirement: Test-only deterministic randomness
A build option, disabled by default and in every release artifact, SHALL add to the FFI layer a way to create an encryptor whose randomness and clock are the deterministic generator and incrementing clock of the C and Rust test drivers, from a seed and a start time. The build of every release artifact SHALL fail when that option is enabled, or when the artifact contains the symbols it adds.

#### Scenario: Release artifact without the test option
- **WHEN** the Android or Apple release artifacts are built
- **THEN** their native libraries contain no exported symbol of the deterministic generator, which the build verifies

#### Scenario: Deterministic run
- **WHEN** two encryptions are run in a test build with the same seed, start time, profile, payload, chunking, metadata and options
- **THEN** they produce byte-identical cryptainers and payload ciphertexts

### Requirement: Parity with the Rust host tools
For the same device profile, payload, chunking, metadata, document format, ciphertext location, seed and start time, a test build of the FFI layer SHALL produce cryptainers and payload ciphertexts byte-identical to those of the Rust test driver's `encrypt-cryptainer` subcommand. The cases checked SHALL be stored as committed golden files generated from the Rust test driver, and a check SHALL fail when they differ from a fresh generation.

#### Scenario: Golden cases reproduced
- **WHEN** every golden case (corpus profiles `2026_cbor_key_ciphertexts/01_single_layer` and `05_mixable`, each document format, inline and offloaded, with null and non-null metadata) is run through a test build of the FFI layer
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Stale golden files
- **WHEN** a golden file is altered by hand
- **THEN** the freshness check fails, naming the case

### Requirement: Errors across the boundary
Every fallible operation SHALL report failures as an error value of one documented set, with one variant per error category of the Rust library (from invalid argument to internal error), never by aborting the process. Each error SHALL carry:
- its category;
- the status name of that category, as printed by the C and Rust host tools (e.g. `WA_STATUS_MISSING_PUBLIC_KEY`);
- the human-readable description of the Rust library;
- the error location, for profile and metadata errors, and an empty location otherwise.

A Rust panic during an operation SHALL be reported as the internal error, and the encryptor concerned SHALL then refuse every further operation. Release builds of the native library SHALL be compiled so that panics can be caught at the boundary.

#### Scenario: Missing public key
- **WHEN** a profile whose second key cipher layer of the first payload layer references a trustee without public key entry is loaded
- **THEN** the error has the missing-public-key category, the status name `WA_STATUS_MISSING_PUBLIC_KEY` and the location `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

#### Scenario: Every category mapped
- **WHEN** an error of each category of the Rust library is converted to the FFI error set
- **THEN** each gets a distinct variant with the status name and description of the Rust library

#### Scenario: Panic contained
- **WHEN** a test build triggers a panic inside an encryptor operation
- **THEN** the caller receives the internal error, the process keeps running, and the next operation on that encryptor fails with the wrong-state error

### Requirement: Encryptor lifecycle
An encryptor SHALL accept chunks until it is finalized, and SHALL be finalized at most once. After finalization, after a failed call, or after it is closed, every operation on it SHALL fail with the wrong-state error and return no bytes. Closing an encryptor before finalization SHALL abandon the cryptainer and wipe its secrets. Concurrent calls on one encryptor SHALL be serialized, never interleaved.

#### Scenario: Chunk after finalization
- **WHEN** a chunk is submitted to an encryptor already finalized
- **THEN** the call fails with the wrong-state error

#### Scenario: Abandoned encryptor
- **WHEN** an encryptor is closed after some chunks, without finalization
- **THEN** no cryptainer is returned, and every later call fails with the wrong-state error

### Requirement: Cryptainer metadata values
The caller SHALL be able to give metadata either as a value tree or as WA-CBOR bytes, or none. A value tree SHALL be built from null, booleans, signed 64-bit integers, text strings, byte strings, UUIDs (16 bytes), arrays and maps with text keys, maps being lists of entries. Both forms SHALL be checked by the rules of the Rust library before any random draw: a map at the top, no duplicate keys, no single-key map whose key is an Extended JSON keyword, the nesting limit. A UUID of a length other than 16 bytes SHALL be rejected with the invalid-argument error.

#### Scenario: Metadata tree in the cryptainer
- **WHEN** a cryptainer is created with the metadata tree `{"device_id": "fb-07", "sequence": 42, "session": UUID}` and one `RSA_OAEP` layer
- **THEN** wacryptolib reads the same map, with a UUID value, from `cryptainer_metadata` and from the decrypted key struct

#### Scenario: Duplicate key rejected
- **WHEN** a metadata tree holds a map with two entries of the key `"a"`
- **THEN** creation fails with the invalid-profile error before any random draw

#### Scenario: Keyword map rejected
- **WHEN** a metadata tree holds the map `{"$uuid": "0123"}`
- **THEN** creation fails with the invalid-profile error before any random draw

### Requirement: Limits and options
The FFI layer SHALL expose the limits of the Rust library (key cipher nesting depth, CBOR nesting depth, largest RSA modulus) and its options (document format, processing slice size) as values with the Rust library's defaults: 8, 64, 4096 bits, Extended JSON and 4096 bytes. Values outside the ranges of the Rust library SHALL be rejected with the invalid-argument error before any profile is loaded or any random draw.

#### Scenario: Defaults
- **WHEN** limits and options are created without arguments
- **THEN** they hold 8, 64, 4096, Extended JSON and 4096

#### Scenario: CBOR depth above the format maximum
- **WHEN** limits with a CBOR nesting depth of 65 are given to profile loading
- **THEN** loading fails with the invalid-argument error

### Requirement: Secrets stay in Rust
Symmetric keys, sub-keys, Shamir shards and coefficients, HPKE ephemeral private keys and shared secrets, and plaintext key structs SHALL never be returned through the FFI layer, nor stored in memory that the foreign runtime manages. They SHALL be wiped by the Rust library on every path, including when an encryptor is closed or reclaimed by the foreign runtime without finalization. Payload chunks SHALL be read by the FFI layer from the caller's memory without copying them into intermediate buffers of the FFI layer.

#### Scenario: Secrets wiped after an abandoned encryptor
- **WHEN** a test build creates an encryptor under deterministic randomness, feeds one chunk and closes it, under a test allocator that inspects released blocks
- **THEN** no released block contains the bytes of a symkey, a shard or an HPKE ephemeral key of that run

#### Scenario: Only public data returned
- **WHEN** the outputs of a deterministic run are searched for every random value of at least 12 bytes drawn during that run (keys, IVs, nonces, Shamir coefficients, ephemeral keys, ML-KEM coins, OAEP seeds)
- **THEN** none is found

### Requirement: Native library builds
The native library SHALL be built for at least:
- Android: `arm64-v8a`, `armeabi-v7a` and `x86_64`;
- Apple: iOS devices (arm64), iOS simulators (arm64 and x86_64) and macOS (arm64 and x86_64);
- the JVM test hosts: Linux x86_64, macOS arm64 and Windows x86_64.

Release builds SHALL use the Rust library's pure-Rust crypto backend only. The FFI crate SHALL contain no `unsafe` code written by hand. Two release builds of the same source, with the same pinned toolchains, made in different directories, SHALL produce byte-identical native library files for each target.

#### Scenario: Reproducible native libraries
- **WHEN** the Android and Apple native libraries are built twice from the same commit in two different directories
- **THEN** each pair of files is byte-identical

#### Scenario: No hand-written unsafe code
- **WHEN** an `unsafe` block is added by hand to the FFI crate
- **THEN** the automated checks fail

### Requirement: Dependency hygiene of the FFI layer
The exact versions of every dependency of the FFI layer, Rust and foreign alike, SHALL be locked in the repository. The automated checks SHALL fail when a locked Rust dependency has a known security advisory that is not explicitly waived with a written reason, or a licence incompatible with GPL-2.0-or-later. The FFI layer SHALL NOT depend on a general-purpose random generator crate nor on a C cryptographic library.

#### Scenario: Disallowed licence
- **WHEN** a Rust dependency whose licence is not on the allowed list is added to the FFI layer
- **THEN** the dependency check fails, naming it
