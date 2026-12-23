# rust-flightbox-ffi Specification

## Purpose

Exposes the Rust flightbox encryptor to other languages through one native layer, with a C-compatible interface used by Swift and a JVM native interface used by Java. It keeps the behaviour and the output bytes of the Rust library, and lets neither secrets nor randomness choices cross the boundary.

## Requirements

### Requirement: Encryptor operations over the Rust library
The FFI layer SHALL expose the encryptor workflow of the `rust-flightbox-encryptor` capability, referred to below as "the Rust library":
- loading a device profile from WA-CBOR bytes, with given limits;
- creating an encryptor from a loaded profile, optional metadata and options, with an inline or an offloaded payload ciphertext;
- encrypting payload chunks of any length, including empty ones.

#### Scenario: Empty chunk
- **WHEN** an empty chunk is submitted to an encryptor
- **THEN** the call succeeds and the encryptor accepts the following chunks

### Requirement: Encryptor finalization and error names
The FFI layer SHALL expose the finalization of the encryptor, which yields the finished cryptainer serialized in the document format chosen at creation, and the status name and description of each error category.

#### Scenario: Finalized document format
- **WHEN** an encryptor created for WA-CBOR is finalized
- **THEN** the cryptainer is serialized in WA-CBOR

### Requirement: Implementation over the Rust library API
The FFI layer SHALL implement these operations by calling the public API of the Rust library, with its pure-Rust crypto backend, and SHALL NOT reimplement any part of the algorithm, the codecs or the cryptographic constructions. Both document formats SHALL be available in every build.

#### Scenario: Cryptainer decrypted by wacryptolib
- **WHEN** a payload of 4099 bytes is encrypted through the FFI layer with a profile exported from the compatibility corpus, offloaded, once in each document format
- **THEN** wacryptolib loads the cryptainer and its payload file, validates the cryptainer strictly, and decrypts the original payload with no error in the operation report

### Requirement: Parity of verdicts and bytes with the Rust library
For any input, an operation through the FFI layer SHALL accept or reject exactly what the Rust library accepts or rejects, with the same error category and error location, and SHALL produce the same bytes for the same randomness and clock.

#### Scenario: Same verdicts as the Rust library
- **WHEN** every device profile sample of the shared test vectors, valid or invalid, is loaded through the FFI layer and through the Rust library
- **THEN** each is accepted by both or rejected by both, with the same error category and the same error location

### Requirement: Loaded profile sharing
A loaded profile SHALL be immutable, usable by any number of encryptors from any thread, and SHALL remain valid for the encryptors created from it after its own handle is released.

#### Scenario: Profile released before its encryptor
- **WHEN** an encryptor is created from a profile, the profile handle is released, and the encryptor is then fed and finalized
- **THEN** the cryptainer is valid and wacryptolib decrypts it

### Requirement: Outputs returned to the caller
The FFI layer SHALL return to the caller every byte it produces, and SHALL NOT call code of the foreign language during an operation. With an offloaded ciphertext:
- each chunk call SHALL return the payload ciphertext bytes that became available during that call, possibly none;
- finalization SHALL return the remaining payload ciphertext bytes and the serialized cryptainer, as two separate byte sequences.

#### Scenario: Chunked payload output
- **WHEN** a payload is fed in chunks of 1, 15, 16, 17 and 4099 bytes to an offloaded `AES_CBC` encryptor under deterministic randomness
- **THEN** after each chunk call, the bytes returned so far are a prefix of the payload ciphertext that the Rust library writes to its payload sink for the same randomness, at most as long as the payload submitted so far, and the concatenation with what finalization returns equals that ciphertext

### Requirement: Inline output
With an inline ciphertext, chunk calls SHALL return nothing, and finalization SHALL return the serialized cryptainer holding the ciphertext.

#### Scenario: Inline output
- **WHEN** an inline encryptor is fed a 255-byte payload and finalized
- **THEN** the chunk call returns no bytes, and finalization returns a cryptainer whose `payload_ciphertext_struct` holds the ciphertext inline, and no separate payload bytes

### Requirement: Offloaded output continuity and bounded memory
The concatenation of the payload bytes returned by the chunk calls and by finalization SHALL be the offloaded payload ciphertext of the Rust library, whatever the chunk sizes. The memory held by an offloaded encryptor between calls SHALL NOT grow with the payload size.

#### Scenario: Bounded memory for a long recording
- **WHEN** 1 GiB of payload is fed in 64 KiB chunks to an offloaded encryptor
- **THEN** the memory held by the encryptor between calls stays below a fixed bound independent of the payload size

### Requirement: C-compatible interface
The FFI layer SHALL offer a C-compatible interface, described by one header file committed in the repository, made of opaque profile and encryptor handles, functions returning a status code, and byte outputs lent to the caller. Its status codes SHALL have the numeric values and the order of the status codes of the C library (`wa_status_t`), success being 0.

#### Scenario: Status values of the C library
- **WHEN** each error category is reported through the C-compatible interface
- **THEN** its status code equals the value of the matching `wa_status_t` constant of the C library's header

### Requirement: C interface header and symbols
The symbols of the C-compatible interface SHALL carry a prefix distinct from those of the C library, so that both libraries can be linked into one program. A check SHALL fail when the committed header differs from the header generated from the FFI crate's sources.

#### Scenario: Header up to date
- **WHEN** an exported function of the C-compatible interface changes its signature without the committed header being regenerated
- **THEN** the header freshness check fails

### Requirement: C interface error buffer and output lifetime
A failed profile load through the C-compatible interface SHALL write the error location, NUL-terminated and possibly truncated, into a caller-given buffer when one is given. Output bytes returned by a chunk call SHALL remain valid until the next call on the same encryptor or its release, and those returned by finalization until the encryptor's release.

#### Scenario: Truncated error location
- **WHEN** a profile load fails with an error location longer than the caller-given buffer
- **THEN** the buffer holds the beginning of the location, NUL-terminated

### Requirement: C interface argument checks and threading
Every function of the C-compatible interface SHALL reject a null handle or a null pointer paired with a non-zero length with the invalid-argument status, and releasing a null handle SHALL do nothing. Calls on one encryptor SHALL NOT be made concurrently by the caller, which the header documents, while one encryptor MAY be used from different threads in turn.

#### Scenario: Null arguments
- **WHEN** a chunk call is made with a null encryptor handle, or with a null chunk pointer and a length of 1
- **THEN** it returns the invalid-argument status without any other effect

### Requirement: JVM native interface
The FFI layer SHALL offer a JVM native interface, used only by the Java wrapper of the `java-flightbox-bindings` capability. Its native methods SHALL be bound when the library is loaded, by name and signature, so that a library and a Java wrapper that do not match fail at load time rather than at the first call.

#### Scenario: Mismatched wrapper
- **WHEN** the native library is loaded by a wrapper class that lacks one of the native methods the library registers
- **THEN** loading fails with a linkage error naming the method, and no encryptor can be created

### Requirement: JVM native interface errors and outputs
In the JVM native interface, every error SHALL be raised as the wrapper's exception with its status and location, and every output SHALL be returned as a new Java byte array, or none when empty.

#### Scenario: Error raised as the wrapper exception
- **WHEN** a profile whose `device_profile_format` is unknown is loaded through the JVM native interface
- **THEN** the wrapper's exception is raised with the unsupported-format status and the location `device_profile_format`, and no other exception is pending

### Requirement: JVM native interface references and buffers
The native layer SHALL keep no JVM object reference beyond a call, except references to the wrapper's own classes taken at load time. Payload chunks given as direct buffers SHALL be read in place, and those given as Java arrays SHALL be copied into a native scratch buffer, bounded in size, without suspending the garbage collector.

#### Scenario: Large array chunk
- **WHEN** a 64 MiB payload chunk is given as a Java array
- **THEN** it is encrypted through a scratch buffer whose size does not depend on the chunk size, and the output equals that of the same chunk given as a direct buffer

### Requirement: Operating-system randomness and clock
In every build, the FFI layer SHALL take all randomness of a cryptainer from the cryptographically secure generator of the operating system, and the clock from the system wall clock, through the platform hooks of the Rust library. The public interfaces of a release build SHALL NOT let the caller supply randomness, a seed or a clock.

#### Scenario: Fresh secrets per cryptainer
- **WHEN** the same payload is encrypted twice through the FFI layer with the same profile
- **THEN** the two cryptainers have different `cryptainer_uid`, different `key_ciphertext` values and different payload ciphertexts

#### Scenario: No randomness parameter in release builds
- **WHEN** the exported interfaces of a release build of the native library are inspected
- **THEN** they have no function, method or type taking a seed, a random source or a time

### Requirement: Operating-system randomness failure
A failure of the operating-system generator SHALL abort the creation with the randomness error, without falling back to another source and without returning any output.

#### Scenario: Generator failure
- **WHEN** the operating-system generator fails during the creation of an encryptor
- **THEN** creation fails with the randomness error, and no output is returned

### Requirement: Test-only deterministic randomness
A build option, disabled by default and in every release artifact, SHALL add to both native interfaces a way to create an encryptor whose randomness and clock are the deterministic generator and incrementing clock of the C and Rust test drivers, from a seed and a start time. A build with that option SHALL report it in its build information. The build of every release artifact SHALL fail when that option is enabled, or when the artifact contains the marker or the symbols that the option adds.

#### Scenario: Release artifact without the test option
- **WHEN** the Android, desktop JVM or Apple release artifacts are built
- **THEN** their native libraries contain neither the test-support marker nor any symbol of the deterministic generator, which the build verifies

#### Scenario: Deterministic run
- **WHEN** two encryptions are run in a test build with the same seed, start time, profile, payload, chunking, metadata and options
- **THEN** they produce byte-identical cryptainers and payload ciphertexts

### Requirement: Parity with the Rust host tools
For the same device profile, payload, chunking, metadata, document format, ciphertext location, seed and start time, a test build of the FFI layer SHALL produce cryptainers and payload ciphertexts byte-identical to those of the Rust test driver's `encrypt-cryptainer` subcommand. The cases checked SHALL be stored as committed golden files generated from the Rust test driver, shared by every binding of the repository, and a check SHALL fail when they differ from a fresh generation.

#### Scenario: Golden cases reproduced
- **WHEN** every golden case of `ports/bindings/golden_parity_cases/cases.json` (profiles from the corpus samples `2026_cbor_key_ciphertexts/01_single_layer` and `05_mixable` and from cryptoconfs covering every payload cipher, every asymmetric cipher, Shamir and nested symmetric layers; each document format, inline and offloaded, with null and non-null metadata; the payload given in one call and in chunks of 1, 16, 17 and 4099 bytes) is run through a test build of the FFI layer
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Stale golden files
- **WHEN** a golden file is altered by hand
- **THEN** the freshness check fails, naming the case

### Requirement: Errors across the boundary
Every fallible operation SHALL report failures with one documented set of categories, one per error category of the Rust library (from invalid argument to internal error), never by aborting the process nor by unwinding into foreign frames.

#### Scenario: Every category mapped
- **WHEN** an error of each category of the Rust library is converted to the FFI error set
- **THEN** each gets a distinct category with the status name and description of the Rust library

### Requirement: Error contents
Each error SHALL carry:
- its category;
- the status name of that category, as printed by the C and Rust host tools (e.g. `WA_STATUS_MISSING_PUBLIC_KEY`);
- the human-readable description of the Rust library;
- the error location, for profile and metadata errors, and an empty location otherwise.

#### Scenario: Missing public key
- **WHEN** the device profile sample `missing_public_key_in_shard` of the shared test vectors, whose key cipher layer inside the second shard of the second key cipher layer of the second payload layer references a trustee without public key entry, is loaded
- **THEN** the error has the missing-public-key category, the status name `WA_STATUS_MISSING_PUBLIC_KEY` and the location `cryptoconf.payload_cipher_layers[1].key_cipher_layers[1].key_shared_secret_shards[1].key_cipher_layers[0]`

### Requirement: Panics and allocation failures
A Rust panic during an operation SHALL be reported as the internal error, and the encryptor concerned SHALL then refuse every further operation. Release builds of the native library SHALL be compiled so that panics can be caught at the boundary. An allocation failure that the Rust library does not report as an error MAY abort the process, which the documentation SHALL state.

#### Scenario: Panic contained
- **WHEN** a test build triggers a panic inside an encryptor operation, through each native interface
- **THEN** the caller receives the internal error, the process keeps running, and the next operation on that encryptor fails with the wrong-state error

### Requirement: Encryptor lifecycle
An encryptor SHALL accept chunks until it is finalized, and SHALL be finalized at most once. After finalization, or after a failed call, every operation on it SHALL fail with the wrong-state error and return no bytes. Releasing an encryptor before finalization SHALL abandon the cryptainer and wipe its secrets.

#### Scenario: Chunk after finalization
- **WHEN** a chunk is submitted to an encryptor already finalized
- **THEN** the call fails with the wrong-state error

#### Scenario: Chunk after a failure
- **WHEN** a chunk call fails, and another chunk is then submitted
- **THEN** the second call fails with the wrong-state error and returns no bytes

### Requirement: Cryptainer metadata at the boundary
The FFI layer SHALL take metadata as WA-CBOR bytes, or none, decoded by the Rust library within the device profile sub-profile and its nesting limit. Metadata SHALL be checked by the rules of the Rust library before any random draw: its decoder refuses a single-key map whose key is an Extended JSON keyword as invalid WA-CBOR, as the C library does, and creation requires a map at the top and applies the nesting limit at the depth of metadata in cryptainers.

#### Scenario: Metadata in the cryptainer
- **WHEN** a cryptainer is created with metadata encoding `{"device_id": "fb-07", "sequence": 42, "session": UUID}` and one `RSA_OAEP` layer
- **THEN** wacryptolib reads the same map, with a UUID value, from `cryptainer_metadata` and from the decrypted key struct

#### Scenario: Keyword map rejected
- **WHEN** the metadata holds the map `{"$uuid": "0123"}`
- **THEN** creation fails with the decoding error before any random draw

#### Scenario: Metadata outside the sub-profile
- **WHEN** the metadata holds a float
- **THEN** creation fails with the unsupported-type error before any random draw

### Requirement: Limits and options
The FFI layer SHALL expose the limits of the Rust library (key cipher nesting depth, CBOR nesting depth, largest RSA modulus) and its options (document format, processing slice size) as values with the Rust library's defaults: 8, 64, 4096 bits, Extended JSON and 4096 bytes.

#### Scenario: Defaults
- **WHEN** limits and options are created without arguments
- **THEN** they hold 8, 64, 4096, Extended JSON and 4096

### Requirement: Limits and options validation
Only the Extended JSON and WA-CBOR formats SHALL be selectable, never a build default. Values outside the ranges of the Rust library SHALL be rejected with the invalid-argument error before any profile is loaded or any random draw.

#### Scenario: CBOR depth above the format maximum
- **WHEN** limits with a CBOR nesting depth of 65 are given to profile loading
- **THEN** loading fails with the invalid-argument error

### Requirement: Secrets stay in native memory
Symmetric keys, sub-keys, Shamir shards and coefficients, HPKE ephemeral private keys and shared secrets, and plaintext key structs SHALL never be returned through the FFI layer, nor stored in memory that a foreign runtime manages. They SHALL be wiped by the Rust library on every path, including when an encryptor is released without finalization. A payload chunk copied by the FFI layer into a scratch buffer SHALL be wiped before the call returns.

#### Scenario: Secrets wiped after an abandoned encryptor
- **WHEN** a test build creates an encryptor under deterministic randomness, feeds one chunk and releases it, under a test allocator that inspects released blocks
- **THEN** no released block contains the bytes of a symkey, a shard or an HPKE ephemeral key of that run

#### Scenario: Only public data returned
- **WHEN** the outputs of a deterministic run are searched for every random value of at least 12 bytes drawn during that run (keys, IVs, nonces, Shamir coefficients, ephemeral keys, ML-KEM coins, OAEP seeds)
- **THEN** none is found

#### Scenario: Scratch buffer wiped
- **WHEN** a payload chunk given as a Java array has been encrypted through the JVM native interface
- **THEN** the scratch buffer that held it contains only zeros when the call returns

### Requirement: Confined unsafe code
The Rust library's crates SHALL be used unmodified, keeping their absence of `unsafe` code. In the FFI crate, `unsafe` code SHALL appear only in the modules implementing the C-compatible interface and the JVM native interface, and every `unsafe` block SHALL carry a comment stating why it is sound. The automated checks SHALL fail otherwise. The tests of the C-compatible interface SHALL run under an interpreter that detects undefined behaviour.

#### Scenario: Unsafe code outside the edges
- **WHEN** an `unsafe` block is added to the binding core of the FFI crate, or an `unsafe` block without a soundness comment is added to an edge module
- **THEN** the automated checks fail

#### Scenario: Undefined behaviour detection
- **WHEN** the tests of the C-compatible interface run under the interpreter
- **THEN** they pass with no undefined behaviour reported

### Requirement: Native library builds
The native library SHALL be built for at least:
- Android: `arm64-v8a`, `armeabi-v7a` and `x86_64`;
- Apple: iOS devices (arm64), iOS simulators (arm64 and x86_64) and macOS (arm64 and x86_64);
- desktop JVMs: Linux x86_64 and arm64, macOS arm64 and x86_64, and Windows x86_64.

#### Scenario: Targets built
- **WHEN** the native library builds are listed
- **THEN** a library exists for every target of the list

### Requirement: Release builds backend and reproducibility
Release builds SHALL use the Rust library's pure-Rust crypto backend only. Two release builds of the same source, with the same pinned toolchains, made in different directories, SHALL produce byte-identical native library files for each Android and Apple target.

#### Scenario: Reproducible native libraries
- **WHEN** the Android and Apple native libraries are built twice from the same commit in two different directories
- **THEN** each pair of files is byte-identical

#### Scenario: No C crypto library in release builds
- **WHEN** the dependency graph of a release build is listed
- **THEN** it contains no crypto backend other than the pure-Rust one, and no C cryptographic library

### Requirement: Dependency hygiene of the FFI layer
The exact versions of every dependency of the FFI layer and of the language layers SHALL be locked in the repository. The automated checks SHALL fail when a locked Rust dependency has a known security advisory that is not explicitly waived with a written reason, or a licence incompatible with GPL-2.0-or-later.

#### Scenario: Disallowed licence
- **WHEN** a Rust dependency whose licence is not on the allowed list is added to the FFI layer
- **THEN** the dependency check fails, naming it

### Requirement: Dependencies of the FFI layer
The FFI layer SHALL NOT depend on a general-purpose random generator crate nor on a C cryptographic library. The crates it shares with the Rust workspace of `ports/reimplementations/rust/` SHALL resolve to the same versions in both lockfiles.

#### Scenario: Diverging shared crate
- **WHEN** the two lockfiles resolve different versions of a crate they share
- **THEN** the lockfile comparison fails, naming the crate

### Requirement: Metadata decoding check of test builds
The C-compatible interface of a test build SHALL offer an operation that decodes WA-CBOR metadata with the limits of a loaded profile, as the creation of an encryptor does, and returns the status, without creating anything. The operation SHALL be absent from release libraries.

#### Scenario: Decoding told from creation
- **WHEN** metadata nested over 64 levels, then over 65 levels, is checked and then given to the creation of an encryptor
- **THEN** the check accepts the first and refuses the second as nested too deeply, and the creation refuses both

#### Scenario: Release library
- **WHEN** the release check is run on a library holding the operation
- **THEN** the check fails

### Requirement: Flightbox file creation at the boundary
The native library SHALL offer, through its C ABI and its JNI edge, the creation of a flightbox file encryptor over the Rust library. The creation SHALL return the label and head bytes, each chunk call the bytes of at most one chunk, and finalization the remaining file bytes and the serialized tail, as separate outputs.

#### Scenario: Outputs of a flightbox file encryptor
- **WHEN** a flightbox file encryptor of the C ABI is given two chunks, then finalized
- **THEN** the outputs of the creation, the chunk calls and the finalization, put end to end, are the flightbox file that the Rust library writes for the same randomness and chunks

### Requirement: Commits left to the language layers
The native library SHALL perform no file operation and no commit. Its documentation SHALL name the two outputs after which a language layer commits its destination: the creation output and the finalization output.

#### Scenario: Header documentation
- **WHEN** the generated C header is read
- **THEN** the flightbox file functions state the two commit points, and the library imports no file or sync function of the system

### Requirement: Flightbox parity with the Rust host tools
A test-support build of the native library SHALL produce, under the deterministic generator, the flightbox file bytes that the Rust test driver writes for the same arguments.

#### Scenario: Deterministic flightbox file
- **WHEN** the native crate's tests encrypt a golden flightbox case under the deterministic generator
- **THEN** the bytes equal the file written by the Rust test driver with the same profile, payload, chunk size, seed and time
