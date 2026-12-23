# rust-flightbox-wasm Specification

## Purpose

Compiles the Rust flightbox encryptor to a 32-bit WebAssembly module for JavaScript runtimes, keeping the behaviour and the output bytes of the Rust library, within bounded linear memory, and without letting secrets or randomness choices reach JavaScript.

## Requirements

### Requirement: Encryptor operations over the Rust library
The WebAssembly module SHALL expose the encryptor workflow of the `rust-flightbox-encryptor` capability, referred to below as "the Rust library":
- loading a device profile from WA-CBOR bytes, with given limits;
- creating an encryptor from a loaded profile, optional metadata and options, with an inline or an offloaded payload ciphertext;
- encrypting payload chunks of any length, including empty ones;
- finalizing the encryptor, which yields the finished serialized cryptainer.

#### Scenario: Workflow through the module
- **WHEN** a profile is loaded, an encryptor created, chunks of any length (one empty) encrypted and the encryptor finalized
- **THEN** the finished cryptainer is returned serialized in the document format chosen at creation

### Requirement: Delegation to the Rust library
The module SHALL implement these operations by calling the public API of the Rust library with its pure-Rust crypto backend, and SHALL NOT reimplement any part of the algorithm, the codecs or the cryptographic constructions. It SHALL also expose the lowercase cryptainer suffix of each document format and the offloaded payload suffix.

#### Scenario: Suffixes of the formats
- **WHEN** the module is asked for the suffix of each document format and of the offloaded payload
- **THEN** it returns those of the Rust library

### Requirement: Same verdicts and bytes as the Rust library
For any input, an operation through the module SHALL accept or reject exactly what the Rust library accepts or rejects, with the same error category and error location, and SHALL produce the same bytes for the same randomness and clock.

#### Scenario: Same verdicts as the Rust library
- **WHEN** every device profile sample of the shared test vectors, valid or invalid, is loaded through the module and through the Rust library built for the host
- **THEN** each is accepted by both or rejected by both, with the same error category and the same error location

### Requirement: Formats and profile reuse
Both document formats SHALL be available in every build. A loaded profile SHALL be immutable and usable by any number of encryptors.

#### Scenario: Cryptainer decrypted by wacryptolib
- **WHEN** a payload of 4099 bytes is encrypted through the module with a profile exported from the compatibility corpus, offloaded, once in each document format
- **THEN** wacryptolib loads the cryptainer and its payload file, validates the cryptainer strictly, and decrypts the original payload with no error in the operation report

### Requirement: Outputs returned to the caller
The module SHALL return to its caller every byte it produces, and SHALL NOT call caller-supplied JavaScript code during an operation.

#### Scenario: No callback into the caller
- **WHEN** an operation runs
- **THEN** no JavaScript code supplied by the caller is called

### Requirement: Offloaded output
With an offloaded ciphertext, each chunk call SHALL return the payload ciphertext bytes that became available during that call, possibly none, and finalization SHALL return the remaining payload ciphertext bytes and the serialized cryptainer, as two separate byte sequences. Whatever the chunk sizes, the concatenation of the payload bytes returned by the chunk calls and by finalization SHALL be the offloaded payload ciphertext of the Rust library.

#### Scenario: Chunked payload output
- **WHEN** a payload is fed in chunks of 1, 15, 16, 17 and 4099 bytes to an offloaded `AES_CBC` encryptor under deterministic randomness
- **THEN** after each chunk call:
  - the bytes returned so far are a prefix of the payload ciphertext that the Rust library writes to its payload sink for the same randomness;
  - they are at most as long as the payload submitted so far;
  - their concatenation with what finalization returns equals that ciphertext

### Requirement: Inline output
With an inline ciphertext, chunk calls SHALL return nothing, and finalization SHALL return the serialized cryptainer holding the ciphertext.

#### Scenario: Inline output
- **WHEN** an inline encryptor is fed a 255-byte payload and finalized
- **THEN** the chunk call returns no bytes, and finalization returns a cryptainer whose `payload_ciphertext_struct` holds the ciphertext inline, and no separate payload bytes

### Requirement: Bounded linear memory
WebAssembly linear memory only grows. For an offloaded encryptor, the size of the module's linear memory SHALL stay below a fixed bound that depends neither on the payload size nor on the sizes of the chunks the caller submits. The bound SHALL be documented and checked by a test. With an inline ciphertext, the ciphertext and the document are held in linear memory until finalization returns. Running out of linear memory there SHALL give the out-of-memory error, not a trap.

#### Scenario: Long recording in large chunks
- **WHEN** 1 GiB of payload is fed to an offloaded encryptor, once in 64 KiB chunks and once in 64 MiB chunks, each run in a fresh instance
- **THEN** in both runs, the linear memory size at the end stays below the documented bound

#### Scenario: Inline payload beyond the memory available
- **WHEN** a test build whose linear memory is capped at 64 MiB is given 100 MiB of payload by an inline encryptor
- **THEN** a chunk call or finalization fails with the out-of-memory error, and a profile can still be loaded in the same instance afterwards

### Requirement: Payloads beyond 4 GiB
On the 32-bit WebAssembly target, an offloaded encryptor SHALL accept a total payload of any size up to the limits of its payload ciphers. Its output SHALL be identical to that of the Rust library built for a 64-bit host. No length or counter of the payload processing SHALL be limited by the 32-bit address size.

#### Scenario: 4 GiB and 17 bytes
- **WHEN** a payload of 2^32 + 17 bytes, generated deterministically, is fed in 1 MiB chunks to an offloaded encryptor in a test build, with a profile holding `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305` payload layers, and to the Rust library on a 64-bit host with the same seed and time
- **THEN** the SHA-256 digests of both payload ciphertexts are equal, and both cryptainers are byte-identical

### Requirement: Platform randomness and clock
In every build, the module SHALL take all randomness of a cryptainer from the cryptographically secure generator of the JavaScript platform, and the clock from the platform's wall clock, through the platform hooks of the Rust library. The public interface of a release build SHALL NOT let the caller supply randomness, a seed or a clock. A failure of the generator SHALL abort the creation with the randomness error, without falling back to another source and without returning any output.

#### Scenario: Fresh secrets per cryptainer
- **WHEN** the same payload is encrypted twice through the module with the same profile
- **THEN** the two cryptainers have different `cryptainer_uid`, different `key_ciphertext` values and different payload ciphertexts

#### Scenario: Generator unavailable
- **WHEN** an encryptor is created in a runtime whose cryptographic generator throws
- **THEN** creation fails with the randomness error and no encryptor is returned

### Requirement: Test-only deterministic randomness
A build option, disabled by default, SHALL add to the module a way to create an encryptor from a seed and a start time. Its randomness and clock are then the deterministic generator and incrementing clock of the C and Rust test drivers. The build of the release artifact SHALL fail when:
- the option is enabled;
- the artifact's exports differ from the committed list of release exports.

#### Scenario: Release artifact without the test option
- **WHEN** the release module is built and its export list is read
- **THEN** it equals the committed list, which holds no export of the deterministic generator, and a test build compared with the same list makes the check fail

#### Scenario: Deterministic run
- **WHEN** two encryptions are run in a test build with the same seed, start time, profile, payload, chunking, metadata and options
- **THEN** they produce byte-identical cryptainers and payload ciphertexts

### Requirement: Parity through the shared golden cases
A test build of the module SHALL reproduce every golden case of the repository's shared bindings golden cases. Each case is a device profile, a payload, a chunking, metadata, a document format, a ciphertext location, a seed and a start time, with the cryptainer and payload ciphertext of the Rust test driver. The module SHALL reproduce those bytes exactly.

#### Scenario: Golden cases reproduced
- **WHEN** every golden case is run through a test build of the module under Node.js
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

### Requirement: Coverage of the golden cases
The golden cases SHALL cover every payload cipher, every asymmetric key cipher, Shamir shared secrets and nested symmetric layers.

#### Scenario: Cases for every construction
- **WHEN** the golden cases are listed
- **THEN** they include every payload cipher, every asymmetric key cipher, a Shamir shared secret and nested symmetric layers

### Requirement: Freshness of the golden files
A check SHALL fail when a golden file differs from a fresh generation by the Rust test driver.

#### Scenario: Stale golden files
- **WHEN** a golden file is altered by hand
- **THEN** the freshness check fails, naming the case

### Requirement: Errors across the boundary
Every fallible operation SHALL report failures as an error value carrying:
- its category, one per error category of the Rust library;
- the status name of that category, as printed by the C and Rust host tools (e.g. `WA_STATUS_MISSING_PUBLIC_KEY`);
- the human-readable description of the Rust library;
- the error location, for profile and metadata errors, and an empty location otherwise.

No input, however malformed, SHALL cause a WebAssembly trap. Input faults SHALL be reported as errors.

#### Scenario: Missing public key
- **WHEN** a profile is loaded whose second key cipher layer of the first payload layer references a trustee without a public key entry
- **THEN** the error has the missing-public-key category, the status name `WA_STATUS_MISSING_PUBLIC_KEY` and the location `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

#### Scenario: Every category mapped
- **WHEN** an error of each category of the Rust library is converted for the boundary
- **THEN** each keeps a distinct category, with the status name and description of the Rust library

#### Scenario: Mutated profiles never trap
- **WHEN** 10,000 seeded random mutations of the device profile samples are loaded through the module under Node.js
- **THEN** each one is either loaded or rejected with an error, and none causes a trap

### Requirement: Secrets in linear memory
Symmetric keys, sub-keys, Shamir shards and coefficients, HPKE ephemeral private keys and shared secrets, and plaintext key structs SHALL never be returned by the module. They SHALL be wiped in linear memory by the Rust library on every path, including when an encryptor is closed or reclaimed by the garbage collector before finalization. The copy of each payload chunk made in linear memory SHALL be wiped before the chunk call returns.

#### Scenario: Secrets wiped after an abandoned encryptor
- **WHEN** a test build creates an encryptor under deterministic randomness, feeds one chunk and closes it, then the whole linear memory is scanned
- **THEN** it contains neither the bytes of a symkey, a shard or an HPKE ephemeral key of that run, nor the plaintext of the chunk

#### Scenario: Only public data returned
- **WHEN** the outputs of a deterministic run are searched for every random value of at least 12 bytes drawn during that run (keys, IVs, nonces, Shamir coefficients, ephemeral keys, ML-KEM coins, OAEP seeds)
- **THEN** none is found

### Requirement: 32-bit WebAssembly interoperability build
The Rust host tools of the `rust-flightbox-encryptor` capability SHALL be built, from unchanged library and backend sources, for a 32-bit WebAssembly target with a system interface. Run by Node.js, they SHALL form one more build of the interoperability suite.

#### Scenario: Build from unchanged sources
- **WHEN** the 32-bit WebAssembly host tools are built
- **THEN** the library and backend sources are the unchanged ones of the Rust workspace

### Requirement: Identity of the 32-bit build
The 32-bit build SHALL be identified by its target architecture beside its implementation and crypto backend.

#### Scenario: Build identity
- **WHEN** the wasm32 test driver is asked for its build information
- **THEN** it reports the Rust implementation, the RustCrypto backend, both document formats and the `wasm32` target architecture

### Requirement: Tests passed by the 32-bit build
The 32-bit build SHALL pass every test of the suite except those depending on an operating-system feature that the system interface lacks, which SHALL be listed and skipped by name. In the parity test, it SHALL produce the same bytes as the native builds.

#### Scenario: Interop suite on wasm32
- **WHEN** the interoperability suite is run with the native Rust build and the wasm32 build of the host tools
- **THEN** every test that applies to the wasm32 build passes, the parity test finds both builds byte-identical, and the skipped tests are exactly the listed ones

### Requirement: WebAssembly module build
The release module SHALL be built for the `wasm32-unknown-unknown` target with the Rust library's pure-Rust crypto backend only, using no WebAssembly feature beyond the default feature set of the pinned toolchain.

#### Scenario: Target and backend
- **WHEN** the release module is built
- **THEN** its target is `wasm32-unknown-unknown`, its only crypto backend is the pure-Rust one, and it uses no feature beyond the default set of the pinned toolchain

### Requirement: No unsafe code in the module crate
The crate SHALL contain no hand-written `unsafe` code, except the one file of the global allocator that wipes every freed block.

#### Scenario: No other hand-written unsafe code
- **WHEN** an `unsafe` block is added by hand to any file of the crate other than the wiping allocator
- **THEN** the automated checks fail

### Requirement: Reproducible module build
Two release builds of the same source, with the same pinned toolchains, made in different directories, SHALL produce byte-identical `.wasm` and JavaScript glue files.

#### Scenario: Reproducible module
- **WHEN** the release module is built twice from the same commit in two different directories
- **THEN** the `.wasm` files and the glue files are byte-identical

### Requirement: Locked dependencies of the WebAssembly layer
The exact versions of every dependency of the module and of its build tools SHALL be locked in the repository. Every Rust crate shared with the Rust workspace SHALL resolve to the same version in both lockfiles.

#### Scenario: Diverging shared crate
- **WHEN** the lockfile of the WebAssembly workspace resolves a crate shared with the Rust workspace to a different version
- **THEN** the lockfile comparison fails, naming the crate

### Requirement: Advisories and licences of the WebAssembly layer
The automated checks SHALL fail when a locked Rust dependency:
- has a known security advisory that is not explicitly waived with a written reason;
- has a licence incompatible with GPL-2.0-or-later.

#### Scenario: Disallowed licence
- **WHEN** a Rust dependency whose licence is not on the allowed list is added to the module
- **THEN** the dependency check fails, naming it

### Requirement: Forbidden dependencies of the WebAssembly layer
The module SHALL NOT depend on a general-purpose random generator crate nor on a C cryptographic library.

#### Scenario: No forbidden dependency
- **WHEN** the dependencies of the module are listed
- **THEN** no general-purpose random generator crate and no C cryptographic library appears

### Requirement: Flightbox file output
For a flightbox file, the creation SHALL return the label and head bytes, each chunk call the bytes of at most one chunk, and finalization the remaining file bytes (the last chunk, if any, and the tail) and the serialized tail as two separate byte sequences. Their concatenation, in call order, SHALL be the flightbox file that the Rust library writes to its sink.

#### Scenario: Chunked flightbox output
- **WHEN** a payload is fed in chunks of 1, 15, 16, 17 and 4099 bytes to a flightbox file encryptor with an `AES_CBC` payload layer, under deterministic randomness
- **THEN** the bytes returned by the creation, the chunk calls and the finalization, put end to end, equal the flightbox file that the Rust library writes for the same randomness and chunks

### Requirement: Commit points of the module
The module SHALL leave every commit to its caller. The JavaScript layer SHALL document the two commit points: after the bytes returned by the creation, and after those returned by finalization.

#### Scenario: No commit inside the module
- **WHEN** a flightbox file is encrypted through the module
- **THEN** no caller-supplied JavaScript code is called, and the creation and finalization outputs are the only places where the documentation asks for a commit

### Requirement: Flightbox output in the 32-bit interoperability build
The `wasm32-wasip1` build of the Rust host tools SHALL pass the flightbox tests of the interoperability suite, its files being identical to those of the native builds.

#### Scenario: 32-bit parity
- **WHEN** the interoperability suite runs `encrypt-cryptainer --output-flightbox` on the native Rust build and on the `wasm32-wasip1` build
- **THEN** both files are identical
