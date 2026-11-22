## Purpose

Lets iOS and macOS apps create Witness Angel cryptainers from Swift, through an idiomatic API over the Rust flightbox encryptor, distributed as an XCFramework with a Swift package.

## ADDED Requirements

### Requirement: Swift encryptor API
The Swift library SHALL expose, over the `rust-flightbox-ffi` capability, referred to below as "the FFI layer":
- a device profile type, loaded from `Data`, with optional limits;
- an encryptor created from a profile, optional metadata and options, with either an inline ciphertext or an offloaded ciphertext written to a caller-given `FileHandle` or to a caller-given closure receiving `Data`;
- chunk encryption from `Data` and from an `UnsafeRawBufferPointer`;
- finalization returning a finished cryptainer, whose document can be obtained as `Data` or written to a `FileHandle`, and whose document format and file suffix can be read;
- a one-call helper encrypting a whole `Data` payload into an inline cryptainer.

The encryptor SHALL provide an explicit `close()`, allowed in any state, and SHALL behave as closed when deinitialized. Metadata SHALL be given as a Swift enum value tree mirroring the metadata values of the FFI layer, with `Foundation.UUID` for UUIDs, or as WA-CBOR `Data`. Limits and options SHALL be Swift structs with the defaults of the FFI layer. The payload `FileHandle` SHALL NOT be closed by the library.

#### Scenario: Offloaded encryption into file handles
- **WHEN** a Swift program loads a corpus-derived profile, creates an offloaded encryptor writing to a `FileHandle`, feeds a 1 MiB payload in 4096-byte `Data` chunks, finalizes and writes the cryptainer to another `FileHandle`, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

#### Scenario: Slices of Data
- **WHEN** chunks are given as `Data` slices whose start index is not zero
- **THEN** exactly the bytes of each slice are encrypted, and the output equals that of the same bytes given as fresh `Data` values

#### Scenario: Use after finalization
- **WHEN** a chunk is given to an encryptor already finalized, or already closed
- **THEN** the call throws the wrong-state error

### Requirement: Swift errors
Every error of the FFI layer SHALL be thrown as a value of a single Swift error type with one case per error category, each exposing its status name (e.g. `WA_STATUS_INVALID_PROFILE`), its description and its error location, and conforming to `LocalizedError`. An error thrown by a caller's file handle or closure SHALL be propagated unchanged and SHALL put the encryptor in the failed state, every later call then throwing the wrong-state error. No error of the library SHALL be reported by a trap or a `fatalError`.

#### Scenario: Matching one category
- **WHEN** a profile whose `device_profile_format` is unknown is loaded
- **THEN** the error thrown matches the unsupported-format case, and its status name is `WA_STATUS_UNSUPPORTED_FORMAT`

#### Scenario: Failing payload destination
- **WHEN** the payload closure throws during a chunk, and another chunk is then submitted
- **THEN** the first call rethrows the closure's error, and the second throws the wrong-state error

### Requirement: Swift cryptainer files
The Swift library SHALL provide a helper creating a cryptainer file, and its payload file when offloaded, in a given directory URL from a given basename, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification:
- a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped, and the lowercase suffix of the chosen format is appended, with `.payload` after it for the payload file;
- existing files are never overwritten;
- the payload file is complete and synchronized before the cryptainer file is created;
- on any failure, the files the helper created are removed, and the error is thrown.

#### Scenario: Files written in order
- **WHEN** the helper encrypts a payload offloaded in Extended JSON with the basename `IMG_0001.MOV`
- **THEN** it writes `IMG_0001.MOV.crypt.json.payload` then `IMG_0001.MOV.crypt.json`, and wacryptolib decrypts them

#### Scenario: No partial files
- **WHEN** reading the payload source fails midway through an offloaded encryption with the helper
- **THEN** the error is thrown, and neither the payload file nor the cryptainer file exists afterwards

### Requirement: Swift concurrency
Device profiles, limits, options, metadata values and finished cryptainers SHALL be `Sendable`. An encryptor SHALL be safe to use from any thread or task, its calls being serialized, and SHALL be `Sendable`. No call SHALL require the main actor, and the library SHALL start no thread of its own. The library SHALL compile without warnings in the Swift 6 language mode with complete concurrency checking. The documentation SHALL state that every call is synchronous and CPU-bound.

#### Scenario: Encryptor used from several tasks
- **WHEN** an encryptor is created in one task, fed chunks from a second and finalized in a third
- **THEN** the cryptainer is valid and wacryptolib decrypts it

### Requirement: Apple packaging
The Swift library SHALL be distributed as an XCFramework holding the native library as a static library for iOS devices (arm64), iOS simulators (arm64 and x86_64) and macOS (arm64 and x86_64), with a Swift package declaring it as a binary target and holding the Swift sources. The minimum deployment targets SHALL be iOS 15 and macOS 12. The package SHALL declare a privacy manifest. The build SHALL fail when a slice is missing or when a slice's minimum OS version differs from the declared one.

#### Scenario: App build for a device and a simulator
- **WHEN** a test app depending on the local Swift package is built for an iOS device and for an iOS simulator on Apple silicon and Intel
- **THEN** each build links, and the simulator build runs the test suite

#### Scenario: Minimum OS version
- **WHEN** the deployment target recorded in each slice of the XCFramework is read
- **THEN** it is iOS 15 for the iOS slices and macOS 12 for the macOS slice

### Requirement: Swift tests
The Swift library SHALL have one test suite, run on macOS against the macOS slice and on an iOS simulator against the simulator slice. It SHALL cover the API, the errors with their status names and locations, the lifecycle and failed state, file handles, closures and `Data` slices, metadata conversion, the file helper, the golden parity cases of the FFI layer reproduced through Swift, and the writing of cryptainers that a pytest check then decrypts with wacryptolib.

#### Scenario: Golden cases from Swift
- **WHEN** the golden parity cases are run through the Swift API of a test build, on macOS and on an iOS simulator
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Decryption of Swift outputs
- **WHEN** the macOS test run writes cryptainers created with operating-system randomness from corpus-derived profiles, and the pytest check runs over them
- **THEN** wacryptolib validates and decrypts each one to its recorded payload
