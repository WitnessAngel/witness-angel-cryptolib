## Purpose

Lets iOS and macOS apps create Witness Angel cryptainers from Swift, through a thin Swift layer over the C-compatible interface of the native layer of the Rust flightbox encryptor, distributed as an XCFramework with a Swift package.

## ADDED Requirements

### Requirement: Swift encryptor API
The Swift layer SHALL expose, over the C-compatible interface of the `rust-flightbox-ffi` capability, referred to below as "the FFI layer", a device profile type, loaded from `Data` with optional limits, and an encryptor created from a profile, optional metadata and options, with either an inline ciphertext or an offloaded ciphertext written to a caller-given `FileHandle` or passed to a caller-given throwing closure receiving `Data`.

#### Scenario: Offloaded encryption into file handles
- **WHEN** a Swift program loads a corpus-derived profile, creates an offloaded encryptor writing to a `FileHandle`, feeds a 1 MiB payload in 4096-byte `Data` chunks, finishes and writes the cryptainer to another `FileHandle`, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

### Requirement: Swift chunk encryption and finishing
The Swift layer SHALL encrypt chunks from any contiguous bytes (`Data`, `[UInt8]`, `UnsafeRawBufferPointer`), read in place. It SHALL provide an operation named `finish`, as in the Java wrapper, which ends step 2 and runs step 3, delivers the remaining payload ciphertext, and returns a finished cryptainer.

#### Scenario: Slices of Data
- **WHEN** chunks are given as `Data` slices whose start index is not zero
- **THEN** exactly the bytes of each slice are encrypted, and the output equals that of the same bytes given as fresh `Data` values

### Requirement: Swift finished cryptainers
A finished cryptainer SHALL give its document as `Data` or written to a `FileHandle`, and SHALL give its document format and file suffix. The Swift layer SHALL offer a one-call operation encrypting a whole payload into an inline cryptainer document.

#### Scenario: One-call inline encryption
- **WHEN** a whole payload is given to the one-call operation with a corpus-derived profile
- **THEN** the document returned is an inline cryptainer that wacryptolib decrypts to the payload

### Requirement: Swift encryptor lifecycle
The encryptor SHALL provide an explicit `close()`, allowed in any state, and SHALL behave as closed when deinitialized, wiping the secrets of an unfinished cryptainer.

#### Scenario: Use after finish
- **WHEN** a chunk is given to an encryptor already finished, or already closed
- **THEN** the call throws the wrong-state error

### Requirement: Swift layer boundaries
Limits and options SHALL be Swift structs with the defaults of the FFI layer. The Swift layer SHALL hold no cryptographic code, SHALL NOT re-validate what the FFI layer validates, and SHALL NOT close a file handle it was given.

#### Scenario: File handle left open
- **WHEN** an offloaded encryption writes to a `FileHandle` and finishes
- **THEN** the file handle is still open and usable by the caller

### Requirement: Swift errors
Every error of the FFI layer SHALL be thrown as a value of one Swift error type, conforming to `LocalizedError` and exposing:
- its status, a Swift enum with one case per error category of the FFI layer;
- the status name (e.g. `WA_STATUS_INVALID_PROFILE`) and the description of the FFI layer;
- the error location, an empty string when there is none.

#### Scenario: Matching one status
- **WHEN** a profile whose `device_profile_format` is unknown is loaded
- **THEN** the error thrown has the unsupported-format status, and its status name is `WA_STATUS_UNSUPPORTED_FORMAT`

### Requirement: Swift error propagation
An error thrown by a caller's file handle or closure SHALL be propagated unchanged and SHALL put the encryptor in the failed state, every later call then throwing the wrong-state error. No error of the library SHALL be reported by a trap, a `fatalError` or a precondition failure.

#### Scenario: Failing payload destination
- **WHEN** the payload closure throws during a chunk, and another chunk is then submitted
- **THEN** the first call rethrows the closure's error, and the second throws the wrong-state error

### Requirement: Swift metadata values
The Swift layer SHALL take metadata as a recursive Swift enum with the cases null, boolean, signed 64-bit integer, text, bytes, `Foundation.UUID`, array and map with `String` keys, constructible from Swift literals, or as WA-CBOR `Data`, or none. Every rule on metadata SHALL be applied by the FFI layer.

#### Scenario: Literal metadata decoded by wacryptolib
- **WHEN** a cryptainer is created with the metadata literal `["device_id": "fb-07", "sequence": 42, "session": .uuid(someUUID)]`
- **THEN** wacryptolib reads the same values, with a UUID, from `cryptainer_metadata`

#### Scenario: Keyword map rejected
- **WHEN** the metadata holds the map `["$uuid": "0123"]`
- **THEN** creation throws the decoding error, the Rust library refusing keyword maps as invalid WA-CBOR

### Requirement: Swift cryptainer files
The Swift layer SHALL provide a helper creating a cryptainer file, and its payload file when offloaded, in a given directory URL from a given basename and a payload source, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification. A trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, SHALL be stripped, and the lowercase suffix of the chosen format appended, with `.payload` after it for the payload file.

#### Scenario: Files written in order
- **WHEN** the helper encrypts a payload offloaded in Extended JSON with the basename `IMG_0001.MOV`
- **THEN** it writes `IMG_0001.MOV.crypt.json.payload` then `IMG_0001.MOV.crypt.json`, and wacryptolib decrypts them

### Requirement: Swift cryptainer file safety
The file helper SHALL never overwrite an existing file, files being created exclusively. The payload file SHALL be complete and synchronized before the cryptainer file is created. On any failure, the files the helper created SHALL be removed, and the error thrown.

#### Scenario: No partial files
- **WHEN** reading the payload source fails midway through an offloaded encryption with the helper
- **THEN** the error is thrown, and neither the payload file nor the cryptainer file exists afterwards

### Requirement: Swift concurrency
Device profiles, limits, options, metadata values, errors and finished cryptainers SHALL be `Sendable`. An encryptor SHALL be `Sendable` and safe to use from any thread or task, its calls being serialized, including `close()` racing with a chunk call.

#### Scenario: Encryptor used from several tasks
- **WHEN** an encryptor is created in one task, fed chunks from a second and finished in a third
- **THEN** the cryptainer is valid and wacryptolib decrypts it

### Requirement: Swift concurrency model
No call of the Swift layer SHALL require the main actor, and the Swift layer SHALL start no thread or task of its own. The Swift layer SHALL compile without warnings in the Swift 6 language mode with complete concurrency checking. The documentation SHALL state that every call is synchronous and CPU-bound.

#### Scenario: Swift 6 build
- **WHEN** the Swift layer is compiled in the Swift 6 language mode with complete concurrency checking
- **THEN** the build reports no warning

### Requirement: Apple packaging
The Swift layer SHALL be distributed as an XCFramework holding the native library as a static library, with the C header and module map of the FFI layer, for:
- iOS devices (arm64);
- iOS simulators (arm64 and x86_64);
- macOS (arm64 and x86_64).

A Swift package SHALL declare it as a binary target and hold the Swift sources. The minimum deployment targets SHALL be iOS 15 and macOS 12. The package SHALL declare a privacy manifest.

#### Scenario: App build for a device and a simulator
- **WHEN** a test app depending on the local Swift package is built for an iOS device and for an iOS simulator on Apple silicon and Intel
- **THEN** each build links, and the simulator build runs the test suite

### Requirement: Apple packaging build checks
The XCFramework build SHALL fail when a slice is missing, when the object compiled from the FFI crate in a slice records a minimum OS version other than the declared one, or when another object of the slice records another platform or a later version. The prebuilt objects that rustc links from its own libraries, such as `compiler_builtins`, record the default minimum OS version of the Rust target, which is earlier than the declared one.

#### Scenario: Minimum OS version
- **WHEN** the deployment target recorded in each slice of the XCFramework is read
- **THEN** the object of the FFI crate records iOS 15 in the iOS slices and macOS 12 in the macOS slice, and every other object records the same platform and that version or an earlier one

### Requirement: Swift tests
The Swift layer SHALL have one test suite, run on macOS against the macOS slice and on an iOS simulator against the simulator slice. It SHALL cover:
- the API, the errors with their statuses and locations, and the lifecycle and failed state;
- file handles, closures and `Data` slices, metadata conversion and the file helper;
- the golden parity cases of the FFI layer reproduced through Swift;
- the writing of cryptainers that a pytest check then decrypts with wacryptolib.

#### Scenario: Golden cases from Swift
- **WHEN** the golden parity cases are run through the Swift API of a test build, on macOS and on an iOS simulator
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Decryption of Swift outputs
- **WHEN** the macOS test run writes cryptainers created with operating-system randomness from corpus-derived profiles, and the pytest check runs over them
- **THEN** wacryptolib validates and decrypts each one to its recorded payload
