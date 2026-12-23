# swift-flightbox-bindings Specification

## Purpose

Lets iOS and macOS apps create Witness Angel cryptainers from Swift, through a thin Swift layer over the C-compatible interface of the native layer of the Rust flightbox encryptor, distributed as an XCFramework with a Swift package.

## Requirements

### Requirement: Swift encryptor API
The Swift layer SHALL expose, over the C-compatible interface of the `rust-flightbox-ffi` capability, referred to below as "the FFI layer", a device profile type, loaded from `Data` with optional limits, and an encryptor created from a profile, optional metadata and options, with either an inline ciphertext or an offloaded ciphertext written to a caller-given `FileHandle` or passed to a caller-given throwing closure receiving `Data`.

#### Scenario: Offloaded encryption into file handles
- **WHEN** a Swift program loads a corpus-derived profile, creates an offloaded encryptor writing to a `FileHandle`, feeds a 1 MiB payload in 4096-byte `Data` chunks, finishes and writes the cryptainer to another `FileHandle`, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

### Requirement: Swift chunk encryption and finishing
The Swift layer SHALL encrypt chunks from any contiguous bytes (`Data`, `[UInt8]`, `UnsafeRawBufferPointer`), read in place. It SHALL provide an operation named `finalizeCryptainer`, as in the Java wrapper, which ends step 2 and runs step 3, delivers the remaining payload ciphertext, and returns a finished cryptainer.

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

### Requirement: Swift file encryption tool
The Swift layer SHALL come with a host command-line tool named `wa_flightbox_encrypt_file_cli`, running on macOS and Linux, which encrypts a file into a cryptainer through the public API of the Swift layer, with the randomness and the clock of the operating system.

#### Scenario: Encrypt a file from the command line
- **WHEN** the tool is run with a device profile exported from the compatibility corpus, a WA-CBOR metadata file and a payload file, once per document format, offloaded and with `--bundle`
- **THEN** it exits with status 0 and prints the path of the cryptainer file, then that of the payload file when offloaded, and wacryptolib decrypts each result to the payload, with its metadata

### Requirement: Swift tool command line like the Rust tool
The Swift tool SHALL have the options, defaults, help text, output lines, error messages and exit statuses of the Rust tool of the same name in a build with both document formats: status 0 on success and for `--help`, 1 for a failure, 2 for a usage error.

#### Scenario: Same help and usage errors as the Rust tool
- **WHEN** the Swift and Rust tools are run with `--help`, then with an unknown option, an option without its value, an unknown format, an invalid chunk size, a second input file, no profile, and stdin used twice
- **THEN** their standard outputs, standard errors and exit statuses are identical

#### Scenario: Argument that is not valid Unicode
- **WHEN** an argument is not valid UTF-8
- **THEN** the tool prints the error of the Rust tool and the usage, exits with status 2, and creates no file

### Requirement: Swift tool error reports
The Swift tool SHALL report a refused input on one line of its standard error, with the context, status description, status name and location that the Rust tool gives for the same input. It SHALL report metadata that cannot be decoded as invalid metadata, and decoded metadata refused by the encryptor as a failed cryptainer creation.

#### Scenario: Rejected device profile
- **WHEN** the tool is run with each rejected device profile of the interoperability suite
- **THEN** it exits with status 1, reports the status and location that the suite expects, and creates no file

#### Scenario: Metadata nested too deeply
- **WHEN** the tool is run with metadata nested over 64 levels, then over 65 levels
- **THEN** the first is reported as a failed cryptainer creation and the second as invalid metadata, both with the nesting-too-deep status, and no file is created

### Requirement: Swift tool output file names
The Swift tool SHALL name its outputs like the other tools: a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` of the basename, in any letter case, is replaced by the lowercase suffix of the format, and the payload file is named after the cryptainer file with `.payload` appended.

#### Scenario: Typed suffix normalized
- **WHEN** the tool is run with the output basename `Clip.CRYPT` and the WA-CBOR format
- **THEN** it writes `Clip.crypt.cbor`

### Requirement: Swift tool output files
The Swift tool SHALL:
- refuse existing output files, the payload file included when the cryptainer is inline, unless `--force` is given;
- refuse an output file that is one of its input files, whatever the path or link used, even with `--force`;
- create no output file before the profile, the metadata and the options are accepted;
- complete the payload file, written to the storage device, before the cryptainer file is created.

#### Scenario: Existing output refused
- **WHEN** an output file already exists and the tool is run without `--force`
- **THEN** it exits with status 1 before encrypting anything, and the existing file is unchanged

#### Scenario: Output being an input
- **WHEN** the payload output file is the input file, under another spelling or through a hard link, and `--force` is given
- **THEN** the tool exits with status 1, and the input file is unchanged

#### Scenario: Names outside ASCII
- **WHEN** the input, profile, metadata and output names hold accented and Japanese characters
- **THEN** every file is found or created under the exact name given, and the printed paths are those names

### Requirement: Swift tool failure safety
On failure, the Swift tool SHALL delete the files that it created and leave existing files unchanged. With `--force`, it SHALL replace existing outputs only once their new versions are complete, and together: when one cannot be replaced, the other is put back. When the previous state cannot be restored, it SHALL delete nothing and print where each file is.

#### Scenario: Failed forced run
- **WHEN** both outputs exist and the tool, run with `--force`, fails while reading the payload
- **THEN** both are unchanged, and no temporary file is left

#### Scenario: Cryptainer that cannot be replaced
- **WHEN** the tool is run with `--force` while a directory is at the path of the cryptainer file
- **THEN** it exits with status 1, and the previous payload file is back in place

#### Scenario: Forced bundle
- **WHEN** the tool is run with `--bundle --force` over a previous offloaded cryptainer
- **THEN** the new inline cryptainer replaces it, and the previous payload file is removed

### Requirement: Swift host tools packaging
The Swift host tools SHALL be in a Swift package separate from the `WAFlightbox` package, which SHALL gain no product, target or dependency from them. They SHALL be built over a test build of the native library, without warnings in the Swift 6 language mode, and SHALL pass the check against trapping constructs applied to the Swift layer.

#### Scenario: App package unchanged
- **WHEN** the products and the Xcode schemes of the `WAFlightbox` package are listed
- **THEN** they are the library product and the scheme `WAFlightbox` alone, and the iOS simulator tests run through that scheme

### Requirement: Swift tool in the interoperability suite
A `wa_flightbox_test_driver` SHALL stand next to the Swift tool. Its `build-info` SHALL report the implementation `swift`, the crypto backend, both document formats and `build-info` as its only subcommand. The shared pytest suite SHALL run its tool tests on the Swift build, skip for it the tests needing another subcommand, and keep comparing the other builds with each other when the Swift build is listed with them.

#### Scenario: Suite over the Swift build
- **WHEN** the suite is run with the directory of the Swift tools
- **THEN** every output file and rejection test that the Rust tool passes on that platform passes, and the tests needing other subcommands are reported as skipped

#### Scenario: Parity tests with the Swift build listed
- **WHEN** the suite is run with the Swift build, a Rust build and a C build
- **THEN** the parity tests compare the Rust and C builds and are not skipped

### Requirement: Swift flightbox file encryptor
`init(flightboxFile:)` SHALL take either a `FileHandle`, committed with `synchronize()`, or a write closure and a commit closure. It SHALL write the label and head bytes and commit them before it returns, hand over the bytes of each chunk call, and write then commit the remaining bytes at finalization.

#### Scenario: Recording into a file handle
- **WHEN** a Swift program streams a payload into a `FileHandle` through `init(flightboxFile:)`
- **THEN** the handle is synchronized once after the head and once after the tail, and wacryptolib loads the file with no finding

#### Scenario: Commit closure throwing
- **WHEN** the commit closure throws at finalization
- **THEN** `finalizeCryptainer()` throws the sink write failure error, and every later call throws the wrong state error

### Requirement: Swift flightbox files
The Swift file helper SHALL write the flightbox layout by the rules of `flightbox-file-format`, on Apple platforms and on Linux.

#### Scenario: Helper on Linux
- **WHEN** the Swift file helper encrypts a payload in the flightbox layout on Linux
- **THEN** the directory holds `<basename>.flightbox` and no `<basename>.flightbox~`, and wacryptolib decrypts the file

### Requirement: Swift tool writes flightbox files
The Swift `wa_flightbox_encrypt_file_cli` SHALL accept `--format flightbox`, with the output names, overwrite rules and messages of section 3 of the command-line specification.

#### Scenario: Swift tool compared with the Rust tool
- **WHEN** the Swift tool and the Rust tool encrypt the same payload with `--format flightbox`
- **THEN** each writes `<output>.flightbox` only, and wacryptolib loads both with no finding and decrypts them

### Requirement: Golden flightbox cases in Swift
The Swift tests SHALL replay the flightbox golden parity cases byte for byte, under the test-support native library.

#### Scenario: Golden flightbox replay
- **WHEN** the Swift test suite runs the golden parity cases
- **THEN** every flightbox case gives the expected file bytes
