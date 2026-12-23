# flightbox-encryptor-api Specification

## Purpose

Defines the public API that every flightbox encryptor implementation and binding (C, Rust, Go, TypeScript, Java, Swift) exposes. The same concepts get the same names in every language, with each language's casing and idioms, so that a developer who knows one of them can predict the others.

## Requirements

### Requirement: Covered implementations and language spellings
The C, Rust and Go libraries and the TypeScript, Java and Swift bindings SHALL expose the operations of this capability. They SHALL use the names given here, spelled in each language's casing: snake_case with the `wa_` prefix in C, snake_case in Rust, exported CamelCase in Go, lowerCamelCase in TypeScript, Java and Swift. The MicroPython port and CPython's other APIs are not covered.

#### Scenario: One name per concept
- **WHEN** the API reference of each covered implementation is compared operation by operation
- **THEN** each operation has the same name in every implementation, apart from casing and the idioms that this capability permits

### Requirement: Finalizing operation named finalize_cryptainer
The operation that ends payload encryption, adds the payload integrity data, sets the cryptainer state to `FINISHED` and makes the finished cryptainer available SHALL be named `finalize_cryptainer` in every covered implementation. No public operation of an encryptor SHALL be named just `finalize` or `finish`.

#### Scenario: Spelling in each language
- **WHEN** a program ends the encryption of a payload
- **THEN** it calls `wa_cryptainer_encryptor_finalize_cryptainer` in C, `finalize_cryptainer` in Rust, `FinalizeCryptainer` in Go, and `finalizeCryptainer()` in TypeScript, Java and Swift

#### Scenario: No bare finalize or finish
- **WHEN** the public declarations of every covered implementation are searched for an encryptor operation named `finalize` or `finish` (in any casing)
- **THEN** none is found

### Requirement: Internal layers use the same name
The internal layers of the bindings SHALL name their finalizing entry point after the public operation:
- the C ABI function of the native library (`wa_ffi_encryptor_finalize_cryptainer`);
- the JNI native method;
- the method of the WebAssembly handle.

#### Scenario: Generated header
- **WHEN** the C header of the native library is regenerated
- **THEN** it declares `wa_ffi_encryptor_finalize_cryptainer` and no `wa_ffi_encryptor_finish`

### Requirement: Finished cryptainer
Finalizing the cryptainer SHALL give a finished cryptainer, which provides its serialized document, its document format and its lowercase cryptainer suffix (`.crypt.json` or `.crypt.cbor`). The document SHALL be obtainable either as bytes or by writing it to the language's output abstraction, as many times as wanted.

#### Scenario: Members of a finished cryptainer
- **WHEN** an encryptor's cryptainer is finalized in each language
- **THEN** the finished cryptainer gives the document as:
  - the `document` field in TypeScript;
  - `toByteArray()` and `writeTo(OutputStream)` in Java;
  - `document` and `write(to:)` in Swift;
  - `write_to(sink)` in Rust;
  - `WriteTo(io.Writer)` in Go;
  - `wa_cryptainer_encryptor_write_cryptainer` in C, which has no separate finished object.
- **AND** it gives `documentFormat` and `cryptainerSuffix` in the casing of each language.

#### Scenario: Remaining payload ciphertext in TypeScript
- **WHEN** the cryptainer of an offloaded TypeScript encryptor is finalized
- **THEN** the finished cryptainer also holds `remainingPayloadCiphertext`, the payload ciphertext bytes not yet returned by chunk calls

### Requirement: Inline and offloaded creation calls
An encryptor SHALL be created by one of two calls, one for an inline ciphertext and one for an offloaded ciphertext. The call for an offloaded ciphertext takes the payload destination, in languages whose encryptors push payload ciphertext to the caller. No option, nil destination or flag SHALL select the ciphertext location.

#### Scenario: Creation calls in each language
- **WHEN** a program creates an inline encryptor, then an offloaded one
- **THEN** it calls:
  - `wa_cryptainer_encryptor_create_inline` and `wa_cryptainer_encryptor_create_offloaded` (with a payload sink) in C;
  - `create_inline` and `create_offloaded` (with a sink) in Rust;
  - `NewInlineEncryptor` and `NewOffloadedEncryptor` (with an `io.Writer`) in Go;
  - `createInline` and `createOffloaded` in TypeScript;
  - `createInline` and `createOffloaded` (with an `OutputStream`) in Java;
  - `init(inline:)` and `init(offloaded:)` (with a closure or a `FileHandle`) in Swift.

#### Scenario: Location options removed
- **WHEN** a program passes the former `ciphertextLocation` option in TypeScript, or sets the former ciphertext location option in C or the former payload sink option in Go
- **THEN** the program does not compile, or the TypeScript call is rejected with the invalid-argument error

### Requirement: Metadata argument
Creation calls and one-call helpers SHALL take the cryptainer metadata as a separate, optional argument that comes right after the profile, and not as an option. A program SHALL be able to give the metadata either as a tree of the language's values or as WA-CBOR bytes. The tree is restricted to the types of the WA-CBOR sub-profile.

#### Scenario: Metadata types in each language
- **WHEN** a program gives metadata in each language
- **THEN** it passes:
  - a `wa_value_t` tree in C, built directly or decoded from WA-CBOR;
  - a `Value` in Rust, built directly or decoded from WA-CBOR;
  - a `map[string]any` in Go, built directly or decoded by `DecodeMetadataFromCBOR`;
  - a `CryptainerMetadata` in TypeScript (`CryptainerMetadata.of(tree)` or `CryptainerMetadata.fromWaCbor(bytes)`);
  - a `CryptainerMetadata` in Java (`of(Map)` or `fromWaCbor(byte[])`);
  - a `CryptainerMetadata` in Swift (`CryptainerMetadata(_:)` or `init(waCbor:)`).

#### Scenario: Metadata refused when built
- **WHEN** a TypeScript program calls `CryptainerMetadata.of` on a tree that holds a float at `stats.ratio`
- **THEN** the call throws the unsupported-type error with the location `metadata.stats.ratio`, before any encryptor exists

### Requirement: Chunk encryption call
The call that encrypts one chunk of payload SHALL be named `encrypt_chunk` / `encryptChunk`, except where the language has a standard writer abstraction or argument labels.

#### Scenario: Chunk call in each language
- **WHEN** a program feeds a chunk of payload
- **THEN** it calls:
  - `wa_cryptainer_encryptor_encrypt_chunk` in C;
  - `encrypt_chunk` in Rust;
  - `Write`, or `ReadFrom` for a whole reader, in Go;
  - `encryptChunk` in TypeScript and Java;
  - `encrypt(chunk:)` in Swift.

### Requirement: One-call helper
Every covered implementation SHALL provide a helper that encrypts a whole in-memory payload into an inline cryptainer in one call, named `encrypt_payload_in_one_call` / `encryptPayloadInOneCall`. Implementations whose outputs are byte arrays SHALL return the document; C and Rust SHALL write it to a sink.

#### Scenario: One-call helper in each language
- **WHEN** a program encrypts a payload in one call
- **THEN** it calls:
  - `wa_cryptainer_encrypt_payload_in_one_call` in C;
  - `encrypt_payload_in_one_call` in Rust;
  - `EncryptPayloadInOneCall` in Go, which returns the document bytes;
  - `encryptPayloadInOneCall` in TypeScript;
  - `CryptainerEncryptor.encryptPayloadInOneCall` in Java and Swift.

#### Scenario: Same bytes as the streaming calls
- **WHEN** the Go one-call helper and a Go inline encryptor fed the same payload in chunks run under the same deterministic random generator and clock
- **THEN** they produce identical documents

### Requirement: Limit names
The limits given at profile loading SHALL form a type named `EncryptorLimits`. Its three members SHALL be named `maxKeyCipherNestingDepth`, `maxCborNestingDepth` and `maxRsaModulusBits` (in the language's casing), with the same defaults and ranges everywhere. C, whose limits are compile-time macros, keeps the `WA_MAX_*` macro names.

#### Scenario: TypeScript limits
- **WHEN** a TypeScript program loads a profile with `{maxKeyCipherNestingDepth: 4, maxCborNestingDepth: 32, maxRsaModulusBits: 3072}`
- **THEN** the profile applies these limits, and `DEFAULT_ENCRYPTOR_LIMITS` holds 8, 64 and 4096

#### Scenario: Go limits
- **WHEN** a Go program builds limits
- **THEN** it uses the type `EncryptorLimits`, `DefaultEncryptorLimits()` and `NewEncryptorLimits(...)`

### Requirement: Encryptor option names
The options of creation calls SHALL name the document format `documentFormat` and the payload processing slice size `payloadProcessingSliceSize` (in the language's casing). A language MAY add options of its own, such as Go's platform hooks and inline ciphertext cap.

#### Scenario: Go document format option
- **WHEN** a Go program asks for a WA-CBOR cryptainer
- **THEN** it sets `EncryptorOptions.DocumentFormat` to `FormatCBOR`

### Requirement: Encryptor getters
Every encryptor SHALL tell its document format and whether its ciphertext is offloaded, through members named `documentFormat` and `isOffloaded` (in the language's casing), available in every state of the encryptor.

#### Scenario: Getters in each language
- **WHEN** a program queries an offloaded WA-CBOR encryptor
- **THEN** the CBOR format and `true` are returned by:
  - `wa_cryptainer_encryptor_get_document_format` and `wa_cryptainer_encryptor_is_offloaded` in C;
  - `document_format()` and `is_offloaded()` in Rust;
  - `DocumentFormat()` and `IsOffloaded()` in Go;
  - `documentFormat` and `isOffloaded` in TypeScript and Swift;
  - `getDocumentFormat()` and `isOffloaded()` in Java.

### Requirement: Profile limits getter
Every loaded device profile SHALL give the limits it was loaded with, through a member named `limits` (in the language's casing), except in C, whose limits are fixed at compile time.

#### Scenario: TypeScript profile limits
- **WHEN** a TypeScript profile is loaded without limits
- **THEN** its `limits` equals `DEFAULT_ENCRYPTOR_LIMITS`

### Requirement: Explicit release
In the bindings, device profiles and encryptors SHALL both provide an idempotent `close()`, allowed in any state. C SHALL keep its `destroy` functions, Rust its drop, and Go its encryptor `Close`.

#### Scenario: Swift profile closed
- **WHEN** a Swift program closes a device profile twice, then creates an encryptor from it
- **THEN** both closes succeed, and the creation throws the wrong-state error

### Requirement: Suffix constants
Every covered implementation SHALL expose the offloaded payload suffix `.payload` as a public constant, and the cryptainer suffix of each document format.

#### Scenario: C payload suffix
- **WHEN** a C program builds the payload file name of an offloaded cryptainer
- **THEN** it can use the public constant `WA_OFFLOADED_PAYLOAD_SUFFIX`, equal to `".payload"`

### Requirement: Error message layout
The text of every error object SHALL have the layout `WA_STATUS_<NAME>: <description>`. When the error has a location, the text SHALL go on with ` (at <location>)`, and when it wraps a detail or a cause, with `: <detail>`. C, which returns status codes only, is exempt.

#### Scenario: Same text in every language
- **WHEN** the same invalid profile is loaded in Rust, Go, TypeScript, Java and Swift
- **THEN** each error text is `WA_STATUS_INVALID_PROFILE: <the same description> (at <the same location>)`

### Requirement: Location of creation errors
An error raised while an encryptor is created SHALL carry the location of the faulty item, when it has one, in every covered implementation. In C, the two creation calls SHALL write it into a caller-provided buffer, as profile loading does.

#### Scenario: Metadata error located in C
- **WHEN** a C program creates an encryptor with metadata that holds an ill-formed text at `sensors[2]`
- **THEN** the creation returns `WA_STATUS_INVALID_PROFILE` and writes a location that names `sensors[2]` into the buffer

### Requirement: Version and build information
Every covered implementation SHALL expose its version and its build information. The build information SHALL hold at least:
- `implementation` (`c`, `rust`, `go`, `typescript`, `java` or `swift`);
- `version`;
- `backend`;
- `document_formats`;
- `test_support`.

The bindings SHALL add the version of the Rust library they wrap.

#### Scenario: Build information of a release binding
- **WHEN** a release build of the Java binding is queried for its build information
- **THEN** it reports `implementation` `java`, its own version, the version of the native library, the backend `RUSTCRYPTO`, the formats `json` and `cbor`, and `test_support` false

#### Scenario: Test drivers agree
- **WHEN** the `build-info` subcommand of each test driver is run
- **THEN** its output holds the same fields as the library's build information

### Requirement: File helpers
The bindings and the Go library SHALL provide a file helper named `encryptToFiles`. It SHALL encrypt a source into a cryptainer file, and an offloaded payload file when asked. It SHALL return an `EncryptedFiles` result naming both files, the payload file being absent for an inline cryptainer.

#### Scenario: Offloaded files
- **WHEN** `encryptToFiles` is called with the basename `clip`, the CBOR format and an offloaded ciphertext
- **THEN** it writes `clip.crypt.cbor` and `clip.crypt.cbor.payload`, and returns both paths

### Requirement: File helpers refuse to overwrite
File helpers SHALL refuse to overwrite an existing file, leaving it unchanged, with the language's file-exists error: an error whose cause has the code `EEXIST` in TypeScript, `FileAlreadyExistsException` in Java, the POSIX `EEXIST` error in Swift, and an error matching `fs.ErrExist` in Go.

#### Scenario: Existing cryptainer file
- **WHEN** `encryptToFiles` targets a cryptainer file that already exists
- **THEN** it fails with the file-exists error of the language, and the existing file is unchanged

### Requirement: Basename helpers
The bindings and the Go library SHALL provide `normalizeCryptainerBasename`, which removes a trailing recognized cryptainer suffix from a basename, and `cryptainerFileName`, which appends the cryptainer suffix of a document format to a normalized basename. Swift MAY spell the first `normalizedCryptainerBasename`.

#### Scenario: Normalization and file name
- **WHEN** `normalizeCryptainerBasename("Clip.CRYPT.JSON")` is called, then `cryptainerFileName` with the result and the CBOR format
- **THEN** they return `Clip` and `Clip.crypt.cbor`

### Requirement: Output delivery idioms
Each covered implementation SHALL deliver payload ciphertext in its documented idiom:
- returned by each chunk call and by the finalizing call, in TypeScript;
- pushed to the destination given at creation, in C, Rust, Go, Java and Swift.

The shared bindings documentation SHALL describe this convention, and SHALL promise no API that does not exist.

#### Scenario: Bindings documentation
- **WHEN** `ports/bindings/README.md` is read
- **THEN** it states how each binding delivers payload ciphertext, and does not mention an `async` Swift API

### Requirement: CPython finalize_cryptainer replacing finalize
CPython's `CryptainerEncryptionPipeline` SHALL provide `finalize_cryptainer()`. Its `finalize()` SHALL raise an error naming `finalize_cryptainer()`, without a deprecation period, and a subclass defining `finalize()` SHALL be refused when the class is defined. Lower-level classes that produce no cryptainer, such as `PayloadEncryptionPipeline`, keep their `finalize()`.

#### Scenario: Removed finalize
- **WHEN** a program calls `finalize()` on a `CryptainerEncryptionPipeline`
- **THEN** a `RuntimeError` naming `finalize_cryptainer()` is raised, and the pipeline is left as it was, still able to encrypt chunks and be finalized

#### Scenario: Subclass overriding finalize
- **WHEN** a program defines a subclass of `CryptainerEncryptionPipeline` that defines `finalize()`
- **THEN** a `TypeError` naming `finalize_cryptainer()` is raised at class definition, since the library only calls `finalize_cryptainer()`

### Requirement: Cross-language API table
The encryptor specification SHALL hold a table that names each operation of this capability in each covered implementation.

#### Scenario: Table complete
- **WHEN** a public operation of this capability is added or renamed in one implementation
- **THEN** the table of the encryptor specification is updated in the same change

### Requirement: Flightbox file creation call
Next to the inline and offloaded creation calls, an encryptor SHALL be created for a flightbox file by a third call, `create_flightbox_file` in the casing of each language. It SHALL take the device profile, the optional metadata, the options, and the destination in languages whose encryptors push their output. No option or flag of the other calls SHALL select this layout.

#### Scenario: Creation call in each language
- **WHEN** a program creates a flightbox file encryptor
- **THEN** it calls:
  - `wa_cryptainer_encryptor_create_flightbox_file` (with a committing sink) in C;
  - `create_flightbox_file` (with a committing sink) in Rust;
  - `NewFlightboxFileEncryptor` (with a writer that has `Sync() error`) in Go;
  - `createFlightboxFile` in TypeScript;
  - `createFlightboxFile` (with a committing output) in Java;
  - `init(flightboxFile:)` (with a `FileHandle`, or a write closure and a commit closure) in Swift.

### Requirement: Committing destinations
In C, Rust, Go, Java and Swift, the destination of a flightbox file encryptor SHALL provide a write operation and a commit operation, the commit asking the storage device to hold every byte written so far. Go, Java and Swift SHALL provide a ready-made destination over their file type. The C and Rust libraries, which have no file API, leave it to their host tools.

#### Scenario: File destinations
- **WHEN** a program streams a payload into an open file through the ready-made destination of Go, Java or Swift
- **THEN** each commit flushes the file to its device: `File.Sync()` in Go, `FileChannel.force(true)` in Java, `FileHandle.synchronize()` in Swift

### Requirement: Commit points of the bindings that return bytes
In TypeScript, the creation call SHALL return the label and head bytes, and the finalizing call the bytes of the last chunk and the tail, as separate members. The binding documentation SHALL state that the caller writes and commits each of them before going on.

#### Scenario: TypeScript commit points
- **WHEN** a TypeScript program creates a flightbox file encryptor, gives it two chunks, and finalizes the cryptainer
- **THEN** the encryptor exposes the label and head bytes before the first chunk call, each chunk call returns the bytes of at most one chunk, and the finished cryptainer holds the remaining file bytes, ending with the tail

### Requirement: Flightbox file getter
Every encryptor SHALL tell whether it writes a flightbox file, through a member named `isFlightboxFile` in the casing of each language, available in every state. A flightbox file encryptor SHALL report the WA-CBOR document format, and `isOffloaded` as true, since its documents carry the offloaded marker.

#### Scenario: Getters of a flightbox file encryptor
- **WHEN** a program queries a flightbox file encryptor in each language
- **THEN** `isFlightboxFile` and `isOffloaded` are true, and `documentFormat` is WA-CBOR

### Requirement: Finished cryptainer of a flightbox file
The finished cryptainer of a flightbox file encryptor SHALL give its tail as its document, the WA-CBOR document format, and `.flightbox` as its cryptainer suffix.

#### Scenario: Document saved apart
- **WHEN** the document of the finished cryptainer of a flightbox file encryptor is written to a separate file
- **THEN** its bytes equal the tail of the flightbox file, and the cryptainer suffix of the finished cryptainer is `.flightbox`

#### Scenario: C cryptainer suffix
- **WHEN** a C program calls `wa_cryptainer_encryptor_get_cryptainer_suffix` on an encryptor, C having no finished cryptainer object
- **THEN** it returns `WA_FLIGHTBOX_FILE_SUFFIX` for a flightbox file encryptor, and `.crypt.json` or `.crypt.cbor`, by the document format, for the others, in every state

### Requirement: Flightbox suffix constants
Every covered implementation SHALL expose the flightbox file suffix `.flightbox` and the temporary suffix `~` as public constants.

#### Scenario: C constants
- **WHEN** a C program builds the names of a flightbox file and of its temporary file
- **THEN** it can use the public constants `WA_FLIGHTBOX_FILE_SUFFIX`, equal to `".flightbox"`, and `WA_TEMPORARY_FILE_SUFFIX`, equal to `"~"`

### Requirement: Flightbox basename helpers
`normalizeCryptainerBasename` SHALL also strip a trailing `.flightbox`, in any letter case. The bindings and the Go library SHALL provide `flightboxFileName`, which appends `.flightbox` to a normalized basename.

#### Scenario: Normalization and flightbox file name
- **WHEN** `normalizeCryptainerBasename("Clip.FlightBox")` is called, then `flightboxFileName` with the result
- **THEN** they return `Clip` and `Clip.flightbox`

### Requirement: Flightbox layout of the file helpers
`encryptToFiles` SHALL accept a flightbox layout. It SHALL then write `<basename>.flightbox` and no payload file, and return an `EncryptedFiles` result whose cryptainer file is the flightbox file and whose payload file is absent.

#### Scenario: Flightbox file written by the helper
- **WHEN** `encryptToFiles` is called with the basename `clip` and the flightbox layout
- **THEN** it writes `clip.flightbox`, no other file remains in the directory, and the result names `clip.flightbox` without a payload file

### Requirement: File helpers refuse to overwrite flightbox files
With the flightbox layout, `encryptToFiles` SHALL refuse, with the file-exists error of the language, a final file or a temporary file `<basename>.flightbox~` that already exists, or that appears before the rename. It SHALL leave such a file unchanged.

#### Scenario: Leftover recording
- **WHEN** `encryptToFiles` targets `clip.flightbox` while only `clip.flightbox~` exists
- **THEN** it fails with the file-exists error before encrypting anything, `clip.flightbox~` is unchanged, and no `clip.flightbox` is created

#### Scenario: File appearing during the recording
- **WHEN** `clip.flightbox` is created by another program while `encryptToFiles` writes `clip.flightbox~`
- **THEN** the helper fails with the file-exists error, the other program's file is unchanged, and `clip.flightbox~` is deleted

### Requirement: Flightbox entries in the cross-language API table
The cross-language API table of the encryptor specification SHALL name, in each covered implementation, the flightbox file creation call, its destination type, `isFlightboxFile`, the suffix constants, `flightboxFileName` and the flightbox layout of `encryptToFiles`.

#### Scenario: Table rows
- **WHEN** the cross-language API table of the encryptor specification is read
- **THEN** it has a row for each of these members, with a cell for every covered implementation
