## Purpose

Lets Android apps, and JVM programs in tests, create Witness Angel cryptainers from Kotlin, through an idiomatic API over the Rust flightbox encryptor, packaged as an Android library that Google Play accepts on 16 KB page devices.

## ADDED Requirements

### Requirement: Kotlin encryptor API
The Kotlin library SHALL expose, over the `rust-flightbox-ffi` capability, referred to below as "the FFI layer":
- a device profile type, loaded from a `ByteArray`, with optional limits;
- an encryptor created from a profile, optional metadata and options, with either an inline ciphertext or an offloaded ciphertext written to a caller-given `java.io.OutputStream`;
- chunk encryption from a `ByteArray` (with an offset and a length) and from a `java.nio.ByteBuffer`, reading the buffer's remaining bytes;
- finalization returning a finished cryptainer, whose document can be obtained as a `ByteArray` or written to an `OutputStream`, and whose document format and file suffix can be read;
- a one-call helper encrypting a whole `ByteArray` payload into an inline cryptainer.

The encryptor SHALL implement `java.io.Closeable`, closing being allowed in any state. Metadata SHALL be given as a Kotlin value tree mirroring the metadata values of the FFI layer, with `java.util.UUID` for UUIDs, or as WA-CBOR bytes. Limits and options SHALL be Kotlin values with named parameters and the defaults of the FFI layer. Payload bytes written to the payload stream SHALL be the payload ciphertext in order, and the payload stream SHALL NOT be closed by the library.

#### Scenario: Offloaded encryption into streams
- **WHEN** a Kotlin program loads a corpus-derived profile, creates an offloaded encryptor writing to a `FileOutputStream`, feeds a 1 MiB payload in 4096-byte `ByteArray` chunks, finalizes and writes the cryptainer to another `FileOutputStream`, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

#### Scenario: Direct buffer input
- **WHEN** chunks are given as direct and as heap `ByteBuffer`s with non-zero positions
- **THEN** exactly the remaining bytes of each buffer are encrypted, the buffers' positions advance to their limits, and the output equals that of the same bytes given as `ByteArray` chunks

#### Scenario: Use after finalization
- **WHEN** a chunk is given to an encryptor already finalized, or already closed
- **THEN** the call throws the wrong-state exception

### Requirement: Kotlin exceptions
Every error of the FFI layer SHALL be thrown as an exception of a single sealed hierarchy rooted in one library exception class, with one subclass per error category, each exposing its status name (e.g. `WA_STATUS_INVALID_PROFILE`), its description and its error location. An `IOException` thrown by a caller's output stream SHALL be propagated unchanged and SHALL put the encryptor in the failed state, every later call then throwing the wrong-state exception. Argument errors detectable in Kotlin (a negative offset, a length beyond the array) SHALL throw the invalid-argument exception of the hierarchy, not an unchecked JVM exception of the generated code.

#### Scenario: Catching one category
- **WHEN** a profile with a cryptoconf holding a signature conf is loaded
- **THEN** the exception thrown is the unsupported-signature subclass, its status name is `WA_STATUS_UNSUPPORTED_SIGNATURE`, and a `catch` of the root class also catches it

#### Scenario: Failing payload stream
- **WHEN** the payload `OutputStream` throws an `IOException` during a chunk, and another chunk is then submitted
- **THEN** the first call rethrows that `IOException`, and the second throws the wrong-state exception

### Requirement: Kotlin cryptainer files
The Kotlin library SHALL provide a helper creating a cryptainer file, and its payload file when offloaded, in a given directory from a given basename, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification:
- a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped, and the lowercase suffix of the chosen format is appended, with `.payload` after it for the payload file;
- existing files are never overwritten;
- the payload file is complete and flushed before the cryptainer file is created;
- on any failure, the files the helper created are deleted, and the exception is thrown.

#### Scenario: Files written in order
- **WHEN** the helper encrypts a payload offloaded in WA-CBOR with the basename `Clip.CRYPT`
- **THEN** it writes `Clip.crypt.cbor.payload` then `Clip.crypt.cbor`, and wacryptolib decrypts them

#### Scenario: No partial files
- **WHEN** the payload source fails midway through an offloaded encryption with the helper
- **THEN** the exception is thrown, and neither the payload file nor the cryptainer file exists afterwards

#### Scenario: Existing output refused
- **WHEN** the cryptainer file to be created already exists
- **THEN** the helper throws before encrypting anything, and leaves the existing file unchanged

### Requirement: Kotlin thread safety
Device profiles SHALL be safe to share between threads. An encryptor SHALL be safe to call from any thread, its calls being serialized. No call SHALL require a particular thread, a `Looper` or a coroutine context, and the library SHALL start no thread of its own. The documentation SHALL state that every call is blocking and CPU-bound, and must not run on the Android main thread for large chunks.

#### Scenario: Encryptor handed between threads
- **WHEN** an encryptor is created on one thread, fed chunks from a second and finalized on a third
- **THEN** the cryptainer is valid and wacryptolib decrypts it

### Requirement: Android packaging
The Kotlin library SHALL be packaged as an Android library archive containing the native library for `arm64-v8a`, `armeabi-v7a` and `x86_64`, with:
- every 64-bit native library, its own and those of its dependencies, with LOAD segments aligned to 16 KB, and a `GNU_RELRO` segment compliant with 16 KB pages as defined by the Android documentation on page sizes;
- a minimum API level of 24;
- consumer shrinker rules keeping what the native interface needs, so that an app built with R8 code shrinking and obfuscation still works.

The build SHALL fail when an alignment check of the packaged libraries fails.

#### Scenario: 16 KB page device
- **WHEN** the instrumented tests run on an Android emulator booted with 16 KB pages
- **THEN** they pass, and the app shows no page size compatibility warning

#### Scenario: Alignment check
- **WHEN** the packaged archive is checked with the Android alignment tooling
- **THEN** every `arm64-v8a` and `x86_64` library is reported aligned

#### Scenario: Shrunk app
- **WHEN** a test app depending on the archive is built in release mode with R8 enabled, and creates a cryptainer
- **THEN** the cryptainer is created and is valid

### Requirement: Kotlin tests
The Kotlin library SHALL have one test suite, run both on the JVM, against host builds of the native library, and as Android instrumented tests on emulators of at least the minimum API level and of the latest stable API level. It SHALL cover the API, the exceptions with their status names and locations, the lifecycle and failed state, streams and buffers, metadata conversion, the file helper, the golden parity cases of the FFI layer reproduced through Kotlin, and the writing of cryptainers that a pytest check then decrypts with wacryptolib.

#### Scenario: Golden cases from Kotlin
- **WHEN** the golden parity cases are run through the Kotlin API of a test build, on the JVM and on an Android emulator
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Decryption of Kotlin outputs
- **WHEN** the JVM test run writes cryptainers created with operating-system randomness from corpus-derived profiles, and the pytest check runs over them
- **THEN** wacryptolib validates and decrypts each one to its recorded payload
