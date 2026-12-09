## Purpose

Lets Android apps and desktop or server JVM programs, written in Java or Kotlin, create Witness Angel cryptainers through a thin Java wrapper over the native layer of the Rust flightbox encryptor. The wrapper is packaged as an Android library that Google Play accepts on 16 KB page devices and as a plain JAR with desktop native libraries.

## ADDED Requirements

### Requirement: Java encryptor API
The Java wrapper SHALL expose, over the `rust-flightbox-ffi` capability, referred to below as "the FFI layer":
- a device profile type, loaded from a byte array, with optional limits;
- an encryptor created from a profile, optional metadata and options, with either an inline ciphertext or an offloaded ciphertext written to a caller-given `java.io.OutputStream`;
- chunk encryption from a byte array (whole, or with an offset and a length), from a `java.nio.ByteBuffer` (its remaining bytes, its position advancing to its limit), and from a `java.io.InputStream` read to its end;
- an operation named `finish`, not `finalize`, which ends step 2 and runs step 3, writes the remaining payload ciphertext to the payload stream, and returns a finished cryptainer;
- a finished cryptainer whose document can be obtained as a new byte array or written to an `OutputStream`, and whose document format and file suffix can be read;
- a one-call operation encrypting a whole byte array payload into an inline cryptainer document.

Limits and options SHALL be immutable values with the defaults of the FFI layer, each setting changed by a method returning a new value. The wrapper SHALL hold no cryptographic code and SHALL NOT re-validate what the FFI layer validates. Payload bytes written to the payload stream SHALL be the payload ciphertext in order, and the wrapper SHALL NOT close a stream it was given.

#### Scenario: Offloaded encryption into streams
- **WHEN** a Java program loads a corpus-derived profile, creates an offloaded encryptor writing to a `FileOutputStream`, feeds a 1 MiB payload in 4096-byte array chunks, finishes and writes the cryptainer to another `FileOutputStream`, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

#### Scenario: Buffer input
- **WHEN** chunks are given as direct, heap and read-only `ByteBuffer`s with non-zero positions
- **THEN** exactly the remaining bytes of each buffer are encrypted, the buffers' positions advance to their limits, and the output equals that of the same bytes given as byte array chunks

#### Scenario: Stream input
- **WHEN** a payload is given as an `InputStream` that returns short reads
- **THEN** the output equals that of the same payload given as one byte array, and the stream is read to its end and left open

### Requirement: Java exceptions
Every error of the FFI layer SHALL be thrown as one checked exception class of the wrapper, exposing:
- its status, a Java enum with one constant per error category of the FFI layer;
- the status name (e.g. `WA_STATUS_INVALID_PROFILE`) and the description of the FFI layer;
- the error location, an empty string when there is none.

An `IOException` thrown by a caller's stream SHALL be propagated unchanged and SHALL put the encryptor in the failed state, every later call then throwing the wrong-state exception. A call on a closed or finished encryptor, or on a closed profile, SHALL throw the wrong-state exception. A null argument where none is allowed, or an offset and length outside a byte array, SHALL throw the standard unchecked Java exception for it (`NullPointerException`, `IndexOutOfBoundsException`) before any native call, and SHALL NOT change the state of the encryptor.

#### Scenario: Status of a rejected profile
- **WHEN** a profile with a cryptoconf holding a signature conf is loaded
- **THEN** the exception thrown has the unsupported-signature status, its status name is `WA_STATUS_UNSUPPORTED_SIGNATURE`, and its location is not null

#### Scenario: Failing payload stream
- **WHEN** the payload `OutputStream` throws an `IOException` during a chunk, and another chunk is then submitted
- **THEN** the first call rethrows that `IOException`, and the second throws the wrong-state exception

#### Scenario: Bad slice of an array
- **WHEN** a chunk is given with an offset of 10 and a length of 10 over an 8-byte array, then a valid chunk is given
- **THEN** the first call throws `IndexOutOfBoundsException`, and the second succeeds

### Requirement: Java metadata values
The wrapper SHALL take metadata as a `java.util.Map` with `String` keys, or null for none, whose values are, recursively:
- null, `Boolean`, `Byte`, `Short`, `Integer`, `Long`, `String`, `byte[]` and `java.util.UUID`;
- `java.util.List` of such values;
- `java.util.Map` with `String` keys of such values.

Any other value type, or a non-`String` key, SHALL throw `IllegalArgumentException` naming the path of the value. Nesting beyond the WA-CBOR maximum of 64 levels, including through a cycle, SHALL throw the nesting-too-deep exception without exhausting the stack. Every other rule on metadata SHALL be applied by the FFI layer. The wrapper SHALL also accept metadata given as WA-CBOR bytes.

#### Scenario: Map metadata decoded by wacryptolib
- **WHEN** a cryptainer is created with the metadata `{"device_id": "fb-07", "sequence": 42, "tags": ["a", "b"], "session": a UUID, "raw": 3 bytes}`
- **THEN** wacryptolib reads the same values, with a UUID and bytes, from `cryptainer_metadata`

#### Scenario: Unsupported value type
- **WHEN** the metadata holds a `Double` at the key `ratio` of a nested map `stats`
- **THEN** creation throws `IllegalArgumentException` naming `stats.ratio`, before any native call

#### Scenario: Cyclic metadata
- **WHEN** a metadata map contains a list that contains the map itself
- **THEN** creation throws the nesting-too-deep exception

### Requirement: Java lifecycle and reclamation
Device profiles and encryptors SHALL implement `java.lang.AutoCloseable`, with a `close()` method that throws no checked exception, may be called any number of times in any state, and releases the native object, wiping the secrets of an unfinished encryptor. A finished cryptainer SHALL hold no native object and need no closing. The native object of a profile or encryptor that the program drops without closing SHALL be released after the garbage collector has reclaimed its Java object, at the latest during a later creation of a profile or encryptor, without any thread of the wrapper's own. The documentation SHALL state that closing is required for prompt wiping.

#### Scenario: Try-with-resources
- **WHEN** an encryptor is used in a try-with-resources block that finishes it, then the block exits
- **THEN** the encryptor is closed, and a further call on it throws the wrong-state exception

#### Scenario: Forgotten encryptor
- **WHEN** a test drops 1000 unfinished encryptors without closing them, forces garbage collection, and creates one more encryptor
- **THEN** the native layer reports that the native objects of the dropped encryptors have been released

### Requirement: Java thread safety
Device profiles SHALL be safe to share between threads. An encryptor SHALL be safe to call from any thread, its calls being serialized, including `close()` racing with a chunk call, which SHALL never use a released native object. No call SHALL require a particular thread, a `Looper` or a coroutine context, and the wrapper SHALL start no thread. The documentation SHALL state that every call is blocking and CPU-bound, and must not run on the Android main thread for large chunks.

#### Scenario: Encryptor handed between threads
- **WHEN** an encryptor is created on one thread, fed chunks from a second and finished on a third
- **THEN** the cryptainer is valid and wacryptolib decrypts it

#### Scenario: Close racing with chunks
- **WHEN** one thread feeds chunks in a loop while another closes the encryptor
- **THEN** every chunk call either succeeds or throws the wrong-state exception, and the process does not crash

### Requirement: Java language level and platform APIs
The wrapper SHALL be written in Java, compiled to Java 11 class files, and SHALL have no runtime dependency other than the Java and Android platform libraries. Its classes SHALL use only platform APIs available both in Java SE 11 and at the wrapper's minimum Android API level, except in the desktop library loading path, which SHALL never run on Android. The Android build SHALL fail when the wrapper uses an API above its minimum API level outside that path.

#### Scenario: Class file version
- **WHEN** the classes of the wrapper JAR are inspected
- **THEN** every class file has major version 55 (Java 11)

#### Scenario: API level check
- **WHEN** a call to an API introduced after the minimum Android API level is added to the wrapper outside the desktop loading path
- **THEN** the Android build fails, naming the call

### Requirement: Kotlin interoperability without a Kotlin layer
The wrapper SHALL be usable from Kotlin through its Java API alone, with no Kotlin source, artifact or dependency. Every public type, parameter and return value of the wrapper SHALL carry JSpecify nullness information, the wrapper's packages being null-marked, so that Kotlin sees non-null and nullable types instead of platform types. Profiles and encryptors SHALL work with Kotlin's `use {}`, limits and options SHALL be readable as Kotlin properties, and the documentation SHALL include a complete Kotlin example.

#### Scenario: Null-safe Kotlin call sites
- **WHEN** a Kotlin test module, compiled with warnings as errors, passes a nullable value where the wrapper requires a non-null one
- **THEN** compilation fails with a nullability error

#### Scenario: Kotlin example
- **WHEN** the Kotlin example of the documentation is compiled and run against the wrapper on the JVM
- **THEN** it writes a cryptainer and its payload file that wacryptolib decrypts

### Requirement: Java cryptainer files
The wrapper SHALL provide a helper creating a cryptainer file, and its payload file when offloaded, in a given directory from a given basename and an input stream, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification:
- a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped, and the lowercase suffix of the chosen format is appended, with `.payload` after it for the payload file;
- existing files are never overwritten, files being created exclusively;
- the payload file is complete, flushed and synchronized to storage before the cryptainer file is created;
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

### Requirement: Native library loading on JVMs
On Android, the wrapper SHALL load the native library packaged in the app. On other JVMs, it SHALL load, in this order:
1. the file named by a documented system property, when set;
2. the library found on `java.library.path`;
3. the library of the running operating system and architecture, from the desktop natives JAR on the class path, extracted into a new directory readable only by the current user.

When none is found, the first wrapper call SHALL throw an `UnsatisfiedLinkError` naming the operating system, the architecture and the places searched. The documentation SHALL state that JDK 24 and later warn about native access unless the application enables it (`--enable-native-access=ALL-UNNAMED`, or the `Enable-Native-Access` manifest attribute of an executable JAR).

#### Scenario: Library from the natives JAR
- **WHEN** a JVM program with the wrapper and the desktop natives JAR on its class path, and no system property set, creates a cryptainer on Linux x86_64, macOS arm64 and Windows x86_64
- **THEN** the cryptainer is created, the library having been extracted into a directory accessible only to the current user

#### Scenario: Missing library
- **WHEN** a JVM program uses the wrapper without the natives JAR on an operating system with no library on `java.library.path`
- **THEN** the first call throws `UnsatisfiedLinkError` naming the operating system, the architecture and the places searched

### Requirement: Android packaging
The wrapper SHALL be packaged as an Android library archive containing its classes and the native library for `arm64-v8a`, `armeabi-v7a` and `x86_64`, with:
- every 64-bit native library having LOAD segments aligned to 16 KB, and a `GNU_RELRO` segment compliant with 16 KB pages as defined by the Android documentation on page sizes;
- a minimum API level of 24;
- consumer shrinker rules keeping what the native interface binds and constructs, so that an app built with R8 code shrinking and obfuscation still works;
- no desktop native library.

The build SHALL fail when an alignment check of the packaged libraries fails.

#### Scenario: 16 KB page device
- **WHEN** the instrumented tests run on an Android emulator booted with 16 KB pages
- **THEN** they pass, and the app shows no page size compatibility warning

#### Scenario: Alignment check
- **WHEN** the packaged archive is checked with the Android alignment tooling
- **THEN** every `arm64-v8a` and `x86_64` library is reported aligned

#### Scenario: Shrunk app
- **WHEN** a test app depending on the archive is built in release mode with R8 enabled, creates a cryptainer, and triggers a profile error
- **THEN** the cryptainer is created and valid, and the error is thrown as the wrapper's exception with its status

### Requirement: Java host tools in the interop suite
The Java wrapper SHALL come with two host tools, built over a test build of the native library and runnable on Linux, macOS and Windows, that follow the command-line protocol of the C and Rust tools:
- `wa_flightbox_encrypt_file_cli`, with the arguments, outputs, exit codes and file rules of the C tool;
- `wa_flightbox_test_driver`, with the subcommands `build-info`, `load-profile` and `encrypt-cryptainer`, whose `build-info` reports the implementation `java`, the backend, both document formats and the list of subcommands it offers, and with a batch mode, the subcommand `batch`, which that list also names.

In the batch mode, one process SHALL run the requests read from its standard input one after the other, each request being the command line of one run of the driver, and SHALL write for each a response holding the exit code, the standard output and the standard error that a single run of that command line gives, byte for byte, with the same files written.

The pytest interop suite SHALL drive these tools like the C and Rust builds, skipping for a build only the tests that need a subcommand the build does not list. It SHALL run the driver calls of a build listing `batch` through one batch process, and those of the other builds through one process per call, with the same test results. With the Java tools among the builds given, the cryptainer, validation and CLI file tests SHALL run against them, and the parity tests SHALL compare their outputs with those of the other builds.

#### Scenario: Interop suite over the Java tools
- **WHEN** the interop suite runs with the Java tools' build directory listed
- **THEN** wacryptolib decrypts every cryptainer they make from the corpus profiles, their profile verdicts match wacryptolib's on the mutated cryptoconfs, the CLI file tests pass, and the tests needing primitive subcommands are reported as skipped for that build only

#### Scenario: Parity with the Rust and C builds
- **WHEN** the parity tests run with the Java tools and a Rust or C build listed
- **THEN** every cryptainer and payload file of the Java tools is byte-identical to that of the other builds

#### Scenario: Batch mode of the Java driver
- **WHEN** the same driver command lines, usage errors and failures included, are run as requests of one batch process and as single runs
- **THEN** each response holds the exit code, standard output and standard error of the single run, byte for byte, and the files written are identical

#### Scenario: Drivers without batch mode
- **WHEN** the interop suite runs with a build whose `build-info` does not list `batch`, such as the C, Rust and Go drivers, or with `WA_FLIGHTBOX_NO_BATCH=1`
- **THEN** each driver call runs in its own process, as before

### Requirement: Java tests
The wrapper SHALL have one test suite, run on the JVM against host builds of the native library on Linux, macOS and Windows, and as Android instrumented tests on emulators of the minimum API level and of the latest stable API level. It SHALL cover:
- the API, the exceptions with their statuses and locations, and the lifecycle, failed state and reclamation;
- streams and buffers, metadata conversion and the file helper;
- the golden parity cases of the FFI layer reproduced through Java.

#### Scenario: Golden cases from Java
- **WHEN** the golden parity cases are run through the Java API of a test build, on the JVM and on an Android emulator
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Release artifacts tested
- **WHEN** the JVM tests that do not need the deterministic generator run against the release native library
- **THEN** they pass, so that the release build, not only the test build, is exercised
