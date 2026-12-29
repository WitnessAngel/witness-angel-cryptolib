# java-flightbox-bindings Specification

## Purpose

Lets Android apps and desktop or server JVM programs, written in Java or Kotlin, create Witness Angel cryptainers through a thin Java wrapper over the native layer of the Rust flightbox encryptor. The wrapper is packaged as an Android library that Google Play accepts on 16 KB page devices and as a plain JAR with desktop native libraries.

## Requirements

### Requirement: Java encryptor API
The Java wrapper SHALL expose, over the `rust-flightbox-ffi` capability, referred to below as "the FFI layer", a device profile type, loaded from a byte array with optional limits, and an encryptor created from a profile, optional metadata and options, with either an inline ciphertext or an offloaded ciphertext written to a caller-given `java.io.OutputStream`. The wrapper SHALL hold no cryptographic code and SHALL NOT re-validate what the FFI layer validates.

#### Scenario: Offloaded encryption into streams
- **WHEN** a Java program loads a corpus-derived profile, creates an offloaded encryptor writing to a `FileOutputStream`, feeds a 1 MiB payload in 4096-byte array chunks, finishes and writes the cryptainer to another `FileOutputStream`, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

### Requirement: Java chunk encryption
The Java wrapper SHALL encrypt chunks from a byte array (whole, or with an offset and a length), from a `java.nio.ByteBuffer` (its remaining bytes, its position advancing to its limit), and from a `java.io.InputStream` read to its end. Payload bytes written to the payload stream SHALL be the payload ciphertext in order, and the wrapper SHALL NOT close a stream it was given.

#### Scenario: Buffer input
- **WHEN** chunks are given as direct, heap and read-only `ByteBuffer`s with non-zero positions
- **THEN** exactly the remaining bytes of each buffer are encrypted, the buffers' positions advance to their limits, and the output equals that of the same bytes given as byte array chunks

#### Scenario: Stream input
- **WHEN** a payload is given as an `InputStream` that returns short reads
- **THEN** the output equals that of the same payload given as one byte array, and the stream is read to its end and left open

### Requirement: Java finishing and finished cryptainers
The Java wrapper SHALL provide an operation named `finalizeCryptainer`, neither `finalize` nor `finish`, which ends step 2 and runs step 3, writes the remaining payload ciphertext to the payload stream, and returns a finished cryptainer. A finished cryptainer SHALL give its document as a new byte array or written to an `OutputStream`, and SHALL give its document format and file suffix.

#### Scenario: Finishing an offloaded encryptor
- **WHEN** a Java program feeds a payload to an offloaded encryptor and calls `finalizeCryptainer`
- **THEN** the remaining payload ciphertext is written to the payload stream, and the finished cryptainer gives its document as a byte array and written to an `OutputStream`, with the same bytes, and gives its document format and file suffix

### Requirement: Java one-call encryption
The Java wrapper SHALL offer a one-call operation encrypting a whole byte array payload into an inline cryptainer document.

#### Scenario: One-call inline encryption
- **WHEN** a byte array payload is given to the one-call operation with a corpus-derived profile
- **THEN** the document returned is an inline cryptainer that wacryptolib decrypts to the payload

### Requirement: Java limits and options
Limits and options SHALL be immutable values with the defaults of the FFI layer, each setting changed by a method returning a new value.

#### Scenario: Changing a limit
- **WHEN** a setting of a limits value is changed by its method
- **THEN** a new value holding the change is returned, and the original value still holds its previous setting

### Requirement: Java exceptions
Every error of the FFI layer SHALL be thrown as one checked exception class of the wrapper, exposing:
- its status, a Java enum with one constant per error category of the FFI layer;
- the status name (e.g. `WA_STATUS_INVALID_PROFILE`) and the description of the FFI layer;
- the error location, an empty string when there is none.

#### Scenario: Status of a rejected profile
- **WHEN** a profile with a cryptoconf holding a signature conf is loaded
- **THEN** the exception thrown has the unsupported-signature status, its status name is `WA_STATUS_UNSUPPORTED_SIGNATURE`, and its location is not null

### Requirement: Java stream failures and wrong state
An `IOException` thrown by a caller's stream SHALL be propagated unchanged and SHALL put the encryptor in the failed state, every later call then throwing the wrong-state exception. A call on a closed or finished encryptor, or on a closed profile, SHALL throw the wrong-state exception.

#### Scenario: Failing payload stream
- **WHEN** the payload `OutputStream` throws an `IOException` during a chunk, and another chunk is then submitted
- **THEN** the first call rethrows that `IOException`, and the second throws the wrong-state exception

### Requirement: Java argument checks
A null argument where none is allowed, or an offset and length outside a byte array, SHALL throw the standard unchecked Java exception for it (`NullPointerException`, `IndexOutOfBoundsException`) before any native call, and SHALL NOT change the state of the encryptor.

#### Scenario: Bad slice of an array
- **WHEN** a chunk is given with an offset of 10 and a length of 10 over an 8-byte array, then a valid chunk is given
- **THEN** the first call throws `IndexOutOfBoundsException`, and the second succeeds

### Requirement: Java metadata values
The wrapper SHALL take metadata as a `java.util.Map` with `String` keys, or null for none, whose values are, recursively:
- null, `Boolean`, `Byte`, `Short`, `Integer`, `Long`, `String`, `byte[]` and `java.util.UUID`;
- `java.util.List` of such values;
- `java.util.Map` with `String` keys of such values.

Any other value type, or a non-`String` key, SHALL throw `IllegalArgumentException` naming the path of the value.

#### Scenario: Map metadata decoded by wacryptolib
- **WHEN** a cryptainer is created with the metadata `{"device_id": "fb-07", "sequence": 42, "tags": ["a", "b"], "session": a UUID, "raw": 3 bytes}`
- **THEN** wacryptolib reads the same values, with a UUID and bytes, from `cryptainer_metadata`

#### Scenario: Unsupported value type
- **WHEN** the metadata holds a `Double` at the key `ratio` of a nested map `stats`
- **THEN** creation throws `IllegalArgumentException` naming `stats.ratio`, before any native call

### Requirement: Java metadata nesting and encoded form
Nesting beyond the WA-CBOR maximum of 64 levels, including through a cycle, SHALL throw the nesting-too-deep exception without exhausting the stack. Every other rule on metadata SHALL be applied by the FFI layer. The wrapper SHALL also accept metadata given as WA-CBOR bytes.

#### Scenario: Cyclic metadata
- **WHEN** a metadata map contains a list that contains the map itself
- **THEN** creation throws the nesting-too-deep exception

### Requirement: Java lifecycle and reclamation
Device profiles and encryptors SHALL implement `java.lang.AutoCloseable`, with a `close()` method that throws no checked exception, may be called any number of times in any state, and releases the native object, wiping the secrets of an unfinished encryptor. A finished cryptainer SHALL hold no native object and need no closing.

#### Scenario: Try-with-resources
- **WHEN** an encryptor is used in a try-with-resources block that finishes it, then the block exits
- **THEN** the encryptor is closed, and a further call on it throws the wrong-state exception

### Requirement: Java reclamation of unclosed objects
The native object of a profile or encryptor that the program drops without closing SHALL be released after the garbage collector has reclaimed its Java object, at the latest during a later creation of a profile or encryptor, without any thread of the wrapper's own. The documentation SHALL state that closing is required for prompt wiping.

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
The wrapper SHALL be usable from Kotlin through its Java API alone, with no Kotlin source, artifact or dependency. Every public type, parameter and return value of the wrapper SHALL carry JSpecify nullness information, the wrapper's packages being null-marked, so that Kotlin sees non-null and nullable types instead of platform types.

#### Scenario: Null-safe Kotlin call sites
- **WHEN** a Kotlin test module, compiled with warnings as errors, passes a nullable value where the wrapper requires a non-null one
- **THEN** compilation fails with a nullability error

### Requirement: Kotlin idioms and example
Profiles and encryptors SHALL work with Kotlin's `use {}`, limits and options SHALL be readable as Kotlin properties, and the documentation SHALL include a complete Kotlin example.

#### Scenario: Kotlin example
- **WHEN** the Kotlin example of the documentation is compiled and run against the wrapper on the JVM
- **THEN** it writes a cryptainer and its payload file that wacryptolib decrypts

### Requirement: Java cryptainer files
The wrapper SHALL provide a helper creating a cryptainer file, and its payload file when offloaded, in a given directory from a given basename and an input stream, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification. A trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, SHALL be stripped, and the lowercase suffix of the chosen format appended, with `.payload` after it for the payload file.

#### Scenario: Files written in order
- **WHEN** the helper encrypts a payload offloaded in WA-CBOR with the basename `Clip.CRYPT`
- **THEN** it writes `Clip.crypt.cbor.payload` then `Clip.crypt.cbor`, and wacryptolib decrypts them

### Requirement: Java cryptainer file safety
The file helper SHALL never overwrite an existing file, files being created exclusively. The payload file SHALL be complete, flushed and synchronized to storage before the cryptainer file is created. On any failure, the files the helper created SHALL be deleted, and the exception thrown.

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

#### Scenario: Library from the natives JAR
- **WHEN** a JVM program with the wrapper and the desktop natives JAR on its class path, and no system property set, creates a cryptainer on Linux x86_64, macOS arm64 and Windows x86_64
- **THEN** the cryptainer is created, the library having been extracted into a directory accessible only to the current user

### Requirement: Missing native library and native access
When no native library is found, the first wrapper call SHALL throw an `UnsatisfiedLinkError` naming the operating system, the architecture and the places searched. The documentation SHALL state that JDK 24 and later warn about native access unless the application enables it (`--enable-native-access=ALL-UNNAMED`, or the `Enable-Native-Access` manifest attribute of an executable JAR).

#### Scenario: Missing library
- **WHEN** a JVM program uses the wrapper without the natives JAR on an operating system with no library on `java.library.path`
- **THEN** the first call throws `UnsatisfiedLinkError` naming the operating system, the architecture and the places searched

### Requirement: Android packaging
The wrapper SHALL be packaged as an Android library archive containing its classes and the native library for `arm64-v8a`, `armeabi-v7a` and `x86_64`, with a minimum API level of 24 and no desktop native library.

#### Scenario: Archive contents
- **WHEN** the Android library archive is listed
- **THEN** it holds the classes and the native libraries of the three ABIs, no desktop native library, and declares a minimum API level of 24

### Requirement: Android 16 KB page alignment
Every 64-bit native library of the Android archive SHALL have LOAD segments aligned to 16 KB, and a `GNU_RELRO` segment compliant with 16 KB pages as defined by the Android documentation on page sizes. The build SHALL fail when an alignment check of the packaged libraries fails.

#### Scenario: 16 KB page device
- **WHEN** the instrumented tests run on an Android emulator booted with 16 KB pages
- **THEN** they pass, and the app shows no page size compatibility warning

#### Scenario: Alignment check
- **WHEN** the packaged archive is checked with the Android alignment tooling
- **THEN** every `arm64-v8a` and `x86_64` library is reported aligned

### Requirement: Android shrinker rules
The Android archive SHALL carry consumer shrinker rules keeping what the native interface binds and constructs, so that an app built with R8 code shrinking and obfuscation still works.

#### Scenario: Shrunk app
- **WHEN** a test app depending on the archive is built in release mode with R8 enabled, creates a cryptainer, and triggers a profile error
- **THEN** the cryptainer is created and valid, and the error is thrown as the wrapper's exception with its status

### Requirement: Java host tools in the interop suite
The Java wrapper SHALL come with two host tools, built over a test build of the native library and runnable on Linux, macOS and Windows, that follow the command-line protocol of the C and Rust tools. The tool `wa_flightbox_encrypt_file_cli` SHALL have the arguments, outputs, exit codes and file rules of the C tool.

#### Scenario: File tool of the Java wrapper
- **WHEN** `wa_flightbox_encrypt_file_cli` is run with the arguments of a C tool run
- **THEN** its outputs, exit code and files are those of the C tool

### Requirement: Java test driver subcommands
The tool `wa_flightbox_test_driver` SHALL have the subcommands `build-info`, `load-profile` and `encrypt-cryptainer`, and its `build-info` SHALL report the implementation `java`, the backend, both document formats and the list of subcommands it offers.

#### Scenario: Build information of the Java driver
- **WHEN** `build-info` of the Java test driver is run
- **THEN** it reports the implementation `java`, the backend, both document formats and the subcommands `build-info`, `load-profile` and `encrypt-cryptainer`

### Requirement: Interop suite use of the Java host tools
The pytest interop suite SHALL drive the Java host tools like the C and Rust builds, skipping for a build only the tests that need a subcommand the build does not list. With the Java tools among the builds given, the cryptainer, validation and CLI file tests SHALL run against them, and the parity tests SHALL compare their outputs with those of the other builds.

#### Scenario: Interop suite over the Java tools
- **WHEN** the interop suite runs with the Java tools' build directory listed
- **THEN** wacryptolib decrypts every cryptainer they make from the corpus profiles, their profile verdicts match wacryptolib's on the mutated cryptoconfs, the CLI file tests pass, and the tests needing primitive subcommands are reported as skipped for that build only

#### Scenario: Parity with the Rust and C builds
- **WHEN** the parity tests run with the Java tools and a Rust or C build listed
- **THEN** every cryptainer and payload file of the Java tools is byte-identical to that of the other builds

### Requirement: Batch mode of the Java test driver
The Java test driver SHALL offer a batch mode, the subcommand `batch` listed by its `build-info`, in which one process runs the requests read from its standard input, each the command line of one driver run, and answers each with the exit code, standard output and standard error of a single run, byte for byte.

The interop suite SHALL use it for the builds listing `batch`, and one process per call for the others.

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

### Requirement: Java flightbox file encryptor
`createFlightboxFile` SHALL take a committing output, with a write method and a commit method. It SHALL write the label and head bytes and commit them before it returns, write the bytes of each chunk call, and write then commit the remaining bytes at finalization. Ready-made outputs SHALL commit a `FileChannel` with `force(true)`.

#### Scenario: Recording into a file channel
- **WHEN** a Java program streams a payload into a `FileChannel` through `createFlightboxFile` and its ready-made output
- **THEN** the channel is forced once after the head and once after the tail, and wacryptolib loads the file with no finding

#### Scenario: Failing commit
- **WHEN** the commit method throws an `IOException` at creation
- **THEN** `createFlightboxFile` throws the sink write failure error, with the `IOException` as its cause, and no encryptor is returned

### Requirement: Java flightbox files
The Java file helper SHALL write the flightbox layout by the rules of `flightbox-file-format`, including on Android, where the temporary file and the final file are in the same app-specific directory.

#### Scenario: Helper on Android
- **WHEN** the Android test app encrypts a payload into its files directory in the flightbox layout
- **THEN** the directory holds `<basename>.flightbox` and no `<basename>.flightbox~`, and the file decrypts with wacryptolib once copied out

### Requirement: Java host tools write flightbox files
The Java `wa_flightbox_encrypt_file_cli` SHALL accept `--format flightbox`, and its test driver the `--output-flightbox` option of `encrypt-cryptainer`, also in batch mode.

#### Scenario: Java build in the flightbox interop tests
- **WHEN** the interoperability suite runs its flightbox tests against the Java build
- **THEN** the Java files are identical to those of the C build for the same arguments

### Requirement: Golden flightbox cases in Java
The Java tests SHALL replay the flightbox golden parity cases byte for byte, under the test-support native library.

#### Scenario: Golden flightbox replay
- **WHEN** the Java test suite runs the golden parity cases
- **THEN** every flightbox case gives the expected file bytes

### Requirement: Java encrypt-file tool output names on Windows
On Windows, the Java `wa_flightbox_encrypt_file_cli` SHALL refuse an output basename whose last component, after the NFC conversion and the removal of a typed suffix, holds `:`, with `Error: invalid output basename` and exit status 1, before reading its input or creating any file.

#### Scenario: Colon in the file name
- **WHEN** the Java tool is run on Windows with `-o ab:c`, or with `-o C:clip`
- **THEN** it exits with status 1 and `Error: invalid output basename`, and creates no file

### Requirement: Java read-only leftover temporary flightbox file
On Windows, with `--force --format flightbox`, the Java `wa_flightbox_encrypt_file_cli` SHALL refuse a leftover `<flightbox file>~` that has the read-only attribute with `Error: cannot replace <flightbox file>~ (read-only file)` and exit status 1, before writing anything, and SHALL leave it unchanged.

#### Scenario: Read-only unfinished recording
- **WHEN** `<output>.flightbox~` exists with the read-only attribute, and the Java tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 1 and that error line, and `<output>.flightbox~` is unchanged

### Requirement: Java test driver chunk size
The Java test driver SHALL compare its `--chunk-size` with the payload length as an unsigned 64-bit value, any non-zero value at least the payload length giving a single chunk.

#### Scenario: Chunk sizes of 2^63 and more
- **WHEN** `encrypt-cryptainer` is run with `--chunk-size` 9223372036854775808, 9223372036854775813 or 18446744073709551615
- **THEN** each run exits with status 0, and its cryptainer is identical to that of the same run with `--chunk-size 0`

### Requirement: Java basename suffixes
The Java file helpers SHALL strip one trailing `.crypt.json`, `.crypt.cbor`, `.crypt` or `.flightbox` from a basename, after its NFC conversion, whatever the layout. They SHALL match these suffixes folding ASCII letters only: other characters of the basename SHALL NOT prevent the match, and a non-ASCII letter SHALL NOT match an ASCII letter of a suffix. The public normalization helper SHALL return the NFC form of what is left, as in the Go, TypeScript and Swift helpers.

#### Scenario: Non-ASCII letter before the suffix
- **WHEN** the helpers name the files of the basename `İzmir.crypt` (U+0130) in WA-CBOR
- **THEN** the cryptainer file is `İzmir.crypt.cbor`, its payload file `İzmir.crypt.cbor.payload`, and the flightbox file `İzmir.flightbox`

#### Scenario: Flightbox suffix stripped for a cryptainer
- **WHEN** the helpers name the cryptainer file of the basename `Clip.FLIGHTBOX` in WA-CBOR
- **THEN** it is `Clip.crypt.cbor`

#### Scenario: Non-ASCII letter inside a suffix
- **WHEN** the basename `Clip.FLİGHTBOX`, whose `İ` is U+0130, is normalized
- **THEN** it is unchanged

#### Scenario: Normalized basename in NFC
- **WHEN** the basename `Cafe` followed by U+0301 and `.crypt` is normalized
- **THEN** the result is `Café`, with U+00E9
