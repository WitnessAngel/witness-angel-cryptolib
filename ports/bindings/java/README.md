# Witness Angel flightbox encryptor for Java and Kotlin

`org.witnessangel.flightbox` creates Witness Angel cryptainers from Java or Kotlin, on Android (API 24 and later) and
on desktop or server JVMs (Java 11 and later). It is a thin Java wrapper over the JNI edge of
`ports/bindings/native_rust_ffi/`, the native layer over the Rust flightbox library of `ports/reimplementations/rust/`
and its pure-Rust RustCrypto backend (OpenSpec change `add-java-swift-flightbox-bindings`, design D2, D10 and D11). The
wrapper holds no cryptographic code: the bytes are those of the Rust library, which the tests check against the shared
golden cases of `ports/bindings/golden_parity_cases/`, and its cryptainers are decrypted by wacryptolib.

Library version: `0.1.0` (`FlightboxLibrary.getVersion()`, which a test compares with this line and with the Gradle
version of the artifacts).

The public API follows the names shared by every flightbox implementation (capability `flightbox-encryptor-api`, and
the cross-language table of section 10 of the
[encryptor specification](../../../docs/flightbox_specifications/flightbox_encryptor_specification.md)):
`DeviceProfile.load`, `CryptainerEncryptor.createInline`, `createOffloaded` and `createFlightboxFile`,
`encryptChunk`, `finalizeCryptainer`, the one-call helper `CryptainerEncryptor.encryptPayloadInOneCall`, and the file
helper `CryptainerFiles.encryptToFiles`.

The Javadoc of the classes (`./gradlew :flightbox:javadoc`) covers the whole API. The wrapper is licensed under
GPL-2.0-or-later like the repository, and an app that links it is a combined work (see "Licence" in
[`../README.md`](../README.md)).

## Status

| Part | State |
|---|---|
| `flightbox` (the JAR), `flightbox-test-support`, `flightbox-natives-desktop` | built and tested on Windows x86_64 (2026-12-08) and on Linux x86_64 (WSL, 2026-12-10): JDK 11, JDK 25, `-Xcheck:jni`, and the release library; with flightbox files (77 JUnit tests), on JDK 21 and JDK 25 under `-Xcheck:jni`, and through `tox -e java_flightbox` in WSL (2026-12-21); on macOS 27.3 arm64 (2026-12-23), `tox -e java_flightbox` passes, the Gradle tests running on JDK 11 and JDK 25, under `-Xcheck:jni` and against the release library; on linux-aarch64 (2026-12-24), emulated by qemu in an arm64 Ubuntu 24.04 container under WSL, with aarch64 Temurin JDKs and native libraries built there: the 81 tests pass on JDK 11, on JDK 25 and under `-Xcheck:jni` (no warning), and against the release library (67 passed, the 14 needing the deterministic generator skipped), with the Rust tests of the FFI crate (51), the host tools (19) and the Kotlin check (7). The JVM tests need a locale that encodes non-ASCII file names (`LANG=C.UTF-8`): under the C locale, the NFC test of a directory is skipped |
| `flightbox-android` (the AAR) | built, with Android lint and the 16 KB alignment check; run in the R8 release build of `android-test-app` |
| `kotlin-usage-check` | the Kotlin example below, compiled with warnings as errors and run, and the nullness check |
| `android-test-app` | the instrumented tests pass on API 24 and on an API 36 16 KB page emulator (2026-12-08), driven by hand with `adb`, and the R8 release build creates a cryptainer on both; the same on a Fairphone FP3 phone (Android 13, 2026-12-10); with flightbox files, the 67 instrumented tests pass on both emulators (2026-12-21), not yet run on the phone |
| `flightbox-host-tools` | the two host tools (`wa_flightbox_test_driver` with its batch mode, `wa_flightbox_encrypt_file_cli`) are tested and run in the interop suite (see "Interop suite duration") |

## Building and testing

The native libraries come from `ports/bindings/native_rust_ffi/build_native_libraries.sh` (both platforms at once, since
a build of one platform empties the output directory of its variant), or from `WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR`.
Gradle runs on JDK 17 or later, and finds JDK 11, 21 and 25 installed on the machine
(`org.gradle.java.installations.paths` in the `gradle.properties` of `GRADLE_USER_HOME`); it never downloads one. The
Android modules are configured only when an Android SDK is found (`ANDROID_HOME`, `ANDROID_SDK_ROOT` or
`local.properties`).

```sh
ports/bindings/native_rust_ffi/build_native_libraries.sh build --android --desktop
cd ports/bindings/java
./gradlew :flightbox:check                 # the JVM tests on JDK 11, JDK 25, under -Xcheck:jni, and on the release library
./gradlew :kotlin-usage-check:check        # the Kotlin example and the nullness check
./gradlew :flightbox-android:check         # the AAR, Android lint and the packaged library checks (Android SDK needed)
./gradlew resolveAndLockAll --write-locks  # after a version change in gradle/libs.versions.toml
```

With `WA_BINDING_OUTPUTS_DIR` set, the tests keep the cryptainers they make with OS randomness, with a
`manifest.json` per test task, for `ports/bindings/tests/test_binding_outputs_decryption.py`.

JDK 24 and later print a warning when a library loads native code, unless native access is enabled: run the
application with `--enable-native-access=ALL-UNNAMED`, or put `Enable-Native-Access: ALL-UNNAMED` in the manifest of
an executable JAR.

## Installation from a local build

Nothing is published to a repository yet: the artifacts (group `org.witnessangel`, version `0.1.0`) are built from
this directory, after the native libraries (see "Building and testing" below), and used as files.

| Artifact | Built by | Use |
|---|---|---|
| `flightbox/build/libs/flightbox-java-0.1.0.jar` | `./gradlew :flightbox:jar` | the wrapper, Java 11 class files, for desktop and server JVMs |
| `flightbox-natives-desktop/build/libs/flightbox-natives-desktop-0.1.0.jar` | `./gradlew :flightbox-natives-desktop:jar` | the release native libraries of the platforms built (`windows-x86_64`, `linux-x86_64`, `linux-aarch64`, `macos`), extracted by the wrapper at the first call |
| `flightbox-android/build/outputs/aar/flightbox-android-release.aar` | `./gradlew :flightbox-android:assembleRelease` | the wrapper and the libraries of `arm64-v8a`, `armeabi-v7a` and `x86_64`, for Android API 24 and later |

On a desktop or server JVM, put the two JARs on the class path:

```kts
dependencies {
    implementation(files("libs/flightbox-java-0.1.0.jar", "libs/flightbox-natives-desktop-0.1.0.jar"))
    // The nullness annotations, only needed to compile with a nullness checker against the JAR
    compileOnly("org.jspecify:jspecify:1.0.0")
}
```

The natives JAR holds only the platforms that were built on or for the machine that made it: build it on each
platform (or collect the libraries of each into `WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR` first) to make one JAR for all.
The wrapper looks for the native library in this order: the file named by the system property
`org.witnessangel.flightbox.library.path`, then `java.library.path`, then the natives JAR, from which it extracts the
library of the running platform into a new directory readable only by the current user. When none is found, the first
call throws an `UnsatisfiedLinkError` naming the operating system, the architecture and the places searched.

On Android, add the archive to the app module:

```kts
dependencies {
    implementation(files("libs/flightbox-android-release.aar"))
}
```

## Java example

The complete offloaded example: the payload ciphertext goes to a file as it is produced, and the cryptainer document
to another, written once the first is on storage. This is the method `encryptRecording` of
`flightbox/src/portableTest/java/org/witnessangel/flightbox/ReadmeExample.java`, dedented, which `ReadmeExampleTest`
runs (it also checks that this block is that method) and whose outputs wacryptolib decrypts:

```java
static File encryptRecording(File profileFile, File recordingFile, File outputDirectory, String basename)
        throws FlightboxException, IOException {
    EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR);
    File cryptainerFile = new File(outputDirectory, basename + options.getDocumentFormat().getCryptainerSuffix());
    File payloadFile = new File(cryptainerFile.getPath() + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX);
    // Metadata values: null, Boolean, Byte, Short, Integer, Long, String, byte[], UUID, Lists and Maps of them
    Map<String, Object> metadataValues = new LinkedHashMap<>();
    metadataValues.put("device_id", "fb-07");
    metadataValues.put("sequence", 42);
    metadataValues.put("negative", -(1L << 40));
    metadataValues.put("flags", Arrays.asList(true, false, null));
    metadataValues.put("recording_uid", UUID.fromString("12345678-1234-4234-8234-123456789abc"));
    metadataValues.put("raw", new byte[] {0x00, 0x01, (byte) 0xfe, (byte) 0xff});
    metadataValues.put("empty", new LinkedHashMap<String, Object>());
    try {
        CryptainerMetadata metadata = CryptainerMetadata.of(metadataValues);
        try (DeviceProfile profile = DeviceProfile.load(readFile(profileFile));
                FileOutputStream payloadStream = new FileOutputStream(payloadFile);
                CryptainerEncryptor encryptor =
                        CryptainerEncryptor.createOffloaded(profile, metadata, options, payloadStream)) {
            // Blocking and CPU-bound: not on the Android main thread for large payloads
            try (InputStream recording = new FileInputStream(recordingFile)) {
                encryptor.encryptAll(recording);
            }
            FinishedCryptainer cryptainer = encryptor.finalizeCryptainer();
            // The payload file is complete and on storage before the cryptainer file is written
            payloadStream.getFD().sync();
            try (FileOutputStream output = new FileOutputStream(cryptainerFile)) {
                cryptainer.writeTo(output);
                output.getFD().sync();
            }
        }
    } catch (FlightboxException | IOException | RuntimeException error) {
        // No partial output: a failed encryption leaves neither file
        payloadFile.delete();
        cryptainerFile.delete();
        if (error instanceof FlightboxException) {
            FlightboxException failure = (FlightboxException) error;
            switch (failure.getStatus()) {
                case INVALID_PROFILE:
                case UNSUPPORTED_FORMAT:
                case DECODING_ERROR:
                    throw new IllegalArgumentException(
                            "unusable device profile: " + failure.getStatusName() + " at '"
                                    + failure.getErrorLocation() + "'",
                            failure);
                default:
                    break;
            }
        }
        throw error;
    }
    return cryptainerFile;
}

// File.toPath and Files.readAllBytes are API level 26: a FileInputStream works from API level 24
private static byte[] readFile(File file) throws IOException {
    try (InputStream input = new FileInputStream(file)) {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        for (int count; (count = input.read(buffer)) >= 0; ) {
            content.write(buffer, 0, count);
        }
        return content.toByteArray();
    }
}
```

This example names the files from the basename as given. `CryptainerFiles.encryptToFiles` (and
`CryptainerFiles.cryptainerFileName`) apply the naming rules of the specification instead: the basename is converted
to Unicode NFC (CLI specification section 2.5, so that "é" has the same bytes whatever the system that typed it),
then a trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` in any letter case, only ASCII letters being
folded, is replaced by the suffix of the layout and format (so that `Clip.FLIGHTBOX` gives `Clip.crypt.cbor` in
WA-CBOR, and "İzmir.crypt" gives "İzmir.crypt.cbor", while the U+0130 of "Clip.FLİGHTBOX" matches no letter of a
suffix); the directory is used as given. The JVM of macOS still creates files under decomposed (NFD) names,
whatever the names it is given. `wa_flightbox_encrypt_file_cli` of `flightbox-host-tools` converts the last component
of its output basename to NFC as well.

## Kotlin example

The Kotlin API is the Java one: no Kotlin artifact exists. Nullness comes from the JSpecify annotations, profiles and
encryptors work with `use {}`, and getters read as properties. This example is
`kotlin-usage-check/src/main/kotlin/org/witnessangel/flightbox/kotlinusage/ReadmeExample.kt`, which the tests of
that module compile and run:

```kotlin
fun encryptRecording(profileFile: File, recordingFile: File, outputDirectory: File, basename: String): File {
    val options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR)
    val cryptainerFile = File(outputDirectory, basename + options.documentFormat.cryptainerSuffix)
    val payloadFile = File(cryptainerFile.path + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX)
    // Metadata values: null, Boolean, Byte, Short, Int, Long, String, ByteArray, UUID, lists and maps of them
    val metadata = CryptainerMetadata.of(
        mapOf(
            "device_id" to "fb-07",
            "sequence" to 42,
            "negative" to -(1L shl 40),
            "flags" to listOf(true, false, null),
            "recording_uid" to UUID.fromString("12345678-1234-4234-8234-123456789abc"),
            "raw" to byteArrayOf(0x00, 0x01, 0xfe.toByte(), 0xff.toByte()),
            "empty" to emptyMap<String, Any?>(),
        ),
    )
    try {
        DeviceProfile.load(profileFile.readBytes()).use { profile ->
            check(profile.limits.maxKeyCipherNestingDepth >= 1)
            FileOutputStream(payloadFile).use { payloadStream ->
                CryptainerEncryptor.createOffloaded(profile, metadata, options, payloadStream).use { encryptor ->
                    // Blocking and CPU-bound: not on the Android main thread for large payloads
                    recordingFile.inputStream().use { recording -> encryptor.encryptAll(recording) }
                    val cryptainer = encryptor.finalizeCryptainer()
                    // The payload file is complete and on storage before the cryptainer file is written
                    payloadStream.fd.sync()
                    FileOutputStream(cryptainerFile).use { output ->
                        cryptainer.writeTo(output)
                        output.fd.sync()
                    }
                }
            }
        }
    } catch (error: Exception) {
        // No partial output: a failed encryption leaves neither file
        payloadFile.delete()
        cryptainerFile.delete()
        if (error is FlightboxException) {
            when (error.status) {
                FlightboxStatus.INVALID_PROFILE, FlightboxStatus.UNSUPPORTED_FORMAT, FlightboxStatus.DECODING_ERROR ->
                    throw IllegalArgumentException(
                        "unusable device profile: ${error.statusName} at '${error.errorLocation}'", error)
                else -> {}
            }
        }
        throw error
    }
    return cryptainerFile
}
```

## One-call and file helpers

- `CryptainerEncryptor.encryptPayloadInOneCall(profile, metadata, options, payload)` encrypts a whole `byte[]` into
  an inline cryptainer and returns its document.
- `CryptainerFiles.encryptToFiles(profile, metadata, options, source, directory, basename, layout)` encrypts an
  `InputStream` into files of `directory`, in a `CryptainerLayout`: `INLINE` (a cryptainer file), `OFFLOADED` (a
  cryptainer file and its payload file) or `FLIGHTBOX_FILE` (a single flightbox file, see "Flightbox files"). It
  returns an `EncryptedFiles`: `getCryptainerFile()` (the flightbox file in that layout), and `getPayloadFile()`, null
  except when offloaded. The payload file is complete and synchronized to storage before the cryptainer file is
  created, and on failure the files created are deleted.
- It never overwrites a file: an existing output file is refused before anything is encrypted, and left unchanged,
  with a `java.nio.file.FileAlreadyExistsException` (an `IOException`). Android 7 (API levels 24 and 25) lacks
  `java.nio.file`, and gets a plain `IOException` with the same message there.
- `CryptainerFiles.normalizeCryptainerBasename` converts the basename to Unicode NFC, as the Go, TypeScript and Swift
  helpers do, then removes a trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` suffix, in any ASCII
  letter case, and `cryptainerFileName` appends the suffix of a format to the normalized basename:
  `normalizeCryptainerBasename("Clip.CRYPT.JSON")` gives `Clip`, `cryptainerFileName("Clip", DocumentFormat.CBOR)`
  gives `Clip.crypt.cbor`, and `flightboxFileName("Clip.FLIGHTBOX")` gives `Clip.flightbox`.
  `CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX` is `.payload`.

## Flightbox files

A flightbox file (`<basename>.flightbox`) holds a cryptainer and its payload ciphertext in one append-only file
([flightbox file format](../../../docs/specifications/flightbox_file_format.md), sections 1, 5 and 11): a label, a
head document, the payload ciphertext in chunks, then the tail document, all WA-CBOR. A recording interrupted by a
crash or a power cut keeps its wrapped keys and the ciphertext written so far, and wacryptolib still loads it.
`CryptainerEncryptor.createFlightboxFile(profile, metadata, options, output)` creates its encryptor; the document
format of the options is ignored, the documents being WA-CBOR.

- `FlightboxFileOutput` is the destination, with two calls: `write(bytes)` appends bytes, and `commit()` makes what
  was written durable. The encryptor writes the label and the head then commits, at creation; each chunk call writes
  at most one chunk item and does not commit; `finalizeCryptainer()` writes the last chunk and the tail then commits.
  `FlightboxFileOutput.of(FileChannel)` and `FlightboxFileOutput.of(FileOutputStream)` (through its channel) write at
  the current position, commit with `force(true)`, and never close what they were given; the application can
  implement the interface over anything else.
- Each chunk call adds a chunk item of a few bytes of framing: feed chunks of a few kilobytes at least, not single
  bytes. The ciphertext of a chunk call is handed to the output as soon as it is produced, but the storage device
  holds it for sure only after the next commit or once the operating system has written it.
- An `IOException` of the output is propagated unchanged by the chunk calls and `finalizeCryptainer()`, and fails the
  encryptor, as for the payload stream of an offloaded encryptor. At creation, it is thrown as the cause of a
  `FlightboxException` of status `SINK_WRITE_FAILURE`, and no encryptor is returned.
- `isFlightboxFile()` tells such an encryptor apart (`isOffloaded()` is true for it too), and its `FinishedCryptainer`
  holds the tail document, whose `getCryptainerSuffix()` is `.flightbox`.
- `CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX` is `.flightbox`, and `TEMPORARY_FILE_SUFFIX` is `~`: a file being
  written is named `<name>.flightbox~`, and renamed to `<name>.flightbox` once finished, so that a complete file is
  never mistaken for a partial one.
- `CryptainerFiles.encryptToFiles` with `CryptainerLayout.FLIGHTBOX_FILE` does all of that: it refuses an existing
  `<name>.flightbox` or `<name>.flightbox~`, writes the temporary file (created at the first write, committed with
  `getFD().sync()`), then renames it without replacing a file that appeared meanwhile and synchronizes the directory;
  on failure it deletes what it created. On Windows the rename is a `Files.move` without replacement, elsewhere a hard
  link then the deletion of the temporary name; where hard links are refused, and on Android 7, which lacks
  `java.nio.file`, the absence of the final file is checked before a plain rename. The Javadoc details each case.

The host tools write flightbox files too: `wa_flightbox_encrypt_file_cli --format flightbox` (through the temporary
`~` file, as above, and replacing an existing file only with `--force`), and `wa_flightbox_test_driver
encrypt-cryptainer --output-flightbox FILE`, deterministic like the other outputs of the driver.

## Version and build information

`FlightboxLibrary.getVersion()` gives the version of the wrapper without loading the native library.
`FlightboxLibrary.getBuildInformation()` loads it, and gives an immutable `BuildInformation` with the fields of every
flightbox implementation: `getImplementation()` (`java`), `getVersion()`, `getNativeLibraryVersion()` (the version of
the Rust library that the native library is built from), `getBackend()` (`RUSTCRYPTO`), `getDocumentFormats()` (both
formats) and `isTestSupport()`, false in the release libraries that apps ship. Its `toString()` is the JSON object
that the `build-info` subcommand of the test driver prints too, with the driver's `subcommands` and `status`:

```text
{"implementation":"java","version":"0.1.0","native_library_version":"0.1.0","backend":"RUSTCRYPTO","document_formats":["json","cbor"],"test_support":false}
```

## Threading

- A `DeviceProfile` is safe to share between threads, and one profile can create any number of encryptors.
- A `CryptainerEncryptor` is safe to call from any thread: its calls are serialized, so it can be created on one
  thread, fed from a second and finished on a third. No call needs a particular thread, a `Looper` or a coroutine
  context, and the wrapper starts no thread of its own. `close()` racing with a chunk call is safe: the chunk call
  either completes or throws the wrong-state exception, and never uses a released native object.
- Every call is blocking and CPU-bound, and writes to your streams on the calling thread. On Android, do not encrypt
  large chunks, or call `encryptAll`, on the main thread: use a worker thread or `Dispatchers.IO`.

## Exceptions

- Every error of the native layer is thrown as the checked `FlightboxException`: `getStatus()` is a `FlightboxStatus`
  with one constant per error category of section 5.5 of the encryptor specification, `getStatusName()` its name
  (such as `WA_STATUS_INVALID_PROFILE`), `getDescription()` the description, and `getErrorLocation()` the location of
  the error in the profile, the cryptoconf or the metadata, an empty string when there is none.
- Its message has the layout of every flightbox implementation, `WA_STATUS_<NAME>: <description> (at <location>)`,
  without the location part when there is none: `WA_STATUS_UNSUPPORTED_SIGNATURE: signatures are not supported by
  this encryptor (at cryptoconf.payload_cipher_layers[0].payload_ciphertext_signatures)`. Programs switch on
  `getStatus()`, not on the message.
- An `IOException` of a stream you gave, whether the payload stream, the `FlightboxFileOutput` of a flightbox file
  (after its creation, see "Flightbox files") or the `InputStream` read by `encryptAll`, is propagated unchanged. It puts the encryptor in the failed state: every later call throws the exception of status
  `WRONG_STATE`, and the encryptor should be closed.
- A call on a closed or finished encryptor, or on a closed profile, throws the wrong-state exception.
- Null arguments throw `NullPointerException`, a bad offset or length `IndexOutOfBoundsException`, and metadata of an
  unsupported value type or with a non-`String` key `IllegalArgumentException` naming the path of the value (such as
  `stats.ratio`); all before any native call, and without changing the state of the encryptor. Metadata nested beyond
  64 levels, cycles included, throws the exception of status `NESTING_TOO_DEEP`.
- Errors of the native layer are never unchecked exceptions. A panic of the Rust library is caught and reported as
  `INTERNAL_ERROR`, the encryptor then refusing every operation. A second panic during unwinding, or the failure of a
  small allocation inside the library, aborts the process (see "Conventions of the edges" in
  [`../README.md`](../README.md)).

## Closing and reclamation

`DeviceProfile` and `CryptainerEncryptor` are `AutoCloseable`, and in Kotlin work with `use {}`. `close()` throws no
checked exception, can be called any number of times in any state, and releases the native object, wiping the secrets
(keys, shards, ephemeral keys) of an unfinished encryptor. A `FinishedCryptainer` holds only the document bytes, and
needs no closing. Close the encryptor even after `finalizeCryptainer()`, as the try-with-resources block of the
examples does.

Closing is required for prompt wiping. An object dropped without being closed is released only after the garbage
collector has reclaimed it, and then only at the next creation of a profile or encryptor (there is no cleaner thread,
and `java.lang.ref.Cleaner` is not available on Android before API 33): a program that stops creating objects may
never release it. Nothing wipes what the Java runtime holds: the arrays you gave, the payload in your buffers, the
copies made by the garbage collector.

## Native access on JDK 24 and later

JDK 24 and later print a warning when a library loads native code, unless native access is enabled for the code that
loads it. For code on the class path, run the application with `--enable-native-access=ALL-UNNAMED`, or, for an
executable JAR, put `Enable-Native-Access: ALL-UNNAMED` in its manifest. A later JDK may refuse instead of warning.

## Android notes

- The minimum API level is 24. The archive holds the native libraries for `arm64-v8a`, `armeabi-v7a` and `x86_64`
  and no desktop library. The 64-bit libraries are aligned for 16 KB pages, as Google Play requires; the build checks
  it, and the instrumented tests passed on an API 36 emulator with 16 KB pages.
- The test app also ran on a physical arm64 phone, a Fairphone FP3 (Android 13, API 33, security patch 2026-05-05,
  4 KB pages) driven with `adb` (2026-12-10): the 46 instrumented tests passed, their 19 cryptainers and the one of the
  R8 release build were decrypted by wacryptolib.
- The archive brings consumer shrinker rules keeping what the native layer binds and constructs, so an app built with
  R8 code shrinking and obfuscation needs no rule of its own: the release build of `android-test-app` proves it.
- The wrapper uses only APIs of API level 24 (Android lint fails the build otherwise). The Java example above is
  tested on API 24 too, reading the profile with a `FileInputStream` (`Files.readAllBytes` is API level 26).
- Keep large payloads off the main thread (see "Threading"). The examples delete both files when a call fails, so no
  partial output is left in the app's storage.
- The Android modules are configured, and their tests run, only with an Android SDK (see "Building and testing").

## Interop suite duration

Measured on Windows x86_64 (2026-12-08), through the interop suite of `ports/bindings/tests`:

| Builds in the interop suite | Result | Wall time |
|---|---|---|
| Rust and `gcc_mbedtls` (without Java) | 1227 passed | 326 s |
| Java alone | 399 passed, 239 skipped | 557 s |
| Java, Rust and `gcc_mbedtls` | 1614 passed | 851 s (14 min 11 s) |
| `tox -e java_flightbox` (Java, Rust, `gcc_mbedtls`, `gcc_wolfcrypt`, plus golden cases) | 2218 passed | 1092 s (18 min 12 s) |

Each Java tool call costs 0.22 to 0.28 s of JVM start-up. The full tox run exceeds 15 minutes, so a follow-up is proposed in design.md: a batch mode of the driver, handling many requests in one JVM process.

With the batch mode of the Java driver (task 6.5, one JVM process for many driver calls), same machine:

| Run | Before | With batch mode |
|---|---|---|
| Java build alone | 557 s | 131 s |
| Java, Rust and `gcc_mbedtls` | 851 s | 357 s |
| tox golden cases and interop step, 4 builds | 1092 s | 473 s |

The whole `tox -e java_flightbox` run was then measured end to end (Windows x86_64, 2026-12-10, with the opt-level 3 library): 596 s wall time (9 min 56 s), made of 13 s of set-up, 86 s of the Rust tests and native build checks, 31 s of the golden cases and decryption checks and 460 s of the interop suite (2221 passed, 253 skipped, 458 s of pytest), under the 15 minutes. The encrypt-file CLI still starts one JVM per run.

On Linux x86_64 (WSL2 Ubuntu 24.04, 16 cores, JAVA_HOME on Temurin 25, JDK 11 and 21 found by Gradle) the run took 895 s (about 15 minutes) with the Java and Rust tools only, no C build: 30 s of set-up, 181 s for the Rust tests, native build and Gradle checks, 116 s for the golden cases and decryption checks, and 568 s for the interop suite (1021 passed, 237 skipped, the C-only tests having no C build). The build directory and the Cargo target directory were in the WSL home, the repository being on a slow `/mnt` drive.

## Benchmark

`./gradlew :flightbox:benchmarkChunkEncryption` (task 4.12) creates offloaded encryptors with the default options
(Extended JSON, 4096-byte slices), feeds them 64 MiB in chunks of 4 KiB, 64 KiB and 1 MiB, and finishes them, the
payload ciphertext going to a stream that only counts it. Each figure is the best of 7 runs after 2 warm-up runs, in
MiB/s, on Windows 11 with an AMD Ryzen 7 7700X, on 2026-12-08, JDK 25 (JDK 11 gave the same figures within 4 %).
The Rust columns are those of `cargo bench --bench chunk_encryption_overhead` in `ports/bindings/native_rust_ffi/` (task
3.11), run the same day: the Rust library directly, and the binding core reading the chunk in place.

The release profile of the native layer has `opt-level = 3` since 2026-12-09. Figures of the Java wrapper with it
(JDK 25, rebuilt libraries, same machine; the Rust columns are those measured at `opt-level = 3` on 2026-12-08):

| Profile | Chunk | Java `byte[]` | Java direct `ByteBuffer` | Rust library | Rust binding core, in place |
|---|---|---|---|---|---|
| `empty_plaintext_signatures` (one `AES_CBC` layer) | 4 KiB | 698.2 | 715.7 | 794.2 | 790.3 |
| | 64 KiB | 735.3 | 752.8 | 797.6 | 791.2 |
| | 1 MiB | 738.8 | 750.5 | 795.0 | 777.9 |
| `nested_all_layer_kinds` | 4 KiB | 464.5 | 462.9 | 498.4 | 489.3 |
| | 64 KiB | 472.7 | 479.7 | 499.9 | 489.2 |
| | 1 MiB | 466.8 | 471.2 | 498.5 | 491.2 |

At 64 KiB, the wrapper costs 6 to 8 % against the Rust library, of which 1 to 2 % is the binding core: the JNI
calls, the copy of each output into a new Java array, and for `byte[]` chunks the copy into the native scratch
buffer.

Before that date the profile was `opt-level = "s"`, and the figures of 2026-12-08 were these:

| Profile | Chunk | Java `byte[]` | Java direct `ByteBuffer` | Rust library | Rust binding core, in place |
|---|---|---|---|---|---|
| `empty_plaintext_signatures` | 4 KiB | 388.2 | 390.1 | 536.7 | 530.7 |
| | 64 KiB | 398.3 | 399.2 | 537.6 | 531.8 |
| | 1 MiB | 390.8 | 399.2 | 536.6 | 529.3 |
| `nested_all_layer_kinds` | 4 KiB | 172.4 | 173.9 | 223.6 | 222.3 |
| | 64 KiB | 175.7 | 176.6 | 224.0 | 222.9 |
| | 1 MiB | 174.6 | 175.7 | 223.9 | 220.4 |

The gap was not the wrapper's: a DLL of that profile, with the C ABI edge added, driven from Python through `ctypes`
with 1 MiB chunks, gave 409.4 and 180.9 MiB/s, within 3 % of the Java figures. At `opt-level = "s"` the library
compiled into the DLL was slower than the one compiled into the benchmark binary. The switch to `opt-level = 3`
gave 1.9 times the throughput on one `AES_CBC` layer and 2.7 times on the nested profile. The profile's optimization
level is a choice of the native layer (design.md, implementation notes of the Java layer, "Task 4.12").
