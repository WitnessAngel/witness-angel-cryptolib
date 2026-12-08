# Witness Angel flightbox encryptor for Java and Kotlin

`org.witnessangel.flightbox` creates Witness Angel cryptainers from Java or Kotlin, on Android (API 24 and later) and
on desktop or server JVMs (Java 11 and later). It is a thin Java wrapper over the JNI edge of `bindings/rust_ffi/`,
the native layer over the Rust flightbox library of `reimplementations/rust/` and its pure-Rust RustCrypto backend
(OpenSpec change `add-java-swift-flightbox-bindings`, design D2, D10 and D11). The wrapper holds no cryptographic
code: the bytes are those of the Rust library, which the tests check against the shared golden cases of
`bindings/golden_cases/`, and its cryptainers are decrypted by wacryptolib.

This README is incomplete: the installation, the Java example, threading, exceptions, reclamation and the Android
notes of task 8.2 are still to be written. The Javadoc of the classes covers the API meanwhile.

## Status

| Part | State |
|---|---|
| `flightbox` (the JAR), `flightbox-test-support`, `flightbox-natives-desktop` | built and tested on Windows x86_64 (2026-12-08): JDK 11, JDK 25, `-Xcheck:jni`, and the release library |
| `flightbox-android` (the AAR) | built, with Android lint and the 16 KB alignment check; run in the R8 release build of `android-test-app` |
| `kotlin-usage-check` | the Kotlin example below, compiled with warnings as errors and run, and the nullness check |
| `android-test-app` | the instrumented tests pass on API 24 and on an API 36 16 KB page emulator (2026-12-08), driven by hand with `adb`, and the R8 release build creates a cryptainer on both |
| `flightbox-host-tools` | build script only |

## Building and testing

The native libraries come from `bindings/rust_ffi/build_native_libraries.sh` (both platforms at once, since a build
of one platform empties the output directory of its variant), or from `WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR`. Gradle
runs on JDK 17 or later, and finds JDK 11, 21 and 25 installed on the machine (`org.gradle.java.installations.paths`
in the `gradle.properties` of `GRADLE_USER_HOME`); it never downloads one. The Android modules are configured only
when an Android SDK is found (`ANDROID_HOME`, `ANDROID_SDK_ROOT` or `local.properties`).

```sh
bindings/rust_ffi/build_native_libraries.sh build --android --desktop
cd bindings/java
./gradlew :flightbox:check                 # the JVM tests on JDK 11, JDK 25, under -Xcheck:jni, and on the release library
./gradlew :kotlin-usage-check:check        # the Kotlin example and the nullness check
./gradlew :flightbox-android:check         # the AAR, Android lint and the packaged library checks (Android SDK needed)
./gradlew resolveAndLockAll --write-locks  # after a version change in gradle/libs.versions.toml
```

With `WA_BINDING_OUTPUTS_DIR` set, the tests keep the cryptainers they make with OS randomness, with a
`manifest.json` per test task, for `bindings/tests/test_binding_outputs_decryption.py`.

JDK 24 and later print a warning when a library loads native code, unless native access is enabled: run the
application with `--enable-native-access=ALL-UNNAMED`, or put `Enable-Native-Access: ALL-UNNAMED` in the manifest of
an executable JAR.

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
                    val cryptainer = encryptor.finish()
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

## Benchmark

`./gradlew :flightbox:benchmarkChunkEncryption` (task 4.12) creates offloaded encryptors with the default options
(Extended JSON, 4096-byte slices), feeds them 64 MiB in chunks of 4 KiB, 64 KiB and 1 MiB, and finishes them, the
payload ciphertext going to a stream that only counts it. Each figure is the best of 7 runs after 2 warm-up runs, in
MiB/s, on Windows 11 with an AMD Ryzen 7 7700X, on 2026-12-08, JDK 25 (JDK 11 gave the same figures within 4 %).
The Rust columns are those of `cargo bench --bench chunk_encryption_overhead` in `bindings/rust_ffi/` (task 3.11),
run the same day: the Rust library directly, and the binding core reading the chunk in place.

With the release profile of the native layer (`opt-level = "s"`):

| Profile | Chunk | Java `byte[]` | Java direct `ByteBuffer` | Rust library | Rust binding core, in place |
|---|---|---|---|---|---|
| `empty_plaintext_signatures` (one `AES_CBC` layer) | 4 KiB | 388.2 | 390.1 | 536.7 | 530.7 |
| | 64 KiB | 398.3 | 399.2 | 537.6 | 531.8 |
| | 1 MiB | 390.8 | 399.2 | 536.6 | 529.3 |
| `nested_all_layer_kinds` | 4 KiB | 172.4 | 173.9 | 223.6 | 222.3 |
| | 64 KiB | 175.7 | 176.6 | 224.0 | 222.9 |
| | 1 MiB | 174.6 | 175.7 | 223.9 | 220.4 |

The gap is not the wrapper's: a DLL of the same profile, with the C ABI edge added, driven from Python through
`ctypes` with 1 MiB chunks, gave 409.4 and 180.9 MiB/s, within 3 % of the Java figures. At `opt-level = "s"` the library compiled into the DLL is
slower than the one compiled into the benchmark binary. At `opt-level = 3` both are faster, and agree:

| Profile | Chunk | Java `byte[]` | Java direct `ByteBuffer` | Rust library | Rust binding core, in place |
|---|---|---|---|---|---|
| `empty_plaintext_signatures` | 4 KiB | 718.6 | 723.2 | 794.2 | 790.3 |
| | 64 KiB | 744.0 | 756.8 | 797.6 | 791.2 |
| | 1 MiB | 738.9 | 752.1 | 795.0 | 777.9 |
| `nested_all_layer_kinds` | 4 KiB | 465.8 | 469.0 | 498.4 | 489.3 |
| | 64 KiB | 477.2 | 476.9 | 499.9 | 489.2 |
| | 1 MiB | 462.6 | 472.7 | 498.5 | 491.2 |

At 64 KiB, the wrapper then costs 5 to 7 % against the Rust library, of which 1 to 2 % is the binding core: the JNI
calls, the copy of each output into a new Java array, and for `byte[]` chunks the copy into the native scratch
buffer. The release profile's optimization level is a choice of the native layer (design.md, implementation notes
of the Java layer, "Task 4.12").
