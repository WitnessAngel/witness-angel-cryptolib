# Witness Angel flightbox encryptor for Swift

`WAFlightbox` creates Witness Angel cryptainers from Swift, for iOS 15 and macOS 12 apps. It is a thin Swift layer
over the C ABI of `bindings/rust_ffi/` (header `include/wa_flightbox_ffi.h`), the native layer over the Rust
flightbox library of `reimplementations/rust/` and its pure-Rust RustCrypto backend (OpenSpec change
`add-java-swift-flightbox-bindings`, design D13 to D15). The Swift layer holds no cryptographic code: the bytes are
those of the Rust library, which the tests check against the shared golden cases of `bindings/golden_cases/`, and
its cryptainers are decrypted by wacryptolib.

It has the feature set of the Rust library: steps 1 to 3 of the encryptor specification from a WA-CBOR device
profile, all payload and asymmetric ciphers, Shamir shared secrets, nested layers, inline or offloaded payloads fed
by chunks of any size, and both document formats. Device profiles are exported from a cryptoconf and a keystore
pool by `scripts/flightbox/export_device_profile.py`.

## Status

| Part | State |
|---|---|
| Swift sources, tests, trap lint | built and tested on Linux (Swift 6.4.3, Swift 6 language mode, no warnings), including a Thread Sanitizer run and the wacryptolib decryption of the test outputs |
| `build_xcframework.sh`, `apple/module.modulemap`, the XCFramework | written, never run: no macOS host was available (2026-11-23); only the minimum OS check was run, off a Mac |
| `swift test` on macOS, `xcodebuild` on an iOS simulator, the arm64 device link | never run |
| `PrivacyInfo.xcprivacy` | written from a symbol audit of static libraries built off a Mac and never linked; never validated by Xcode |

Linux is where the layer is developed and tested, not a platform it is delivered for.

## Usage

```swift
import Foundation
import WAFlightbox

func encryptRecording(profileBytes: Data, chunks: [Data], payloadFile: FileHandle,
                      cryptainerFile: FileHandle) throws {
    let profile = try DeviceProfile(cbor: profileBytes)
    let encryptor = try CryptainerEncryptor(
        offloaded: profile,
        metadata: ["device_id": "fb-07", "sequence": 42, "session": .uuid(UUID())],
        options: EncryptorOptions(documentFormat: .cbor),
        payloadFileHandle: payloadFile
    )
    defer { encryptor.close() }
    for chunk in chunks {
        try encryptor.encrypt(chunk: chunk)
    }
    try encryptor.finish().write(to: cryptainerFile)
}
```

The Swift tests compile this example and run it (`ReadmeExampleTests.swift`, which also checks that the two copies
are the same).

## API

- **`DeviceProfile(cbor:limits:)`** loads a device profile from any contiguous bytes (`Data`, `[UInt8]`,
  `UnsafeRawBufferPointer`), read in place. A profile is immutable, shared freely, and not needed by the encryptors
  created from it.
- **`CryptainerEncryptor`**:
  - `init(inline:metadata:options:)`, the payload ciphertext being stored in the cryptainer;
  - `init(offloaded:metadata:options:payloadSink:)`, the payload ciphertext being passed as `Data` to a throwing
    closure as it is produced;
  - `init(offloaded:metadata:options:payloadFileHandle:)`, the payload ciphertext being written to a `FileHandle`
    without a copy;
  - `encrypt(chunk:)`, for chunks of any length, read in place, `Data` slices included;
  - `finish()`, which ends step 2, runs step 3, delivers the remaining payload ciphertext and returns a
    `FinishedCryptainer` (`document`, `documentFormat`, `cryptainerSuffix`, `write(to:)`);
  - `close()`, allowed in any state; `deinit` does the same. Both wipe the secrets of an unfinished cryptainer;
  - `encryptInOneCall(profile:payload:metadata:options:)`, for a whole payload into an inline document.
- **`EncryptorLimits`** and **`EncryptorOptions`** are structs whose `init()` gives the defaults of the native
  layer (limits 8, 64 and 4096; Extended JSON and slices of 4096 bytes). The native layer checks their ranges.
- **`CryptainerMetadata`** is a `MetadataValue` tree (null, boolean, `Int64`, text, bytes, `UUID`, array, map with
  `String` keys), written with Swift literals, or WA-CBOR `Data` given as it is. Trees are encoded to deterministic
  WA-CBOR, the bytes of wacryptolib; every rule on metadata (a map at the top, no Extended JSON keyword map,
  nesting) is applied by the native layer. Of keys given twice in a literal, the last value is kept.
- **`CryptainerFiles.encryptToFiles`** writes a cryptainer file, and its payload file when offloaded, into a
  directory from a basename and a payload source (a closure returning chunks, or a `FileHandle`): a trailing
  `.crypt`, `.crypt.json` or `.crypt.cbor` of the basename, in any letter case, is replaced by the lowercase suffix
  of the format, with `.payload` after it for the payload file; files are created with `O_EXCL`, never
  overwriting; the payload file is synchronized and closed before the cryptainer file is created; on any failure,
  the files created are removed.

### Errors

Every error of the native layer is a `FlightboxError`, a `LocalizedError` with:
- `status`, a `FlightboxStatus` with one case per category of the native layer;
- `statusName` (such as `WA_STATUS_INVALID_PROFILE`) and `statusDescription`, those of the native layer;
- `location`, the faulty item of the profile or the metadata, empty when there is none.

An error thrown by a caller's closure, file handle or payload source is propagated unchanged. An error of a closure
or file handle, or of the native layer other than an invalid argument, puts the encryptor in the failed state,
every later call then throwing the wrong-state error. No error of the library is reported by a trap: a lint
(`check_no_trapping_code.py`) refuses force unwraps, `try!`, `as!`, `fatalError`, `precondition` and `assert` in
`Sources/`.

### Threads and tasks

Every call is synchronous and CPU-bound, and runs on the caller's thread: move long encryptions off the main actor
yourself, with a detached task or a queue of the app. The layer starts no thread or task of its own. Profiles,
limits, options, metadata, errors and finished cryptainers are `Sendable`. An encryptor is `Sendable` too: its calls
are serialized by a lock, `close()` included, so that it can be created in one task, fed in a second and finished in
a third. A call made from inside its own payload closure throws the wrong-state error instead of deadlocking.

## Building and testing

`build_and_test_swift_bindings.sh` builds and tests the layer on Linux or macOS; its header lists the steps and the
environment variables. On Linux it needs Rust through `rustup` (the toolchain of `bindings/rust_ffi/`), Swift 6.0 or
later, and Python 3 for the lint and the decryption check:

```sh
bash bindings/swift/build_and_test_swift_bindings.sh
```

On Linux the package uses `Sources/CWAFlightboxFFI/module.modulemap` over the committed header and links the
test-support static library that the script copies to `build/native/linux/test-support/`. On macOS it would use the
XCFrameworks of `build_xcframework.sh` (`build/xcframework/{release,test-support}/CWAFlightboxFFI.xcframework`),
`WA_FLIGHTBOX_FFI_VARIANT` choosing which one `Package.swift` declares; this path has never been run.

The decryption check of the outputs, from the repository root, after a run of the script:

```sh
WA_BINDING_OUTPUTS_DIR=bindings/swift/build/binding_outputs PYTHONPATH=src \
    python -m pytest bindings/tests/test_binding_outputs_decryption.py
```

## Privacy manifest

`Sources/WAFlightbox/PrivacyInfo.xcprivacy` declares no tracking and no collected data, and the file timestamp API
category with reason `C617.1`: the native library references `fstat` through the Rust standard library. The audit
behind it read the undefined symbols of static libraries built off a Mac (design, Implementation notes of the Swift
layer); it is to be redone on the libraries of an Xcode build, with Xcode's privacy report.

## Licence

As stated in `bindings/README.md`: an app linking the native library statically is a combined work under the
GPL-2.0-or-later, and App Store apps need another licence from the copyright holder.
