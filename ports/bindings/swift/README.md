# Witness Angel flightbox encryptor for Swift

`WAFlightbox` creates Witness Angel cryptainers from Swift, for iOS 15 and macOS 12 apps. It is a thin Swift layer
over the C ABI of `ports/bindings/native_rust_ffi/` (header `include/wa_flightbox_ffi.h`), the native layer over the
Rust flightbox library of `ports/reimplementations/rust/` and its pure-Rust RustCrypto backend (OpenSpec change
`add-java-swift-flightbox-bindings`, design D13 to D15). The Swift layer holds no cryptographic code: the bytes are
those of the Rust library, which the tests check against the shared golden cases of
`ports/bindings/golden_parity_cases/`, and its cryptainers are decrypted by wacryptolib.

It has the feature set of the Rust library: steps 1 to 3 of the encryptor specification from a WA-CBOR device
profile, all payload and asymmetric ciphers, Shamir shared secrets, nested layers, inline or offloaded payloads fed
by chunks of any size, and both document formats. Device profiles are exported from a cryptoconf and a keystore
pool by `scripts/flightbox/export_device_profile.py`.

Library version: `0.1.0` (the `FlightboxLibrary.version` constant, which a test compares with this line).

Its API follows the names shared by every flightbox encryptor (capability `flightbox-encryptor-api`, OpenSpec change
`unify-flightbox-encryptor-apis`), in Swift's idioms: `init(inline:)` and `init(offloaded:)`, `encrypt(chunk:)`,
`finalizeCryptainer()`, `encryptPayloadInOneCall`, `CryptainerFiles.encryptToFiles`.

## Status

| Part | State |
|---|---|
| Swift sources, tests, trap lint | built and tested on macOS 27.3 (Apple Swift 6.4.4, 2026-12-19) and on Linux (Swift 6.4.3 on x86_64, and 6.4.4 on arm64, 2026-12-20; Swift 6 language mode, no warnings), including a Thread Sanitizer run and the wacryptolib decryption of the test outputs. With the API of `unify-flightbox-encryptor-apis`: 61 tests pass on Linux (Swift 6.4.3, x86_64, 2026-12-20), also under the Thread Sanitizer, with the trap lint, the retired API names check and the wacryptolib decryption |
| `build_xcframework.sh`, `apple/module.modulemap`, the XCFramework | built with Xcode 27.3, release and test-support; fails as it must on a missing slice and on another minimum OS |
| `swift test` on macOS, `xcodebuild` on an iOS simulator, the arm64 device link | pass for the API before `unify-flightbox-encryptor-apis`: 54 tests on macOS (arm64), also under the Thread Sanitizer, and on an iPhone 17 simulator (iOS 26.5); the device build links. To be run again with the current API. Not run on a physical iPhone |
| `host_tools/`, the command-line tool `wa_flightbox_encrypt_file_cli` | passes the interoperability suite, the comparison with the Rust tool and the decryption by wacryptolib on macOS 27.3 and on Linux (Ubuntu 24.04), both arm64 (2026-12-20); with the API of `unify-flightbox-encryptor-apis`, on Linux x86_64 (2026-12-20) |
| `PrivacyInfo.xcprivacy` | matches the symbol audit of the static libraries (`audit_required_reason_apis.py`) and of a linked app; Xcode's privacy report is blank, no data being collected (see the audit below) |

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
    try encryptor.finalizeCryptainer().write(to: cryptainerFile)
}
```

The Swift tests compile this example and run it (`ReadmeExampleTests.swift`, which also checks that the two copies
are the same).

## API

- **`DeviceProfile(cbor:limits:)`** loads a device profile from any contiguous bytes (`Data`, `[UInt8]`,
  `UnsafeRawBufferPointer`), read in place. A profile is immutable, shared freely, and not needed by the encryptors
  created from it. `limits` gives the limits it was loaded with. `close()` releases it early, idempotently, and
  `deinit` otherwise; creating an encryptor from a closed profile throws the wrong-state error, while the encryptors
  created before are not affected.
- **`CryptainerEncryptor`**:
  - `init(inline:metadata:options:)`, the payload ciphertext being stored in the cryptainer;
  - `init(offloaded:metadata:options:payloadSink:)`, the payload ciphertext being passed as `Data` to a throwing
    closure as it is produced;
  - `init(offloaded:metadata:options:payloadFileHandle:)`, the payload ciphertext being written to a `FileHandle`
    without a copy;
  - `encrypt(chunk:)`, for chunks of any length, read in place, `Data` slices included;
  - `finalizeCryptainer()`, which ends step 2, runs step 3, delivers the remaining payload ciphertext and returns a
    `FinishedCryptainer` (`document`, `documentFormat`, `cryptainerSuffix`, `write(to:)`);
  - `close()`, allowed in any state; `deinit` does the same. Both wipe the secrets of an unfinished cryptainer;
  - `documentFormat` and `isOffloaded`, which answer in every state, closed included;
  - `encryptPayloadInOneCall(profile:payload:metadata:options:)`, for a whole payload into an inline document.
- **`EncryptorLimits`** (`maxKeyCipherNestingDepth`, `maxCborNestingDepth`, `maxRsaModulusBits`) and
  **`EncryptorOptions`** (`documentFormat`, `payloadProcessingSliceSize`) are structs whose `init()` gives the
  defaults of the native layer (limits 8, 64 and 4096; Extended JSON and slices of 4096 bytes). The native layer
  checks their ranges.
- **Constants:** `DocumentFormat.cryptainerSuffix` (`.crypt.json`, `.crypt.cbor`) and `offloadedPayloadSuffix`
  (`.payload`).
- **`CryptainerMetadata`** is a `MetadataValue` tree (null, boolean, `Int64`, text, bytes, `UUID`, array, map with
  `String` keys), written with Swift literals, or WA-CBOR `Data` given as it is. Trees are encoded to deterministic
  WA-CBOR, the bytes of wacryptolib; every rule on metadata (a map at the top, no Extended JSON keyword map,
  nesting) is applied by the native layer. Of keys given twice in a literal, the last value is kept.
- **`CryptainerFiles`**:
  - `encryptToFiles` writes a cryptainer file, and its payload file when offloaded, into a directory from a
    basename and a payload source (a closure returning chunks, or a `FileHandle`), and returns an `EncryptedFiles`
    naming them (`cryptainerFile`, and `payloadFile`, nil for an inline cryptainer). The cryptainer file is named
    `cryptainerFileName(basename:format:)`, with `.payload` after it for the payload file. Files are created with
    `O_EXCL`: an existing file is never overwritten, the helper throwing the POSIX `EEXIST` error (an `NSError` of
    `NSPOSIXErrorDomain`) and leaving the file unchanged. The payload file is synchronized and closed before the
    cryptainer file is created. On any failure, the files created are removed;
  - `normalizedCryptainerBasename(_:)` removes a trailing `.crypt`, `.crypt.json` or `.crypt.cbor`, in any letter
    case, once: `Clip.CRYPT.JSON` gives `Clip`;
  - `cryptainerFileName(basename:format:)` appends the lowercase suffix of the format to the normalized basename:
    `Clip` and `Clip.CRYPT.JSON` both give `Clip.crypt.cbor` in WA-CBOR.
- **`FlightboxLibrary`**: `version`, the version of the Swift layer above, and `buildInformation`, a
  `BuildInformation` read from the native library: `implementation` (`swift`), `version`, `nativeLibraryVersion`
  (that of the Rust library), `backend` (`RUSTCRYPTO`), `documentFormats` (Extended JSON and WA-CBOR) and
  `testSupport` (false for the release libraries that apps link).

### Errors

Every error of the native layer is a `FlightboxError`, a `LocalizedError` with:
- `status`, a `FlightboxStatus` with one case per category of the native layer;
- `statusName` (such as `WA_STATUS_INVALID_PROFILE`) and `statusDescription`, those of the native layer;
- `location`, the faulty item of the profile or the metadata, empty when there is none.

Its text (`description`, `errorDescription`, hence `localizedDescription`) has the layout of every flightbox
implementation, `WA_STATUS_<NAME>: <description>`, followed by ` (at <location>)` when there is a location, such as
`WA_STATUS_UNSUPPORTED_FORMAT: <description> (at device_profile_format)`. The `: <detail>` part of that layout never
appears in Swift, which wraps no other error.

An error thrown by a caller's closure, file handle or payload source is propagated unchanged. An error of a closure
or file handle, or of the native layer other than an invalid argument, puts the encryptor in the failed state,
every later call then throwing the wrong-state error. No error of the library is reported by a trap: a lint
(`check_no_trapping_code.py`) refuses force unwraps, `try!`, `as!`, `fatalError`, `precondition` and `assert` in
`Sources/` and `host_tools/Sources/`.

A panic of the native layer is caught at the C ABI and reported as the internal-error status, the encryptor then refusing
every call. Two cases are not caught and abort the process: a second panic during the unwinding of a first one, and
the failure of a small allocation inside the Rust library (design D9). Only the buffers whose size comes from the
caller or from an input report an out-of-memory error.

### Threads and tasks

Every call is synchronous and CPU-bound, and runs on the caller's thread: move long encryptions off the main actor
yourself, with a detached task or a queue of the app. The layer starts no thread or task of its own. Profiles,
limits, options, metadata, errors and finished cryptainers are `Sendable`. An encryptor is `Sendable` too: its calls
are serialized by a lock, `close()` included, so that it can be created in one task, fed in a second and finished in
a third. A call made from inside its own payload closure throws the wrong-state error instead of deadlocking. A
profile can be closed from any thread: a creation already using it completes, and the native profile is released
after it.

## Building and testing

`build_and_test_swift_bindings.sh` builds and tests the layer on Linux or macOS; its header lists the steps and the
environment variables. On Linux it needs Rust through `rustup` (the toolchain of `ports/bindings/native_rust_ffi/`),
Swift 6.0 or later, and Python 3 for the lint and the decryption check:

```sh
bash ports/bindings/swift/build_and_test_swift_bindings.sh
```

On Linux the package uses `Sources/CWAFlightboxFFI/module.modulemap` over the committed header and links the
test-support static library that the script copies to `build/native/linux/test-support/`. On macOS it uses the
XCFrameworks of `build_xcframework.sh` (`build/xcframework/{release,test-support}/CWAFlightboxFFI.xcframework`),
`WA_FLIGHTBOX_FFI_VARIANT` choosing which one `Package.swift` declares.

The decryption check of the outputs, from the repository root, after a run of the script:

```sh
WA_BINDING_OUTPUTS_DIR=ports/bindings/swift/build/binding_outputs PYTHONPATH=src \
    python -m pytest ports/bindings/tests/test_binding_outputs_decryption.py
```

## Command-line tool

`host_tools/` is a separate Swift package, for macOS and Linux, holding `wa_flightbox_encrypt_file_cli`: it encrypts a
file with a device profile, through the public API above, with the options, messages, exit statuses and file rules of
the C, Rust, Go and Java tools of the same name (OpenSpec change `add-swift-flightbox-cli`). An app depending on
`WAFlightbox` gets nothing of it. It is a development and test tool, not one to distribute: it is linked to the
test-support native library, for one function that tells invalid metadata from a refused cryptainer. Its randomness is
still that of the operating system.

After a run of `build_and_test_swift_bindings.sh`, or on macOS of `build_xcframework.sh build`, which makes that library:

```sh
cd ports/bindings/swift/host_tools
export WA_FLIGHTBOX_FFI_VARIANT=test-support
swift build
"$(swift build --show-bin-path)/wa_flightbox_encrypt_file_cli" --help
```

For instance, `wa_flightbox_encrypt_file_cli -p profile.cbor --format cbor recording.mp4` writes
`recording.mp4.crypt.cbor` and `recording.mp4.crypt.cbor.payload`, and prints their paths. Device profiles come from
`scripts/flightbox/export_device_profile.py`.

`wa_flightbox_test_driver`, next to it, only has the subcommand `build-info`, by which the interoperability suite of
`ports/reimplementations/c-language/tests/interop` identifies the build; the suite skips the tests needing another one.
It prints `FlightboxLibrary.buildInformation` under the keys of every implementation (`implementation`, `version`,
`native_library_version`, `backend`, `document_formats`, `test_support`, true for this tool), with `subcommands` and
`status`.
As the Rust and Java tools, and unlike the C one, the tool gives a replaced file the default permissions.

## Privacy manifest

`Sources/WAFlightbox/PrivacyInfo.xcprivacy`, a resource of the `WAFlightbox` target, declares no tracking, no tracking
domain and no collected data, and one required-reason API category: file timestamps
(`NSPrivacyAccessedAPICategoryFileTimestamp`) with reason `C617.1`, for files inside the app's own containers.

The audit, made on 2026-12-08, compared what the static libraries link against with Apple's list ("Describing use
of required reason API"):

- **Libraries.** The static libraries of the five Apple targets of the XCFramework (`aarch64-apple-ios`,
  `aarch64-apple-ios-sim`, `x86_64-apple-ios`, `aarch64-apple-darwin`, `x86_64-apple-darwin`), built on a Windows
  host with the pinned toolchain (`cargo rustc -p wa_flightbox_ffi --release --locked --target ... --features c-abi
  --crate-type staticlib`, deployment targets iOS 15.0 and macOS 12.0). They were never linked.
- **Method.** `audit_required_reason_apis.py` reads the symbol tables with the `llvm-nm` of the Rust toolchain
  (`rustup component add llvm-tools`, LLVM 22, which reads every member of the archives; the LLVM 21 tools of the
  NDK and of Swift 6.4.3 could not read some `compiler_builtins` bitcode members). The system symbols of a library
  are its undefined symbols that no member defines: 60 to 64 per target. The script looks for the symbols of each
  category of the list, searches the Swift sources for the names of the APIs of the list, and fails when the
  manifest declares other categories than the ones found.
- **Result.** One hit, on every target: `fstat` (`fstat$INODE64` on `x86_64-apple-darwin`), of the file timestamp
  category. It comes from the Rust standard library, whose panic backtrace code opens and maps the app's own
  executable. The other system symbols are `malloc` and its family, `memcpy` and friends, `open`, `close`, `mmap`,
  `munmap`, `opendir`, `readdir_r`, `getcwd`, `getenv`, `write`, `writev`, `clock_gettime`, `sysctlbyname`,
  `pthread_*`, `dispatch_semaphore_*`, `_dyld_get_image_*`, `_Unwind_*`, `abort`, and the random generators
  `CCRandomGenerateBytes` (iOS) and `getentropy` (macOS); none of them is on Apple's list. No `stat`, `lstat`,
  `statfs`, `getattrlist` or `mach_absolute_time` is referenced, and the Swift sources use no user defaults, disk
  space, keyboard or file date API (the file helper uses `open`, `FileHandle` and `FileManager.removeItem`).

The audit was run again on macOS 27.3 on 2026-12-19, on the libraries of `build_xcframework.sh`, with the same result
(60 to 64 system symbols per target, `fstat` the only hit), and completed with a linked app: a minimal SwiftUI app using
the package, archived by `xcodebuild archive` for arm64 iOS (Xcode 27.3, Release, unsigned).

- The executable imports one symbol of Apple's list, `fstat`, and `clock_gettime`, which the list does not name.
- `fstat` has one call site. The debug symbols give `std::fs::File::metadata`, called by `mmap` in
  `std::backtrace_rs::symbolize::gimli`: the panic backtrace code, which maps the images of the process and their debug
  files. This is the use that the manifest declares.
- `PrivacyInfo.xcprivacy` is in the app, in `WAFlightbox_WAFlightbox.bundle`.

The limits that stay:

- Xcode's privacy report (Organizer, Generate Privacy Report), generated from the archive on 2026-12-20, is a blank
  page. Apple describes it as a summary of the collected data, and the manifest declares none, which is the likely
  reason. It shows nothing about required-reason APIs, so it cannot replace this audit;
- `C617.1` covers files of the app's containers; whether Apple counts the app's own bundle among them is not verified;
- `clock_gettime` is what the standard library uses for `Instant`. If Apple ever counts it as the system boot time
  category, reason `35F9.1` (measuring time elapsed within the app) is to be added;
- the list changes, and the script holds the list as read on 2026-12-08.

To run the audit again on the libraries of a build (`rustup component add llvm-tools` gives `llvm-nm`; fat libraries are split with `lipo -thin` first):

```sh
python -I ports/bindings/swift/audit_required_reason_apis.py --nm "$(rustc --print sysroot)/lib/rustlib/<host>/bin/llvm-nm"     path/to/libwa_flightbox_ffi.a ...
```

## Licence

As stated in `ports/bindings/README.md`: an app linking the native library statically is a combined work under the
GPL-2.0-or-later, and App Store apps need another licence from the copyright holder.
