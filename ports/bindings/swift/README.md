# Witness Angel flightbox encryptor for Swift

`WAFlightbox` creates Witness Angel cryptainers from Swift, for iOS 15 and macOS 12 apps. It is a thin Swift layer
over the C ABI of `ports/bindings/native_rust_ffi/` (header `include/wa_flightbox_ffi.h`), the native layer over the
Rust flightbox library of `ports/reimplementations/rust/` and its pure-Rust RustCrypto backend (OpenSpec change
`add-java-swift-flightbox-bindings`, design D13 to D15). The Swift layer holds no cryptographic code: the bytes are
those of the Rust library, which the tests check against the shared golden cases of
`ports/bindings/golden_parity_cases/`, and its cryptainers are decrypted by wacryptolib.

It has the feature set of the Rust library: steps 1 to 3 of the encryptor specification from a WA-CBOR device
profile, all payload and asymmetric ciphers, Shamir shared secrets, nested layers, inline or offloaded payloads or
flightbox files (see "Flightbox files"), fed by chunks of any size, and both document formats. Device profiles are exported from a cryptoconf and a keystore
pool by `scripts/flightbox/export_device_profile.py`.

Library version: `0.1.0` (the `FlightboxLibrary.version` constant, which a test compares with this line).

Its API follows the names shared by every flightbox encryptor (capability `flightbox-encryptor-api`, OpenSpec change
`unify-flightbox-encryptor-apis`), in Swift's idioms: `init(inline:)`, `init(offloaded:)` and `init(flightboxFile:)`,
`encrypt(chunk:)`, `finalizeCryptainer()`, `encryptPayloadInOneCall`, `CryptainerFiles.encryptToFiles`.

## Status

| Part | State |
|---|---|
| Swift sources, tests, trap lint | built and tested on macOS 27.3 (Apple Swift 6.4.4, 2026-12-19) and on Linux (Swift 6.4.3 on x86_64, and 6.4.4 on arm64, 2026-12-20; Swift 6 language mode, no warnings), including a Thread Sanitizer run and the wacryptolib decryption of the test outputs. With the API of `unify-flightbox-encryptor-apis`: 61 tests pass on Linux (Swift 6.4.3, x86_64, 2026-12-20), also under the Thread Sanitizer, with the trap lint, the retired API names check and the wacryptolib decryption |
| `build_xcframework.sh`, `apple/module.modulemap`, the XCFramework | built with Xcode 27.3, release and test-support; fails as it must on a missing slice and on another minimum OS |
| `swift test` on macOS, `xcodebuild` on an iOS simulator, the arm64 device link | pass for the API before `unify-flightbox-encryptor-apis`: 54 tests on macOS (arm64), also under the Thread Sanitizer, and on an iPhone 17 simulator (iOS 26.5); the device build links. With the current API (`unify-flightbox-encryptor-apis`, flightbox files), `WA_REQUIRE_ALL_STEPS=1 tox -e swift_flightbox` passes all 15 steps on macOS 27.3 (Xcode 27.3, Swift 6.4.4, arm64, 2026-12-23): 85 tests on macOS, also under the Thread Sanitizer, and on an iPhone 17 simulator (iOS 26.5), the device build linking |
| The tests on a physical iPhone (`device_test_host/`) | **pass on an iPhone SE (2nd generation, model iPhone12,8) with iOS 26.6.1: 85 tests in 11 suites, built with Xcode 27.3 and Swift 6.4.4 (2026-12-23)**, by the host application of [`device_test_host/`](device_test_host/README.md), Xcode not running the tests of a Swift package on a device without one |
| `host_tools/`, the command-line tool `wa_flightbox_encrypt_file_cli` | passes the interoperability suite, the comparison with the Rust tool and the decryption by wacryptolib on macOS 27.3 and on Linux (Ubuntu 24.04), both arm64 (2026-12-20); with the API of `unify-flightbox-encryptor-apis`, on Linux x86_64 (2026-12-20, and with flightbox files on 2026-12-23), and its tests on macOS 27.3 through `tox -e swift_flightbox` (2026-12-23), `renamex_np` included |
| Flightbox files (OpenSpec change `generalize-flightbox-file-format`): `init(flightboxFile:)`, the `.flightboxFile` layout of `CryptainerFiles`, `--format flightbox` of the tool | built and tested on Linux (Swift 6.4.3, x86_64, Ubuntu 24.04 in WSL, 2026-12-21, run again on 2026-12-23 with 85 tests; Swift 6 language mode, no warnings): `build_and_test_swift_bindings.sh` passes every step that applies there: the tests, the 69 golden cases among them with the whole file of the 21 flightbox ones, also under the Thread Sanitizer; the host tools' tests; the decryption by wacryptolib of the flightbox files of the tests and of the tool, whose messages are compared with those of the Rust tool; and the interoperability suite, flightbox tests included. On Apple platforms (2026-12-23, see the rows above), `WA_REQUIRE_ALL_STEPS=1 tox -e swift_flightbox` passes all its steps on macOS 27.3, and the tests pass on an iOS simulator and on a physical iPhone. The `renamex_np` path of `CryptainerFiles` and of the tool runs on macOS, Linux taking the `link()` path; this run found and fixed names created in NFD instead of NFC, Foundation's URL builders decomposing them, so `CryptainerFiles` now joins its paths as strings |
| `PrivacyInfo.xcprivacy` | matches the symbol audit of the static libraries (`audit_required_reason_apis.py`) and of a linked app, and the scan of the Swift sources (`--sources-only`, run by `build_and_test_swift_bindings.sh` on every host), which finds the `lstat` call of the file helper, in the file timestamp category the manifest declares (Linux, 2026-12-28); Xcode's privacy report is blank, no data being collected (see the audit below) |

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
  - `init(flightboxFile:metadata:options:fileHandle:)` and `init(flightboxFile:metadata:options:write:commit:)`, a
    whole flightbox file being written to a `FileHandle` or passed to a write closure (see "Flightbox files");
  - `encrypt(chunk:)`, for chunks of any length, read in place, `Data` slices included;
  - `finalizeCryptainer()`, which ends step 2, runs step 3, delivers the remaining payload ciphertext and returns a
    `FinishedCryptainer` (`document`, `documentFormat`, `cryptainerSuffix`, `write(to:)`); for a flightbox file, the
    document is the tail of the file, already written, and `cryptainerSuffix` is `.flightbox`;
  - `close()`, allowed in any state; `deinit` does the same. Both wipe the secrets of an unfinished cryptainer;
  - `documentFormat`, `isOffloaded` and `isFlightboxFile`, which answer in every state, closed included (WA-CBOR,
    true and true for a flightbox file encryptor);
  - `encryptPayloadInOneCall(profile:payload:metadata:options:)`, for a whole payload into an inline document.
- **`EncryptorLimits`** (`maxKeyCipherNestingDepth`, `maxCborNestingDepth`, `maxRsaModulusBits`) and
  **`EncryptorOptions`** (`documentFormat`, `payloadProcessingSliceSize`) are structs whose `init()` gives the
  defaults of the native layer (limits 8, 64 and 4096; Extended JSON and slices of 4096 bytes). The native layer
  checks their ranges.
- **Constants:** `DocumentFormat.cryptainerSuffix` (`.crypt.json`, `.crypt.cbor`), `offloadedPayloadSuffix`
  (`.payload`), `flightboxFileSuffix` (`.flightbox`) and `temporaryFileSuffix` (`~`, appended to the name of a
  flightbox file while it is written).
- **`CryptainerMetadata`** is a `MetadataValue` tree (null, boolean, `Int64`, text, bytes, `UUID`, array, map with
  `String` keys), written with Swift literals, or WA-CBOR `Data` given as it is. Trees are encoded to deterministic
  WA-CBOR, the bytes of wacryptolib; every rule on metadata (a map at the top, no Extended JSON keyword map,
  nesting) is applied by the native layer. Of keys given twice in a literal, the last value is kept.
- **`CryptainerFiles`**:
  - `encryptToFiles` writes the files of a `CryptainerLayout` into a directory from a basename and a payload source
    (a closure returning chunks, or a `FileHandle`), and returns an `EncryptedFiles` naming them (`cryptainerFile`,
    and `payloadFile`, nil but for the offloaded layout). The layout is `.inline`, a cryptainer file named
    `cryptainerFileName(basename:format:)`; `.offloaded`, the same with its payload file, `.payload` after its name;
    or `.flightboxFile`, a single flightbox file named `flightboxFileName(basename:)` (see "Flightbox files"); it
    replaces the `offloaded:` parameter of earlier versions. The basename is converted to Unicode NFC (CLI
    specification section 2.5) and the directory used as given; the names reach the file system as these bytes, not
    through Foundation's file system representation, which decomposes them on Apple systems. A basename that is not
    a file name, its normalized form (below) being empty, `.` or `..`, or holding a `/` or a NUL anywhere, whatever
    follows them (a combining mark included, the check being on the UTF-8 bytes), is refused with the
    invalid-argument error before any file is created. Files are created with
    `O_EXCL`: an existing file is never overwritten, the helper throwing the POSIX `EEXIST` error (an `NSError` of
    `NSPOSIXErrorDomain`) and leaving the file unchanged. The payload file is synchronized and closed before the
    cryptainer file is created. On any failure, the files created are removed;
  - `normalizedCryptainerBasename(_:)` converts the basename to Unicode NFC, then removes a trailing `.crypt`,
    `.crypt.json`, `.crypt.cbor` or `.flightbox`, in any letter case, once: `Clip.CRYPT.JSON` and `Clip.FlightBox` give
    `Clip`;
  - `cryptainerFileName(basename:format:)` appends the lowercase suffix of the format to the normalized basename:
    `Clip` and `Clip.CRYPT.JSON` both give `Clip.crypt.cbor` in WA-CBOR;
  - `flightboxFileName(basename:)` appends `.flightbox` to the normalized basename: `Clip`, `Clip.CRYPT` and
    `Clip.FlightBox` all give `Clip.flightbox`.
- **`FlightboxLibrary`**: `version`, the version of the Swift layer above, and `buildInformation`, a
  `BuildInformation` read from the native library: `implementation` (`swift`), `version`, `nativeLibraryVersion`
  (that of the Rust library), `backend` (`RUSTCRYPTO`), `documentFormats` (Extended JSON and WA-CBOR) and
  `testSupport` (false for the release libraries that apps link).

### Flightbox files

A flightbox file (`.flightbox`, `docs/specifications/flightbox_file_format.md`) holds a whole cryptainer, its payload
ciphertext included, in a form that stays readable when the recording is interrupted: a 12-byte label, a head
document with the wrapped keys (`STARTED`), one chunk item per chunk call that produced ciphertext, and a tail
document (`FINISHED`), the offloaded WA-CBOR cryptainer of the same encryption. Its documents are WA-CBOR only:
`init(flightboxFile:...)` uses WA-CBOR whatever the document format of its options (Swift cannot tell an explicit
Extended JSON from the default of `EncryptorOptions()`), and its `documentFormat` is WA-CBOR.

The encryptor writes the file itself, in order, to its destination, and **commits** it, asking the storage device to
hold every byte written so far, at the two points of section 5.1 of the format:

1. the creation writes the label and the head, then commits, before it returns: the wrapped keys are on the storage
   device before any ciphertext;
2. each `encrypt(chunk:)` writes at most one chunk item, and does not commit;
3. `finalizeCryptainer()` writes the last chunk item and the tail, then commits, before it returns.

With `init(flightboxFile:...fileHandle:)`, the bytes are written to the handle at its offset, without a copy, and a
commit is `synchronize()`; the handle is never closed. With `init(flightboxFile:...write:commit:)`, the bytes are
passed as `Data` to `write`, and a commit is a call of `commit`, which does `fsync()` or its equivalent (a closure
doing nothing for a destination without one). A refused creation (metadata, options, a closed profile) writes nothing.
An error of the handle or of a closure is thrown as the sink write failure error, whose `underlyingError` is that
error, by the call during which it happened (the creation included, which then gives no encryptor); the encryptor is
then failed, writing nothing more, every later call throwing the wrong-state error.

Until it is finished, the file is written under its final name followed by `temporaryFileSuffix` (`~`), then renamed.
`CryptainerFiles.encryptToFiles` with the `.flightboxFile` layout does all of it:
- it refuses an existing `<basename>.flightbox`, and an existing `<basename>.flightbox~` (the leftover of an
  unfinished recording, which it leaves unchanged), with `EEXIST`, before reading the source;
- the first write of the encryptor creates `<basename>.flightbox~` with `O_EXCL`, so that a refused creation leaves no
  file; it is synchronized after the head, before the source is first read, and after the tail;
- it then renames it to `<basename>.flightbox` without replacing a file that another program may have created
  meanwhile (`EEXIST`, that file being left unchanged): with `renamex_np` and `RENAME_EXCL` on Apple systems, and on
  Linux, whose `renameat2` the Swift Glibc module does not declare, or where `renamex_np` is not supported, with a hard
  link to the final name, which fails if it exists, then the removal of the temporary name. On a file system without
  hard links, the absence of the final file is checked, then the file renamed: a file created there between both steps
  would be replaced;
- it then synchronizes the directory;
- on any failure, it removes `<basename>.flightbox~` if it created it (and `<basename>.flightbox` if only the
  synchronization of the directory failed), and throws the error unchanged: the errors of its temporary file are those
  of the other layouts, not the sink write failure error.

```swift
import Foundation
import WAFlightbox

func recordFlightboxFile(profileBytes: Data, chunks: [Data], directory: URL) throws -> URL {
    let profile = try DeviceProfile(cbor: profileBytes)
    var remainingChunks = chunks.makeIterator()
    let files = try CryptainerFiles.encryptToFiles(
        profile: profile,
        metadata: ["device_id": "fb-07"],
        layout: .flightboxFile,  // WA-CBOR documents
        directory: directory,
        basename: "recording"
    ) {
        remainingChunks.next()
    }
    return files.cryptainerFile  // .../recording.flightbox
}
```

The Swift tests compile and run this example too. wacryptolib reads the file, finished or interrupted, with
`read_flightbox_file` and `load_cryptainer_from_filesystem`.

### Errors

Every error of the native layer is a `FlightboxError`, a `LocalizedError` with:
- `status`, a `FlightboxStatus` with one case per category of the native layer;
- `statusName` (such as `WA_STATUS_INVALID_PROFILE`) and `statusDescription`, those of the native layer;
- `location`, the faulty item of the profile or the metadata, empty when there is none.

Its text (`description`, `errorDescription`, hence `localizedDescription`) has the layout of every flightbox
implementation, `WA_STATUS_<NAME>: <description>`, followed by ` (at <location>)` when there is a location, such as
`WA_STATUS_UNSUPPORTED_FORMAT: <description> (at device_profile_format)`. The `: <detail>` part of that layout never
appears in Swift: the only error it wraps, that of the destination of a flightbox file encryptor, is given by
`underlyingError` alone.

An error thrown by a caller's closure, file handle or payload source is propagated unchanged, except those of the
destination of a flightbox file encryptor, thrown as the sink write failure error with the original error as its
`underlyingError` (`FlightboxError.underlyingError`, nil otherwise; equality and the text of the error ignore it). An
error of a closure or file handle, or of the native layer other than an invalid argument, puts the encryptor in the
failed state,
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
Swift 6.0 or later, and Python 3.11 or later for the lockfile comparison, the lint, the audit of the Swift sources
and the decryption check:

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
file with a device profile, through the public API above, with the options, messages and exit statuses of the C,
Rust, Go and Java tools of the same name, and the file rules of the C tool apart from the Swift rows of section 7 of
the CLI specification (OpenSpec change `add-swift-flightbox-cli`). An app depending on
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
`recording.mp4.crypt.cbor` and `recording.mp4.crypt.cbor.payload`, and prints their paths; the last component of
the output basename is converted to Unicode NFC first, as in the tools of the other languages. Device profiles come from
`scripts/flightbox/export_device_profile.py`.

`--format flightbox` (in any letter case) writes a single flightbox file, `recording.mp4.flightbox`, and prints its
path alone (section 3 of `docs/flightbox_specifications/flightbox_cli_specification.md`): the encryptor writes it
into `recording.mp4.flightbox~`, created by its first write with the permissions `0644` narrowed by the umask (with
`--force`, exactly those of the regular file it replaces), and flushed then synchronized at each of its commits; the file is then closed, and renamed. Without `--force`, both names
are refused when anything exists there (a dangling symbolic link included), and the renaming never replaces a file
(`renamex_np` with `RENAME_EXCL` on Apple systems; elsewhere, or where a file system does not support it, a hard link,
then the removal of the temporary name; a check then a renaming where hard links fail). With `--force`,
a leftover `~` file is removed first, and an existing flightbox file is replaced by the renaming, the new file having
had the permissions of a replaced regular file from its creation on. The directory is then synchronized. On failure, the `~` file created by
the run is removed. `--bundle` has no effect then, and a `.payload` file next to the flightbox file is neither
refused nor removed.

`wa_flightbox_test_driver`, next to it, only has the subcommand `build-info`, by which the interoperability suite of
`ports/reimplementations/c-language/tests/interop` identifies the build; the suite skips the tests needing another one.
It prints `FlightboxLibrary.buildInformation` under the keys of every implementation (`implementation`, `version`,
`native_library_version`, `backend`, `document_formats`, `test_support`, true for this tool), with `subcommands` and
`status`.

As in C, a flightbox file replaced with `--force` keeps the permission bits of the regular file it replaces. As in
Java, and unlike C, Go and Rust, the cryptainer and payload files of the cryptainer formats are created with `0666`
narrowed by the umask, without keeping the permissions of a replaced file (section 7 of the CLI specification).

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
  category of the list, searches the Swift sources for the names of the APIs of the list and for the calls of its C
  functions (such as `lstat(path, &information)`), and fails when the manifest declares other categories than the
  ones found. With `--sources-only`, it searches the Swift sources alone, on any host, and fails only when a category
  found there is not declared; `build_and_test_swift_bindings.sh` runs it on every host, after its `--self-test`.
- **Result.** One hit, on every target: `fstat` (`fstat$INODE64` on `x86_64-apple-darwin`), of the file timestamp
  category. It comes from the Rust standard library, whose panic backtrace code opens and maps the app's own
  executable. The other system symbols are `malloc` and its family, `memcpy` and friends, `open`, `close`, `mmap`,
  `munmap`, `opendir`, `readdir_r`, `getcwd`, `getenv`, `write`, `writev`, `clock_gettime`, `sysctlbyname`,
  `pthread_*`, `dispatch_semaphore_*`, `_dyld_get_image_*`, `_Unwind_*`, `abort`, and the random generators
  `CCRandomGenerateBytes` (iOS) and `getentropy` (macOS); none of them is on Apple's list. No `stat`, `lstat`,
  `statfs`, `getattrlist` or `mach_absolute_time` is referenced by the libraries.
- **Swift sources.** They call one C function of the list, `lstat`, of the file timestamp category: the file helper
  (`pathIsTaken` in `CryptainerFiles.swift`) uses it to refuse taken names before writing a flightbox file, and before
  renaming it where hard links fail, reading no file date; the manifest declares that category already. They use no
  user defaults, disk space, keyboard or file date API (the source scan of 2026-12-28, `--sources-only`; the file
  helper otherwise uses `open`, `FileHandle` and `FileManager.removeItem`).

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

and on the Swift sources alone, on any host:

```sh
python -I ports/bindings/swift/audit_required_reason_apis.py --sources-only
```

## Licence

As stated in `ports/bindings/README.md`: an app linking the native library statically is a combined work under the
GPL-2.0-or-later, and App Store apps need another licence from the copyright holder.
