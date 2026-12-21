// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

/// A finished cryptainer: its serialized document and its format. For a flightbox file encryptor, the document is
/// the tail of the file, already written to its destination, in WA-CBOR.
public struct FinishedCryptainer: Sendable, Equatable {
    /// The cryptainer document, in `documentFormat`; for a flightbox file, its tail.
    public let document: Data
    /// The document format chosen at creation, WA-CBOR for a flightbox file.
    public let documentFormat: DocumentFormat
    /// Whether the document is the tail of a flightbox file.
    let isFlightboxFile: Bool

    init(document: Data, documentFormat: DocumentFormat, isFlightboxFile: Bool = false) {
        self.document = document
        self.documentFormat = documentFormat
        self.isFlightboxFile = isFlightboxFile
    }

    /// The lowercase cryptainer file suffix: that of the document format, `.crypt.json` or `.crypt.cbor`, or
    /// `flightboxFileSuffix` (`.flightbox`) for the tail of a flightbox file.
    public var cryptainerSuffix: String { isFlightboxFile ? flightboxFileSuffix : documentFormat.cryptainerSuffix }

    /// Write the document to `fileHandle`, which stays open (for a flightbox file, the tail alone: its destination
    /// already holds the whole file).
    public func write(to fileHandle: FileHandle) throws {
        try fileHandle.write(contentsOf: document)
    }
}

/// Where an offloaded encryptor delivers its payload ciphertext.
enum PayloadDestination {
    /// Lent bytes are written to the handle without a copy; the handle is never closed by this layer.
    case fileHandle(FileHandle)
    /// Lent bytes are copied into `Data` for the closure.
    case closure(@Sendable (Data) throws -> Void)
}

/// Where a flightbox file encryptor writes the bytes of the file, and how it commits them to the storage device.
enum FlightboxFileDestination {
    /// Lent bytes are written to the handle without a copy, committed with `synchronize()`; the handle is never
    /// closed by this layer.
    case fileHandle(FileHandle)
    /// Lent bytes are copied into `Data` for the write closure; the commit closure commits them.
    case closures(write: @Sendable (Data) throws -> Void, commit: @Sendable () throws -> Void)
}

/// The native creation function: `wa_ffi_encryptor_create`, or in tests the deterministic creation of a
/// test-support library.
typealias NativeEncryptorCreation = (
    _ profile: OpaquePointer?,
    _ metadataCbor: UnsafePointer<UInt8>?,
    _ metadataCborLength: Int,
    _ hasMetadata: Bool,
    _ options: wa_ffi_encryptor_options_t,
    _ offloaded: Bool,
    _ encryptorOut: UnsafeMutablePointer<OpaquePointer?>?,
    _ errorLocation: UnsafeMutablePointer<CChar>?,
    _ errorLocationCapacity: Int
) -> Int32

/// The native creation function of a flightbox file encryptor: `wa_ffi_encryptor_create_flightbox_file`, or in tests
/// the deterministic creation of a test-support library.
typealias NativeFlightboxFileEncryptorCreation = (
    _ profile: OpaquePointer?,
    _ metadataCbor: UnsafePointer<UInt8>?,
    _ metadataCborLength: Int,
    _ hasMetadata: Bool,
    _ options: wa_ffi_encryptor_options_t,
    _ encryptorOut: UnsafeMutablePointer<OpaquePointer?>?,
    _ fileHeadOut: UnsafeMutablePointer<UnsafePointer<UInt8>?>?,
    _ fileHeadLengthOut: UnsafeMutablePointer<Int>?,
    _ errorLocation: UnsafeMutablePointer<CChar>?,
    _ errorLocationCapacity: Int
) -> Int32

/// An encryptor of one cryptainer (steps 1 to 3 of the encryptor specification), created from a device profile with
/// the randomness and the clock of the operating system.
///
/// Every call is synchronous and CPU-bound, and runs on the caller's thread: move long encryptions off the main
/// actor (a detached task, or a queue of the app). Calls are serialized by a lock, so an encryptor can be used from
/// any thread or task, `close()` included. A chunk call after `finalizeCryptainer()`, after `close()` or after a
/// failed call throws the wrong-state error. Calling the encryptor from inside its own payload closure throws the
/// wrong-state error too, as does creating one from a closed profile.
///
/// A flightbox file encryptor (`init(flightboxFile:...)`) writes a whole flightbox file to its destination as it
/// encrypts (section 11.2 of `docs/specifications/flightbox_file_format.md`): the label and the head, committed before
/// the creation returns; at most one chunk of the file per chunk call; the last chunk and the tail, committed before
/// `finalizeCryptainer()` returns.
///
/// `@unchecked Sendable`: every stored property that changes is read and written under `lock`, and the native
/// encryptor is used only under it, so that no call overlaps another and none runs while it is released.
public final class CryptainerEncryptor: @unchecked Sendable {
    private enum State {
        case open
        case finished
        case failed
        case closed
    }

    /// A recursive lock, so that a call from the payload closure, on the thread already holding it, finds
    /// `isDeliveringPayloadCiphertext` set and throws instead of deadlocking.
    private let lock = NSRecursiveLock()
    /// The native encryptor, non-nil exactly while the state is open.
    private var handle: OpaquePointer?
    private var state: State
    private var isDeliveringPayloadCiphertext = false
    private let payloadDestination: PayloadDestination?
    private let flightboxFileDestination: FlightboxFileDestination?
    /// The document format of the cryptainer, available in every state; WA-CBOR for a flightbox file.
    public let documentFormat: DocumentFormat
    /// Whether the payload ciphertext is offloaded, delivered to the destination given at creation, rather than
    /// stored in the cryptainer; available in every state. True for a flightbox file, whose documents carry the
    /// offloaded marker.
    public let isOffloaded: Bool
    /// Whether the encryptor writes a flightbox file (`init(flightboxFile:...)`), available in every state.
    public let isFlightboxFile: Bool

    /// An encryptor whose payload ciphertext is stored in the cryptainer.
    public convenience init(
        inline profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions()
    ) throws {
        try self.init(profile: profile, metadata: metadata, options: options, payloadDestination: nil)
    }

    /// An encryptor whose payload ciphertext is passed to `payloadSink` as it is produced, in order. An error
    /// thrown by the closure is rethrown unchanged by the call during which it was thrown, and puts the encryptor
    /// in the failed state.
    public convenience init(
        offloaded profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        payloadSink: @escaping @Sendable (Data) throws -> Void
    ) throws {
        try self.init(
            profile: profile, metadata: metadata, options: options, payloadDestination: .closure(payloadSink)
        )
    }

    /// An encryptor whose payload ciphertext is written to `payloadFileHandle` as it is produced, without a copy.
    /// The handle is not closed; a write error is rethrown unchanged and puts the encryptor in the failed state.
    public convenience init(
        offloaded profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        payloadFileHandle: FileHandle
    ) throws {
        try self.init(
            profile: profile, metadata: metadata, options: options,
            payloadDestination: .fileHandle(payloadFileHandle)
        )
    }

    /// An encryptor writing a flightbox file to `fileHandle`, at its current offset, without a copy: the label and the
    /// head are written, then committed with `synchronize()`, before the creation returns; each chunk call writes at
    /// most one chunk of the file; `finalizeCryptainer()` writes the last chunk and the tail, then synchronizes the
    /// handle again. The handle is not closed. Naming the file and renaming it once finished (`<name>.flightbox~`,
    /// then `<name>.flightbox`) are the caller's, or those of `CryptainerFiles.encryptToFiles` with the
    /// `.flightboxFile` layout.
    ///
    /// The documents of the file are WA-CBOR, whatever the document format of `options` (whose default is Extended
    /// JSON): the encryptor reports WA-CBOR. Its random draws are those of an offloaded WA-CBOR encryptor, whose
    /// cryptainer document is the tail of the file and whose payload ciphertext is the content of its chunks.
    ///
    /// A creation refused by the native layer (metadata, options, a document over 16 MiB, a closed profile) writes
    /// nothing. An error of the handle, at creation or later, is thrown as the sink write failure error, whose
    /// `underlyingError` is the handle's error; the encryptor is then failed, and nothing more is written.
    public convenience init(
        flightboxFile profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        fileHandle: FileHandle
    ) throws {
        try self.init(
            profile: profile, metadata: metadata, options: options, flightboxFileDestination: .fileHandle(fileHandle)
        )
    }

    /// An encryptor passing the bytes of a flightbox file to `write`, in order, as `init(flightboxFile:...)` over a
    /// file handle writes them, and calling `commit` where it synchronizes the handle: once after the label and the
    /// head, before the creation returns, and once after the last chunk and the tail, before `finalizeCryptainer()`
    /// returns. `commit` asks the storage device to hold every byte written so far (`fsync()` or its equivalent); a
    /// destination without a meaningful commit (memory, a storage written through) passes a closure doing nothing.
    ///
    /// An error thrown by either closure is thrown as the sink write failure error, whose `underlyingError` is the
    /// closure's error, by the call during which it was thrown; the encryptor is then failed, every later call
    /// throwing the wrong-state error, and nothing more is written.
    public convenience init(
        flightboxFile profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        write: @escaping @Sendable (Data) throws -> Void,
        commit: @escaping @Sendable () throws -> Void
    ) throws {
        try self.init(
            profile: profile, metadata: metadata, options: options,
            flightboxFileDestination: .closures(write: write, commit: commit)
        )
    }

    init(
        profile: DeviceProfile,
        metadata: CryptainerMetadata?,
        options: EncryptorOptions,
        payloadDestination: PayloadDestination?,
        nativeCreation: NativeEncryptorCreation = wa_ffi_encryptor_create
    ) throws {
        let offloaded = payloadDestination != nil
        self.handle = try Self.createNativeEncryptor(profile: profile, metadata: metadata, options: options) {
            nativeProfile, metadataPointer, metadataLength, hasMetadata, nativeOptions, handle, location, capacity in
            nativeCreation(
                nativeProfile, metadataPointer, metadataLength, hasMetadata, nativeOptions, offloaded, handle, location,
                capacity
            )
        }
        self.state = .open
        self.payloadDestination = payloadDestination
        self.flightboxFileDestination = nil
        self.documentFormat = options.documentFormat
        self.isOffloaded = offloaded
        self.isFlightboxFile = false
    }

    init(
        profile: DeviceProfile,
        metadata: CryptainerMetadata?,
        options: EncryptorOptions,
        flightboxFileDestination: FlightboxFileDestination,
        nativeCreation: NativeFlightboxFileEncryptorCreation = wa_ffi_encryptor_create_flightbox_file
    ) throws {
        // The native layer takes WA-CBOR only, so the default format of the options, Extended JSON, is replaced too
        var cborOptions = options
        cborOptions.documentFormat = .cbor
        var fileHead: UnsafePointer<UInt8>?
        var fileHeadLength = 0
        self.handle = try Self.createNativeEncryptor(profile: profile, metadata: metadata, options: cborOptions) {
            nativeProfile, metadataPointer, metadataLength, hasMetadata, nativeOptions, handle, location, capacity in
            nativeCreation(
                nativeProfile, metadataPointer, metadataLength, hasMetadata, nativeOptions, handle, &fileHead,
                &fileHeadLength, location, capacity
            )
        }
        self.state = .open
        self.payloadDestination = nil
        self.flightboxFileDestination = flightboxFileDestination
        self.documentFormat = .cbor
        self.isOffloaded = true
        self.isFlightboxFile = true
        // Section 5.1, step 1: the label and the head on the storage device before any ciphertext. No other reference
        // exists yet, hence no lock; a failure releases the native encryptor, which deinit then finds released. The
        // head is lent until the finalization or the release
        try writeFlightboxFileBytes(try lentBytes(fileHead, count: fileHeadLength), isCommitPoint: true)
    }

    /// Run a native creation with the native profile, the metadata bytes and the native options, and return the new
    /// native encryptor; the error of the native status otherwise.
    private static func createNativeEncryptor(
        profile: DeviceProfile,
        metadata: CryptainerMetadata?,
        options: EncryptorOptions,
        _ nativeCreation: (
            OpaquePointer?, UnsafePointer<UInt8>?, Int, Bool, wa_ffi_encryptor_options_t,
            UnsafeMutablePointer<OpaquePointer?>, UnsafeMutablePointer<CChar>, Int
        ) -> Int32
    ) throws -> OpaquePointer {
        let nativeOptions = try options.nativeOptions()
        let metadataBytes = try metadata?.encodedBytes()
        var handle: OpaquePointer?
        // The native profile cannot be released by a concurrent close() during the native call that reads it; a
        // closed profile gives the wrong-state error
        let (status, location) = try profile.withNativeProfile { nativeProfile in
            withMetadataPointer(metadataBytes) { metadataPointer, metadataLength in
                withErrorLocationBuffer { locationBuffer, locationCapacity in
                    nativeCreation(
                        nativeProfile,
                        metadataPointer,
                        metadataLength,
                        metadataBytes != nil,
                        nativeOptions,
                        &handle,
                        locationBuffer,
                        locationCapacity
                    )
                }
            }
        }
        guard status == WA_FFI_STATUS_OK else {
            throw FlightboxError(nativeStatus: status, location: location)
        }
        guard let handle else {
            throw FlightboxError(status: .internalError)
        }
        return handle
    }

    deinit {
        // No other reference exists, hence no call in progress
        wa_ffi_encryptor_release(handle)
    }

    /// Encrypt the next payload chunk, of any length (0 allowed), read in place: `Data` (slices included), `[UInt8]`,
    /// `UnsafeRawBufferPointer` or any contiguous bytes. An offloaded encryptor delivers the payload ciphertext
    /// produced, if any, before returning; a flightbox file encryptor writes it as one chunk of the file.
    public func encrypt(chunk: some ContiguousBytes) throws {
        lock.lock()
        defer { lock.unlock() }
        let handle = try openHandle()
        var payloadCiphertext: UnsafePointer<UInt8>?
        var payloadCiphertextLength = 0
        let status = chunk.withUnsafeBytes { bytes in
            wa_ffi_encryptor_encrypt_chunk(
                handle,
                bytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                bytes.count,
                &payloadCiphertext,
                &payloadCiphertextLength
            )
        }
        try checkNativeStatus(status)
        // The bytes are lent until the next call on the native encryptor, which the lock excludes meanwhile; for a
        // flightbox file, they are a chunk of the file
        let output = try lentBytes(payloadCiphertext, count: payloadCiphertextLength)
        if flightboxFileDestination != nil {
            try writeFlightboxFileBytes(output, isCommitPoint: false)
        } else {
            try deliverPayloadCiphertext(output)
        }
    }

    /// End step 2 and run step 3: deliver the remaining payload ciphertext of an offloaded encryptor, and return the
    /// finished cryptainer. Allowed once; the native encryptor is then released, its secrets wiped. A flightbox file
    /// encryptor writes the last chunk and the tail, then commits its destination, before returning; its finished
    /// cryptainer holds the tail.
    public func finalizeCryptainer() throws -> FinishedCryptainer {
        lock.lock()
        defer { lock.unlock() }
        let handle = try openHandle()
        var remainingPayloadCiphertext: UnsafePointer<UInt8>?
        var remainingPayloadCiphertextLength = 0
        var cryptainer: UnsafePointer<UInt8>?
        var cryptainerLength = 0
        let status = wa_ffi_encryptor_finalize_cryptainer(
            handle,
            &remainingPayloadCiphertext,
            &remainingPayloadCiphertextLength,
            &cryptainer,
            &cryptainerLength
        )
        try checkNativeStatus(status)
        // Both are lent until the release of the native encryptor; for a flightbox file, the first one is the remaining
        // bytes of the file, the last chunk and the tail
        let output = try lentBytes(remainingPayloadCiphertext, count: remainingPayloadCiphertextLength)
        if flightboxFileDestination != nil {
            // Section 5.1, step 3: the tail on the storage device
            try writeFlightboxFileBytes(output, isCommitPoint: true)
        } else {
            try deliverPayloadCiphertext(output)
        }
        let document = Data(try lentBytes(cryptainer, count: cryptainerLength))
        releaseNativeEncryptor(nextState: .finished)
        return FinishedCryptainer(document: document, documentFormat: documentFormat, isFlightboxFile: isFlightboxFile)
    }

    /// Release the native encryptor in any state, wiping its secrets; an unfinished cryptainer is abandoned. Later
    /// calls throw the wrong-state error. Closing twice does nothing more.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        if state == .open && isDeliveringPayloadCiphertext {
            // Called from the payload closure: the lent bytes are in use, the encryptor is released after it returns
            state = .closed
            return
        }
        releaseNativeEncryptor(nextState: .closed)
    }

    /// Encrypt a whole payload into an inline cryptainer document.
    public static func encryptPayloadInOneCall(
        profile: DeviceProfile,
        payload: some ContiguousBytes,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions()
    ) throws -> Data {
        let encryptor = try CryptainerEncryptor(inline: profile, metadata: metadata, options: options)
        defer { encryptor.close() }
        try encryptor.encrypt(chunk: payload)
        return try encryptor.finalizeCryptainer().document
    }

    /// Run `body` with the native encryptor under the lock, for the tests of the test-support entry points.
    func withNativeEncryptor<Result>(_ body: (OpaquePointer) throws -> Result) throws -> Result {
        lock.lock()
        defer { lock.unlock() }
        return try body(try openHandle())
    }

    /// The native encryptor, or the wrong-state error when the encryptor is not open or is delivering its output.
    /// Called under the lock.
    private func openHandle() throws -> OpaquePointer {
        guard state == .open, !isDeliveringPayloadCiphertext, let handle else {
            throw FlightboxError(status: .wrongState)
        }
        return handle
    }

    /// Throw the error of a native status that is not success, the encryptor then failing, except for invalid
    /// arguments, which have no other effect in the native layer either. Called under the lock.
    private func checkNativeStatus(_ status: Int32) throws {
        guard status != WA_FFI_STATUS_OK else { return }
        if status != WA_FFI_STATUS_INVALID_ARGUMENT {
            releaseNativeEncryptor(nextState: .failed)
        }
        throw FlightboxError(nativeStatus: status)
    }

    /// The bytes lent by the native layer, or the internal error, the encryptor then failing, for a null pointer with
    /// a non-zero length, which the native layer never returns. Called under the lock.
    private func lentBytes(_ pointer: UnsafePointer<UInt8>?, count: Int) throws -> UnsafeRawBufferPointer {
        guard count == 0 || pointer != nil, count >= 0 else {
            releaseNativeEncryptor(nextState: .failed)
            throw FlightboxError(status: .internalError)
        }
        return UnsafeRawBufferPointer(start: count == 0 ? nil : pointer, count: count)
    }

    /// Deliver lent payload ciphertext to the destination; an error of the destination fails the encryptor and is
    /// rethrown unchanged. Called under the lock.
    private func deliverPayloadCiphertext(_ bytes: UnsafeRawBufferPointer) throws {
        guard !bytes.isEmpty, let payloadDestination else { return }
        isDeliveringPayloadCiphertext = true
        do {
            switch payloadDestination {
            case .fileHandle(let fileHandle):
                try fileHandle.write(contentsOf: bytes)
            case .closure(let payloadSink):
                try payloadSink(Data(bytes))
            }
        } catch {
            isDeliveringPayloadCiphertext = false
            releaseNativeEncryptor(nextState: .failed)
            throw error
        }
        isDeliveringPayloadCiphertext = false
        if state == .closed {
            // close() was called from the payload closure
            releaseNativeEncryptor(nextState: .closed)
            throw FlightboxError(status: .wrongState)
        }
    }

    /// Write lent bytes of the flightbox file to its destination, then commit it when `isCommitPoint`. An error of the
    /// destination fails the encryptor, and is thrown as the sink write failure error with the destination's error as
    /// its underlying error. Called under the lock, or by the creation.
    private func writeFlightboxFileBytes(_ bytes: UnsafeRawBufferPointer, isCommitPoint: Bool) throws {
        guard let flightboxFileDestination else { return }
        isDeliveringPayloadCiphertext = true
        do {
            switch flightboxFileDestination {
            case .fileHandle(let fileHandle):
                if !bytes.isEmpty {
                    try fileHandle.write(contentsOf: bytes)
                }
                if isCommitPoint {
                    try fileHandle.synchronize()
                }
            case .closures(let write, let commit):
                if !bytes.isEmpty {
                    try write(Data(bytes))
                }
                if isCommitPoint {
                    try commit()
                }
            }
        } catch {
            isDeliveringPayloadCiphertext = false
            releaseNativeEncryptor(nextState: .failed)
            throw FlightboxError(status: .sinkWriteFailure, underlyingError: error)
        }
        isDeliveringPayloadCiphertext = false
        if state == .closed {
            // close() was called from a closure of the destination
            releaseNativeEncryptor(nextState: .closed)
            throw FlightboxError(status: .wrongState)
        }
    }

    /// Release the native encryptor if it is still held, and enter `nextState`, except that a finished or failed
    /// encryptor stays so when closed. Called under the lock.
    private func releaseNativeEncryptor(nextState: State) {
        wa_ffi_encryptor_release(handle)
        handle = nil
        if state == .open || state == .closed {
            state = nextState
        }
    }
}

/// Run `body` with the pointer and length of the metadata bytes, or null and 0 when there are none.
private func withMetadataPointer<Result>(
    _ metadataBytes: Data?,
    _ body: (UnsafePointer<UInt8>?, Int) -> Result
) -> Result {
    guard let metadataBytes else {
        return body(nil, 0)
    }
    return metadataBytes.withUnsafeBytes { bytes in
        body(bytes.baseAddress?.assumingMemoryBound(to: UInt8.self), bytes.count)
    }
}
