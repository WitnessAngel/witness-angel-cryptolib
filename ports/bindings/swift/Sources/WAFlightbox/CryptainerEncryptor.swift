// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

/// A finished cryptainer: its serialized document and its format.
public struct FinishedCryptainer: Sendable, Equatable {
    /// The cryptainer document, in `documentFormat`.
    public let document: Data
    /// The document format chosen at creation.
    public let documentFormat: DocumentFormat

    /// The lowercase cryptainer file suffix of the document format, `.crypt.json` or `.crypt.cbor`.
    public var cryptainerSuffix: String { documentFormat.cryptainerSuffix }

    /// Write the document to `fileHandle`, which stays open.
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

/// An encryptor of one cryptainer (steps 1 to 3 of the encryptor specification), created from a device profile with
/// the randomness and the clock of the operating system.
///
/// Every call is synchronous and CPU-bound, and runs on the caller's thread: move long encryptions off the main
/// actor (a detached task, or a queue of the app). Calls are serialized by a lock, so an encryptor can be used from
/// any thread or task, `close()` included. A chunk call after `finalizeCryptainer()`, after `close()` or after a
/// failed call throws the wrong-state error. Calling the encryptor from inside its own payload closure throws the
/// wrong-state error too, as does creating one from a closed profile.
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
    /// The document format of the cryptainer, available in every state.
    public let documentFormat: DocumentFormat
    /// Whether the payload ciphertext is offloaded, delivered to the destination given at creation, rather than
    /// stored in the cryptainer; available in every state.
    public let isOffloaded: Bool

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

    init(
        profile: DeviceProfile,
        metadata: CryptainerMetadata?,
        options: EncryptorOptions,
        payloadDestination: PayloadDestination?,
        nativeCreation: NativeEncryptorCreation = wa_ffi_encryptor_create
    ) throws {
        let nativeOptions = try options.nativeOptions()
        let metadataBytes = try metadata?.encodedBytes()
        let offloaded = payloadDestination != nil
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
                        offloaded,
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
        self.handle = handle
        self.state = .open
        self.payloadDestination = payloadDestination
        self.documentFormat = options.documentFormat
        self.isOffloaded = offloaded
    }

    deinit {
        // No other reference exists, hence no call in progress
        wa_ffi_encryptor_release(handle)
    }

    /// Encrypt the next payload chunk, of any length (0 allowed), read in place: `Data` (slices included), `[UInt8]`,
    /// `UnsafeRawBufferPointer` or any contiguous bytes. An offloaded encryptor delivers the payload ciphertext
    /// produced, if any, before returning.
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
        // The bytes are lent until the next call on the native encryptor, which the lock excludes meanwhile
        try deliverPayloadCiphertext(try lentBytes(payloadCiphertext, count: payloadCiphertextLength))
    }

    /// End step 2 and run step 3: deliver the remaining payload ciphertext of an offloaded encryptor, and return the
    /// finished cryptainer. Allowed once; the native encryptor is then released, its secrets wiped.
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
        // Both are lent until the release of the native encryptor
        try deliverPayloadCiphertext(try lentBytes(remainingPayloadCiphertext, count: remainingPayloadCiphertextLength))
        let document = Data(try lentBytes(cryptainer, count: cryptainerLength))
        releaseNativeEncryptor(nextState: .finished)
        return FinishedCryptainer(document: document, documentFormat: documentFormat)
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
