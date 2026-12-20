// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// The files written by `CryptainerFiles.encryptToFiles`.
public struct EncryptedFiles: Sendable, Equatable {
    /// The cryptainer file.
    public let cryptainerFile: URL
    /// The payload file of an offloaded cryptainer, nil for an inline one.
    public let payloadFile: URL?
}

/// Cryptainer files following sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification (design D14):
/// suffix normalization, exclusive creation, the payload file synchronized before the cryptainer file is created,
/// and the removal of the files created when anything fails.
public enum CryptainerFiles {
    private static let cryptainerSuffixesToStrip = [".crypt.json", ".crypt.cbor", ".crypt"]

    /// The default size of the reads of a payload file handle, 1 MiB.
    public static let defaultReadChunkSize = 1 << 20

    /// The basename without a trailing `.crypt`, `.crypt.json` or `.crypt.cbor`, in any letter case, removed once:
    /// `Clip.CRYPT.JSON` gives `Clip`, `Clip.crypt.crypt` gives `Clip.crypt`, and `Clip.mp4` is unchanged.
    public static func normalizedCryptainerBasename(_ basename: String) -> String {
        let basenameBytes = Array(basename.utf8)
        for suffix in cryptainerSuffixesToStrip {
            let suffixBytes = Array(suffix.utf8)
            guard basenameBytes.count >= suffixBytes.count else { continue }
            let tail = basenameBytes[(basenameBytes.count - suffixBytes.count)...]
            // The suffixes are ASCII and start with a dot, so the cut falls between two characters
            if zip(tail, suffixBytes).allSatisfy({ asciiLowercased($0) == $1 }) {
                return String(decoding: basenameBytes[..<(basenameBytes.count - suffixBytes.count)], as: UTF8.self)
            }
        }
        return basename
    }

    /// The cryptainer file name of a basename: the normalized basename (`normalizedCryptainerBasename(_:)`) followed
    /// by the lowercase cryptainer suffix of `format`. `Clip` and `Clip.CRYPT.JSON` both give `Clip.crypt.cbor` in
    /// WA-CBOR. The basename is not checked to be a file name; `encryptToFiles` checks it.
    public static func cryptainerFileName(basename: String, format: DocumentFormat) -> String {
        normalizedCryptainerBasename(basename) + format.cryptainerSuffix
    }

    /// Encrypt the chunks returned by `nextChunk`, until it returns nil, into a cryptainer file of `directory`
    /// named `cryptainerFileName(basename:format:)`, and its payload file, the same name followed by `.payload`,
    /// when `offloaded`. The result names both files.
    ///
    /// Existing files are never overwritten: they are refused with the POSIX `EEXIST` error (an `NSError` of the
    /// `NSPOSIXErrorDomain` domain) before anything is encrypted, and every file is created exclusively. The payload
    /// file is synchronized and closed before the cryptainer file is created. On any failure, the files created are
    /// removed and the error is thrown: an error of `nextChunk` or of a file unchanged, the error of a file that
    /// cannot be created in the `NSPOSIXErrorDomain` domain, a basename that is not a file name as the
    /// invalid-argument error, a closed profile as the wrong-state error.
    public static func encryptToFiles(
        profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        offloaded: Bool,
        directory: URL,
        basename: String,
        nextChunk: () throws -> Data?
    ) throws -> EncryptedFiles {
        let stem = normalizedCryptainerBasename(basename)
        guard !stem.isEmpty, stem != ".", stem != "..", !stem.contains("/"), !stem.contains("\0") else {
            throw FlightboxError(status: .invalidArgument, location: "basename")
        }
        // From the basename, not the stem: the suffix is removed once (clip.crypt.json.crypt names clip.crypt.json)
        let fileName = cryptainerFileName(basename: basename, format: options.documentFormat)
        let cryptainerFile = directory.appendingPathComponent(fileName)
        let payloadFile = offloaded ? directory.appendingPathComponent(fileName + offloadedPayloadSuffix) : nil
        for file in [payloadFile, cryptainerFile].compactMap({ $0 }) {
            // An early refusal only: the exclusive creation below is what guarantees that nothing is overwritten
            if FileManager.default.fileExists(atPath: file.path) {
                throw posixError(EEXIST, file: file)
            }
        }

        var createdFiles: [URL] = []
        do {
            let encryptor: CryptainerEncryptor
            var payloadFileHandle: FileHandle?
            if let payloadFile {
                let fileHandle = try createFileExclusively(payloadFile)
                createdFiles.append(payloadFile)
                payloadFileHandle = fileHandle
                encryptor = try CryptainerEncryptor(
                    offloaded: profile, metadata: metadata, options: options, payloadFileHandle: fileHandle
                )
            } else {
                encryptor = try CryptainerEncryptor(inline: profile, metadata: metadata, options: options)
            }
            defer { encryptor.close() }
            while let chunk = try nextChunk() {
                try encryptor.encrypt(chunk: chunk)
            }
            let finished = try encryptor.finalizeCryptainer()
            if let payloadFileHandle {
                try payloadFileHandle.synchronize()
                try payloadFileHandle.close()
            }
            let cryptainerFileHandle = try createFileExclusively(cryptainerFile)
            createdFiles.append(cryptainerFile)
            try finished.write(to: cryptainerFileHandle)
            try cryptainerFileHandle.synchronize()
            try cryptainerFileHandle.close()
            return EncryptedFiles(cryptainerFile: cryptainerFile, payloadFile: payloadFile)
        } catch {
            for file in createdFiles {
                // The original error is the one reported; a file that cannot be removed is left behind
                try? FileManager.default.removeItem(at: file)
            }
            throw error
        }
    }

    /// Encrypt what `source` reads until its end, in reads of `readChunkSize` bytes, as
    /// `encryptToFiles(profile:metadata:options:offloaded:directory:basename:nextChunk:)` does. The source is not
    /// closed.
    public static func encryptToFiles(
        profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        offloaded: Bool,
        directory: URL,
        basename: String,
        source: FileHandle,
        readChunkSize: Int = defaultReadChunkSize
    ) throws -> EncryptedFiles {
        guard readChunkSize > 0 else {
            throw FlightboxError(status: .invalidArgument, location: "readChunkSize")
        }
        return try encryptToFiles(
            profile: profile, metadata: metadata, options: options, offloaded: offloaded, directory: directory,
            basename: basename
        ) {
            guard let chunk = try source.read(upToCount: readChunkSize), !chunk.isEmpty else {
                return nil
            }
            return chunk
        }
    }

    /// A new file opened for writing, created with `O_EXCL`, which refuses any existing file or symbolic link.
    private static func createFileExclusively(_ file: URL) throws -> FileHandle {
        let (fileDescriptor, openErrorCode) = file.withUnsafeFileSystemRepresentation { path -> (Int32, Int32) in
            guard let path else { return (-1, EINVAL) }
            let fileDescriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o666)
            return (fileDescriptor, fileDescriptor >= 0 ? 0 : errno)
        }
        guard fileDescriptor >= 0 else {
            throw posixError(openErrorCode, file: file)
        }
        return FileHandle(fileDescriptor: fileDescriptor, closeOnDealloc: true)
    }

    private static func posixError(_ code: Int32, file: URL) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: [NSFilePathErrorKey: file.path])
    }

    private static func asciiLowercased(_ byte: UInt8) -> UInt8 {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) ? byte + 32 : byte
    }
}
