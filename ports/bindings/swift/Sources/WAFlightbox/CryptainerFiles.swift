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
    /// The cryptainer file, or the flightbox file.
    public let cryptainerFile: URL
    /// The payload file of an offloaded cryptainer, nil for an inline one and for a flightbox file.
    public let payloadFile: URL?
}

/// The files that `CryptainerFiles.encryptToFiles` writes.
public enum CryptainerLayout: Sendable, CaseIterable {
    /// A cryptainer file holding the payload ciphertext: `<basename>.crypt.json` or `<basename>.crypt.cbor`.
    case inline
    /// A cryptainer file and its payload file, holding the payload ciphertext: `<basename>.crypt.cbor` and
    /// `<basename>.crypt.cbor.payload`, or the same in Extended JSON.
    case offloaded
    /// A single flightbox file, `<basename>.flightbox`, written under the temporary name `<basename>.flightbox~` and
    /// renamed once finished (section 5.1 of `docs/specifications/flightbox_file_format.md`). Its documents are
    /// WA-CBOR, whatever the document format of the options.
    case flightboxFile
}

/// Cryptainer files following sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification (design D14):
/// basenames in Unicode NFC, suffix normalization, exclusive creation, the payload file synchronized before the
/// cryptainer file is created, and the removal of the files created when anything fails; flightbox files following
/// sections 5.1 and 11.3 of the flightbox file format specification.
public enum CryptainerFiles {
    private static let cryptainerSuffixesToStrip = [".crypt.json", ".crypt.cbor", ".crypt", ".flightbox"]

    /// The default size of the reads of a payload file handle, 1 MiB.
    public static let defaultReadChunkSize = 1 << 20

    /// The basename in Unicode NFC (CLI specification section 2.5), without a trailing `.crypt`, `.crypt.json`,
    /// `.crypt.cbor` or `.flightbox`, in any letter case, removed once: `Clip.CRYPT.JSON` and `Clip.FlightBox` give
    /// `Clip`, `Clip.crypt.crypt` gives `Clip.crypt`, and `Clip.mp4` is unchanged. "e" followed by U+0301 becomes
    /// U+00E9, so that a name has the same bytes whatever the system which typed it (NFC, not NFKC: compatibility
    /// characters such as U+FB01 are kept). Swift strings are valid Unicode, so every basename is converted.
    public static func normalizedCryptainerBasename(_ basename: String) -> String {
        let basename = basename.precomposedStringWithCanonicalMapping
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

    /// The flightbox file name of a basename: the normalized basename (`normalizedCryptainerBasename(_:)`) followed
    /// by `flightboxFileSuffix`. `Clip`, `Clip.CRYPT` and `Clip.FlightBox` all give `Clip.flightbox`. The basename is
    /// not checked to be a file name; `encryptToFiles` checks it.
    public static func flightboxFileName(basename: String) -> String {
        normalizedCryptainerBasename(basename) + flightboxFileSuffix
    }

    /// Encrypt the chunks returned by `nextChunk`, until it returns nil, into files of `directory`, in `layout`:
    /// - `.inline`: a cryptainer file named `cryptainerFileName(basename:format:)`;
    /// - `.offloaded`: the same, and its payload file, the same name followed by `.payload`;
    /// - `.flightboxFile`: a flightbox file named `flightboxFileName(basename:)`, in WA-CBOR.
    /// The result names the files.
    ///
    /// Existing files are never overwritten: they are refused with the POSIX `EEXIST` error (an `NSError` of the
    /// `NSPOSIXErrorDomain` domain) before anything is encrypted, and every file is created exclusively. The payload
    /// file is synchronized and closed before the cryptainer file is created. On any failure, the files created are
    /// removed and the error is thrown: an error of `nextChunk` or of a file unchanged, the error of a file that
    /// cannot be created in the `NSPOSIXErrorDomain` domain, a basename that is not a file name as the
    /// invalid-argument error, a closed profile as the wrong-state error. A basename is not a file name when its
    /// normalized form is empty, `.` or `..`, or holds a `/` or a NUL anywhere, whatever follows them (a combining
    /// mark included); it is refused before any file is created.
    ///
    /// A flightbox file is written as `<name>.flightbox~` (`temporaryFileSuffix`), which is refused too when it exists
    /// (the leftover of an unfinished recording, left unchanged). That temporary file is created exclusively by the
    /// first write of the encryptor, so that a creation failing its checks creates no file; it is synchronized after
    /// the label and the head, before `nextChunk` is first called, and after the tail. It is then renamed to
    /// `<name>.flightbox` without replacing a file of that name, which another program may have created meanwhile
    /// (the `EEXIST` error, that file being left unchanged): `renamex_np` with `RENAME_EXCL` on Apple systems, and a
    /// hard link to the final name, which fails if it exists, then the removal of the temporary name, on Linux and
    /// where `renamex_np` is not supported. On a file system without hard links, the absence of the final file is
    /// checked, then the file renamed: a file created there between both steps would be replaced. The directory is
    /// then synchronized. An error of the temporary file is thrown unchanged, as for the other layouts, rather than
    /// as the sink write failure error of the encryptor.
    public static func encryptToFiles(
        profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        layout: CryptainerLayout,
        directory: URL,
        basename: String,
        nextChunk: () throws -> Data?
    ) throws -> EncryptedFiles {
        let stem = normalizedCryptainerBasename(basename)
        // On the UTF-8 bytes, which name the files: String.contains compares grapheme clusters, and misses a "/" or
        // a NUL followed by a combining mark (one Character with it), which NFC keeps as two scalars. The bytes 0x2F
        // and 0x00 occur in the encoding of no other scalar
        guard !stem.isEmpty, stem != ".", stem != "..", !stem.utf8.contains(UInt8(ascii: "/")), !stem.utf8.contains(0)
        else {
            throw FlightboxError(status: .invalidArgument, location: "basename")
        }
        if layout == .flightboxFile {
            return try encryptToFlightboxFile(
                profile: profile, metadata: metadata, options: options,
                flightboxFile: fileURL(path: pathOf(directory, joining: flightboxFileName(basename: basename))),
                nextChunk: nextChunk
            )
        }
        // From the basename, not the stem: the suffix is removed once (clip.crypt.json.crypt names clip.crypt.json)
        let fileName = cryptainerFileName(basename: basename, format: options.documentFormat)
        let cryptainerFile = fileURL(path: pathOf(directory, joining: fileName))
        let payloadFile = layout == .offloaded
            ? fileURL(path: pathOf(directory, joining: fileName + offloadedPayloadSuffix)) : nil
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
    /// `encryptToFiles(profile:metadata:options:layout:directory:basename:nextChunk:)` does. The source is not
    /// closed.
    public static func encryptToFiles(
        profile: DeviceProfile,
        metadata: CryptainerMetadata? = nil,
        options: EncryptorOptions = EncryptorOptions(),
        layout: CryptainerLayout,
        directory: URL,
        basename: String,
        source: FileHandle,
        readChunkSize: Int = defaultReadChunkSize
    ) throws -> EncryptedFiles {
        guard readChunkSize > 0 else {
            throw FlightboxError(status: .invalidArgument, location: "readChunkSize")
        }
        return try encryptToFiles(
            profile: profile, metadata: metadata, options: options, layout: layout, directory: directory,
            basename: basename
        ) {
            guard let chunk = try source.read(upToCount: readChunkSize), !chunk.isEmpty else {
                return nil
            }
            return chunk
        }
    }

    /// The flightbox file layout of `encryptToFiles`, whose basename is checked.
    private static func encryptToFlightboxFile(
        profile: DeviceProfile,
        metadata: CryptainerMetadata?,
        options: EncryptorOptions,
        flightboxFile: URL,
        nextChunk: () throws -> Data?
    ) throws -> EncryptedFiles {
        let temporaryFile = fileURL(path: flightboxFile.path + temporaryFileSuffix)
        for file in [flightboxFile, temporaryFile] where pathIsTaken(file) {
            // An early refusal only: the exclusive creation and the renaming are what guarantee that nothing is
            // overwritten
            throw posixError(EEXIST, file: file)
        }
        let output = TemporaryFlightboxFile(file: temporaryFile)
        do {
            let encryptor = try CryptainerEncryptor(
                flightboxFile: profile, metadata: metadata, options: options,
                write: { bytes in try output.write(bytes) },
                commit: { try output.commit() }
            )
            defer { encryptor.close() }
            while let chunk = try nextChunk() {
                try encryptor.encrypt(chunk: chunk)
            }
            _ = try encryptor.finalizeCryptainer()
            try output.close()
            try renameWithoutReplacement(temporaryFile, to: flightboxFile)
            output.markRenamed()
            do {
                try synchronizeDirectory(of: flightboxFile)
            } catch {
                // No file is left under the final name by a failure (section 5.1)
                try? FileManager.default.removeItem(at: flightboxFile)
                throw error
            }
            return EncryptedFiles(cryptainerFile: flightboxFile, payloadFile: nil)
        } catch {
            output.discard()
            // The errors of the temporary file, given to the encryptor, as those of the other layouts
            if let flightboxError = error as? FlightboxError, flightboxError.status == .sinkWriteFailure,
                let underlyingError = flightboxError.underlyingError
            {
                throw underlyingError
            }
            throw error
        }
    }

    /// A new file opened for writing, created with `O_EXCL`, which refuses any existing file or symbolic link. The
    /// path goes to the operating system as the UTF-8 bytes of the URL's path: the file system representation of
    /// Foundation decomposes names on Apple systems, which would undo their NFC form.
    fileprivate static func createFileExclusively(_ file: URL) throws -> FileHandle {
        let (fileDescriptor, openErrorCode) = file.path.withCString { path -> (Int32, Int32) in
            let fileDescriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o666)
            return (fileDescriptor, fileDescriptor >= 0 ? 0 : errno)
        }
        guard fileDescriptor >= 0 else {
            throw posixError(openErrorCode, file: file)
        }
        return FileHandle(fileDescriptor: fileDescriptor, closeOnDealloc: true)
    }

    /// Whether anything is at the path of `file`, a symbolic link being that thing (dangling or not).
    private static func pathIsTaken(_ file: URL) -> Bool {
        file.path.withCString { path in
            var information = stat()
            return lstat(path, &information) == 0
        }
    }

    /// Rename `source` to `destination`, throwing the POSIX `EEXIST` error when something exists there, which is left
    /// as it is (section 11.3 of the flightbox file format specification): `renamex_np` with `RENAME_EXCL` on Apple
    /// systems; a hard link to the new name, which fails if it exists, then the removal of the old name, on Linux
    /// (whose `renameat2` the Swift Glibc module does not declare) and where `renamex_np` is not supported; and
    /// where hard links cannot be made, a check of the destination, then a renaming. The paths go to the operating
    /// system as their UTF-8 bytes, as in `createFileExclusively`, so that the NFC name of the file is kept.
    private static func renameWithoutReplacement(_ source: URL, to destination: URL) throws {
        try source.path.withCString { sourcePath in
            try destination.path.withCString { destinationPath in
                #if canImport(Darwin)
                if renamex_np(sourcePath, destinationPath, UInt32(RENAME_EXCL)) == 0 {
                    return
                }
                let renameErrorCode = errno
                // A file system without the exclusive renaming gives ENOTSUP or EINVAL: the hard link below then
                guard renameErrorCode == ENOTSUP || renameErrorCode == EINVAL else {
                    throw posixError(renameErrorCode, file: destination)
                }
                #endif
                if link(sourcePath, destinationPath) == 0 {
                    guard unlink(sourcePath) == 0 else {
                        let unlinkErrorCode = errno
                        // Undone: the file is left under its temporary name only, deleted by the caller
                        _ = unlink(destinationPath)
                        throw posixError(unlinkErrorCode, file: source)
                    }
                    return
                }
                let linkErrorCode = errno
                if linkErrorCode == EEXIST || pathIsTaken(destination) {
                    throw posixError(EEXIST, file: destination)
                }
                // No hard link on this file system: a file created at the destination between the check above and
                // this renaming would be replaced
                guard rename(sourcePath, destinationPath) == 0 else {
                    throw posixError(errno, file: destination)
                }
            }
        }
    }

    /// Have the operating system write the directory of `file`, hence a renaming in it, to its storage device; a file
    /// system that cannot synchronize a directory (`EINVAL`) is accepted.
    private static func synchronizeDirectory(of file: URL) throws {
        let directory = file.deletingLastPathComponent()
        let (fileDescriptor, openErrorCode) = directory.withUnsafeFileSystemRepresentation { path -> (Int32, Int32) in
            guard let path else { return (-1, EINVAL) }
            let fileDescriptor = open(path, O_RDONLY | O_CLOEXEC)
            return (fileDescriptor, fileDescriptor >= 0 ? 0 : errno)
        }
        guard fileDescriptor >= 0 else {
            throw posixError(openErrorCode, file: directory)
        }
        let synchronizationErrorCode = fsync(fileDescriptor) == 0 ? 0 : errno
        _ = close(fileDescriptor)
        guard synchronizationErrorCode == 0 || synchronizationErrorCode == EINVAL else {
            throw posixError(synchronizationErrorCode, file: directory)
        }
    }

    /// The path of the file `name` in `directory`, joined as strings: the URL methods (`appendingPathComponent`)
    /// decompose names on Apple systems, which would undo their NFC form.
    private static func pathOf(_ directory: URL, joining name: String) -> String {
        let directoryPath = directory.path
        return directoryPath.hasSuffix("/") ? directoryPath + name : directoryPath + "/" + name
    }

    /// A file URL whose `path` has exactly the bytes of `path`. `URL(fileURLWithPath:)` decomposes names on Apple
    /// systems, whereas a percent-encoded `file` URL keeps them as they are, so that the path of the URL, which
    /// goes to the operating system as it is, keeps the NFC form of the names.
    private static func fileURL(path: String) -> URL {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "%")
        if let encoded = path.addingPercentEncoding(withAllowedCharacters: allowed),
            let url = URL(string: "file://" + encoded), url.path.utf8.elementsEqual(path.utf8)
        {
            return url
        }
        return URL(fileURLWithPath: path)
    }

    fileprivate static func posixError(_ code: Int32, file: URL) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: [NSFilePathErrorKey: file.path])
    }

    private static func asciiLowercased(_ byte: UInt8) -> UInt8 {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) ? byte + 32 : byte
    }
}

/// The temporary file of a flightbox file written by `CryptainerFiles.encryptToFiles`, the destination of its
/// encryptor: created exclusively at the first write, synchronized at each commit.
///
/// `@unchecked Sendable`, which the closures of the encryptor require: the helper calls the encryptor, hence these
/// closures, on its own thread only.
private final class TemporaryFlightboxFile: @unchecked Sendable {
    let file: URL
    private var fileHandle: FileHandle?
    /// The file at `file` was created by this helper, and is deleted on failure
    private var isCreated = false

    init(file: URL) {
        self.file = file
    }

    func write(_ bytes: Data) throws {
        let fileHandle = try self.fileHandle ?? createFile()
        try fileHandle.write(contentsOf: bytes)
    }

    private func createFile() throws -> FileHandle {
        let fileHandle = try CryptainerFiles.createFileExclusively(file)
        self.fileHandle = fileHandle
        isCreated = true
        return fileHandle
    }

    /// Commit the bytes written to the storage device.
    func commit() throws {
        guard let fileHandle else {
            // The encryptor writes before it commits
            throw CryptainerFiles.posixError(EBADF, file: file)
        }
        try fileHandle.synchronize()
    }

    func close() throws {
        let closing = fileHandle
        fileHandle = nil
        try closing?.close()
    }

    /// The file is now under its final name: it is no longer this temporary file.
    func markRenamed() {
        isCreated = false
    }

    /// Close the file, and delete it if created by this helper and not renamed.
    func discard() {
        try? fileHandle?.close()
        fileHandle = nil
        if isCreated {
            try? FileManager.default.removeItem(at: file)
            isCreated = false
        }
    }
}
