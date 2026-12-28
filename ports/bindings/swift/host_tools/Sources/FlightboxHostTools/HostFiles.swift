// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// File operations of the host tools, after those of the Rust tools (wa_flightbox_host_tools/src/lib.rs). Paths go to
// the operating system as the UTF-8 bytes given: FileManager and URL may normalize Unicode names.

/// Call `body` again while it is interrupted by a signal.
private func retryingInterruptions<Result: SignedInteger>(_ body: () -> Result) -> Result {
    while true {
        let result = body()
        if result != -1 || errno != EINTR {
            return result
        }
    }
}

/// A file descriptor open for reading, nil on failure. A directory opens, and fails at the first read.
func openForReading(_ path: String) -> Int32? {
    let fileDescriptor = retryingInterruptions { open(path, O_RDONLY | O_CLOEXEC) }
    return fileDescriptor >= 0 ? fileDescriptor : nil
}

/// A file descriptor of a new file, with the permissions `mode` narrowed by the umask, nil when anything exists at this
/// path or when the file cannot be created.
func createNewFile(_ path: String, mode: mode_t = 0o666) -> Int32? {
    let fileDescriptor = retryingInterruptions { open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode) }
    return fileDescriptor >= 0 ? fileDescriptor : nil
}

/// Close a file descriptor whose content no longer matters, or was read only.
func closeQuietly(_ fileDescriptor: Int32) {
    _ = close(fileDescriptor)
}

/// Fill `buffer`, short only at the end of the file: the length read, nil on failure.
func readFully(_ fileDescriptor: Int32, into buffer: UnsafeMutableRawBufferPointer) -> Int? {
    var length = 0
    while length < buffer.count {
        let remaining = UnsafeMutableRawBufferPointer(rebasing: buffer[length...])
        let readCount = retryingInterruptions { read(fileDescriptor, remaining.baseAddress, remaining.count) }
        guard readCount >= 0 else { return nil }
        if readCount == 0 {
            break
        }
        length += readCount
    }
    return length
}

/// Write all the bytes; whether it succeeded.
func writeFully(_ fileDescriptor: Int32, _ bytes: UnsafeRawBufferPointer) -> Bool {
    var remaining = bytes
    while !remaining.isEmpty {
        let writtenCount = retryingInterruptions { write(fileDescriptor, remaining.baseAddress, remaining.count) }
        guard writtenCount > 0 else { return false }
        remaining = UnsafeRawBufferPointer(rebasing: remaining[writtenCount...])
    }
    return true
}

/// The whole content of a file, or of the standard input for `-`; nil on failure.
func readFile(_ path: String) -> Data? {
    let isStandardInput = path == "-"
    guard let fileDescriptor = isStandardInput ? STDIN_FILENO : openForReading(path) else { return nil }
    defer {
        if !isStandardInput {
            closeQuietly(fileDescriptor)
        }
    }
    var content = Data()
    var block = [UInt8](repeating: 0, count: 1 << 16)
    while true {
        guard let length = block.withUnsafeMutableBytes({ readFully(fileDescriptor, into: $0) }) else { return nil }
        content.append(contentsOf: block[..<length])
        if length < block.count {
            return content
        }
    }
}

private func fileInformation(_ path: String) -> stat? {
    var information = stat()
    return stat(path, &information) == 0 ? information : nil
}

/// Whether something exists at this path (symbolic links being followed).
func fileExists(_ path: String) -> Bool {
    fileInformation(path) != nil
}

/// Whether anything is at this path, a symbolic link being that thing (dangling or not).
func pathIsTaken(_ path: String) -> Bool {
    var information = stat()
    return lstat(path, &information) == 0
}

/// Whether both paths lead to the same existing file, under any name (relative paths, links).
func filesAreSame(_ pathA: String, _ pathB: String) -> Bool {
    guard let informationA = fileInformation(pathA), let informationB = fileInformation(pathB) else { return false }
    return informationA.st_dev == informationB.st_dev && informationA.st_ino == informationB.st_ino
}

/// Delete a file; whether it succeeded.
func deleteFile(_ path: String) -> Bool {
    unlink(path) == 0
}

/// Move a complete file to its final path, replacing what is there; whether it succeeded.
func replaceFile(_ sourcePath: String, _ destinationPath: String) -> Bool {
    rename(sourcePath, destinationPath) == 0
}

/// Give the file at `sourcePath` the other name `destinationPath` too, failing when anything exists there: 0, or the
/// `errno` of the failure.
func linkFile(_ sourcePath: String, _ destinationPath: String) -> Int32 {
    link(sourcePath, destinationPath) == 0 ? 0 : errno
}

#if canImport(Darwin)
/// Rename `sourcePath` to `destinationPath` with `renamex_np` and `RENAME_EXCL`, failing when anything exists there,
/// which is left as it is: 0, or the `errno` of the failure, `ENOTSUP` or `EINVAL` on a file system without the
/// exclusive renaming.
func renameFileExclusively(_ sourcePath: String, _ destinationPath: String) -> Int32 {
    renamex_np(sourcePath, destinationPath, UInt32(RENAME_EXCL)) == 0 ? 0 : errno
}
#endif

/// The permission bits of the regular file at `path`, nil when nothing or something else is there (a symbolic link
/// is not followed).
func permissionsOfRegularFile(_ path: String) -> mode_t? {
    var information = stat()
    guard lstat(path, &information) == 0, (information.st_mode & S_IFMT) == S_IFREG else { return nil }
    return information.st_mode & 0o777
}

/// Give an open file exactly the permission bits `mode`, which the umask may have narrowed at its creation; whether
/// it succeeded.
func setPermissions(ofFileDescriptor fileDescriptor: Int32, _ mode: mode_t) -> Bool {
    retryingInterruptions { fchmod(fileDescriptor, mode) } == 0
}

/// Have the operating system write the directory of the file at `path`, hence a creation or a renaming in it, to its
/// storage device; a file system that cannot synchronize a directory (`EINVAL`) is accepted. Whether it succeeded.
func synchronizeDirectory(ofFile path: String) -> Bool {
    var directoryBytes = Array(path.utf8)
    // The bytes before the last slash, without the slashes ending them: "." for a name alone, "/" at the root
    while let lastByte = directoryBytes.last, lastByte != UInt8(ascii: "/") {
        directoryBytes.removeLast()
    }
    let isAbsolute = directoryBytes.first == UInt8(ascii: "/")
    while directoryBytes.last == UInt8(ascii: "/") {
        directoryBytes.removeLast()
    }
    let directoryPath = directoryBytes.isEmpty
        ? (isAbsolute ? "/" : ".") : String(decoding: directoryBytes, as: UTF8.self)
    guard let fileDescriptor = openForReading(directoryPath) else { return false }
    defer { closeQuietly(fileDescriptor) }
    return retryingInterruptions { fsync(fileDescriptor) } == 0 || errno == EINVAL
}

/// Create a new file next to `finalPath`, named after it with `label` and a number: its descriptor and its path. The
/// search goes on to the next number only when the creation fails because the name exists, whatever it names (a
/// symbolic link to nothing included), and stops on any other failure.
func createNewSiblingFile(_ finalPath: String, label: String) -> (fileDescriptor: Int32, path: String)? {
    for attempt in 0..<1000 {
        let number = String(attempt)
        let paddedNumber = String(repeating: "0", count: max(0, 3 - number.count)) + number
        let siblingPath = "\(finalPath).\(label)-\(paddedNumber)"
        if let fileDescriptor = createNewFile(siblingPath) {
            return (fileDescriptor, siblingPath)
        }
        if errno != EEXIST {
            return nil  // Not a name clash: for instance, the directory is not writable
        }
    }
    return nil
}

/// Move the file at `path` to a new name next to it (`path.old-NNN`), leaving nothing at `path`: the new path, to be
/// given to `replaceFile` to put the file back; nil on failure.
func moveFileAside(_ path: String) -> String? {
    // The name is reserved by an empty file, which the renaming replaces
    guard let (fileDescriptor, backupPath) = createNewSiblingFile(path, label: "old") else { return nil }
    closeQuietly(fileDescriptor)
    guard replaceFile(path, backupPath) else {
        _ = deleteFile(backupPath)
        return nil
    }
    return backupPath
}

/// Have the operating system write a file to its storage device; whether it succeeded.
private func synchronize(_ fileDescriptor: Int32) -> Bool {
    #if canImport(Darwin)
    // On Apple systems fsync leaves the data in the cache of the device
    if retryingInterruptions({ fcntl(fileDescriptor, F_FULLFSYNC) }) != -1 {
        return true
    }
    // Some file systems, such as network ones, do not have it
    guard [ENOTSUP, EINVAL, ENOTTY].contains(errno) else { return false }
    #endif
    return retryingInterruptions { fsync(fileDescriptor) } == 0
}

/// A new file written through a buffer.
final class BufferedOutputFile {
    private static let bufferSize = 1 << 16

    private var fileDescriptor: Int32
    private var buffer: [UInt8] = []

    /// Takes ownership of `fileDescriptor`.
    init(fileDescriptor: Int32) {
        self.fileDescriptor = fileDescriptor
        buffer.reserveCapacity(Self.bufferSize)
    }

    deinit {
        if fileDescriptor >= 0 {
            closeQuietly(fileDescriptor)
        }
    }

    /// Whether it succeeded.
    func write(_ bytes: Data) -> Bool {
        if buffer.count + bytes.count > Self.bufferSize, !flush() {
            return false
        }
        if bytes.count > Self.bufferSize {
            return bytes.withUnsafeBytes { writeFully(fileDescriptor, $0) }
        }
        buffer.append(contentsOf: bytes)
        return true
    }

    private func flush() -> Bool {
        let isWritten = buffer.withUnsafeBytes { writeFully(fileDescriptor, $0) }
        buffer.removeAll(keepingCapacity: true)
        return isWritten
    }

    /// Write what is still buffered, and have the operating system write the file to its storage device, keeping it
    /// open: after a success, the content written so far survives a power loss.
    func commit() -> Bool {
        flush() && synchronize(fileDescriptor)
    }

    /// Write what is still buffered, have the operating system write the file to its storage device, and close it:
    /// after a success, the content survives a power loss. A renaming of the file made afterwards may not, the parent
    /// directory not being flushed (unlike the C and Go tools; flightbox CLI specification, section 7).
    func finish() -> Bool {
        let isWritten = flush() && synchronize(fileDescriptor)
        let isClosed = close(fileDescriptor) == 0
        fileDescriptor = -1
        return isWritten && isClosed
    }
}
