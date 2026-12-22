// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import WAFlightbox

// wa_flightbox_encrypt_file_cli: encrypt a file into a cryptainer with a device profile, with the arguments, messages,
// exit statuses and file rules of the Rust tool of the same name
// (ports/reimplementations/rust/wa_flightbox_host_tools/src/bin/wa_flightbox_encrypt_file_cli.rs), over the Swift layer
// and the randomness of the operating system.
//
// The payload ciphertext is offloaded into `<cryptainer file>.payload` unless `--bundle` is given; the payload file is
// written first and the cryptainer last, so that a cryptainer never refers to a missing payload, and the files created
// are deleted on failure; none is created before the profile, the metadata and the options are validated. With
// `--force`, existing output files are only replaced (by renaming) once their new versions are complete and written to
// the storage device, and together: when one of them cannot be replaced, the other one is put back. `--bundle` refuses
// an existing payload file too, and removes it with `--force`. Output files that are one of the input files are always
// refused.
//
// With `--format flightbox`, the output is a flightbox file (`docs/specifications/flightbox_file_format.md`), which
// the encryptor writes as it encrypts, into `<flightbox file>~`: created by its first write, flushed to the storage
// device at each commit it asks for, and renamed to the flightbox file once finished (section 3 of
// `docs/flightbox_specifications/flightbox_cli_specification.md`). Without `--force`, the renaming never replaces a
// file: it is a hard link followed by the deletion of the temporary name, or, where hard links fail, a check that
// nothing exists followed by a renaming.

private func printStatusError(_ context: String, _ status: FlightboxStatus, location: String = "") {
    let suffix = location.isEmpty ? "" : " at \(location)"
    printError("Error: \(context): \(status.statusDescription) [\(status.statusName)]\(suffix)")
}

/// The status of an error of the Swift layer, any other one being that of the payload file.
private func status(of error: any Error) -> FlightboxStatus {
    (error as? FlightboxError)?.status ?? .sinkWriteFailure
}

private struct PayloadFileWriteError: Error {}

private struct FlightboxFileWriteError: Error {}

/// An output file. Without `--force` it is created exclusively at its final path; with `--force` it is written to a new
/// temporary file next to it, renamed over the final path only once complete (see `commitOutputs`), so that a failure
/// never loses the existing file.
///
/// `@unchecked Sendable`, which the payload closure of an encryptor requires: the tool has one thread, and the closure
/// is called on it.
private final class CliOutput: @unchecked Sendable {
    let finalPath: String
    /// With `--force` only
    private var temporaryPath: String?
    private var file: BufferedOutputFile?
    /// The file at the write path was created by this run, and is deleted on failure
    private var isCreated = false

    init(finalPath: String) {
        self.finalPath = finalPath
    }

    var writePath: String { temporaryPath ?? finalPath }

    /// Create the file; whether it succeeded, a failure being reported.
    func create(isForced: Bool) -> Bool {
        let fileDescriptor: Int32?
        if isForced {
            let temporaryFile = createNewSiblingFile(finalPath, label: "tmp")
            temporaryPath = temporaryFile?.path
            fileDescriptor = temporaryFile?.fileDescriptor
        } else {
            fileDescriptor = createNewFile(finalPath)
        }
        guard let fileDescriptor else {
            printError("Error: cannot create \(finalPath)\(isForced ? " (temporary file)" : " (existing file?)")")
            return false
        }
        file = BufferedOutputFile(fileDescriptor: fileDescriptor)
        isCreated = true
        return true
    }

    /// Whether it succeeded.
    func write(_ bytes: Data) -> Bool {
        file?.write(bytes) ?? false
    }

    /// Complete the file on its storage device, and close it; whether it succeeded.
    func finish() -> Bool {
        defer { file = nil }
        return file?.finish() ?? true
    }

    /// Keep a complete output: move its temporary file to its final path (already there without `--force`).
    func commit() -> Bool {
        if let temporaryPath {
            guard replaceFile(temporaryPath, finalPath) else {
                printError("Error: cannot replace \(finalPath)")
                return false
            }
            self.temporaryPath = nil
        }
        // Now at its final path, where it may have replaced an existing file
        isCreated = false
        return true
    }

    /// Leave the file written by this run where it is, under its temporary name if not committed.
    func keep() {
        isCreated = false
    }

    /// Close, and delete if created by this run and not committed.
    func discard() {
        file = nil
        if isCreated {
            _ = deleteFile(writePath)
            isCreated = false
        }
        temporaryPath = nil
    }
}

/// The output of `--format flightbox`: the destination of the encryptor, written under the temporary name of the
/// flightbox file, and renamed to it once finished (section 3.4 of the command-line specification).
///
/// `@unchecked Sendable`, which the closures of an encryptor require: the tool has one thread, and the closures are
/// called on it.
final class FlightboxFileOutput: @unchecked Sendable {
    let finalPath: String
    let temporaryPath: String
    private let isForced: Bool
    /// From the first write of the encryptor on
    private var file: BufferedOutputFile?
    /// The temporary file was created by this run, and is deleted on failure
    private var isCreated = false

    init(finalPath: String, isForced: Bool) {
        self.finalPath = finalPath
        temporaryPath = buildTemporaryFilePath(finalPath)
        self.isForced = isForced
    }

    /// Create the temporary file, exclusively: with `--force`, a leftover one is deleted first (a symbolic link
    /// itself, not its target). It has the permissions `0644` narrowed by the umask, except that, with `--force`, it
    /// gets exactly the permission bits of the regular file it replaces from its creation on, so that a private
    /// recording is never readable by others (section 3.6, step 2, of the command-line specification); a symbolic
    /// link at the final path is not followed. Whether it succeeded.
    private func create() -> Bool {
        if isForced, pathIsTaken(temporaryPath), !deleteFile(temporaryPath) {
            return false
        }
        let replacedPermissions = isForced ? permissionsOfRegularFile(finalPath) : nil
        guard let fileDescriptor = createNewFile(temporaryPath, mode: replacedPermissions ?? 0o644) else { return false }
        isCreated = true
        file = BufferedOutputFile(fileDescriptor: fileDescriptor)
        // Exactly these bits, which the umask may have narrowed, before anything is written
        if let replacedPermissions, !setPermissions(ofFileDescriptor: fileDescriptor, replacedPermissions) {
            return false
        }
        return true
    }

    /// The write closure of the encryptor: the temporary file is created by the first write.
    func write(_ bytes: Data) throws {
        if file == nil, !create() {
            throw FlightboxFileWriteError()
        }
        guard file?.write(bytes) == true else { throw FlightboxFileWriteError() }
    }

    /// The commit closure of the encryptor: what is buffered, then the file, to its storage device.
    func commit() throws {
        guard file?.commit() == true else { throw FlightboxFileWriteError() }
    }

    /// Step 10: flush and close the temporary file; whether it succeeded.
    func close() -> Bool {
        defer { file = nil }
        return file?.finish() ?? false
    }

    /// Step 11: rename the closed temporary file to the flightbox file, replacing it only with `--force`; whether it
    /// succeeded, the error being reported.
    func rename() -> Bool {
        if isForced {
            // Section 3.6, step 2 was applied by the creation
            guard replaceFile(temporaryPath, finalPath) else {
                printError("Error: cannot replace \(finalPath)")
                return false
            }
        } else if !renameWithoutReplacement() {
            return false
        }
        // Now the flightbox file
        isCreated = false
        return true
    }

    /// The renaming without `--force`, which never replaces a file (section 11.3 of the flightbox file format
    /// specification), as `renameWithoutReplacement` of the `CryptainerFiles` helper of WAFlightbox: `renamex_np` with
    /// `RENAME_EXCL` on Apple systems; a hard link to the flightbox file, then the removal of the temporary name, on
    /// Linux (whose `renameat2` the Swift Glibc module does not declare) and where `renamex_np` is not supported; and
    /// where hard links cannot be made, a check that nothing exists, then a renaming. Whether it succeeded, the error
    /// being reported.
    private func renameWithoutReplacement() -> Bool {
        #if canImport(Darwin)
        let renameErrorCode = renameFileExclusively(temporaryPath, finalPath)
        if renameErrorCode == 0 {
            return true
        }
        if renameErrorCode == EEXIST {
            printError("Error: \(finalPath) already exists (use --force to overwrite it)")
            return false
        }
        // A file system without the exclusive renaming gives ENOTSUP or EINVAL: the hard link below then
        guard renameErrorCode == ENOTSUP || renameErrorCode == EINVAL else {
            printError("Error: cannot rename \(temporaryPath) to \(finalPath)")
            return false
        }
        #endif
        let linkErrorCode = linkFile(temporaryPath, finalPath)
        if linkErrorCode == 0 {
            guard deleteFile(temporaryPath) else {
                // Back to the state before the renaming, the temporary file being deleted afterwards
                _ = deleteFile(finalPath)
                printError("Error: cannot rename \(temporaryPath) to \(finalPath)")
                return false
            }
            return true
        }
        if linkErrorCode == EEXIST || pathIsTaken(finalPath) {
            printError("Error: \(finalPath) already exists (use --force to overwrite it)")
            return false
        }
        // No hard links here: checked, then renamed; a file created at the flightbox path between the check and the
        // renaming would be replaced
        guard replaceFile(temporaryPath, finalPath) else {
            printError("Error: cannot rename \(temporaryPath) to \(finalPath)")
            return false
        }
        return true
    }

    /// Close, and delete the temporary file if created by this run and not renamed.
    func discard() {
        file = nil
        if isCreated {
            _ = deleteFile(temporaryPath)
            isCreated = false
        }
    }
}

/// Step 2 over the whole input, and its end, with the encryptor created by `createEncryptor`; nil after an error,
/// already reported. `openPayloadOutput` is called once the encryptor is created, which validates the metadata and the
/// options, before any chunk is given to it; it reports its errors.
private func encryptInput(
    _ arguments: EncryptFileArguments,
    createEncryptor: () throws -> CryptainerEncryptor,
    openPayloadOutput: () -> Bool,
    inputFileDescriptor: Int32,
    chunk: UnsafeMutableRawBufferPointer
) -> FinishedCryptainer? {
    let encryptor: CryptainerEncryptor
    do {
        encryptor = try createEncryptor()
    } catch {
        printStatusError("cryptainer creation failed", status(of: error))
        return nil
    }
    defer { encryptor.close() }
    guard openPayloadOutput() else { return nil }
    while true {
        guard let readCount = readFully(inputFileDescriptor, into: chunk) else {
            printError("Error: cannot read the input file \(arguments.inputPath)")
            return nil
        }
        if readCount > 0 {
            do {
                try encryptor.encrypt(chunk: UnsafeRawBufferPointer(rebasing: chunk[..<readCount]))
            } catch {
                printStatusError("payload encryption failed", status(of: error))
                return nil
            }
        }
        if readCount < chunk.count {
            break
        }
    }
    do {
        return try encryptor.finalizeCryptainer()
    } catch {
        printStatusError("finalization failed", status(of: error))
        return nil
    }
}

/// Move the complete outputs to their final paths, the payload file first and the cryptainer last. With `--force`, what
/// is at the path of the payload file belongs to the cryptainer being replaced, even when the new one is inline: it is
/// moved aside first, put back if an output cannot be moved, and deleted once both are. So a failure leaves the existing
/// files as they were; if they cannot be put back, nothing is deleted and the paths of the previous and new files are
/// reported. Whether it succeeded.
private func commitOutputs(
    isForced: Bool, cryptainerOutput: CliOutput, payloadOutput: CliOutput?, payloadPath: String
) -> Bool {
    var backupPath: String?
    if isForced, fileExists(payloadPath) {
        backupPath = moveFileAside(payloadPath)
        if backupPath == nil {
            printError("Error: cannot replace \(payloadPath)")
            return false
        }
    }
    let isPayloadCommitted = payloadOutput?.commit() ?? false
    if payloadOutput == nil || isPayloadCommitted, cryptainerOutput.commit() {
        if let backupPath, !deleteFile(backupPath) {
            printError("Warning: cannot delete \(backupPath), the previous version of \(payloadPath)")
        }
        return true
    }
    guard isForced else {
        return false  // Nothing was replaced, and the files created are deleted
    }
    // Back to the existing files: the previous payload file, or none
    let isRestored: Bool
    if let backupPath {
        isRestored = replaceFile(backupPath, payloadPath)
    } else {
        isRestored = !isPayloadCommitted || deleteFile(payloadPath)
    }
    if !isRestored {
        printError("Error: cannot restore the previous state of \(payloadPath); nothing was deleted:")
        if let backupPath {
            printError("  the previous payload file is \(backupPath)")
        }
        if let payloadOutput {
            printError("  the new payload file is \(payloadOutput.writePath)")
            payloadOutput.keep()
        }
        printError("  the new cryptainer file is \(cryptainerOutput.writePath)")
        cryptainerOutput.keep()
    }
    return false
}

/// Run `body` with the input file and a buffer of a chunk; false after an error, already reported.
private func withInput(
    _ arguments: EncryptFileArguments,
    _ body: (_ inputFileDescriptor: Int32, _ chunk: UnsafeMutableRawBufferPointer) -> Bool
) -> Bool {
    let isStandardInput = arguments.inputPath == "-"
    guard let inputFileDescriptor = isStandardInput ? STDIN_FILENO : openForReading(arguments.inputPath) else {
        printError("Error: cannot open the input file \(arguments.inputPath)")
        return false
    }
    defer {
        if !isStandardInput {
            closeQuietly(inputFileDescriptor)
        }
    }
    // malloc, whose failure can be reported, unlike that of an array
    guard let chunkStart = malloc(arguments.chunkSize) else {
        printError("Error: out of memory")
        return false
    }
    defer { free(chunkStart) }
    return body(inputFileDescriptor, UnsafeMutableRawBufferPointer(start: chunkStart, count: arguments.chunkSize))
}

/// Run the encryption proper: the payload file first and the cryptainer last (also renamed in that order with
/// `--force`). Whether it succeeded.
private func encrypt(
    _ arguments: EncryptFileArguments,
    profile: DeviceProfile,
    metadata: CryptainerMetadata?,
    cryptainerOutput: CliOutput,
    payloadOutput: CliOutput?,
    payloadPath: String
) -> Bool {
    var encryptionResult: FinishedCryptainer?
    let isEncrypted = withInput(arguments) { inputFileDescriptor, chunk in
        let options = EncryptorOptions(documentFormat: arguments.documentFormat)
        encryptionResult = encryptInput(
            arguments,
            createEncryptor: {
                guard let payloadOutput else {
                    return try CryptainerEncryptor(inline: profile, metadata: metadata, options: options)
                }
                return try CryptainerEncryptor(offloaded: profile, metadata: metadata, options: options) { bytes in
                    guard payloadOutput.write(bytes) else { throw PayloadFileWriteError() }
                }
            },
            openPayloadOutput: { payloadOutput?.create(isForced: arguments.isForced) ?? true },
            inputFileDescriptor: inputFileDescriptor,
            chunk: chunk
        )
        return encryptionResult != nil
    }
    guard isEncrypted, let finished = encryptionResult else {
        return false
    }
    if let payloadOutput, !payloadOutput.finish() {
        printError("Error: cannot write \(payloadOutput.writePath)")
        return false
    }

    guard cryptainerOutput.create(isForced: arguments.isForced) else { return false }
    guard cryptainerOutput.write(finished.document), cryptainerOutput.finish() else {
        printStatusError("cryptainer writing failed", .sinkWriteFailure)
        return false
    }
    guard
        commitOutputs(
            isForced: arguments.isForced, cryptainerOutput: cryptainerOutput, payloadOutput: payloadOutput,
            payloadPath: payloadPath
        )
    else {
        return false
    }
    printOutput(cryptainerOutput.finalPath)
    if let payloadOutput {
        printOutput(payloadOutput.finalPath)
    }
    return true
}

/// Refuse an output path that is one of the input files: with `--force`, that input would be replaced or removed (and
/// the input file read while being replaced). Only an existing output can be such a file.
private func checkOutputIsNotAnInput(_ arguments: EncryptFileArguments, outputPath: String) -> Bool {
    let inputs = [
        ("input file", arguments.inputPath),
        ("profile", arguments.profilePath),
        ("metadata file", arguments.metadataPath),
    ]
    for (inputName, inputPath) in inputs {
        if let inputPath, inputPath != "-", filesAreSame(outputPath, inputPath) {
            printError("Error: the output file \(outputPath) is the \(inputName)")
            return false
        }
    }
    return true
}

/// Refuse output paths that are input files, and, without `--force`, existing ones (`isTaken` telling); whether none
/// was refused, a refusal being reported.
private func checkOutputs(
    _ arguments: EncryptFileArguments, outputPaths: [String], isTaken: (String) -> Bool
) -> Bool {
    guard outputPaths.allSatisfy({ checkOutputIsNotAnInput(arguments, outputPath: $0) }) else { return false }
    if !arguments.isForced, let existingPath = outputPaths.first(where: isTaken) {
        printError("Error: \(existingPath) already exists (use --force to overwrite it)")
        return false
    }
    return true
}

/// Steps 5 and 6: the device profile and the metadata; nil after an error, already reported.
private func loadProfileAndMetadata(
    _ arguments: EncryptFileArguments
) -> (profile: DeviceProfile, metadata: CryptainerMetadata?)? {
    guard let profileBytes = readFile(arguments.profilePath) else {
        printError("Error: cannot read the profile \(arguments.profilePath)")
        return nil
    }
    let profile: DeviceProfile
    do {
        profile = try DeviceProfile(cbor: profileBytes)
    } catch {
        printStatusError(
            "invalid device profile", status(of: error), location: (error as? FlightboxError)?.location ?? ""
        )
        return nil
    }
    var metadata: CryptainerMetadata?
    if let metadataPath = arguments.metadataPath {
        guard let metadataBytes = readFile(metadataPath) else {
            printError("Error: cannot read the metadata \(metadataPath)")
            return nil
        }
        if let failure = metadataDecodingFailure(profileBytes: profileBytes, metadataBytes: metadataBytes) {
            printStatusError("invalid metadata", failure)
            return nil
        }
        metadata = CryptainerMetadata(waCbor: metadataBytes)
    }
    return (profile, metadata)
}

/// Everything after the parsing of the command line; whether it succeeded.
private func run(_ arguments: EncryptFileArguments, cryptainerOutput: CliOutput, payloadOutput: CliOutput?) -> Bool {
    // Output names, refused early (nothing is generated then) when existing, or when one of the input files. The payload
    // file too when the cryptainer is inline: a file there would pass for the payload of the cryptainer, so it is
    // refused, or removed with `--force`
    let payloadPath = buildPayloadPath(cryptainerOutput.finalPath)
    guard
        checkOutputs(arguments, outputPaths: [cryptainerOutput.finalPath, payloadPath], isTaken: fileExists),
        case let (profile, metadata)? = loadProfileAndMetadata(arguments)
    else {
        return false
    }
    return encrypt(
        arguments, profile: profile, metadata: metadata, cryptainerOutput: cryptainerOutput,
        payloadOutput: payloadOutput, payloadPath: payloadPath
    )
}

/// Everything after the parsing of the command line, with `--format flightbox`; whether it succeeded.
private func runFlightboxFile(_ arguments: EncryptFileArguments, output: FlightboxFileOutput) -> Bool {
    guard
        checkOutputs(arguments, outputPaths: [output.finalPath, output.temporaryPath], isTaken: pathIsTaken),
        case let (profile, metadata)? = loadProfileAndMetadata(arguments)
    else {
        return false
    }
    let isEncrypted = withInput(arguments) { inputFileDescriptor, chunk in
        encryptInput(
            arguments,
            createEncryptor: {
                try CryptainerEncryptor(
                    flightboxFile: profile, metadata: metadata, options: EncryptorOptions(documentFormat: .cbor),
                    write: { bytes in try output.write(bytes) },
                    commit: { try output.commit() }
                )
            },
            openPayloadOutput: { true },
            inputFileDescriptor: inputFileDescriptor,
            chunk: chunk
        ) != nil
    }
    guard isEncrypted else { return false }
    guard output.close() else {
        printError("Error: cannot write \(output.temporaryPath)")
        return false
    }
    guard output.rename() else { return false }
    // The renaming is with the directory
    guard synchronizeDirectory(ofFile: output.finalPath) else {
        printError("Error: cannot synchronize the directory of \(output.finalPath)")
        return false
    }
    printOutput(output.finalPath)
    return true
}

/// Run `wa_flightbox_encrypt_file_cli`: its exit status. Nil arguments are ones that are not valid UTF-8.
public func runEncryptFileCommandLine(_ commandLine: [String]?) -> Int32 {
    let arguments: EncryptFileArguments
    switch commandLine.map(parseCommandLine) ?? .usageError("the arguments are not valid Unicode") {
    case .help:
        printOutput(encryptFileUsage, terminator: "")
        return exitSuccess
    case .usageError(let message):
        printError("Error: \(message)")
        printError(encryptFileUsage, terminator: "")
        return exitUsageError
    case .arguments(let parsed):
        arguments = parsed
    }
    let basename = arguments.outputBasename ?? arguments.inputPath
    if arguments.isFlightboxFile {
        guard let flightboxFilePath = buildFlightboxFilePath(basename) else {
            printError("Error: invalid output basename")
            return exitFailure
        }
        let output = FlightboxFileOutput(finalPath: flightboxFilePath, isForced: arguments.isForced)
        let isSuccessful = runFlightboxFile(arguments, output: output)
        // On failure, delete the temporary file if this run created it
        output.discard()
        return isSuccessful ? exitSuccess : exitFailure
    }
    guard let cryptainerPath = buildCryptainerPath(basename, documentFormat: arguments.documentFormat) else {
        printError("Error: invalid output basename")
        return exitFailure
    }
    let cryptainerOutput = CliOutput(finalPath: cryptainerPath)
    let payloadOutput = arguments.isBundle ? nil : CliOutput(finalPath: buildPayloadPath(cryptainerPath))

    let isSuccessful = run(arguments, cryptainerOutput: cryptainerOutput, payloadOutput: payloadOutput)
    // On failure, delete what this run created and did not move to a final path, cryptainer first
    cryptainerOutput.discard()
    payloadOutput?.discard()
    return isSuccessful ? exitSuccess : exitFailure
}
