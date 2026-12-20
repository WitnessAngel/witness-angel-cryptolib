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

private func printStatusError(_ context: String, _ status: FlightboxStatus, location: String = "") {
    let suffix = location.isEmpty ? "" : " at \(location)"
    printError("Error: \(context): \(status.statusDescription) [\(status.statusName)]\(suffix)")
}

/// The status of an error of the Swift layer, any other one being that of the payload file.
private func status(of error: any Error) -> FlightboxStatus {
    (error as? FlightboxError)?.status ?? .sinkWriteFailure
}

private struct PayloadFileWriteError: Error {}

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

/// Step 2 over the whole input, and its end; nil after an error, already reported. The payload output, if any, is
/// created once the encryptor is, which validates the metadata and the options.
private func encryptPayload(
    _ arguments: EncryptFileArguments,
    profile: DeviceProfile,
    metadata: CryptainerMetadata?,
    payloadOutput: CliOutput?,
    inputFileDescriptor: Int32,
    chunk: UnsafeMutableRawBufferPointer
) -> FinishedCryptainer? {
    let options = EncryptorOptions(documentFormat: arguments.documentFormat)
    let encryptor: CryptainerEncryptor
    do {
        if let payloadOutput {
            encryptor = try CryptainerEncryptor(offloaded: profile, metadata: metadata, options: options) { bytes in
                guard payloadOutput.write(bytes) else { throw PayloadFileWriteError() }
            }
        } else {
            encryptor = try CryptainerEncryptor(inline: profile, metadata: metadata, options: options)
        }
    } catch {
        printStatusError("cryptainer creation failed", status(of: error))
        return nil
    }
    defer { encryptor.close() }
    if let payloadOutput, !payloadOutput.create(isForced: arguments.isForced) {
        return nil
    }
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
    guard
        let finished = encryptPayload(
            arguments, profile: profile, metadata: metadata, payloadOutput: payloadOutput,
            inputFileDescriptor: inputFileDescriptor,
            chunk: UnsafeMutableRawBufferPointer(start: chunkStart, count: arguments.chunkSize)
        )
    else {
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

/// Everything after the parsing of the command line; whether it succeeded.
private func run(_ arguments: EncryptFileArguments, cryptainerOutput: CliOutput, payloadOutput: CliOutput?) -> Bool {
    // Output names, refused early (nothing is generated then) when existing, or when one of the input files. The payload
    // file too when the cryptainer is inline: a file there would pass for the payload of the cryptainer, so it is
    // refused, or removed with `--force`
    let payloadPath = buildPayloadPath(cryptainerOutput.finalPath)
    let outputPaths = [cryptainerOutput.finalPath, payloadPath]
    guard outputPaths.allSatisfy({ checkOutputIsNotAnInput(arguments, outputPath: $0) }) else { return false }
    if !arguments.isForced, let existingPath = outputPaths.first(where: fileExists) {
        printError("Error: \(existingPath) already exists (use --force to overwrite it)")
        return false
    }

    // Profile and metadata
    guard let profileBytes = readFile(arguments.profilePath) else {
        printError("Error: cannot read the profile \(arguments.profilePath)")
        return false
    }
    let profile: DeviceProfile
    do {
        profile = try DeviceProfile(cbor: profileBytes)
    } catch {
        printStatusError(
            "invalid device profile", status(of: error), location: (error as? FlightboxError)?.location ?? ""
        )
        return false
    }
    var metadata: CryptainerMetadata?
    if let metadataPath = arguments.metadataPath {
        guard let metadataBytes = readFile(metadataPath) else {
            printError("Error: cannot read the metadata \(metadataPath)")
            return false
        }
        if let failure = metadataDecodingFailure(profileBytes: profileBytes, metadataBytes: metadataBytes) {
            printStatusError("invalid metadata", failure)
            return false
        }
        metadata = CryptainerMetadata(waCbor: metadataBytes)
    }
    return encrypt(
        arguments, profile: profile, metadata: metadata, cryptainerOutput: cryptainerOutput,
        payloadOutput: payloadOutput, payloadPath: payloadPath
    )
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
