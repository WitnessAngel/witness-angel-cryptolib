// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
import WAFlightbox

@testable import FlightboxHostTools

/// The naming and parsing rules shared with the C, Rust and Java tools, as their own unit tests check them, and what
/// the interoperability suite does not reach. The suite checks the tool itself.
struct HostToolsTests {
    @Test(arguments: DocumentFormat.allCases)
    func cryptainerPathsFollowTheNamingOfTheSpecification(format: DocumentFormat) {
        for (basename, stem) in [
            ("clip.mp4", "clip.mp4"),
            ("Clip.CRYPT", "Clip"),
            ("dir/clip.crypt.json", "dir/clip"),
            ("clip.Crypt.CBOR", "clip"),
            ("clip.crypt.crypt", "clip.crypt"),
            ("clip.json", "clip.json"),
        ] {
            #expect(buildCryptainerPath(basename, documentFormat: format) == stem + format.cryptainerSuffix)
        }
        for basename in ["", ".crypt", "dir/", "dir\\", "dir/.crypt.cbor"] {
            #expect(buildCryptainerPath(basename, documentFormat: format) == nil)
        }
        #expect(buildPayloadPath("clip.crypt.cbor") == "clip.crypt.cbor.payload")
    }

    /// Only the last component is converted to NFC, before the suffix handling; Swift compares strings by canonical
    /// equivalence, so paths are compared as UTF-8 bytes.
    @Test(arguments: DocumentFormat.allCases)
    func outputNamesAreInNFC(format: DocumentFormat) {
        let (nfcCafe, nfdCafe, nfdDirectory) = ("Caf\u{e9}", "Cafe\u{301}", "Re\u{301}p")
        let suffix = format.cryptainerSuffix
        for (basename, expected) in [
            (nfdCafe + ".CRYPT", nfcCafe + suffix),
            (nfdCafe, nfcCafe + suffix),
            (nfdDirectory + "/" + nfdCafe + ".crypt.json", nfdDirectory + "/" + nfcCafe + suffix),
            ("/abs/" + nfdDirectory + "/x", "/abs/" + nfdDirectory + "/x" + suffix),
            // A backslash is part of a name on POSIX systems
            (nfdDirectory + "\\" + nfdCafe, "R\u{e9}p\\" + nfcCafe + suffix),
            ("\u{1112}\u{1161}\u{11ab}", "\u{d55c}" + suffix), // Hangul conjoining jamo
            ("\u{fb01}le", "\u{fb01}le" + suffix), // NFC, not NFKC
        ] {
            #expect(buildCryptainerPath(basename, documentFormat: format).map { Array($0.utf8) } == Array(expected.utf8))
        }
        #expect(buildCryptainerPath(nfdDirectory + "/", documentFormat: format) == nil)
    }

    @Test func flightboxFilePathsFollowTheNamingOfTheSpecification() {
        for (basename, path) in [
            ("clip.mp4", "clip.mp4.flightbox"),
            ("Clip.FLIGHTBOX", "Clip.flightbox"),
            ("dir/clip.crypt.json", "dir/clip.flightbox"),
            ("clip.Crypt", "clip.flightbox"),
            ("clip.flightbox.flightbox", "clip.flightbox.flightbox"),
            ("clip.flightbox~", "clip.flightbox~.flightbox"),
        ] {
            #expect(buildFlightboxFilePath(basename) == path)
        }
        for basename in ["", ".flightbox", "dir/", "dir\\", "dir/.FlightBox"] {
            #expect(buildFlightboxFilePath(basename) == nil)
        }
        #expect(buildTemporaryFilePath("clip.flightbox") == "clip.flightbox~")
        // The suffix is stripped for the other formats too
        #expect(buildCryptainerPath("clip.FlightBox", documentFormat: .cbor) == "clip.crypt.cbor")
        #expect(buildCryptainerPath("clip.FLIGHTBOX", documentFormat: .extendedJson) == "clip.crypt.json")
    }

    @Test func flightboxFormatIsParsedInAnyCase() {
        var flightboxArguments = EncryptFileArguments(inputPath: "in", profilePath: "p")
        flightboxArguments.documentFormat = .cbor
        flightboxArguments.isFlightboxFile = true
        for name in ["flightbox", "FlightBox", "FLIGHTBOX"] {
            #expect(parseCommandLine(["--format", name, "-p", "p", "in"]) == .arguments(flightboxArguments))
            #expect(isFlightboxFormatName(name))
        }
        // The last format given is the one
        #expect(parseCommandLine(["--format", "flightbox", "--format", "json", "-p", "p", "in"])
            == .arguments(.init(inputPath: "in", profilePath: "p")))
        for invalid in ["flightbox ", "flightboxes", "fli\u{121}htbox", ""] {
            #expect(!isFlightboxFormatName(invalid))
            #expect(parseCommandLine(["--format", invalid, "-p", "p", "in"])
                == .usageError("unknown format \(invalid) (json, cbor or flightbox)"))
        }
        #expect(parseDocumentFormat("flightbox") == nil)
        #expect(encryptFileUsage.hasSuffix("\nFormats of this build: json cbor flightbox\n"))
    }

    @Test func flightboxFileOperations() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let temporaryPath = directory.path + "/clip.flightbox~"
        let finalPath = directory.path + "/clip.flightbox"
        closeQuietly(try #require(createNewFile(temporaryPath, mode: 0o600)))
        #expect(!pathIsTaken(finalPath))
        #expect(pathIsTaken(temporaryPath))
        // A dangling symbolic link takes its path
        try FileManager.default.createSymbolicLink(atPath: directory.path + "/link", withDestinationPath: "missing")
        #expect(pathIsTaken(directory.path + "/link"))
        #expect(!fileExists(directory.path + "/link"))
        #expect(linkFile(temporaryPath, finalPath) == 0)
        #expect(linkFile(temporaryPath, finalPath) == EEXIST)
        #expect(linkFile(temporaryPath, directory.path + "/link") == EEXIST)
        #expect(filesAreSame(temporaryPath, finalPath))
        #expect(deleteFile(finalPath))
        // Permissions are taken from a regular file only, and set exactly on an open file
        closeQuietly(try #require(createNewFile(finalPath)))
        #expect(chmod(finalPath, 0o640) == 0)
        #expect(permissionsOfRegularFile(finalPath) == 0o640)
        #expect(permissionsOfRegularFile(directory.path + "/link") == nil)
        #expect(permissionsOfRegularFile(directory.path + "/missing") == nil)
        #expect(permissionsOfRegularFile(directory.path) == nil)
        let fileDescriptor = try #require(openForReading(temporaryPath))
        #expect(setPermissions(ofFileDescriptor: fileDescriptor, 0o666))
        closeQuietly(fileDescriptor)
        #expect(try FileManager.default.attributesOfItem(atPath: temporaryPath)[.posixPermissions] as? Int == 0o666)
        #expect(synchronizeDirectory(ofFile: finalPath))
        #expect(synchronizeDirectory(ofFile: directory.path + "//clip.flightbox"))
        #expect(synchronizeDirectory(ofFile: "clip.flightbox"))
        #expect(synchronizeDirectory(ofFile: "/clip.flightbox"))
        #expect(!synchronizeDirectory(ofFile: directory.path + "/missing/clip.flightbox"))
    }

    /// With `--force`, the temporary file of a flightbox file has exactly the permission bits of the regular file it
    /// replaces from its creation on, while the recording is written, not only after the renaming, the umask narrowing
    /// none of them (0666); a symbolic link is not followed, the file then getting `0644` narrowed by the umask.
    @Test func flightboxTemporaryFileHasThePermissionsOfTheReplacedFileWhileWritten() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let finalPath = directory.path + "/clip.flightbox"
        let temporaryPath = buildTemporaryFilePath(finalPath)
        func permissions(_ path: String) throws -> Int? {
            try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        }
        /// Write a file through the output, checking the permissions of its temporary file once written to.
        func writeFlightboxFile(expectingPermissions expected: Int) throws {
            let output = FlightboxFileOutput(finalPath: finalPath, isForced: true)
            try output.write(Data("label and head".utf8))
            try output.commit()
            #expect(try permissions(temporaryPath) == expected)
            try output.write(Data("chunk".utf8))
            #expect(output.close())
            #expect(output.rename())
            #expect(!pathIsTaken(temporaryPath))
        }
        for replacedPermissions: mode_t in [0o600, 0o666] {
            closeQuietly(try #require(createNewFile(finalPath)))
            #expect(chmod(finalPath, replacedPermissions) == 0)
            try writeFlightboxFile(expectingPermissions: Int(replacedPermissions))
            #expect(try permissions(finalPath) == Int(replacedPermissions))
            #expect(deleteFile(finalPath))
        }
        // The default permissions, as the umask narrows them
        let defaultPath = directory.path + "/default"
        closeQuietly(try #require(createNewFile(defaultPath, mode: 0o644)))
        let defaultPermissions = try #require(try permissions(defaultPath))
        // A symbolic link to a private file: replaced by the renaming, its target left as it was
        let targetPath = directory.path + "/target"
        closeQuietly(try #require(createNewFile(targetPath, mode: 0o600)))
        #expect(chmod(targetPath, 0o600) == 0)
        try FileManager.default.createSymbolicLink(atPath: finalPath, withDestinationPath: targetPath)
        try writeFlightboxFile(expectingPermissions: defaultPermissions)
        #expect(try permissions(finalPath) == defaultPermissions)
        #expect(try permissions(targetPath) == 0o600)
        #expect(permissionsOfRegularFile(finalPath) != nil)
    }

    /// Without `--force`, the renaming never replaces a file (`renamex_np` with `RENAME_EXCL` on Apple systems, a hard
    /// link then the removal of the temporary name on Linux): a file or a dangling symbolic link that appeared at the
    /// flightbox path while the recording was written is left as it was, with the temporary file.
    @Test func flightboxFileRenamingWithoutForceReplacesNothing() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let finalPath = directory.path + "/clip.flightbox"
        let temporaryPath = buildTemporaryFilePath(finalPath)
        func writtenOutput() throws -> FlightboxFileOutput {
            let output = FlightboxFileOutput(finalPath: finalPath, isForced: false)
            try output.write(Data("recording".utf8))
            #expect(output.close())
            return output
        }
        #expect(try writtenOutput().rename())
        #expect(FileManager.default.contents(atPath: finalPath) == Data("recording".utf8))
        #expect(!pathIsTaken(temporaryPath))
        // A file appeared at the flightbox path
        #expect(deleteFile(finalPath))
        let output = try writtenOutput()
        #expect(FileManager.default.createFile(atPath: finalPath, contents: Data("other".utf8)))
        #expect(!output.rename())
        #expect(FileManager.default.contents(atPath: finalPath) == Data("other".utf8))
        #expect(FileManager.default.contents(atPath: temporaryPath) == Data("recording".utf8))
        output.discard()
        #expect(!pathIsTaken(temporaryPath))
        // A dangling symbolic link appeared there
        #expect(deleteFile(finalPath))
        let linkedOutput = try writtenOutput()
        try FileManager.default.createSymbolicLink(atPath: finalPath, withDestinationPath: "missing")
        #expect(!linkedOutput.rename())
        #expect(pathIsTaken(finalPath) && !fileExists(finalPath))
        linkedOutput.discard()
        #expect(!pathIsTaken(temporaryPath))
    }

    @Test func formatsAndNumbersAreParsedAsTheOtherToolsDo() {
        #expect(parseDocumentFormat("JSON") == .extendedJson)
        #expect(parseDocumentFormat("cbor") == .cbor)
        for invalid in ["yaml", "json ", "", "jſon"] {
            #expect(parseDocumentFormat(invalid) == nil)
        }
        #expect(parseChunkSize("1") == 1)
        #expect(parseChunkSize("007") == 7)
        #expect(parseChunkSize("1073741824") == 1 << 30)
        for invalid in ["0", "1073741825", "99999999999999999999999", "-1", "+5", " 5", "5 ", "0x10", "", "٣"] {
            #expect(parseChunkSize(invalid) == nil)
        }
    }

    @Test func aDashFollowedByACombiningMarkIsAnOption() {
        #expect(parseCommandLine(["-\u{301}", "-p", "p"]) == .usageError("unknown option -\u{301}"))
        #expect(parseCommandLine(["-p", "p", "in"]) == .arguments(.init(inputPath: "in", profilePath: "p")))
    }

    @Test func argumentsThatAreNotValidUnicodeAreRefused() {
        func validated(_ arguments: [[UInt8]]) -> [String]? {
            var pointers = arguments.map { bytes in
                (bytes + [0]).withUnsafeBufferPointer { buffer in
                    buffer.withMemoryRebound(to: CChar.self) { strdup($0.baseAddress!) }
                }
            }
            defer { pointers.forEach { free($0) } }
            return validatedArguments(count: pointers.count, pointers: &pointers)
        }
        #expect(validated([[0xff], Array("é".utf8)]) == ["é"])  // The program name is not looked at
        #expect(validated([[0x61], [0x62, 0xff]]) == nil)
        #expect(validated([[0x61]]) == [])
        #expect(validated([]) == [])
    }

    @Test func namesAreKeptByteForByte() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        for name in ["de\u{301}compose\u{301}", "compos\u{e9}"] {
            let path = directory.path + "/" + name
            closeQuietly(try #require(createNewFile(path)))
            #expect(createNewFile(path) == nil)
            let backupPath = try #require(moveFileAside(path))
            #expect(!fileExists(path))
            let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
            #expect(names.map { Array($0.utf8) } == [Array((name + ".old-000").utf8)])
            #expect(deleteFile(backupPath))
        }
    }

    @Test func theDriverIdentifiesItsBuild() throws {
        let information = try #require(
            try JSONSerialization.jsonObject(with: Data(driverBuildInformation().utf8)) as? [String: Any]
        )
        #expect(information["implementation"] as? String == "swift")
        #expect(information["version"] as? String == FlightboxLibrary.version)
        let nativeLibraryVersion = information["native_library_version"] as? String
        #expect(nativeLibraryVersion == FlightboxLibrary.buildInformation.nativeLibraryVersion)
        #expect(nativeLibraryVersion?.isEmpty == false)
        #expect(information["backend"] as? String == "RUSTCRYPTO")
        #expect(information["document_formats"] as? [String] == ["json", "cbor"])
        // The tools are linked with the test-support native library
        #expect(information["test_support"] as? Bool == true)
        #expect(information["subcommands"] as? [String] == ["build-info"])
        #expect(information["status"] as? String == "WA_STATUS_OK")
        #expect(runTestDriverCommandLine(["load-profile"]) == 2)
        #expect(runTestDriverCommandLine([]) == 2)
    }
}
