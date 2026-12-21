// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import WAFlightbox

// The command line of wa_flightbox_encrypt_file_cli, with the options and messages of the Rust tool.

private let defaultChunkSize = 1024 * 1024
private let maximumChunkSize = 1024 * 1024 * 1024

struct EncryptFileArguments: Equatable {
    var inputPath: String
    var profilePath: String
    var metadataPath: String?
    /// Nil: the input path
    var outputBasename: String?
    /// WA-CBOR for a flightbox file
    var documentFormat = DocumentFormat.extendedJson
    /// `--format flightbox`
    var isFlightboxFile = false
    var isBundle = false
    var isForced = false
    var chunkSize = defaultChunkSize
}

enum ParsedCommandLine: Equatable {
    case arguments(EncryptFileArguments)
    case help
    case usageError(String)
}

let encryptFileUsage = """
    Usage: wa_flightbox_encrypt_file_cli -p PROFILE [options] INPUT_FILE

    Encrypt INPUT_FILE (or '-' for stdin) into a cryptainer, with a WA-CBOR device profile.

    Options:
      -p, --profile FILE          device profile (WA-CBOR), required
      -o, --output-basename NAME  basename of the output files (default: INPUT_FILE); a trailing
                                  .crypt, .crypt.json, .crypt.cbor or .flightbox suffix, in any case, is
                                  stripped
      -m, --metadata FILE         cryptainer metadata, a WA-CBOR map (default: none)
      --format json|cbor|flightbox
                                  cryptainer format, also used for its key ciphertexts (default: json);
                                  flightbox writes a single <basename>.flightbox file, in WA-CBOR, through
                                  <basename>.flightbox~, which must not exist either
      --bundle                    embed the payload ciphertext in the cryptainer (default: offloaded
                                  into <cryptainer file>.payload, which must not exist then either); no
                                  effect with --format flightbox
      --chunk-size N              bytes read from the input at a time, at most 1 GiB (default: \(defaultChunkSize))
      --force                     replace existing output files, once the new ones are complete (with
                                  --bundle, an existing payload file is removed)
      -h, --help                  show this help

    Formats of this build: json cbor flightbox

    """

/// Digits only, from 1 to 1 GiB; nil for anything else.
func parseChunkSize(_ value: String) -> Int? {
    guard value.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }),
        let chunkSize = Int(value), (1...maximumChunkSize).contains(chunkSize)
    else {
        return nil
    }
    return chunkSize
}

func parseCommandLine(_ arguments: [String]) -> ParsedCommandLine {
    var inputPath: String?
    var profilePath: String?
    var parsed = EncryptFileArguments(inputPath: "", profilePath: "")

    var remaining = arguments.makeIterator()
    while let argument = remaining.next() {
        switch argument {
        case "-h", "--help":
            return .help
        case "--bundle":
            parsed.isBundle = true
        case "--force":
            parsed.isForced = true
        case "-p", "--profile", "-o", "--output-basename", "-m", "--metadata", "--format", "--chunk-size":
            guard let value = remaining.next() else {
                return .usageError("option \(argument) needs a value")
            }
            switch argument {
            case "-p", "--profile":
                profilePath = value
            case "-o", "--output-basename":
                parsed.outputBasename = value
            case "-m", "--metadata":
                parsed.metadataPath = value
            case "--format":
                if isFlightboxFormatName(value) {
                    parsed.documentFormat = .cbor
                    parsed.isFlightboxFile = true
                } else if let documentFormat = parseDocumentFormat(value) {
                    parsed.documentFormat = documentFormat
                    parsed.isFlightboxFile = false
                } else {
                    return .usageError("unknown format \(value) (json, cbor or flightbox)")
                }
            default:
                guard let chunkSize = parseChunkSize(value) else {
                    return .usageError("invalid chunk size \(value)")
                }
                parsed.chunkSize = chunkSize
            }
        default:
            // By bytes: a combining mark after the dash would make another character of it
            if argument.utf8.first == UInt8(ascii: "-"), argument.utf8.count > 1 {
                return .usageError("unknown option \(argument)")
            }
            guard inputPath == nil else {
                return .usageError("unexpected argument \(argument)")
            }
            inputPath = argument
        }
    }
    guard let inputPath, let profilePath else {
        return .usageError("an input file and a profile (-p) are required")
    }
    if [inputPath, profilePath, parsed.metadataPath].filter({ $0 == "-" }).count > 1 {
        return .usageError("stdin ('-') can only be one of the input file, the profile and the metadata")
    }
    if inputPath == "-", parsed.outputBasename == nil {
        return .usageError("an output basename (-o) is required when the input is stdin")
    }
    parsed.inputPath = inputPath
    parsed.profilePath = profilePath
    return .arguments(parsed)
}
