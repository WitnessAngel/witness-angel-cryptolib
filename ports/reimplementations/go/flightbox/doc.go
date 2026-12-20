// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Package flightbox is the Witness Angel flightbox encryptor for Go: from a device profile (a cryptoconf and the
// public keys of its trustees), it encrypts a payload written in chunks through the payload cipher layers, and
// produces a cryptainer in relaxed Extended JSON or in WA-CBOR, which wacryptolib decrypts.
//
// It implements steps 1 to 3 of the flightbox encryptor specification
// (docs/flightbox_specifications/flightbox_encryptor_specification.md in the Witness Angel Cryptolib repository),
// with the feature set of the C and Rust flightbox libraries, and produces the same bytes as them under the same
// randomness.
//
// A [DeviceProfile] is loaded once with [LoadDeviceProfile] and is safe for concurrent use. Each cryptainer is made by
// an [Encryptor] from [NewInlineEncryptor] (the payload ciphertext inside the cryptainer) or [NewOffloadedEncryptor]
// (the payload ciphertext written to an [io.Writer] as it is produced): every random value is drawn there, then the
// payload is written in chunks of any size, and [Encryptor.FinalizeCryptainer] returns the [FinishedCryptainer] to
// write out. An Encryptor is used by one goroutine at a time. [EncryptPayloadInOneCall] encrypts an in-memory payload
// in one call, and [EncryptToFiles] encrypts a reader into cryptainer files.
//
// Errors are [*Error] values carrying an [ErrorKind], to be tested with errors.Is, for instance
// errors.Is(err, flightbox.ErrMissingPublicKey); their text is "WA_STATUS_<NAME>: <description> (at <location>):
// <detail>", as in the other flightbox implementations. [Version] and [GetBuildInformation] describe the build.
package flightbox
