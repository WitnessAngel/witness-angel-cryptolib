// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

import (
	"bytes"
	"io"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/core"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

// DeviceProfileFormat is the format string of the device profiles that this library loads.
const DeviceProfileFormat = "flightbox_device_profile_1.0"

// DefaultPayloadProcessingSliceSize is the default size of the slices in which written payload bytes are
// processed.
const DefaultPayloadProcessingSliceSize = 4096

// MaxMetadataNodeCount is the largest number of nodes (scalars, arrays and maps, the top-level map included) of the
// metadata given to a creation function ([NewInlineEncryptor], [NewOffloadedEncryptor] or
// [NewFlightboxFileEncryptor]), counted once per reference: a map or slice
// referenced several times counts at each reference, since it is copied at each. Beyond it, the creation fails with
// ErrOutOfMemory.
const MaxMetadataNodeCount = 1 << 20

// MaxSharedSecretShardCount is the largest number of shards of a shared secret (encryptor specification, section
// 3.7): device profiles with more are rejected with ErrInvalidProfile. It is a format limit, not configurable.
const MaxSharedSecretShardCount = 30

// DeviceProfile is a validated device profile: a cryptoconf without signatures and the public keys of its
// trustees, all resolved. It is immutable and safe for concurrent use by any number of encryptors. Only
// LoadDeviceProfile makes one: the creation functions refuse a nil or zero DeviceProfile with ErrInvalidArgument,
// whose accessors return zero values.
type DeviceProfile struct {
	profile *core.DeviceProfile
}

// LoadDeviceProfile decodes and validates a device profile in WA-CBOR, as exported by wacryptolib's
// export_device_profile.py, within limits. Errors carry the location of the fault, such as
// "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]" for [ErrMissingPublicKey].
func LoadDeviceProfile(profileCBOR []byte, limits EncryptorLimits) (*DeviceProfile, error) {
	profile, err := core.LoadDeviceProfile(profileCBOR, limits)
	if err != nil {
		return nil, err
	}
	return &DeviceProfile{profile: profile}, nil
}

// loaded tells whether the profile comes from LoadDeviceProfile, not a nil pointer nor a zero DeviceProfile.
func (profile *DeviceProfile) loaded() bool {
	return profile != nil && profile.profile != nil
}

// Limits returns the limits the profile was loaded with, which also apply to the metadata of its cryptainers; the
// zero EncryptorLimits (the defaults) for a nil or zero DeviceProfile.
func (profile *DeviceProfile) Limits() EncryptorLimits {
	if !profile.loaded() {
		return EncryptorLimits{}
	}
	return profile.profile.Limits()
}

// RootKeychainUID returns the keychain uid of the cryptoconf, which every cryptainer of the profile carries; the
// zero UUID for a nil or zero DeviceProfile.
func (profile *DeviceProfile) RootKeychainUID() UUID {
	if !profile.loaded() {
		return UUID{}
	}
	return profile.profile.RootKeychainUID()
}

// TrusteePublicKeyCount returns the number of trustee public key entries of the profile; 0 for a nil or zero
// DeviceProfile.
func (profile *DeviceProfile) TrusteePublicKeyCount() int {
	if !profile.loaded() {
		return 0
	}
	return profile.profile.TrusteePublicKeyCount()
}

// EncryptorOptions are the options of a cryptainer creation. The zero value makes an Extended JSON cryptainer, with
// the system hooks.
type EncryptorOptions struct {
	// DocumentFormat is the document format of the cryptainer (default FormatExtendedJSON).
	DocumentFormat DocumentFormat
	// Hooks provide the randomness and the clock (default SystemHooks); they are only called by the creation
	// functions.
	Hooks PlatformHooks
	// PayloadProcessingSliceSize is the size of the slices in which written bytes are processed, which bounds
	// memory use: 0 for DefaultPayloadProcessingSliceSize, otherwise a multiple of 16, at least 16 and at most
	// 2^30.
	PayloadProcessingSliceSize int
	// MaxInlineCiphertextSize is the largest inline payload ciphertext, beyond which writing fails with
	// ErrOutOfMemory: 0 for no limit. Offloaded encryptors ignore it.
	MaxInlineCiphertextSize int
}

// Encryptor creates one cryptainer from a device profile: it is created by [NewInlineEncryptor],
// [NewOffloadedEncryptor] or [NewFlightboxFileEncryptor], receives the payload as an [io.Writer] (and an [io.ReaderFrom]), and
// [Encryptor.FinalizeCryptainer] returns the [FinishedCryptainer]. After a failed call, or after FinalizeCryptainer
// or Close, every call returns [ErrWrongState] and writes nothing. A nil *Encryptor (as the creation functions
// return with an error) and a zero Encryptor behave as a closed one: Close returns nil, and the other methods
// return ErrWrongState. An Encryptor is not safe for concurrent use; use one per goroutine.
type Encryptor struct {
	encryptor     *core.Encryptor
	format        DocumentFormat
	offloaded     bool
	flightboxFile bool
}

// NewInlineEncryptor is step 1 of the encryptor specification for a cryptainer holding its payload ciphertext
// (inline): it draws every random value of the cryptainer (its uid, the payload symkeys and everything their key
// cipher layers need), which is the only use of the hooks. The ciphertext is kept in memory until the cryptainer is
// written: use an offloaded cryptainer beyond a few megabytes, or set EncryptorOptions.MaxInlineCiphertextSize.
//
// metadata are the cryptainer metadata, copied at creation: nil, or a map[string]any whose values are nil, bool,
// signed or unsigned integers within the signed 64-bit range, string, []byte, UUID, []any or map[string]any, as
// returned by [DecodeMetadataFromCBOR]. Another type at the top level gives ErrInvalidProfile; other types inside
// give ErrUnsupportedType, and a map whose single key is an Extended JSON keyword ("$binary", "$uuid", "$date",
// "$numberInt", "$numberLong", "$numberDouble", "$numberDecimal" or "$undefined"; other keys starting with "$" are
// ordinary keys) gives ErrInvalidProfile, with their location; more than MaxMetadataNodeCount nodes give
// ErrOutOfMemory. A nil map[string]any is no metadata (null), like nil; nested nil maps, slices and []byte values are
// empty containers ({}, [] and an empty byte string).
//
// Errors, before any random draw: ErrInvalidArgument for a nil or zero profile or invalid options,
// ErrUnsupportedFeature in FIPS 140-only mode (GODEBUG=fips140=only: the cryptainer ciphers are not FIPS-approved),
// ErrInvalidProfile, ErrUnsupportedType, ErrNestingTooDeep or ErrOutOfMemory for unusable metadata; then
// ErrRandomnessFailure wrapping an error of the random hook.
func NewInlineEncryptor(profile *DeviceProfile, metadata any, options EncryptorOptions) (*Encryptor, error) {
	return newEncryptor(profile, metadata, nil, nil, options)
}

// NewOffloadedEncryptor is step 1 for a cryptainer whose payload ciphertext is written to payloadWriter as it is
// produced (offloaded), typically a file named after the cryptainer file with OffloadedPayloadSuffix appended. It
// writes nothing to payloadWriter itself. A nil payloadWriter gives ErrInvalidArgument; the metadata and the other
// errors are those of [NewInlineEncryptor].
func NewOffloadedEncryptor(profile *DeviceProfile, metadata any, payloadWriter io.Writer,
	options EncryptorOptions) (*Encryptor, error) {
	if payloadWriter == nil {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	return newEncryptor(profile, metadata, payloadWriter, nil, options)
}

// FlightboxFileSuffix is the suffix of a flightbox file, appended to the basename of the recording: "video.mp4"
// gives "video.mp4.flightbox" ([FlightboxFileName]).
const FlightboxFileSuffix = ".flightbox"

// TemporaryFileSuffix is appended to the name of a flightbox file while it is written: the file is renamed to its
// final name, without this suffix, once its tail is synced (section 5.1 of the flightbox file format specification).
// wacryptolib lists a file of that name as an unfinished recording.
const TemporaryFileSuffix = "~"

// FlightboxFileDestination is where [NewFlightboxFileEncryptor] writes a flightbox file: Sync commits the bytes
// written so far to the storage device. An *os.File is one; a destination without a meaningful commit (a buffer in
// memory) gives a Sync that does nothing and returns nil.
type FlightboxFileDestination interface {
	io.Writer
	Sync() error
}

// NewFlightboxFileEncryptor is step 1 for a cryptainer streamed into a flightbox file
// (docs/specifications/flightbox_file_format.md), a single append-only file holding the cryptainer and its payload
// ciphertext. Before it returns, it writes the label and the head (the cryptainer in STARTED state) to destination,
// then calls its Sync. Each Write, and each read of [Encryptor.ReadFrom], then writes one chunk item holding all the
// ciphertext it produces, its header first, or nothing when it produces none (an AES_CBC layer keeps incomplete
// blocks); [Encryptor.FinalizeCryptainer] writes the last chunk item, if any, and the tail (the FINISHED
// cryptainer), then calls Sync again. These are the only two calls to Sync. Each chunk item costs a header of 1 to
// 9 bytes: give chunks of a few kilobytes at least (buffer small reads, as from a network stream). Memory use does
// not depend on the payload size, nor on the size of the writes.
//
// The caller owns the file: it names it with FlightboxFileSuffix ([FlightboxFileName]), writes it under that name
// followed by TemporaryFileSuffix, and renames it once FinalizeCryptainer has returned, without replacing an
// existing file, as [EncryptToFiles] does with FlightboxFileLayout. After a failure, and after [Encryptor.Close]
// before the finalization, nothing more is written: the destination holds a file without a tail, which wacryptolib
// can still read.
//
// The documents are WA-CBOR, with WA-CBOR key ciphertexts, whatever options.DocumentFormat: its zero value
// (FormatExtendedJSON, the default) and FormatCBOR are both accepted, an invalid value being refused with
// ErrInvalidArgument. With the same randomness and writes, the tail is the cryptainer of [NewOffloadedEncryptor] in
// FormatCBOR, and the chunk contents, end to end, its payload ciphertext: the random draws are the same. The
// encryptor reports FormatCBOR and IsOffloaded, since its documents carry the offloaded marker; its
// [FinishedCryptainer] writes the tail, and has FlightboxFileSuffix as its suffix.
//
// Errors, besides those of [NewInlineEncryptor]: ErrInvalidArgument for a nil destination; ErrInvalidProfile for a
// head or a tail that would exceed 16 MiB (large metadata), before anything is written; ErrSinkWriteFailure
// wrapping an error of a Write or of Sync of the destination (a short write being io.ErrShortWrite), in which case
// no encryptor is returned.
func NewFlightboxFileEncryptor(profile *DeviceProfile, metadata any, destination FlightboxFileDestination,
	options EncryptorOptions) (*Encryptor, error) {
	if destination == nil {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	return newEncryptor(profile, metadata, nil, destination, options)
}

func newEncryptor(profile *DeviceProfile, metadata any, payloadWriter io.Writer,
	flightboxFileDestination FlightboxFileDestination, options EncryptorOptions) (*Encryptor, error) {
	if !profile.loaded() {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	encryptor, err := core.NewEncryptor(profile.profile, core.EncryptorOptions{
		Format:                     options.DocumentFormat,
		Metadata:                   metadata,
		PayloadSink:                payloadWriter,
		FlightboxFileDestination:   flightboxFileDestination,
		Hooks:                      options.Hooks,
		PayloadProcessingSliceSize: options.PayloadProcessingSliceSize,
		MaxInlineCiphertextSize:    options.MaxInlineCiphertextSize,
	})
	if err != nil {
		return nil, err
	}
	if flightboxFileDestination != nil {
		return &Encryptor{encryptor: encryptor, format: FormatCBOR, offloaded: true, flightboxFile: true}, nil
	}
	return &Encryptor{encryptor: encryptor, format: options.DocumentFormat, offloaded: payloadWriter != nil}, nil
}

// DocumentFormat returns the document format of the cryptainer, in every state of the encryptor (FormatCBOR for a
// flightbox file); the zero DocumentFormat for a nil or zero Encryptor.
func (encryptor *Encryptor) DocumentFormat() DocumentFormat {
	if encryptor == nil {
		return DocumentFormat(0)
	}
	return encryptor.format
}

// IsOffloaded reports whether the encryptor was made by NewOffloadedEncryptor or NewFlightboxFileEncryptor (whose
// documents carry the offloaded marker), in every state of the encryptor; false for a nil or zero Encryptor.
func (encryptor *Encryptor) IsOffloaded() bool {
	return encryptor != nil && encryptor.offloaded
}

// IsFlightboxFile reports whether the encryptor was made by NewFlightboxFileEncryptor, in every state of the
// encryptor; false for a nil or zero Encryptor.
func (encryptor *Encryptor) IsFlightboxFile() bool {
	return encryptor != nil && encryptor.flightboxFile
}

// Write is step 2: it encrypts the next bytes of the payload, of any length; for an offloaded cryptainer, the
// ciphertext available so far is written to the payload writer before Write returns, and for a flightbox file to
// its destination, as one chunk item (none when there is no ciphertext yet). Steady-state writes allocate nothing.
// Errors: ErrSinkWriteFailure wrapping the error of the payload writer or destination, ErrOutOfMemory beyond
// MaxInlineCiphertextSize, ErrWrongState.
func (encryptor *Encryptor) Write(p []byte) (int, error) {
	if !encryptor.created() {
		return 0, common.NewError(common.ErrWrongState)
	}
	return encryptor.encryptor.Write(p)
}

// ReadFrom is step 2 for the whole content of reader, used by io.Copy: reader is read into a block of
// EncryptorOptions.PayloadProcessingSliceSize bytes, and each read that gives bytes is encrypted as one Write of
// them (one chunk item of a flightbox file). An error of the reader fails the encryptor and is returned as is; other
// errors are those of Write.
func (encryptor *Encryptor) ReadFrom(reader io.Reader) (int64, error) {
	if !encryptor.created() {
		return 0, common.NewError(common.ErrWrongState)
	}
	return encryptor.encryptor.ReadFrom(reader)
}

// FinalizeCryptainer ends step 2 and runs step 3: the cipher streams are flushed (to the payload writer when
// offloaded), the payload MACs are stored, and the [FinishedCryptainer] is returned; for a flightbox file, the last
// chunk item and the tail are written to the destination, which is then synced. The secrets of the encryptor are
// wiped, and it cannot be used afterwards. Errors: those of Write, and ErrSinkWriteFailure wrapping an error of
// Sync.
func (encryptor *Encryptor) FinalizeCryptainer() (*FinishedCryptainer, error) {
	if !encryptor.created() {
		return nil, common.NewError(common.ErrWrongState)
	}
	finished, err := encryptor.encryptor.FinalizeCryptainer()
	if err != nil {
		return nil, err
	}
	return &FinishedCryptainer{finished: finished}, nil
}

// Close wipes the secrets of an encryptor whose cryptainer will not be finalized, which cannot be used afterwards.
// It writes nothing (a flightbox file then has no tail). It is idempotent, harmless after FinalizeCryptainer, and returns nil, also for a nil *Encryptor or a zero
// Encryptor, so that it can be deferred before the error of the creation function is checked.
func (encryptor *Encryptor) Close() error {
	if !encryptor.created() {
		return nil
	}
	return encryptor.encryptor.Close()
}

// created tells whether the encryptor comes from a creation function, not a nil pointer nor a zero Encryptor.
func (encryptor *Encryptor) created() bool {
	return encryptor != nil && encryptor.encryptor != nil
}

// FinishedCryptainer is a cryptainer in FINISHED state, ready to be written, as many times as needed (for a
// flightbox file, the tail, already written to its destination). A nil
// *FinishedCryptainer and a zero FinishedCryptainer hold no cryptainer: WriteTo returns ErrWrongState,
// DocumentFormat the zero DocumentFormat, CryptainerSuffix the suffix of that format, and Cryptainer nil.
type FinishedCryptainer struct {
	finished *core.FinishedCryptainer
}

// WriteTo writes the cryptainer to writer, in its document format (for a flightbox file, the bytes of its tail),
// and returns the number of bytes written.
// Errors: ErrSinkWriteFailure wrapping the error of the writer; ErrWrongState for a nil or zero FinishedCryptainer.
func (finished *FinishedCryptainer) WriteTo(writer io.Writer) (int64, error) {
	if !finished.made() {
		return 0, common.NewError(common.ErrWrongState)
	}
	return finished.finished.WriteTo(writer)
}

// DocumentFormat returns the document format of the cryptainer.
func (finished *FinishedCryptainer) DocumentFormat() DocumentFormat {
	if !finished.made() {
		return DocumentFormat(0)
	}
	return finished.finished.DocumentFormat()
}

// CryptainerSuffix returns the lowercase suffix of the cryptainer file, ".crypt.json" or ".crypt.cbor", as
// DocumentFormat().CryptainerSuffix() does, or FlightboxFileSuffix for a flightbox file.
func (finished *FinishedCryptainer) CryptainerSuffix() string {
	if finished.made() && finished.finished.IsFlightboxFile() {
		return FlightboxFileSuffix
	}
	return finished.DocumentFormat().CryptainerSuffix()
}

// Cryptainer returns a copy of the cryptainer as native values (the types of the metadata, integers being int64).
func (finished *FinishedCryptainer) Cryptainer() map[string]any {
	if !finished.made() {
		return nil
	}
	cryptainer, _ := encoding.ToNative(finished.finished.Tree()).(map[string]any)
	return cryptainer
}

// made tells whether the cryptainer comes from FinalizeCryptainer, not a nil pointer nor a zero FinishedCryptainer.
func (finished *FinishedCryptainer) made() bool {
	return finished != nil && finished.finished != nil
}

// EncryptPayloadInOneCall encrypts a whole in-memory payload into an inline cryptainer, and returns its document:
// what [NewInlineEncryptor], one Write of payload, [Encryptor.FinalizeCryptainer] and [FinishedCryptainer.WriteTo]
// give, the same bytes under the same hooks. Errors: those of these calls.
func EncryptPayloadInOneCall(profile *DeviceProfile, metadata any, payload []byte,
	options EncryptorOptions) ([]byte, error) {
	encryptor, err := NewInlineEncryptor(profile, metadata, options)
	if err != nil {
		return nil, err
	}
	defer encryptor.Close()
	if _, err := encryptor.Write(payload); err != nil {
		return nil, err
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		return nil, err
	}
	var document bytes.Buffer
	if _, err := finished.WriteTo(&document); err != nil {
		return nil, err
	}
	return document.Bytes(), nil
}

// DecodeMetadataFromCBOR decodes cryptainer metadata from a WA-CBOR map, within the CBOR nesting depth of limits,
// into the native values that the creation functions accept as metadata. Errors: ErrDecodingError,
// ErrUnsupportedType (floats, datetimes and other items outside the device profile sub-profile), ErrNestingTooDeep,
// and ErrInvalidProfile when the document is an array (a top-level item that is not a map nor an array is a
// decoding error, as for device profiles).
func DecodeMetadataFromCBOR(metadataCBOR []byte, limits EncryptorLimits) (map[string]any, error) {
	tree, err := encoding.DecodeWACBORSubprofileDocument(metadataCBOR, limits.MaxCBORNestingDepth())
	if err != nil {
		return nil, err
	}
	if tree.Kind != encoding.KindMap {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	metadata, _ := encoding.ToNative(tree).(map[string]any)
	return metadata, nil
}
