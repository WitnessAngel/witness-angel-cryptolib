// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

import (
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

// MaxMetadataNodeCount is the largest number of nodes (scalars, arrays and maps, the top-level map included) of
// EncryptorOptions.Metadata, counted once per reference: a map or slice referenced several times counts at each
// reference, since it is copied at each. Beyond it, NewEncryptor fails with ErrOutOfMemory.
const MaxMetadataNodeCount = 1 << 20

// MaxSharedSecretShardCount is the largest number of shards of a shared secret (encryptor specification, section
// 3.7): device profiles with more are rejected with ErrInvalidProfile. It is a format limit, not configurable.
const MaxSharedSecretShardCount = 30

// DeviceProfile is a validated device profile: a cryptoconf without signatures and the public keys of its
// trustees, all resolved. It is immutable and safe for concurrent use by any number of encryptors. Only
// LoadDeviceProfile makes one: NewEncryptor refuses a nil or zero DeviceProfile with ErrInvalidArgument, whose
// accessors return zero values.
type DeviceProfile struct {
	profile *core.DeviceProfile
}

// LoadDeviceProfile decodes and validates a device profile in WA-CBOR, as exported by wacryptolib's
// export_device_profile.py, within limits. Errors carry the location of the fault, such as
// "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]" for [ErrMissingPublicKey].
func LoadDeviceProfile(profileCBOR []byte, limits Limits) (*DeviceProfile, error) {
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
// zero Limits (the defaults) for a nil or zero DeviceProfile.
func (profile *DeviceProfile) Limits() Limits {
	if !profile.loaded() {
		return Limits{}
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

// EncryptorOptions are the options of a cryptainer creation. The zero value makes an inline Extended JSON
// cryptainer without metadata, with the system hooks.
type EncryptorOptions struct {
	// Format is the document format of the cryptainer (default FormatExtendedJSON).
	Format DocumentFormat
	// Metadata are the cryptainer metadata, copied at creation: nil, or a map[string]any whose values are nil,
	// bool, signed or unsigned integers within the signed 64-bit range, string, []byte, UUID, []any or
	// map[string]any, as returned by DecodeMetadataFromCBOR. Other types give ErrUnsupportedType, and a map with
	// one key starting with "$" (an Extended JSON keyword map) gives ErrInvalidProfile, with their location; more
	// than MaxMetadataNodeCount nodes give ErrOutOfMemory. A nil map[string]any is no metadata (null), like nil;
	// nested nil maps, slices and []byte values are empty containers ({}, [] and an empty byte string).
	Metadata any
	// PayloadSink receives the payload ciphertext as it is produced, for an offloaded cryptainer, typically a file
	// named after the cryptainer with OffloadedPayloadSuffix appended. Nil keeps the ciphertext in memory, inside
	// the cryptainer (inline): use an offloaded payload beyond a few megabytes.
	PayloadSink io.Writer
	// Hooks provide the randomness and the clock (default SystemHooks); they are only called by NewEncryptor.
	Hooks PlatformHooks
	// PayloadProcessingSliceSize is the size of the slices in which written bytes are processed, which bounds
	// memory use: 0 for DefaultPayloadProcessingSliceSize, otherwise a multiple of 16, at least 16 and at most
	// 2^30.
	PayloadProcessingSliceSize int
	// MaxInlineCiphertextSize is the largest inline payload ciphertext, beyond which writing fails with
	// ErrOutOfMemory: 0 for no limit.
	MaxInlineCiphertextSize int
}

// Encryptor creates one cryptainer from a device profile: it is created by [NewEncryptor], receives the payload as
// an [io.Writer] (and an [io.ReaderFrom]), and [Encryptor.Finalize] returns the [FinishedCryptainer]. After a
// failed call, or after Finalize or Close, every call returns [ErrWrongState] and writes nothing. A nil *Encryptor
// (as NewEncryptor returns with an error) and a zero Encryptor behave as a closed one: Close returns nil, and the
// other methods return ErrWrongState. An Encryptor is not safe for concurrent use; use one per goroutine.
type Encryptor struct {
	encryptor *core.Encryptor
}

// NewEncryptor is step 1 of the encryptor specification: it draws every random value of the cryptainer (its uid,
// the payload symkeys and everything their key cipher layers need), which is the only use of the hooks. Errors,
// before any random draw: ErrInvalidArgument for invalid options, ErrUnsupportedFeature in FIPS 140-only mode
// (GODEBUG=fips140=only: the cryptainer ciphers are not FIPS-approved), ErrInvalidProfile, ErrUnsupportedType,
// ErrNestingTooDeep or ErrOutOfMemory for unusable metadata; then ErrRandomnessFailure wrapping an error of the
// random hook.
func NewEncryptor(profile *DeviceProfile, options EncryptorOptions) (*Encryptor, error) {
	if !profile.loaded() {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	encryptor, err := core.NewEncryptor(profile.profile, core.EncryptorOptions{
		Format:                     options.Format,
		Metadata:                   options.Metadata,
		PayloadSink:                options.PayloadSink,
		Hooks:                      options.Hooks,
		PayloadProcessingSliceSize: options.PayloadProcessingSliceSize,
		MaxInlineCiphertextSize:    options.MaxInlineCiphertextSize,
	})
	if err != nil {
		return nil, err
	}
	return &Encryptor{encryptor: encryptor}, nil
}

// Write is step 2: it encrypts the next bytes of the payload, of any length; for an offloaded cryptainer, the
// ciphertext available so far is written to the payload sink before Write returns. Steady-state writes allocate
// nothing. Errors: ErrSinkWriteFailure wrapping the error of the payload sink, ErrOutOfMemory beyond
// MaxInlineCiphertextSize, ErrWrongState.
func (encryptor *Encryptor) Write(p []byte) (int, error) {
	if !encryptor.created() {
		return 0, common.NewError(common.ErrWrongState)
	}
	return encryptor.encryptor.Write(p)
}

// ReadFrom is step 2 for the whole content of reader, used by io.Copy. An error of the reader fails the
// encryptor and is returned as is; other errors are those of Write.
func (encryptor *Encryptor) ReadFrom(reader io.Reader) (int64, error) {
	if !encryptor.created() {
		return 0, common.NewError(common.ErrWrongState)
	}
	return encryptor.encryptor.ReadFrom(reader)
}

// Finalize ends step 2 and runs step 3: the cipher streams are flushed (to the payload sink when offloaded), the
// payload MACs are stored, and the [FinishedCryptainer] is returned. The secrets of the encryptor are wiped, and
// it cannot be used afterwards. Errors: those of Write.
func (encryptor *Encryptor) Finalize() (*FinishedCryptainer, error) {
	if !encryptor.created() {
		return nil, common.NewError(common.ErrWrongState)
	}
	finished, err := encryptor.encryptor.Finalize()
	if err != nil {
		return nil, err
	}
	return &FinishedCryptainer{finished: finished}, nil
}

// Close wipes the secrets of an encryptor that will not be finalized, which cannot be used afterwards. It is
// idempotent, harmless after Finalize, and returns nil, also for a nil *Encryptor or a zero Encryptor, so that it
// can be deferred before the error of NewEncryptor is checked.
func (encryptor *Encryptor) Close() error {
	if !encryptor.created() {
		return nil
	}
	return encryptor.encryptor.Close()
}

// created tells whether the encryptor comes from NewEncryptor, not a nil pointer nor a zero Encryptor.
func (encryptor *Encryptor) created() bool {
	return encryptor != nil && encryptor.encryptor != nil
}

// FinishedCryptainer is a cryptainer in FINISHED state, ready to be written, as many times as needed. A nil
// *FinishedCryptainer and a zero FinishedCryptainer hold no cryptainer: WriteTo returns ErrWrongState, Format the
// zero DocumentFormat and Cryptainer nil.
type FinishedCryptainer struct {
	finished *core.FinishedCryptainer
}

// WriteTo writes the cryptainer to writer, in its document format, and returns the number of bytes written.
// Errors: ErrSinkWriteFailure wrapping the error of the writer; ErrWrongState for a nil or zero FinishedCryptainer.
func (finished *FinishedCryptainer) WriteTo(writer io.Writer) (int64, error) {
	if !finished.made() {
		return 0, common.NewError(common.ErrWrongState)
	}
	return finished.finished.WriteTo(writer)
}

// Format returns the document format of the cryptainer; its CryptainerSuffix method gives the file suffix,
// ".crypt.json" or ".crypt.cbor".
func (finished *FinishedCryptainer) Format() DocumentFormat {
	if !finished.made() {
		return DocumentFormat(0)
	}
	return finished.finished.Format()
}

// Cryptainer returns a copy of the cryptainer as native values (the types of EncryptorOptions.Metadata, integers
// being int64).
func (finished *FinishedCryptainer) Cryptainer() map[string]any {
	if !finished.made() {
		return nil
	}
	cryptainer, _ := encoding.ToNative(finished.finished.Tree()).(map[string]any)
	return cryptainer
}

// made tells whether the cryptainer comes from Finalize, not a nil pointer nor a zero FinishedCryptainer.
func (finished *FinishedCryptainer) made() bool {
	return finished != nil && finished.finished != nil
}

// DecodeMetadataFromCBOR decodes cryptainer metadata from a WA-CBOR map, within the CBOR nesting depth of limits,
// into the native values that EncryptorOptions.Metadata accepts. Errors: ErrDecodingError, ErrUnsupportedType
// (floats, datetimes and other items outside the device profile sub-profile), ErrNestingTooDeep, and
// ErrInvalidProfile when the document is an array (a top-level item that is not a map nor an array is a decoding
// error, as for device profiles).
func DecodeMetadataFromCBOR(metadataCBOR []byte, limits Limits) (map[string]any, error) {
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
