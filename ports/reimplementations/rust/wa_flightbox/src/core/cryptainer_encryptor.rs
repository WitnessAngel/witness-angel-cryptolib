// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Public API and lifecycle of the cryptainer encryptor: steps 1 (creation), 2 (chunks) and 3 (finalization) of
//! the encryptor specification, then serialization in the document format chosen at creation. A flightbox file
//! encryptor also writes the label, the head and the tail of the file (section 11.1 of the flightbox file format
//! specification).

use alloc::vec::Vec;

use crate::core::cryptainer_base_generation::generate_cryptainer_base;
use crate::core::cryptainer_finalization::add_authentication_data;
use crate::core::flightbox_file_framing::{
    ByteCountingSink, FLIGHTBOX_FILE_LABEL, MAXIMUM_DOCUMENT_SIZE, flightbox_file_tail_size,
};
use crate::core::payload_encryption_pipeline::{
    ChunkPieces, DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE, PayloadEncryptionPipeline,
};
use crate::crypto_backend::{AES_BLOCK_SIZE, CryptoBackend};
use crate::encoding::buffered_sink_writer::sink_error_kind;
use crate::encoding::device_profile::DeviceProfile;
use crate::encoding::document_serialization::{
    DocumentFormat, FLIGHTBOX_FILE_SUFFIX, ResolvedFormat, serialize_to_sink,
};
use crate::encoding::document_tree_constraints::check_document_tree_constraints;
use crate::encoding::value_tree::{Node, Value};
use crate::error::{Error, ErrorKind, Result};
use crate::platform_hooks::{CommittingSink, NoPayloadSink, OutputSink, PlatformHooks, SinkError};
use crate::primitives::symmetric_key_generation::SymmetricCipherAlgo;

/// Options of a cryptainer creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptorOptions {
    /// The document format of the cryptainer, and of the structures encrypted inside it.
    pub document_format: DocumentFormat,
    /// Payload chunks are processed in internal slices of at most this many bytes, which bounds memory use: a
    /// multiple of 16, at least 16. A crypto backend receives whole slices in its bulk AES calls.
    pub payload_processing_slice_size: usize,
}

impl EncryptorOptions {
    /// The default size of processing slices.
    pub const DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE: usize = DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE;
}

impl Default for EncryptorOptions {
    fn default() -> Self {
        Self {
            document_format: DocumentFormat::BuildDefault,
            payload_processing_slice_size: Self::DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE,
        }
    }
}

/// Where the payload ciphertext goes.
enum PayloadCiphertextOutput<S: OutputSink> {
    /// Accumulated, to be stored in the cryptainer
    Inline(Vec<u8>),
    /// Streamed to the sink of the caller
    Offloaded(S),
    /// Streamed in chunk items to the flightbox file of the caller, between the head and the tail
    FlightboxFile {
        destination: S,
        /// The commit of the destination, a [`CommittingSink`]
        commit: CommitFunction<S>,
    },
}

type CommitFunction<S> = fn(&mut S) -> core::result::Result<(), SinkError>;

impl<S: OutputSink> PayloadCiphertextOutput<S> {
    fn as_sink(&mut self) -> &mut dyn OutputSink {
        match self {
            Self::Inline(inline_ciphertext) => inline_ciphertext,
            Self::Offloaded(payload_ciphertext_sink) => payload_ciphertext_sink,
            Self::FlightboxFile { destination, .. } => destination,
        }
    }
}

fn commit_destination<S>(destination: &mut S, commit: CommitFunction<S>) -> Result<()> {
    commit(destination).map_err(|error| Error::new(sink_error_kind(error)))
}

/// An encryptor creating one cryptainer from a device profile, over the crypto backend `B`.
///
/// The lifecycle is enforced by types: [`Self::finalize_cryptainer`] consumes the encryptor and returns the
/// [`FinishedCryptainer`], so a chunk after finalization, or a cryptainer written before it, does not compile:
///
/// ```compile_fail
/// # use wa_flightbox::{CryptainerEncryptor, NoPayloadSink, crypto_backend::CryptoBackend};
/// fn misuse<B: CryptoBackend>(mut encryptor: CryptainerEncryptor<B, NoPayloadSink>) {
///     let _finished = encryptor.finalize_cryptainer();
///     let _ = encryptor.encrypt_chunk(b"too late"); // error[E0382]: borrow of moved value
/// }
/// ```
///
/// After a failed call, an encryptor refuses every operation with `ErrorKind::WrongState`. Dropping an encryptor
/// at any point wipes its secrets, and writes nothing (a flightbox file then has no tail).
pub struct CryptainerEncryptor<B: CryptoBackend, S: OutputSink = NoPayloadSink> {
    format: ResolvedFormat,
    /// The cryptainer tree, in STARTED state
    cryptainer: Value,
    /// Of the payload cipher layers, in order: their symkeys only live in the cipher streams
    payload_cipher_algos: Vec<SymmetricCipherAlgo>,
    pipeline: PayloadEncryptionPipeline<B>,
    output: PayloadCiphertextOutput<S>,
    has_failed: bool,
}

/// Metadata goes at depth 2 of cryptainers and key structs: one level less than the CBOR nesting limit.
fn check_cryptainer_metadata(device_profile: &DeviceProfile, cryptainer_metadata: Option<&Value>) -> Result<()> {
    let Some(cryptainer_metadata) = cryptainer_metadata else {
        return Ok(());
    };
    if cryptainer_metadata.as_map().is_none() {
        return Err(Error::new(ErrorKind::InvalidProfile));
    }
    check_document_tree_constraints(
        cryptainer_metadata,
        device_profile.limits().max_cbor_nesting_depth().saturating_sub(1),
    )
}

fn check_options(options: &EncryptorOptions) -> Result<ResolvedFormat> {
    if options.payload_processing_slice_size < AES_BLOCK_SIZE
        || !options.payload_processing_slice_size.is_multiple_of(AES_BLOCK_SIZE)
    {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    options.document_format.resolve()
}

/// The document format of a flightbox file: WA-CBOR, which the default of the build and an explicit WA-CBOR give,
/// an explicit Extended JSON being an invalid argument; `ErrorKind::UnsupportedFeature` without WA-CBOR.
fn flightbox_file_document_format(document_format: DocumentFormat) -> Result<DocumentFormat> {
    if !DocumentFormat::Cbor.is_enabled() {
        return Err(Error::new(ErrorKind::UnsupportedFeature));
    }
    match document_format {
        DocumentFormat::BuildDefault | DocumentFormat::Cbor => Ok(DocumentFormat::Cbor),
        DocumentFormat::ExtendedJson => Err(Error::new(ErrorKind::InvalidArgument)),
    }
}

impl<B: CryptoBackend> CryptainerEncryptor<B, NoPayloadSink> {
    /// Step 1, for a cryptainer holding its payload ciphertext (inline location): the ciphertext accumulates in
    /// memory until finalization, so this suits small payloads.
    ///
    /// `cryptainer_metadata`, if any, must be a map without Extended JSON keyword maps: `None` is the null metadata
    /// of the specification, and `Some(&Value::Null)` is refused like any other node that is not a map (the C
    /// library takes a map or a NULL pointer in the same way). All the randomness of the
    /// cryptainer is drawn here from `hooks`, which are not kept. Errors: `ErrorKind::InvalidArgument` for
    /// invalid options, `ErrorKind::UnsupportedFeature` for a document format that is not built in,
    /// `ErrorKind::KeyConstraintViolation`, located at the entry of `trustee_public_keys`, for an RSA key of the
    /// profile longer than the backend computes with ([`CryptoBackend::maximum_rsa_modulus_bits`]),
    /// `ErrorKind::InvalidProfile` or `ErrorKind::NestingTooDeep` for unusable metadata (all before any random
    /// draw), then those of the random hook and of the crypto backend.
    pub fn create_inline(
        device_profile: &DeviceProfile,
        cryptainer_metadata: Option<&Value>,
        options: &EncryptorOptions,
        hooks: &mut dyn PlatformHooks,
    ) -> Result<Self> {
        Self::create_with_output(
            device_profile,
            cryptainer_metadata,
            options,
            hooks,
            PayloadCiphertextOutput::Inline(Vec::new()),
        )
    }
}

impl<B: CryptoBackend, S: OutputSink> CryptainerEncryptor<B, S> {
    /// Step 1, for a cryptainer whose payload ciphertext is streamed to `payload_ciphertext_sink` (offloaded
    /// location), typically a file named after the cryptainer with
    /// [`OFFLOADED_PAYLOAD_SUFFIX`](crate::OFFLOADED_PAYLOAD_SUFFIX) appended: memory use does not depend on the
    /// payload size. See [`CryptainerEncryptor::create_inline`] for the other parameters and the errors.
    pub fn create_offloaded(
        device_profile: &DeviceProfile,
        cryptainer_metadata: Option<&Value>,
        options: &EncryptorOptions,
        hooks: &mut dyn PlatformHooks,
        payload_ciphertext_sink: S,
    ) -> Result<Self> {
        Self::create_with_output(
            device_profile,
            cryptainer_metadata,
            options,
            hooks,
            PayloadCiphertextOutput::Offloaded(payload_ciphertext_sink),
        )
    }

    fn create_with_output(
        device_profile: &DeviceProfile,
        cryptainer_metadata: Option<&Value>,
        options: &EncryptorOptions,
        hooks: &mut dyn PlatformHooks,
        output: PayloadCiphertextOutput<S>,
    ) -> Result<Self> {
        let format = check_options(options)?;
        // Every RSA key of the profile must be within the reach of the backend
        device_profile.check_rsa_keys_within(B::maximum_rsa_modulus_bits())?;
        check_cryptainer_metadata(device_profile, cryptainer_metadata)?; // Before any key generation
        // A flightbox file holds documents with the offloaded marker
        let is_offloaded = !matches!(output, PayloadCiphertextOutput::Inline(_));
        let base = generate_cryptainer_base::<B>(hooks, device_profile, cryptainer_metadata, format, is_offloaded)?;
        let pipeline = PayloadEncryptionPipeline::start(&base.payload_symkeys, options.payload_processing_slice_size)?;
        let mut payload_cipher_algos = Vec::new();
        payload_cipher_algos
            .try_reserve_exact(base.payload_symkeys.len())
            .map_err(|_| ErrorKind::OutOfMemory)?;
        payload_cipher_algos.extend(
            base.payload_symkeys
                .iter()
                .map(|payload_symkey| payload_symkey.cipher_algo),
        );
        // The payload symkeys are wiped here: the cipher streams hold what they need of them
        Ok(Self {
            format,
            cryptainer: base.cryptainer,
            payload_cipher_algos,
            pipeline,
            output,
            has_failed: false,
        })
    }

    /// Step 2: encrypt the next bytes of the payload, of any length (0 allowed), any number of times. With an
    /// offloaded location, the ciphertext available so far is written to the sink before returning; with a
    /// flightbox file, it is written as one chunk item, or not at all when there is none (an `AES_CBC` layer keeps
    /// incomplete blocks).
    ///
    /// Errors: `ErrorKind::SinkWriteFailure` when the sink fails, `ErrorKind::OutOfMemory` when an inline
    /// ciphertext cannot grow, those of the crypto backend, and `ErrorKind::WrongState` after any failed call.
    pub fn encrypt_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        if self.has_failed {
            return Err(Error::new(ErrorKind::WrongState));
        }
        let result = match &mut self.output {
            PayloadCiphertextOutput::FlightboxFile { destination, .. } => {
                self.pipeline.encrypt_chunk_framed(chunk, destination)
            }
            output => self.pipeline.encrypt_chunk(chunk, output.as_sink()),
        };
        self.has_failed = result.is_err();
        result
    }

    /// Step 2 for a chunk of `chunk_length` bytes that the caller gives in pieces, through
    /// [`ChunkPieces::encrypt_piece`] in `give_pieces`: the outputs are those of [`Self::encrypt_chunk`] given the
    /// whole chunk, so a flightbox file gets one chunk item for it. This suits a caller copying the chunk piece by
    /// piece into a small buffer, such as a binding reading the memory of another runtime, which may also take
    /// the output of each piece from its sink before giving the next one.
    ///
    /// Errors: those of `give_pieces`; those of the pieces, even when `give_pieces` ignored them;
    /// `ErrorKind::InvalidArgument` when the pieces are longer or shorter, together, than `chunk_length`; and
    /// `ErrorKind::WrongState` after any failed call. Any error fails the encryptor.
    pub fn encrypt_chunk_in_pieces<E: From<Error>>(
        &mut self,
        chunk_length: usize,
        give_pieces: impl FnOnce(&mut ChunkPieces<'_>) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        if self.has_failed {
            return Err(Error::new(ErrorKind::WrongState).into());
        }
        let pipeline = &mut self.pipeline;
        let result = match &mut self.output {
            PayloadCiphertextOutput::FlightboxFile { destination, .. } => {
                pipeline.encrypt_chunk_in_pieces_framed(chunk_length, destination, give_pieces)
            }
            output => pipeline.encrypt_chunk_in_pieces(chunk_length, output.as_sink(), give_pieces),
        };
        self.has_failed = result.is_err();
        result
    }

    /// The document format of the cryptainer (never `DocumentFormat::BuildDefault`), in every state of the
    /// encryptor.
    pub fn document_format(&self) -> DocumentFormat {
        self.format.document_format()
    }

    /// Whether the payload ciphertext is streamed to a sink (offloaded location, or a flightbox file, whose
    /// documents carry the offloaded marker) rather than stored in the cryptainer (inline location).
    pub fn is_offloaded(&self) -> bool {
        !matches!(self.output, PayloadCiphertextOutput::Inline(_))
    }

    /// Whether the cryptainer is streamed into a flightbox file ([`Self::create_flightbox_file`]).
    pub fn is_flightbox_file(&self) -> bool {
        matches!(self.output, PayloadCiphertextOutput::FlightboxFile { .. })
    }

    /// End of step 2 and step 3: flush the cipher streams, store the payload MACs and the inline ciphertext if
    /// any, and return the finished cryptainer. The cipher contexts and scratch buffers are released wiped. An
    /// offloaded payload sink gets its last bytes, then a call to [`OutputSink::finish`], and is dropped. A
    /// flightbox file encryptor also writes the last chunk item, if any, and the tail to its destination, then
    /// commits it.
    ///
    /// Errors: as [`Self::encrypt_chunk`], a failed [`OutputSink::finish`] included, and a failed commit as
    /// `ErrorKind::SinkWriteFailure`. The encryptor is consumed in any case.
    pub fn finalize_cryptainer(mut self) -> Result<FinishedCryptainer> {
        if self.has_failed {
            return Err(Error::new(ErrorKind::WrongState));
        }
        match &mut self.output {
            PayloadCiphertextOutput::FlightboxFile { destination, .. } => self.pipeline.finalize_framed(destination)?,
            output => self.pipeline.finalize(output.as_sink())?,
        }
        let (inline_ciphertext, flightbox_file_destination) = match self.output {
            PayloadCiphertextOutput::Inline(inline_ciphertext) => (Some(inline_ciphertext), None),
            PayloadCiphertextOutput::Offloaded(mut payload_ciphertext_sink) => {
                payload_ciphertext_sink
                    .finish()
                    .map_err(|error| Error::new(sink_error_kind(error)))?;
                (None, None)
            }
            PayloadCiphertextOutput::FlightboxFile { destination, commit } => (None, Some((destination, commit))),
        };
        add_authentication_data(
            &mut self.cryptainer,
            self.payload_cipher_algos.iter().copied(),
            self.pipeline.tags(),
            inline_ciphertext,
        )?;
        let is_flightbox_file = flightbox_file_destination.is_some();
        if let Some((mut destination, commit)) = flightbox_file_destination {
            // The tail, whose size was checked at creation
            serialize_to_sink(Node::Value(&self.cryptainer), self.format, &mut destination)?;
            commit_destination(&mut destination, commit)?;
        }
        Ok(FinishedCryptainer {
            format: self.format,
            cryptainer: self.cryptainer,
            is_flightbox_file,
        })
    }
}

impl<B: CryptoBackend, S: CommittingSink> CryptainerEncryptor<B, S> {
    /// Step 1, for a cryptainer streamed into a flightbox file (`docs/specifications/flightbox_file_format.md`):
    /// the label and the head (the cryptainer in `STARTED` state) are written to `destination`, which is then
    /// committed, before this call returns; each chunk call writes one chunk item, holding all the ciphertext it
    /// produces; finalization writes the last chunk item and the tail (the `FINISHED` cryptainer), then commits
    /// the destination again. These are the only two commits requested. Memory use does not depend on the payload
    /// size, nor on the chunk sizes.
    ///
    /// The caller owns the file: it names it with [`FLIGHTBOX_FILE_SUFFIX`](crate::FLIGHTBOX_FILE_SUFFIX), writes
    /// it under that name followed by [`TEMPORARY_FILE_SUFFIX`](crate::TEMPORARY_FILE_SUFFIX), and renames it once
    /// finalization has returned (section 11.3 of that specification). A destination without a meaningful commit
    /// implements [`CommittingSink::commit`] as doing nothing.
    ///
    /// The documents are WA-CBOR, with WA-CBOR key ciphertexts: `options.document_format` must be
    /// `DocumentFormat::BuildDefault` or `DocumentFormat::Cbor`, Extended JSON being refused with
    /// `ErrorKind::InvalidArgument`. With the same randomness and chunk calls, the tail is the WA-CBOR cryptainer
    /// of [`CryptainerEncryptor::create_offloaded`], and the chunk contents, end to end, its payload ciphertext:
    /// the random draws are the same.
    ///
    /// Errors, besides those of [`CryptainerEncryptor::create_inline`]: `ErrorKind::UnsupportedFeature` in a build
    /// without the `wa-cbor` feature (before any random draw), `ErrorKind::InvalidProfile` for a head or a tail
    /// that would exceed 16 MiB (before anything is written), and `ErrorKind::SinkWriteFailure` for a failed
    /// write or commit of the destination, in which case no encryptor is returned.
    ///
    /// As for the other layouts, a chunk after finalization does not compile:
    ///
    /// ```compile_fail
    /// # use wa_flightbox::{CryptainerEncryptor, crypto_backend::CryptoBackend};
    /// fn misuse<B: CryptoBackend>(mut encryptor: CryptainerEncryptor<B, Vec<u8>>) {
    ///     let _finished = encryptor.finalize_cryptainer();
    ///     let _ = encryptor.encrypt_chunk(b"too late"); // error[E0382]: borrow of moved value
    /// }
    /// ```
    pub fn create_flightbox_file(
        device_profile: &DeviceProfile,
        cryptainer_metadata: Option<&Value>,
        options: &EncryptorOptions,
        hooks: &mut dyn PlatformHooks,
        destination: S,
    ) -> Result<Self> {
        let flightbox_file_options = EncryptorOptions {
            document_format: flightbox_file_document_format(options.document_format)?,
            ..*options
        };
        let mut encryptor = Self::create_with_output(
            device_profile,
            cryptainer_metadata,
            &flightbox_file_options,
            hooks,
            PayloadCiphertextOutput::FlightboxFile {
                destination,
                commit: <S as CommittingSink>::commit,
            },
        )?;
        encryptor.write_flightbox_file_head()?;
        Ok(encryptor)
    }

    /// Check the sizes of the head and of the tail, then write the label and the head, and commit them.
    fn write_flightbox_file_head(&mut self) -> Result<()> {
        let mut head_size_counter = ByteCountingSink::default();
        serialize_to_sink(Node::Value(&self.cryptainer), self.format, &mut head_size_counter)?;
        let head_size = head_size_counter.byte_count;
        let tail_size = flightbox_file_tail_size(head_size, self.payload_cipher_algos.iter().copied());
        if head_size > MAXIMUM_DOCUMENT_SIZE || tail_size > MAXIMUM_DOCUMENT_SIZE {
            return Err(Error::new(ErrorKind::InvalidProfile));
        }
        let PayloadCiphertextOutput::FlightboxFile { destination, commit } = &mut self.output else {
            return Err(Error::new(ErrorKind::InternalError));
        };
        destination
            .write(&FLIGHTBOX_FILE_LABEL)
            .map_err(|error| Error::new(sink_error_kind(error)))?;
        serialize_to_sink(Node::Value(&self.cryptainer), self.format, destination)?;
        commit_destination(destination, *commit)
    }
}

/// A cryptainer in FINISHED state, ready to be written.
#[derive(Debug)]
pub struct FinishedCryptainer {
    format: ResolvedFormat,
    cryptainer: Value,
    is_flightbox_file: bool,
}

impl FinishedCryptainer {
    /// Write the cryptainer to `cryptainer_sink`, in the document format chosen at creation. Errors:
    /// `ErrorKind::SinkWriteFailure` when the sink fails. For a flightbox file, whose tail is already written,
    /// these are the bytes of the tail.
    pub fn write_to<W: OutputSink>(&self, cryptainer_sink: &mut W) -> Result<()> {
        serialize_to_sink(Node::Value(&self.cryptainer), self.format, cryptainer_sink)
    }

    /// The cryptainer tree.
    pub fn cryptainer(&self) -> &Value {
        &self.cryptainer
    }

    /// The document format of the cryptainer (never `DocumentFormat::BuildDefault`).
    pub fn document_format(&self) -> DocumentFormat {
        self.format.document_format()
    }

    /// The lowercase suffix of a cryptainer file in the document format of this cryptainer: `.crypt.json` or
    /// `.crypt.cbor`, or `.flightbox` for a flightbox file.
    pub fn cryptainer_suffix(&self) -> &'static str {
        if self.is_flightbox_file {
            return FLIGHTBOX_FILE_SUFFIX;
        }
        match self.format {
            ResolvedFormat::ExtendedJson => ".crypt.json",
            ResolvedFormat::Cbor => ".crypt.cbor",
        }
    }
}

impl ResolvedFormat {
    fn document_format(self) -> DocumentFormat {
        match self {
            ResolvedFormat::ExtendedJson => DocumentFormat::ExtendedJson,
            ResolvedFormat::Cbor => DocumentFormat::Cbor,
        }
    }
}

/// Create a cryptainer holding its payload ciphertext from a whole payload, and write it to `cryptainer_sink`:
/// steps 1 to 3 and the serialization in one call.
pub fn encrypt_payload_in_one_call<B: CryptoBackend, W: OutputSink>(
    device_profile: &DeviceProfile,
    cryptainer_metadata: Option<&Value>,
    options: &EncryptorOptions,
    hooks: &mut dyn PlatformHooks,
    payload: &[u8],
    cryptainer_sink: &mut W,
) -> Result<()> {
    let mut encryptor = CryptainerEncryptor::<B>::create_inline(device_profile, cryptainer_metadata, options, hooks)?;
    encryptor.encrypt_chunk(payload)?;
    encryptor.finalize_cryptainer()?.write_to(cryptainer_sink)
}
