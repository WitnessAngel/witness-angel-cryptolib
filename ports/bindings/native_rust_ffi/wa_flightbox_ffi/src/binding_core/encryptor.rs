// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Encryptors (spec "Encryptor lifecycle" and "Outputs returned to the caller", design D5 and D7).
//!
//! An encryptor is a state machine under a mutex: open, finished or failed. Every operation takes a shared
//! reference and locks the mutex with `try_lock`, so that overlapping calls on one encryptor, and any call after a
//! panic poisoned the mutex, give the wrong-state error instead of undefined behaviour. A failed call moves the
//! encryptor to the failed state, which drops the encryptor of the Rust library and so wipes its secrets at once.
//!
//! Outputs are pulled: each chunk call hands the payload ciphertext produced during that call to a `deliver`
//! closure of the edge, run under the lock. The C ABI lends these bytes until the next call; the JNI edge copies
//! them into a new Java array. No code of a foreign language runs inside the Rust library.
//!
//! A flightbox file encryptor (OpenSpec change `generalize-flightbox-file-format`, design D7) returns the bytes of
//! the file in the same way: the label and the head after its creation, at most one chunk item per chunk call, and
//! the last chunk item and the tail at finalization, the tail alone being also the cryptainer document. Its
//! destination is an in-memory queue whose commits do nothing: the language layer writes these outputs to its file,
//! and commits it after the creation output and after the finalization output.

use std::sync::{Arc, Mutex, MutexGuard};

use wa_flightbox::{ChunkPieces, CommittingSink, CryptainerEncryptor, OutputSink, PlatformHooks, SinkError};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;
use zeroize::{Zeroize, Zeroizing};

use crate::binding_core::limits_and_options::OptionValues;
use crate::binding_core::loaded_profile::LoadedProfile;
use crate::binding_core::metadata_decoding::decode_metadata;
use crate::binding_core::operating_system_hooks::OperatingSystemHooks;
use crate::binding_core::status::{BindingError, Status};

/// The largest window of a copied chunk (a Java array) held at once in the scratch buffer (design D7).
pub const COPIED_CHUNK_WINDOW_LENGTH: usize = 64 * 1024;

/// An output buffer whose capacity grew beyond this length, for a very large chunk, is released rather than kept
/// for the next calls.
pub const RETAINED_OUTPUT_CAPACITY_LIMIT: usize = 1024 * 1024;

/// The layout of a cryptainer: where its payload ciphertext goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptainerLayout {
    /// Stored inside the cryptainer document.
    Inline,
    /// Returned by the chunk calls and finalization, for a payload file apart from the cryptainer document.
    Offloaded,
    /// Returned with the documents as the bytes of a flightbox file: the label and the head at creation, chunk
    /// items, then the tail at finalization. The documents are WA-CBOR.
    FlightboxFile,
}

impl CryptainerLayout {
    /// The layout selected by the `offloaded` flag of the creations of the edges: offloaded or inline.
    pub fn of_offloaded_flag(offloaded: bool) -> Self {
        if offloaded { Self::Offloaded } else { Self::Inline }
    }
}

/// The output sink of an offloaded or flightbox file encryptor: the encryptor of the Rust library owns one handle of
/// it, the binding core the other, which takes the queued bytes after each call. Payload ciphertext and documents
/// are not secret.
#[derive(Clone, Debug, Default)]
struct OutputQueue(Arc<Mutex<Vec<u8>>>);

impl OutputSink for OutputQueue {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        let mut queued_bytes = self.0.lock().map_err(|_| SinkError::WriteFailure)?;
        queued_bytes.write(bytes)
    }
}

/// The destination of a flightbox file encryptor: the commits requested by the Rust library do nothing here, the
/// language layer committing its file after writing the creation output and the finalization output (design D7).
impl CommittingSink for OutputQueue {
    fn commit(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

impl OutputQueue {
    /// Move the queued bytes into `taken_bytes`, whose previous content is discarded and whose buffer becomes the
    /// new queue: the two buffers alternate, and keep their capacity up to [`RETAINED_OUTPUT_CAPACITY_LIMIT`].
    fn take_queued_bytes(&self, taken_bytes: &mut Vec<u8>) -> Result<(), BindingError> {
        let mut queued_bytes = self.0.lock().map_err(|_| BindingError::new(Status::InternalError))?;
        taken_bytes.clear();
        if taken_bytes.capacity() > RETAINED_OUTPUT_CAPACITY_LIMIT {
            *taken_bytes = Vec::new();
        }
        std::mem::swap(&mut *queued_bytes, taken_bytes);
        Ok(())
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.0.lock().map(|queued_bytes| queued_bytes.capacity()).unwrap_or(0)
    }
}

/// The encryptor of the Rust library, with the pure-Rust backend.
enum LibraryEncryptor {
    /// The payload ciphertext accumulates inside the cryptainer.
    Inline(CryptainerEncryptor<RustCryptoBackend>),
    /// The payload ciphertext goes to the queue, emptied after each call; for a flightbox file encryptor, the bytes
    /// of the file go there.
    Offloaded {
        encryptor: CryptainerEncryptor<RustCryptoBackend, OutputQueue>,
        payload_ciphertext_queue: OutputQueue,
    },
}

impl LibraryEncryptor {
    fn encrypt_chunk(&mut self, chunk: &[u8]) -> Result<(), BindingError> {
        match self {
            Self::Inline(encryptor) => encryptor.encrypt_chunk(chunk)?,
            Self::Offloaded { encryptor, .. } => encryptor.encrypt_chunk(chunk)?,
        }
        Ok(())
    }

    /// A chunk of `chunk_length` bytes given in pieces by `give_pieces`, with the outputs of the whole chunk: a
    /// flightbox file encryptor writes one chunk item for it.
    fn encrypt_chunk_in_pieces<E: From<wa_flightbox::Error>>(
        &mut self,
        chunk_length: usize,
        give_pieces: impl FnOnce(&mut ChunkPieces<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        match self {
            Self::Inline(encryptor) => encryptor.encrypt_chunk_in_pieces(chunk_length, give_pieces),
            Self::Offloaded { encryptor, .. } => encryptor.encrypt_chunk_in_pieces(chunk_length, give_pieces),
        }
    }

    /// Move the payload ciphertext produced so far into `taken_bytes`, cleared for an inline encryptor.
    fn take_payload_ciphertext(&self, taken_bytes: &mut Vec<u8>) -> Result<(), BindingError> {
        match self {
            Self::Inline(_) => {
                taken_bytes.clear();
                Ok(())
            }
            Self::Offloaded {
                payload_ciphertext_queue,
                ..
            } => payload_ciphertext_queue.take_queued_bytes(taken_bytes),
        }
    }

    /// Steps 2 (end) and 3, and the serialization of the cryptainer.
    fn finalize_cryptainer(self) -> Result<FinishedOutputs, BindingError> {
        let (finished_cryptainer, remaining_payload_ciphertext) = match self {
            Self::Inline(encryptor) => (encryptor.finalize_cryptainer()?, Vec::new()),
            Self::Offloaded {
                encryptor,
                payload_ciphertext_queue,
            } => {
                let finished_cryptainer = encryptor.finalize_cryptainer()?;
                let mut remaining_payload_ciphertext = Vec::new();
                payload_ciphertext_queue.take_queued_bytes(&mut remaining_payload_ciphertext)?;
                (finished_cryptainer, remaining_payload_ciphertext)
            }
        };
        let mut cryptainer_document = Vec::new();
        finished_cryptainer.write_to(&mut cryptainer_document)?;
        Ok(FinishedOutputs {
            remaining_payload_ciphertext,
            cryptainer_document,
        })
    }
}

/// What finalization returns: public bytes only, kept until the encryptor is released.
#[derive(Debug)]
pub struct FinishedOutputs {
    remaining_payload_ciphertext: Vec<u8>,
    cryptainer_document: Vec<u8>,
}

impl FinishedOutputs {
    /// The payload ciphertext not yet returned by the chunk calls, empty for an inline encryptor; for a flightbox
    /// file encryptor, the remaining bytes of the file: its last chunk item, if any, and its tail.
    pub fn remaining_payload_ciphertext(&self) -> &[u8] {
        &self.remaining_payload_ciphertext
    }

    /// The serialized cryptainer, in the document format chosen at creation; for a flightbox file encryptor, its
    /// tail.
    pub fn cryptainer_document(&self) -> &[u8] {
        &self.cryptainer_document
    }
}

/// An error while a copied chunk is given in pieces to the Rust library: one of the source of the chunk, or one of
/// the library, kept apart so that the source's own error type is not required to hold the library's.
enum CopiedChunkError<E> {
    Source(E),
    Library(wa_flightbox::Error),
}

impl<E> From<wa_flightbox::Error> for CopiedChunkError<E> {
    fn from(error: wa_flightbox::Error) -> Self {
        Self::Library(error)
    }
}

struct OpenEncryptor {
    library_encryptor: LibraryEncryptor,
    /// The payload ciphertext of the last chunk call, lent to the C ABI until the next call.
    lent_payload_ciphertext: Vec<u8>,
    /// The label and the head of a flightbox file, written at creation; empty for the other layouts.
    flightbox_file_head: Vec<u8>,
    /// Allocated at the first copied chunk, wiped after each call, and wiped again when dropped.
    scratch_buffer: Option<Zeroizing<Box<[u8]>>>,
}

impl OpenEncryptor {
    fn scratch_buffer(&mut self) -> Result<&mut [u8], BindingError> {
        if self.scratch_buffer.is_none() {
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(COPIED_CHUNK_WINDOW_LENGTH)
                .map_err(|_| BindingError::new(Status::OutOfMemory))?;
            buffer.resize(COPIED_CHUNK_WINDOW_LENGTH, 0);
            self.scratch_buffer = Some(Zeroizing::new(buffer.into_boxed_slice()));
        }
        match &mut self.scratch_buffer {
            Some(buffer) => Ok(&mut buffer[..]),
            None => Err(BindingError::new(Status::InternalError)),
        }
    }

    /// Wipe what a copied chunk of `chunk_length` bytes may have written: every window starts at the beginning of
    /// the buffer, so only its first `min(chunk_length, COPIED_CHUNK_WINDOW_LENGTH)` bytes, which spares wiping
    /// 64 KiB after each small chunk.
    fn wipe_scratch_buffer(&mut self, chunk_length: usize) {
        if let Some(buffer) = &mut self.scratch_buffer {
            let written_length = chunk_length.min(buffer.len());
            if let Some(written_bytes) = buffer.get_mut(..written_length) {
                written_bytes.zeroize();
            }
        }
    }

    fn encrypt_through_scratch_buffer<S: CopiedChunkSource>(
        &mut self,
        chunk_length: usize,
        source: &mut S,
    ) -> Result<(), S::Error> {
        if chunk_length == 0 {
            return Ok(self.library_encryptor.encrypt_chunk(&[])?);
        }
        self.scratch_buffer()?;
        let Self {
            library_encryptor,
            scratch_buffer: Some(scratch_buffer),
            ..
        } = self
        else {
            return Err(BindingError::new(Status::InternalError).into());
        };
        // The windows are the pieces of one chunk of the library, whose outputs are those of the whole chunk
        let result = library_encryptor.encrypt_chunk_in_pieces(chunk_length, |pieces| {
            let mut offset = 0;
            while offset < chunk_length {
                let window_length = chunk_length.saturating_sub(offset).min(COPIED_CHUNK_WINDOW_LENGTH);
                let window = scratch_buffer
                    .get_mut(..window_length)
                    .ok_or(wa_flightbox::Error::new(wa_flightbox::ErrorKind::InternalError))?;
                source.copy_window(offset, window).map_err(CopiedChunkError::Source)?;
                pieces.encrypt_piece(window)?;
                offset = offset.saturating_add(window_length);
            }
            Ok(())
        });
        result.map_err(|error| match error {
            CopiedChunkError::Source(error) => error,
            CopiedChunkError::Library(error) => BindingError::from(error).into(),
        })
    }
}

/// A chunk that the edge copies into the scratch buffer, window by window, and the delivery of the payload
/// ciphertext of the call: one object, so that both can use the same JNI environment.
pub trait CopiedChunkSource {
    /// What the delivery returns to the edge.
    type Output;
    /// The error of the edge, which may also be an error of the binding core.
    type Error: From<BindingError>;

    /// Fill `window` with the chunk bytes from `offset`.
    fn copy_window(&mut self, offset: usize, window: &mut [u8]) -> Result<(), Self::Error>;

    /// Receive the payload ciphertext produced during the call, empty for an inline encryptor.
    fn deliver(&mut self, payload_ciphertext: &[u8]) -> Result<Self::Output, Self::Error>;
}

enum EncryptorState {
    Open(Box<OpenEncryptor>),
    Finished(FinishedOutputs),
    Failed,
}

/// The state of the scratch buffer of an open encryptor, for the tests of the language layers.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScratchBufferState {
    /// 0 before the first copied chunk, and once the encryptor is no longer open.
    pub length: usize,
    /// Whether every byte of the buffer is zero.
    pub holds_only_zeros: bool,
}

/// An encryptor, usable from any thread, one call at a time.
pub struct Encryptor {
    state: Mutex<EncryptorState>,
    #[cfg(feature = "test-support")]
    _live_object: crate::binding_core::live_object_counters::LiveObject,
    /// The calls to the random generator made by the creation, every random draw of an encryption being made then:
    /// set by the deterministic creations of `test-support`, 0 for the others.
    #[cfg(feature = "test-support")]
    random_call_count: u64,
}

impl std::fmt::Debug for Encryptor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Encryptor").finish_non_exhaustive()
    }
}

impl Encryptor {
    /// Step 1, with the randomness and the clock of the operating system: an offloaded encryptor returns its
    /// payload ciphertext through the chunk calls and finalization, an inline one stores it in the cryptainer, and a
    /// flightbox file encryptor returns the bytes of the file, starting with [`Self::read_flightbox_file_head`].
    ///
    /// `metadata_cbor` is the WA-CBOR encoding of the cryptainer metadata, `None` for no metadata. The encryptor
    /// keeps no reference to the profile. Errors, all before any random draw except the last ones: those of the
    /// metadata decoding, invalid argument for unknown options, invalid profile or nesting too deep for unusable
    /// metadata, invalid argument for a flightbox file whose document format is not WA-CBOR, then randomness failure
    /// and those of the crypto backend.
    pub fn create(
        profile: &LoadedProfile,
        metadata_cbor: Option<&[u8]>,
        options: OptionValues,
        layout: CryptainerLayout,
    ) -> Result<Self, BindingError> {
        Self::create_with_hooks(profile, metadata_cbor, options, layout, &mut OperatingSystemHooks)
    }

    /// [`Self::create`] with given hooks: the operating system ones, or the deterministic ones of `test-support`.
    pub(crate) fn create_with_hooks(
        profile: &LoadedProfile,
        metadata_cbor: Option<&[u8]>,
        options: OptionValues,
        layout: CryptainerLayout,
        hooks: &mut dyn PlatformHooks,
    ) -> Result<Self, BindingError> {
        // The order of the Rust test driver: metadata decoding, then the options and the metadata rules
        let metadata = decode_metadata(profile, metadata_cbor)?;
        let options = options.to_encryptor_options()?;
        let device_profile = profile.device_profile();
        let mut flightbox_file_head = Vec::new();
        let library_encryptor = match layout {
            CryptainerLayout::Inline => LibraryEncryptor::Inline(CryptainerEncryptor::create_inline(
                device_profile,
                metadata.as_ref(),
                &options,
                hooks,
            )?),
            CryptainerLayout::Offloaded => {
                let payload_ciphertext_queue = OutputQueue::default();
                let encryptor = CryptainerEncryptor::create_offloaded(
                    device_profile,
                    metadata.as_ref(),
                    &options,
                    hooks,
                    payload_ciphertext_queue.clone(),
                )?;
                LibraryEncryptor::Offloaded {
                    encryptor,
                    payload_ciphertext_queue,
                }
            }
            CryptainerLayout::FlightboxFile => {
                let file_queue = OutputQueue::default();
                let encryptor = CryptainerEncryptor::create_flightbox_file(
                    device_profile,
                    metadata.as_ref(),
                    &options,
                    hooks,
                    file_queue.clone(),
                )?;
                file_queue.take_queued_bytes(&mut flightbox_file_head)?;
                LibraryEncryptor::Offloaded {
                    encryptor,
                    payload_ciphertext_queue: file_queue,
                }
            }
        };
        Ok(Self {
            state: Mutex::new(EncryptorState::Open(Box::new(OpenEncryptor {
                library_encryptor,
                lent_payload_ciphertext: Vec::new(),
                flightbox_file_head,
                scratch_buffer: None,
            }))),
            #[cfg(feature = "test-support")]
            _live_object: crate::binding_core::live_object_counters::LiveObject::encryptor(),
            #[cfg(feature = "test-support")]
            random_call_count: 0,
        })
    }

    /// The state, or the wrong-state error for an overlapping call or a mutex poisoned by a panic.
    fn lock_state(&self) -> Result<MutexGuard<'_, EncryptorState>, BindingError> {
        self.state.try_lock().map_err(|_| BindingError::new(Status::WrongState))
    }

    /// Run `operation` on an open encryptor, which fails on error.
    fn with_open_encryptor<R, E: From<BindingError>>(
        &self,
        operation: impl FnOnce(&mut OpenEncryptor) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut state = self.lock_state()?;
        let EncryptorState::Open(open_encryptor) = &mut *state else {
            return Err(BindingError::new(Status::WrongState).into());
        };
        let result = operation(open_encryptor);
        if result.is_err() {
            *state = EncryptorState::Failed;
        }
        result
    }

    /// Step 2 for a chunk read in place (C ABI, direct Java buffer), of any length: `deliver` receives the payload
    /// ciphertext produced during the call, empty for an inline encryptor, and its error fails the encryptor.
    pub fn encrypt_chunk_in_place<R, E: From<BindingError>>(
        &self,
        chunk: &[u8],
        deliver: impl FnOnce(&[u8]) -> Result<R, E>,
    ) -> Result<R, E> {
        self.with_open_encryptor(|open_encryptor| {
            open_encryptor.library_encryptor.encrypt_chunk(chunk)?;
            let OpenEncryptor {
                library_encryptor,
                lent_payload_ciphertext,
                ..
            } = open_encryptor;
            library_encryptor.take_payload_ciphertext(lent_payload_ciphertext)?;
            deliver(lent_payload_ciphertext)
        })
    }

    /// Step 2 for a chunk of `chunk_length` bytes that the edge copies (a Java array): `source` fills windows of at
    /// most [`COPIED_CHUNK_WINDOW_LENGTH`] bytes of the scratch buffer, which is wiped before
    /// [`CopiedChunkSource::deliver`] runs, on every path. Errors of `source` fail the encryptor.
    pub fn encrypt_copied_chunk<S: CopiedChunkSource>(
        &self,
        chunk_length: usize,
        source: &mut S,
    ) -> Result<S::Output, S::Error> {
        self.with_open_encryptor(|open_encryptor| {
            let encrypted = open_encryptor.encrypt_through_scratch_buffer(chunk_length, source);
            open_encryptor.wipe_scratch_buffer(chunk_length);
            encrypted?;
            let OpenEncryptor {
                library_encryptor,
                lent_payload_ciphertext,
                ..
            } = open_encryptor;
            library_encryptor.take_payload_ciphertext(lent_payload_ciphertext)?;
            source.deliver(lent_payload_ciphertext)
        })
    }

    /// The label and the head of a flightbox file, written at creation (design D7): the first bytes of the file,
    /// after which the language layer commits it. `deliver` receives them, and may be called again until
    /// finalization; its error fails the encryptor. Errors: invalid argument for an encryptor not created for a
    /// flightbox file, wrong state once it is no longer open.
    pub fn read_flightbox_file_head<R, E: From<BindingError>>(
        &self,
        deliver: impl FnOnce(&[u8]) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut state = self.lock_state()?;
        let EncryptorState::Open(open_encryptor) = &*state else {
            return Err(BindingError::new(Status::WrongState).into());
        };
        if open_encryptor.flightbox_file_head.is_empty() {
            return Err(BindingError::new(Status::InvalidArgument).into());
        }
        let result = deliver(&open_encryptor.flightbox_file_head);
        if result.is_err() {
            *state = EncryptorState::Failed;
        }
        result
    }

    /// End of step 2 and step 3, at most once: `deliver` receives the outputs, kept until the encryptor is
    /// released. A failure of the Rust library or of `deliver` fails the encryptor.
    pub fn finalize_cryptainer<R, E: From<BindingError>>(
        &self,
        deliver: impl FnOnce(&FinishedOutputs) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut state = self.lock_state()?;
        let open_encryptor = match std::mem::replace(&mut *state, EncryptorState::Failed) {
            EncryptorState::Open(open_encryptor) => open_encryptor,
            other_state => {
                *state = other_state;
                return Err(BindingError::new(Status::WrongState).into());
            }
        };
        let OpenEncryptor {
            library_encryptor,
            scratch_buffer,
            ..
        } = *open_encryptor;
        drop(scratch_buffer);
        *state = EncryptorState::Finished(library_encryptor.finalize_cryptainer()?);
        Self::deliver_finished_outputs(&mut state, deliver)
    }

    /// The outputs of a finished encryptor, again (the JNI edge returns the cryptainer document by a second call);
    /// the wrong-state error otherwise.
    pub fn read_finished_outputs<R, E: From<BindingError>>(
        &self,
        deliver: impl FnOnce(&FinishedOutputs) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut state = self.lock_state()?;
        Self::deliver_finished_outputs(&mut state, deliver)
    }

    fn deliver_finished_outputs<R, E: From<BindingError>>(
        state: &mut EncryptorState,
        deliver: impl FnOnce(&FinishedOutputs) -> Result<R, E>,
    ) -> Result<R, E> {
        let EncryptorState::Finished(finished_outputs) = &*state else {
            return Err(BindingError::new(Status::WrongState).into());
        };
        let result = deliver(finished_outputs);
        if result.is_err() {
            *state = EncryptorState::Failed;
        }
        result
    }

    /// Panic while holding the lock, which poisons it (test-support panic entry point, spec "Panic contained").
    #[cfg(any(test, feature = "test-support"))]
    pub fn panic_while_locked(&self) -> Result<(), BindingError> {
        let _state = self.lock_state()?;
        panic!("deliberate panic of the test-support entry point");
    }

    /// The scratch buffer of an open encryptor (spec "Scratch buffer wiped").
    #[cfg(any(test, feature = "test-support"))]
    pub fn scratch_buffer_state(&self) -> Result<ScratchBufferState, BindingError> {
        let state = self.lock_state()?;
        let scratch_buffer = match &*state {
            EncryptorState::Open(open_encryptor) => open_encryptor.scratch_buffer.as_deref(),
            _ => None,
        };
        Ok(ScratchBufferState {
            length: scratch_buffer.map_or(0, |buffer| buffer.len()),
            holds_only_zeros: scratch_buffer.is_none_or(|buffer| buffer.iter().all(|byte| *byte == 0)),
        })
    }

    /// The number of calls to the random generator made by the deterministic creation of this encryptor (0 for a
    /// creation with the operating system randomness), in any state: the chunk calls and finalization draw nothing.
    #[cfg(feature = "test-support")]
    pub fn random_call_count(&self) -> u64 {
        self.random_call_count
    }

    /// Record the number of random calls of a deterministic creation.
    #[cfg(feature = "test-support")]
    pub(crate) fn set_random_call_count(&mut self, random_call_count: u64) {
        self.random_call_count = random_call_count;
    }

    /// The capacity of the output buffers that an open encryptor keeps between calls.
    #[cfg(test)]
    fn retained_output_capacity(&self) -> usize {
        let Ok(state) = self.lock_state() else {
            return 0;
        };
        let EncryptorState::Open(open_encryptor) = &*state else {
            return 0;
        };
        let queue_capacity = match &open_encryptor.library_encryptor {
            LibraryEncryptor::Inline(_) => 0,
            LibraryEncryptor::Offloaded {
                payload_ciphertext_queue,
                ..
            } => payload_ciphertext_queue.capacity(),
        };
        queue_capacity.saturating_add(open_encryptor.lent_payload_ciphertext.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding_core::limits_and_options::{DOCUMENT_FORMAT_CBOR, DOCUMENT_FORMAT_EXTENDED_JSON, LimitValues};
    use wa_flightbox::{DocumentFormat, EncryptorLimits, EncryptorOptions, Value};
    use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample, read_document};

    const PROFILE_SAMPLE: &str = "corpus_2026_current_01";

    /// The first bytes of every flightbox file: tag 55799, then tag "WACSCBOR".
    const FLIGHTBOX_FILE_LABEL: [u8; 12] = [0xd9, 0xd9, 0xf8, 0xda, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4f, 0x52];

    fn profile() -> LoadedProfile {
        LoadedProfile::load(&device_profile_sample(PROFILE_SAMPLE), LimitValues::default()).unwrap()
    }

    fn options(document_format: u32) -> OptionValues {
        OptionValues {
            document_format,
            ..OptionValues::default()
        }
    }

    fn deterministic_encryptor(profile: &LoadedProfile, document_format: u32, offloaded: bool) -> Encryptor {
        let layout = CryptainerLayout::of_offloaded_flag(offloaded);
        let mut hooks = DeterministicHooks::new(7);
        Encryptor::create_with_hooks(profile, None, options(document_format), layout, &mut hooks).unwrap()
    }

    fn deterministic_flightbox_file_encryptor(profile: &LoadedProfile) -> Encryptor {
        let mut hooks = DeterministicHooks::new(7);
        let layout = CryptainerLayout::FlightboxFile;
        Encryptor::create_with_hooks(profile, None, options(DOCUMENT_FORMAT_CBOR), layout, &mut hooks).unwrap()
    }

    /// The flightbox file written by the Rust library alone, for seed 7 and these chunks.
    fn library_flightbox_file(chunks: &[&[u8]]) -> Vec<u8> {
        let device_profile = wa_flightbox::DeviceProfile::load_from_cbor(
            &device_profile_sample(PROFILE_SAMPLE),
            &EncryptorLimits::default(),
        )
        .unwrap();
        let options = EncryptorOptions {
            document_format: DocumentFormat::Cbor,
            ..EncryptorOptions::default()
        };
        let mut hooks = DeterministicHooks::new(7);
        let mut file = Vec::new();
        let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_flightbox_file(
            &device_profile,
            None,
            &options,
            &mut hooks,
            &mut file,
        )
        .unwrap();
        for chunk in chunks {
            encryptor.encrypt_chunk(chunk).unwrap();
        }
        encryptor.finalize_cryptainer().unwrap();
        file
    }

    /// Whether `output` is empty or exactly one CBOR byte string item with the shortest header (design D3).
    fn is_one_chunk_item(output: &[u8]) -> bool {
        let Some((&initial_byte, rest)) = output.split_first() else {
            return true;
        };
        let (header_length, content_length) = match initial_byte {
            0x40..=0x57 => (1, u64::from(initial_byte - 0x40)),
            0x58 => (2, u64::from(rest[0])),
            0x59 => (3, u64::from(u16::from_be_bytes([rest[0], rest[1]]))),
            0x5a => (5, u64::from(u32::from_be_bytes(rest[..4].try_into().unwrap()))),
            _ => return false,
        };
        output.len() as u64 == header_length + content_length
    }

    fn payload(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index % 251) as u8).collect()
    }

    /// The outputs of the Rust library alone, for seed 7: (cryptainer document, payload ciphertext).
    fn library_outputs(document_format: DocumentFormat, offloaded: bool, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let device_profile = wa_flightbox::DeviceProfile::load_from_cbor(
            &device_profile_sample(PROFILE_SAMPLE),
            &EncryptorLimits::default(),
        )
        .unwrap();
        let options = EncryptorOptions {
            document_format,
            ..EncryptorOptions::default()
        };
        let mut hooks = DeterministicHooks::new(7);
        let mut cryptainer = Vec::new();
        let mut payload_ciphertext = Vec::new();
        if offloaded {
            let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_offloaded(
                &device_profile,
                None,
                &options,
                &mut hooks,
                &mut payload_ciphertext,
            )
            .unwrap();
            encryptor.encrypt_chunk(payload).unwrap();
            encryptor
                .finalize_cryptainer()
                .unwrap()
                .write_to(&mut cryptainer)
                .unwrap();
        } else {
            let mut encryptor =
                CryptainerEncryptor::<RustCryptoBackend>::create_inline(&device_profile, None, &options, &mut hooks)
                    .unwrap();
            encryptor.encrypt_chunk(payload).unwrap();
            encryptor
                .finalize_cryptainer()
                .unwrap()
                .write_to(&mut cryptainer)
                .unwrap();
        }
        (cryptainer, payload_ciphertext)
    }

    /// A copied chunk read from a slice, as the JNI edge reads a Java array.
    struct SliceSource<'a> {
        chunk: &'a [u8],
        window_lengths: &'a mut Vec<usize>,
        payload_ciphertext: &'a mut Vec<u8>,
        /// The window starting at this offset fails, after being filled
        failing_offset: Option<usize>,
    }

    impl CopiedChunkSource for SliceSource<'_> {
        type Output = ();
        type Error = BindingError;

        fn copy_window(&mut self, offset: usize, window: &mut [u8]) -> Result<(), BindingError> {
            self.window_lengths.push(window.len());
            window.copy_from_slice(&self.chunk[offset..offset + window.len()]);
            if self.failing_offset == Some(offset) {
                return Err(BindingError::new(Status::OutOfMemory));
            }
            Ok(())
        }

        fn deliver(&mut self, payload_ciphertext: &[u8]) -> Result<(), BindingError> {
            self.payload_ciphertext.extend_from_slice(payload_ciphertext);
            Ok(())
        }
    }

    fn collect_chunk_output(encryptor: &Encryptor, chunk: &[u8], payload_ciphertext: &mut Vec<u8>) {
        encryptor
            .encrypt_chunk_in_place(chunk, |bytes| {
                payload_ciphertext.extend_from_slice(bytes);
                Ok::<_, BindingError>(())
            })
            .unwrap();
    }

    fn finish_into(encryptor: &Encryptor, payload_ciphertext: &mut Vec<u8>) -> Vec<u8> {
        encryptor
            .finalize_cryptainer(|outputs| {
                payload_ciphertext.extend_from_slice(outputs.remaining_payload_ciphertext());
                Ok::<_, BindingError>(outputs.cryptainer_document().to_vec())
            })
            .unwrap()
    }

    #[test]
    fn outputs_equal_those_of_the_library_for_every_chunking() {
        let profile = profile();
        let payload = payload(10_000);
        for (format_code, document_format) in [
            (DOCUMENT_FORMAT_EXTENDED_JSON, DocumentFormat::ExtendedJson),
            (DOCUMENT_FORMAT_CBOR, DocumentFormat::Cbor),
        ] {
            for offloaded in [false, true] {
                let (expected_cryptainer, expected_payload_ciphertext) =
                    library_outputs(document_format, offloaded, &payload);
                for chunk_size in [0, 1, 4099] {
                    let encryptor = deterministic_encryptor(&profile, format_code, offloaded);
                    let mut payload_ciphertext = Vec::new();
                    if chunk_size == 0 {
                        collect_chunk_output(&encryptor, &payload, &mut payload_ciphertext);
                    } else {
                        for chunk in payload.chunks(chunk_size) {
                            collect_chunk_output(&encryptor, chunk, &mut payload_ciphertext);
                            // A prefix, never longer than the payload given so far
                            assert!(payload_ciphertext.len() <= payload.len());
                            if !offloaded {
                                assert!(payload_ciphertext.is_empty());
                            }
                        }
                    }
                    let cryptainer = finish_into(&encryptor, &mut payload_ciphertext);
                    assert_eq!(
                        cryptainer, expected_cryptainer,
                        "{format_code} {offloaded} {chunk_size}"
                    );
                    assert_eq!(payload_ciphertext, expected_payload_ciphertext);
                }
            }
        }
    }

    #[test]
    fn copied_chunks_give_the_bytes_of_chunks_read_in_place() {
        let profile = profile();
        let payload = payload(3 * COPIED_CHUNK_WINDOW_LENGTH + 5);
        let (expected_cryptainer, expected_payload_ciphertext) =
            library_outputs(DocumentFormat::ExtendedJson, true, &payload);
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_EXTENDED_JSON, true);
        let mut payload_ciphertext = Vec::new();
        let mut window_lengths = Vec::new();
        for chunk in [
            &payload[..0],
            &payload[..COPIED_CHUNK_WINDOW_LENGTH + 3],
            &payload[COPIED_CHUNK_WINDOW_LENGTH + 3..],
        ] {
            let mut source = SliceSource {
                chunk,
                window_lengths: &mut window_lengths,
                payload_ciphertext: &mut payload_ciphertext,
                failing_offset: None,
            };
            encryptor.encrypt_copied_chunk(chunk.len(), &mut source).unwrap();
            assert_eq!(
                encryptor.scratch_buffer_state().unwrap(),
                ScratchBufferState {
                    length: if chunk.is_empty() {
                        0
                    } else {
                        COPIED_CHUNK_WINDOW_LENGTH
                    },
                    holds_only_zeros: true
                }
            );
        }
        assert!(
            window_lengths
                .iter()
                .all(|length| *length <= COPIED_CHUNK_WINDOW_LENGTH)
        );
        assert_eq!(window_lengths.len(), 2 + 3);
        let cryptainer = finish_into(&encryptor, &mut payload_ciphertext);
        assert_eq!(cryptainer, expected_cryptainer);
        assert_eq!(payload_ciphertext, expected_payload_ciphertext);
        assert_eq!(encryptor.scratch_buffer_state().unwrap().length, 0);
    }

    #[test]
    fn the_scratch_buffer_is_wiped_when_a_copy_fails() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        let chunk = vec![0xa5; 100_000];
        let mut source = SliceSource {
            chunk: &chunk,
            window_lengths: &mut Vec::new(),
            payload_ciphertext: &mut Vec::new(),
            failing_offset: Some(COPIED_CHUNK_WINDOW_LENGTH),
        };
        let result = encryptor.encrypt_copied_chunk(chunk.len(), &mut source);
        assert_eq!(result.unwrap_err().status(), Status::OutOfMemory);
        // Failed, so the scratch buffer is already released (wiped by Zeroizing)
        assert_eq!(encryptor.scratch_buffer_state().unwrap().length, 0);
        assert_eq!(
            encryptor
                .encrypt_chunk_in_place(b"x", |_| Ok::<_, BindingError>(()))
                .unwrap_err()
                .status(),
            Status::WrongState
        );
    }

    #[test]
    fn inline_encryptors_return_the_ciphertext_in_the_cryptainer_only() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, false);
        let mut payload_ciphertext = Vec::new();
        collect_chunk_output(&encryptor, &payload(255), &mut payload_ciphertext);
        assert!(payload_ciphertext.is_empty());
        let cryptainer = finish_into(&encryptor, &mut payload_ciphertext);
        assert!(payload_ciphertext.is_empty());
        let tree = read_document(DocumentFormat::Cbor, &cryptainer);
        let inline_ciphertext = tree
            .get("payload_ciphertext_struct")
            .and_then(|payload_ciphertext_struct| payload_ciphertext_struct.get("ciphertext_value"))
            .and_then(Value::as_bytes)
            .unwrap();
        assert!(inline_ciphertext.len() >= 255);
    }

    #[test]
    fn retained_output_stays_bounded_over_a_long_payload() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        let chunk = payload(64 * 1024);
        let mut largest_capacity = 0;
        let mut total_length = 0usize;
        // 64 MiB in 64 KiB chunks
        for _ in 0..1024 {
            encryptor
                .encrypt_chunk_in_place(&chunk, |bytes| {
                    total_length += bytes.len();
                    Ok::<_, BindingError>(())
                })
                .unwrap();
            largest_capacity = largest_capacity.max(encryptor.retained_output_capacity());
        }
        assert!(total_length > 64 * 1024 * 1024 - 64 * 1024);
        // Two buffers of one chunk and a few blocks each, whatever the payload length
        assert!(largest_capacity <= 4 * chunk.len(), "{largest_capacity}");
        let mut remaining = Vec::new();
        finish_into(&encryptor, &mut remaining);
    }

    #[test]
    fn a_very_large_chunk_does_not_keep_its_buffer() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        encryptor
            .encrypt_chunk_in_place(&payload(3 * RETAINED_OUTPUT_CAPACITY_LIMIT), |_| {
                Ok::<_, BindingError>(())
            })
            .unwrap();
        for _ in 0..2 {
            encryptor
                .encrypt_chunk_in_place(&payload(16), |_| Ok::<_, BindingError>(()))
                .unwrap();
        }
        assert!(encryptor.retained_output_capacity() <= RETAINED_OUTPUT_CAPACITY_LIMIT);
    }

    #[test]
    fn calls_out_of_state_give_the_wrong_state_error() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_EXTENDED_JSON, true);
        let mut payload_ciphertext = Vec::new();
        collect_chunk_output(&encryptor, b"payload", &mut payload_ciphertext);
        let cryptainer = finish_into(&encryptor, &mut payload_ciphertext);
        let wrong_state =
            |result: Result<(), BindingError>| assert_eq!(result.unwrap_err().status(), Status::WrongState);
        wrong_state(encryptor.encrypt_chunk_in_place(b"late", |_| Ok(())));
        let mut source = SliceSource {
            chunk: b"late",
            window_lengths: &mut Vec::new(),
            payload_ciphertext: &mut Vec::new(),
            failing_offset: None,
        };
        wrong_state(encryptor.encrypt_copied_chunk(4, &mut source));
        wrong_state(encryptor.finalize_cryptainer(|_| Ok(())));
        // Still finished: the outputs stay readable
        let again = encryptor
            .read_finished_outputs(|outputs| Ok::<_, BindingError>(outputs.cryptainer_document().to_vec()))
            .unwrap();
        assert_eq!(again, cryptainer);

        // An open encryptor has no finished outputs
        let open = deterministic_encryptor(&profile, DOCUMENT_FORMAT_EXTENDED_JSON, true);
        wrong_state(open.read_finished_outputs(|_| Ok(())));
    }

    #[test]
    fn a_failed_delivery_fails_the_encryptor() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        let failure =
            encryptor.encrypt_chunk_in_place(b"payload", |_| Err::<(), _>(BindingError::new(Status::OutOfMemory)));
        assert_eq!(failure.unwrap_err().status(), Status::OutOfMemory);
        assert_eq!(
            encryptor
                .encrypt_chunk_in_place(b"next", |_| Ok::<_, BindingError>(()))
                .unwrap_err()
                .status(),
            Status::WrongState
        );
        assert_eq!(
            encryptor
                .finalize_cryptainer(|_| Ok::<_, BindingError>(()))
                .unwrap_err()
                .status(),
            Status::WrongState
        );

        let finished = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        let failure = finished.finalize_cryptainer(|_| Err::<(), _>(BindingError::new(Status::OutOfMemory)));
        assert_eq!(failure.unwrap_err().status(), Status::OutOfMemory);
        assert_eq!(
            finished
                .read_finished_outputs(|_| Ok::<_, BindingError>(()))
                .unwrap_err()
                .status(),
            Status::WrongState
        );
    }

    #[test]
    fn a_contended_call_gives_the_wrong_state_error() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        let nested = encryptor.encrypt_chunk_in_place(b"outer", |_| {
            // An overlapping call, as a second thread would make it while the lock is held
            let inner = encryptor.encrypt_chunk_in_place(b"inner", |_| Ok::<_, BindingError>(()));
            assert_eq!(inner.unwrap_err().status(), Status::WrongState);
            Ok::<_, BindingError>(())
        });
        assert!(nested.is_ok());
        // The encryptor was not affected by the refused call
        collect_chunk_output(&encryptor, b"after", &mut Vec::new());
    }

    #[test]
    fn a_panic_poisons_the_encryptor() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, true);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| encryptor.panic_while_locked()));
        assert!(panic.is_err());
        assert_eq!(
            encryptor
                .encrypt_chunk_in_place(b"x", |_| Ok::<_, BindingError>(()))
                .unwrap_err()
                .status(),
            Status::WrongState
        );
        assert_eq!(
            encryptor
                .finalize_cryptainer(|_| Ok::<_, BindingError>(()))
                .unwrap_err()
                .status(),
            Status::WrongState
        );
    }

    #[test]
    fn a_profile_released_before_its_encryptor_is_not_needed() {
        let profile = profile();
        let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, false);
        drop(profile);
        collect_chunk_output(&encryptor, &payload(4099), &mut Vec::new());
        let cryptainer = finish_into(&encryptor, &mut Vec::new());
        let (expected_cryptainer, _) = library_outputs(DocumentFormat::Cbor, false, &payload(4099));
        assert_eq!(cryptainer, expected_cryptainer);
    }

    #[test]
    fn operating_system_creations_differ_and_carry_the_current_time() {
        let profile = profile();
        let mut cryptainers = Vec::new();
        let start = system_time_now();
        for _ in 0..2 {
            let layout = CryptainerLayout::Offloaded;
            let encryptor = Encryptor::create(&profile, None, options(DOCUMENT_FORMAT_CBOR), layout).unwrap();
            let mut payload_ciphertext = Vec::new();
            collect_chunk_output(&encryptor, b"same payload", &mut payload_ciphertext);
            let cryptainer = finish_into(&encryptor, &mut payload_ciphertext);
            cryptainers.push((read_document(DocumentFormat::Cbor, &cryptainer), payload_ciphertext));
        }
        let [(first, first_payload), (second, second_payload)] = &cryptainers[..] else {
            unreachable!()
        };
        assert_ne!(first.get("cryptainer_uid"), second.get("cryptainer_uid"));
        assert_ne!(first_payload, second_payload);
        let key_ciphertext = |tree: &Value| {
            tree.get("payload_cipher_layers")
                .and_then(Value::as_array)
                .and_then(|layers| layers.first())
                .and_then(|layer| layer.get("key_ciphertext"))
                .cloned()
        };
        assert!(key_ciphertext(first).is_some());
        assert_ne!(key_ciphertext(first), key_ciphertext(second));

        // The time field of a cryptainer is the 48-bit prefix of its UUID0, in 1/10000 s
        let end = system_time_now();
        for (tree, _) in &cryptainers {
            let uid = tree.get("cryptainer_uid").and_then(Value::as_uuid).unwrap();
            let mut time_bytes = [0u8; 8];
            time_bytes[2..].copy_from_slice(&uid[..6]);
            let time = u64::from_be_bytes(time_bytes);
            assert!(time >= start && time <= end, "{start} <= {time} <= {end}");
            assert!(end - start < 10_000);
        }
    }

    fn system_time_now() -> u64 {
        crate::binding_core::operating_system_hooks::unix_time_in_ten_thousandths_of_second(std::time::SystemTime::now())
            .unwrap()
    }

    #[test]
    fn creation_errors_come_before_any_random_draw() {
        let profile = profile();
        let mut hooks = DeterministicHooks::new(1);
        let failures = [
            (Some(&[0x80][..]), options(DOCUMENT_FORMAT_CBOR), Status::InvalidProfile),
            (Some(&[0xff][..]), options(DOCUMENT_FORMAT_CBOR), Status::DecodingError),
            (None, options(0), Status::InvalidArgument),
            (
                None,
                OptionValues {
                    payload_processing_slice_size: 24,
                    ..OptionValues::default()
                },
                Status::InvalidArgument,
            ),
        ];
        for layout in [CryptainerLayout::Offloaded, CryptainerLayout::FlightboxFile] {
            for (metadata, options, status) in failures {
                let error = Encryptor::create_with_hooks(&profile, metadata, options, layout, &mut hooks).unwrap_err();
                assert_eq!(error.status(), status);
            }
        }
        // A flightbox file is WA-CBOR only (design D6), and the default document format is Extended JSON
        for options in [options(DOCUMENT_FORMAT_EXTENDED_JSON), OptionValues::default()] {
            let layout = CryptainerLayout::FlightboxFile;
            let error = Encryptor::create_with_hooks(&profile, None, options, layout, &mut hooks).unwrap_err();
            assert_eq!(error.status(), Status::InvalidArgument);
        }
        assert_eq!(hooks.random_call_count, 0);
    }

    #[test]
    fn flightbox_file_outputs_are_the_file_of_the_library() {
        let profile = profile();
        let payload = payload(10_000);
        for chunk_size in [0, 1, 15, 16, 17, 4099] {
            let chunks: Vec<&[u8]> = if chunk_size == 0 {
                vec![&payload[..]]
            } else {
                payload.chunks(chunk_size).collect()
            };
            for copied in [false, true] {
                let encryptor = deterministic_flightbox_file_encryptor(&profile);
                let mut file = encryptor
                    .read_flightbox_file_head(|head| Ok::<_, BindingError>(head.to_vec()))
                    .unwrap();
                assert!(file.starts_with(&FLIGHTBOX_FILE_LABEL));
                for chunk in &chunks {
                    let mut chunk_output = Vec::new();
                    if copied {
                        let mut source = SliceSource {
                            chunk,
                            window_lengths: &mut Vec::new(),
                            payload_ciphertext: &mut chunk_output,
                            failing_offset: None,
                        };
                        encryptor.encrypt_copied_chunk(chunk.len(), &mut source).unwrap();
                    } else {
                        collect_chunk_output(&encryptor, chunk, &mut chunk_output);
                    }
                    assert!(is_one_chunk_item(&chunk_output), "{chunk_size} {copied}");
                    file.extend_from_slice(&chunk_output);
                }
                // The head stays readable until finalization
                assert!(
                    file.starts_with(
                        &encryptor
                            .read_flightbox_file_head(|head| Ok::<_, BindingError>(head.to_vec()))
                            .unwrap()
                    )
                );
                let tail = finish_into(&encryptor, &mut file);
                assert_eq!(file, library_flightbox_file(&chunks), "{chunk_size} {copied}");
                // The cryptainer document is the tail, that of the offloaded cryptainer of the same seed (design D4)
                assert!(file.ends_with(&tail));
                assert_eq!(tail, library_outputs(DocumentFormat::Cbor, true, &payload).0);
            }
        }
    }

    #[test]
    fn a_copied_chunk_of_several_windows_gives_one_chunk_item() {
        let profile = profile();
        let chunk = payload(3 * COPIED_CHUNK_WINDOW_LENGTH + 5);
        let encryptor = deterministic_flightbox_file_encryptor(&profile);
        let mut file = encryptor
            .read_flightbox_file_head(|head| Ok::<_, BindingError>(head.to_vec()))
            .unwrap();
        let mut window_lengths = Vec::new();
        let mut chunk_output = Vec::new();
        let mut source = SliceSource {
            chunk: &chunk,
            window_lengths: &mut window_lengths,
            payload_ciphertext: &mut chunk_output,
            failing_offset: None,
        };
        encryptor.encrypt_copied_chunk(chunk.len(), &mut source).unwrap();
        assert_eq!(window_lengths.len(), 4);
        assert!(is_one_chunk_item(&chunk_output));
        assert!(chunk_output.len() > 3 * COPIED_CHUNK_WINDOW_LENGTH);
        file.extend_from_slice(&chunk_output);
        finish_into(&encryptor, &mut file);
        assert_eq!(file, library_flightbox_file(&[&chunk]));
    }

    #[test]
    fn the_flightbox_file_head_belongs_to_open_flightbox_file_encryptors() {
        let profile = profile();
        for offloaded in [false, true] {
            let encryptor = deterministic_encryptor(&profile, DOCUMENT_FORMAT_CBOR, offloaded);
            let error = encryptor
                .read_flightbox_file_head(|_| Ok::<_, BindingError>(()))
                .unwrap_err();
            assert_eq!(error.status(), Status::InvalidArgument);
        }
        let encryptor = deterministic_flightbox_file_encryptor(&profile);
        finish_into(&encryptor, &mut Vec::new());
        let error = encryptor
            .read_flightbox_file_head(|_| Ok::<_, BindingError>(()))
            .unwrap_err();
        assert_eq!(error.status(), Status::WrongState);

        // A failed delivery of the head fails the encryptor
        let encryptor = deterministic_flightbox_file_encryptor(&profile);
        let failure = encryptor.read_flightbox_file_head(|_| Err::<(), _>(BindingError::new(Status::OutOfMemory)));
        assert_eq!(failure.unwrap_err().status(), Status::OutOfMemory);
        let error = encryptor
            .encrypt_chunk_in_place(b"x", |_| Ok::<_, BindingError>(()))
            .unwrap_err();
        assert_eq!(error.status(), Status::WrongState);
    }
}
