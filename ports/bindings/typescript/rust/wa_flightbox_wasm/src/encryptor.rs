// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The encryptor (design D2): a state machine over `CryptainerEncryptor` of the Rust library, and the chunk path
//! that keeps linear memory bounded. [`EncryptorCore`] holds everything but the JavaScript transfers, so that its
//! behaviour is unit-tested on the host; [`WasmEncryptor`] adds the `Uint8Array` copies.

use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use js_sys::Uint8Array;
use wa_flightbox::{
    CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorOptions, Error, ErrorKind, OFFLOADED_PAYLOAD_SUFFIX,
    OutputSink, PlatformHooks, SinkError, Value,
};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::{Zeroize, Zeroizing};

use crate::errors::WasmError;
use crate::javascript_bytes::{
    copy_to_new_javascript_array, expect_uint8_array, javascript_subarray, new_javascript_array,
    read_from_javascript_array, write_into_javascript_array,
};
use crate::metadata::WasmMetadataBuilder;
use crate::platform::JavaScriptPlatformHooks;
use crate::profile::WasmProfile;
use crate::stack_scrub::scrub_unused_stack;

/// The crypto backend of the module: the pure-Rust one, the only one that builds for `wasm32-unknown-unknown`.
pub type Backend = RustCryptoBackend;

/// Chunks are copied into linear memory and encrypted in pieces of this many bytes at most (design D2).
pub const CHUNK_PIECE_SIZE: usize = 64 * 1024;

/// The document format of a format name of the TypeScript layer, `"json"` or `"cbor"`.
pub fn parse_document_format(name: &str) -> Result<DocumentFormat, WasmError> {
    match name {
        "json" => Ok(DocumentFormat::ExtendedJson),
        "cbor" => Ok(DocumentFormat::Cbor),
        _ => Err(WasmError::new(ErrorKind::InvalidArgument)),
    }
}

/// The format name of the TypeScript layer of a document format.
pub fn document_format_name(document_format: DocumentFormat) -> &'static str {
    match document_format {
        DocumentFormat::Cbor => "cbor",
        // `BuildDefault` resolves to Extended JSON, both formats being built in
        _ => "json",
    }
}

/// The options of the Rust library: the slice size is checked by the library at creation.
pub fn build_options(document_format: &str, payload_processing_slice_size: u32) -> Result<EncryptorOptions, WasmError> {
    Ok(EncryptorOptions {
        document_format: parse_document_format(document_format)?,
        payload_processing_slice_size: usize::try_from(payload_processing_slice_size)
            .map_err(|_| WasmError::new(ErrorKind::InvalidArgument))?,
    })
}

/// The payload sink of offloaded encryptors: what the library writes during a call is queued here, and drained by
/// the bindings after each piece, so that it never holds more than the ciphertext of one piece.
#[derive(Clone, Debug, Default)]
pub struct PayloadCiphertextQueue(Rc<RefCell<Vec<u8>>>);

impl OutputSink for PayloadCiphertextQueue {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        let mut queued = self.0.try_borrow_mut().map_err(|_| SinkError::WriteFailure)?;
        OutputSink::write(&mut *queued, bytes)
    }
}

impl PayloadCiphertextQueue {
    /// Hand the queued bytes to `consumer`, then empty the queue (keeping its capacity).
    fn drain(&self, consumer: impl FnOnce(&[u8]) -> Result<(), WasmError>) -> Result<(), WasmError> {
        let mut queued = self
            .0
            .try_borrow_mut()
            .map_err(|_| WasmError::new(ErrorKind::InternalError))?;
        let result = if queued.is_empty() { Ok(()) } else { consumer(&queued) };
        queued.clear();
        result
    }

    /// The queued bytes, moved out.
    fn take(&self) -> Result<Vec<u8>, WasmError> {
        let mut queued = self
            .0
            .try_borrow_mut()
            .map_err(|_| WasmError::new(ErrorKind::InternalError))?;
        Ok(core::mem::take(&mut *queued))
    }
}

/// The encryptor of the Rust library, with the location of its payload ciphertext.
enum OpenEncryptor {
    Inline(CryptainerEncryptor<Backend>),
    Offloaded(
        CryptainerEncryptor<Backend, PayloadCiphertextQueue>,
        PayloadCiphertextQueue,
    ),
}

impl OpenEncryptor {
    fn encrypt_chunk(&mut self, piece: &[u8]) -> Result<(), WasmError> {
        match self {
            Self::Inline(encryptor) => encryptor.encrypt_chunk(piece)?,
            Self::Offloaded(encryptor, _) => encryptor.encrypt_chunk(piece)?,
        }
        Ok(())
    }

    fn queue(&self) -> Option<&PayloadCiphertextQueue> {
        match self {
            Self::Inline(_) => None,
            Self::Offloaded(_, queue) => Some(queue),
        }
    }
}

/// The states of an encryptor: every operation outside `Open` is the wrong-state error.
enum EncryptorState {
    Open(Box<OpenEncryptor>),
    Finished,
    Failed,
    Closed,
}

/// Where a chunk is read from: a JavaScript array, or a slice in the host tests.
pub trait ChunkSource {
    /// The length of the chunk, in bytes.
    fn chunk_length(&self) -> usize;
    /// Copy the bytes of the chunk from `begin` into `destination`, entirely.
    fn read_piece(&self, begin: usize, destination: &mut [u8]) -> Result<(), WasmError>;
}

impl ChunkSource for [u8] {
    fn chunk_length(&self) -> usize {
        self.len()
    }

    fn read_piece(&self, begin: usize, destination: &mut [u8]) -> Result<(), WasmError> {
        let piece = begin
            .checked_add(destination.len())
            .and_then(|end| self.get(begin..end))
            .ok_or(WasmError::new(ErrorKind::InvalidArgument))?;
        destination.copy_from_slice(piece);
        Ok(())
    }
}

impl ChunkSource for Uint8Array {
    fn chunk_length(&self) -> usize {
        // `usize` is 32 bits on wasm32, like the length of a `Uint8Array` there
        usize::try_from(self.length()).unwrap_or(usize::MAX)
    }

    fn read_piece(&self, begin: usize, destination: &mut [u8]) -> Result<(), WasmError> {
        read_from_javascript_array(self, begin, destination)
    }
}

/// Where the payload ciphertext of a chunk call goes: a JavaScript array, or a vector in the host tests.
pub trait ChunkOutput: Sized {
    /// A zeroed output of `capacity` bytes.
    fn allocate(capacity: usize) -> Result<Self, WasmError>;
    /// Copy `bytes` at `offset`, within the capacity.
    fn write_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), WasmError>;
}

impl ChunkOutput for Vec<u8> {
    fn allocate(capacity: usize) -> Result<Self, WasmError> {
        let mut output = Vec::new();
        output
            .try_reserve_exact(capacity)
            .map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
        output.resize(capacity, 0);
        Ok(output)
    }

    fn write_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), WasmError> {
        let target = offset
            .checked_add(bytes.len())
            .and_then(|end| self.get_mut(offset..end))
            .ok_or(WasmError::new(ErrorKind::InternalError))?;
        target.copy_from_slice(bytes);
        Ok(())
    }
}

impl ChunkOutput for Uint8Array {
    fn allocate(capacity: usize) -> Result<Self, WasmError> {
        new_javascript_array(capacity)
    }

    fn write_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), WasmError> {
        write_into_javascript_array(self, offset, bytes)
    }
}

/// The outputs of finalization, in linear memory until they are copied out.
#[derive(Debug)]
pub struct FinishedOutputs {
    /// The payload ciphertext produced by finalization (offloaded only, empty otherwise)
    pub remaining_payload_ciphertext: Vec<u8>,
    /// The serialized cryptainer
    pub cryptainer: Vec<u8>,
    /// Its document format
    pub document_format: DocumentFormat,
}

/// The JavaScript-free part of [`WasmEncryptor`].
pub struct EncryptorCore {
    state: EncryptorState,
    /// One piece of plaintext at a time, wiped after each piece and on drop
    scratch: Zeroizing<Vec<u8>>,
    /// Payload bytes submitted, and payload ciphertext bytes returned by chunk calls, so far
    submitted_byte_count: u64,
    returned_byte_count: u64,
    /// Test builds only: the next chunk call panics, which traps
    #[cfg(feature = "test-support")]
    pub(crate) trap_on_next_chunk: bool,
}

/// A creation error of the library, for the TypeScript layer: the only creation errors with a location are those of
/// the metadata, located from its root (`sensors[2]`), which the TypeScript layer names `metadata.sensors[2]` as it
/// does for the faults it finds itself.
fn creation_error(error: Error) -> WasmError {
    if error.location().is_empty() {
        WasmError::from(error)
    } else {
        let location = format!("metadata.{}", error.location());
        WasmError::from(Error::with_location(error.kind(), location))
    }
}

impl EncryptorCore {
    /// Step 1, with all the randomness drawn from `hooks`, which are not kept. The profile is not kept either: the
    /// library copies what it needs of it.
    pub fn create(
        profile: &DeviceProfile,
        metadata: Option<&Value>,
        options: &EncryptorOptions,
        offloaded: bool,
        hooks: &mut dyn PlatformHooks,
    ) -> Result<Self, WasmError> {
        // A clean stack, so that the stack slots the library copies into its heap structures hold no stale secret
        scrub_unused_stack();
        let encryptor = if offloaded {
            let queue = PayloadCiphertextQueue::default();
            let encryptor =
                CryptainerEncryptor::<Backend, _>::create_offloaded(profile, metadata, options, hooks, queue.clone())
                    .map_err(creation_error)?;
            OpenEncryptor::Offloaded(encryptor, queue)
        } else {
            OpenEncryptor::Inline(
                CryptainerEncryptor::<Backend>::create_inline(profile, metadata, options, hooks)
                    .map_err(creation_error)?,
            )
        };
        Ok(Self {
            state: EncryptorState::Open(Box::new(encryptor)),
            scratch: Zeroizing::new(Vec::new()),
            submitted_byte_count: 0,
            returned_byte_count: 0,
            #[cfg(feature = "test-support")]
            trap_on_next_chunk: false,
        })
    }

    /// The wrong-state error unless the encryptor is open.
    pub fn check_open(&self) -> Result<(), WasmError> {
        match self.state {
            EncryptorState::Open(_) => Ok(()),
            _ => Err(WasmError::new(ErrorKind::WrongState)),
        }
    }

    /// Abandon the cryptainer after a failure: the encryptor of the library is dropped, which wipes its secrets.
    pub fn fail(&mut self) {
        if matches!(self.state, EncryptorState::Open(_)) {
            self.state = EncryptorState::Failed;
        }
        self.scratch.zeroize();
        scrub_unused_stack();
    }

    /// Abandon the cryptainer, in any state. Idempotent.
    pub fn close(&mut self) {
        self.state = EncryptorState::Closed;
        self.scratch.zeroize();
        scrub_unused_stack();
    }

    /// Step 2: encrypt a chunk, piece by piece, and return the payload ciphertext produced with its length (the
    /// output may be longer). Any error moves the encryptor to the failed state.
    pub fn encrypt_chunk<S: ChunkSource + ?Sized, O: ChunkOutput>(
        &mut self,
        chunk: &S,
    ) -> Result<(O, usize), WasmError> {
        self.check_open()?;
        #[cfg(feature = "test-support")]
        if self.trap_on_next_chunk {
            // Test builds only: a panic is a trap under `panic = "abort"`, as an infallible allocation failure is
            panic!("trap requested by the test");
        }
        let result = self.encrypt_chunk_pieces(chunk);
        if result.is_err() {
            self.fail();
        }
        result
    }

    fn encrypt_chunk_pieces<S: ChunkSource + ?Sized, O: ChunkOutput>(
        &mut self,
        chunk: &S,
    ) -> Result<(O, usize), WasmError> {
        let EncryptorState::Open(encryptor) = &mut self.state else {
            return Err(WasmError::new(ErrorKind::WrongState));
        };
        let chunk_length = chunk.chunk_length();
        let chunk_length_u64 = u64::try_from(chunk_length).map_err(|_| WasmError::new(ErrorKind::InvalidArgument))?;
        // Bytes returned so far never exceed bytes submitted so far: this call returns at most the chunk plus what
        // earlier calls held back (spec "Chunked payload output")
        let capacity = match encryptor.queue() {
            None => 0,
            Some(_) => {
                let held_back = self
                    .submitted_byte_count
                    .checked_sub(self.returned_byte_count)
                    .ok_or(WasmError::new(ErrorKind::InternalError))?;
                let capacity = chunk_length_u64
                    .checked_add(held_back)
                    .ok_or(WasmError::new(ErrorKind::OutOfMemory))?;
                usize::try_from(capacity).map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?
            }
        };
        let mut output = O::allocate(capacity)?;
        let mut written = 0usize;
        let piece_capacity = CHUNK_PIECE_SIZE.min(chunk_length);
        let scratch_length = self.scratch.len();
        if scratch_length < piece_capacity {
            // Its content is wiped after each piece, so a reallocation leaves no plaintext in the freed block
            self.scratch
                .try_reserve_exact(piece_capacity.saturating_sub(scratch_length))
                .map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
            self.scratch.resize(piece_capacity, 0);
        }

        let mut begin = 0usize;
        loop {
            let piece_length = CHUNK_PIECE_SIZE.min(chunk_length.saturating_sub(begin));
            let piece = self
                .scratch
                .get_mut(..piece_length)
                .ok_or(WasmError::new(ErrorKind::InternalError))?;
            let piece_result = chunk
                .read_piece(begin, piece)
                .and_then(|()| encryptor.encrypt_chunk(piece));
            piece.zeroize();
            piece_result?;
            if let Some(queue) = encryptor.queue() {
                queue.drain(|ciphertext| {
                    let end = written
                        .checked_add(ciphertext.len())
                        .filter(|end| *end <= capacity)
                        .ok_or(WasmError::new(ErrorKind::InternalError))?;
                    output.write_at(written, ciphertext)?;
                    written = end;
                    Ok(())
                })?;
            }
            begin = begin.saturating_add(piece_length);
            // An empty chunk is still given to the library, once
            if begin >= chunk_length {
                break;
            }
        }
        self.submitted_byte_count = self
            .submitted_byte_count
            .checked_add(chunk_length_u64)
            .ok_or(WasmError::new(ErrorKind::InternalError))?;
        let written_u64 = u64::try_from(written).map_err(|_| WasmError::new(ErrorKind::InternalError))?;
        self.returned_byte_count = self
            .returned_byte_count
            .checked_add(written_u64)
            .ok_or(WasmError::new(ErrorKind::InternalError))?;
        Ok((output, written))
    }

    /// End of step 2 and step 3, then the serialization: at most once. Any error moves the encryptor to the failed
    /// state.
    pub fn finalize_cryptainer(&mut self) -> Result<FinishedOutputs, WasmError> {
        let outputs = self.finalize_unscrubbed();
        // The secrets of the library are dropped by now, on success and on error alike
        scrub_unused_stack();
        outputs
    }

    fn finalize_unscrubbed(&mut self) -> Result<FinishedOutputs, WasmError> {
        self.check_open()?;
        self.scratch.zeroize();
        let EncryptorState::Open(encryptor) = core::mem::replace(&mut self.state, EncryptorState::Failed) else {
            return Err(WasmError::new(ErrorKind::WrongState));
        };
        let (finished, remaining_payload_ciphertext) = match *encryptor {
            OpenEncryptor::Inline(encryptor) => (encryptor.finalize_cryptainer()?, Vec::new()),
            OpenEncryptor::Offloaded(encryptor, queue) => {
                let finished = encryptor.finalize_cryptainer()?;
                (finished, queue.take()?)
            }
        };
        let mut cryptainer = Vec::new();
        finished.write_to(&mut cryptainer)?;
        self.state = EncryptorState::Finished;
        Ok(FinishedOutputs {
            remaining_payload_ciphertext,
            cryptainer,
            document_format: finished.document_format(),
        })
    }
}

/// A cryptainer being created.
#[wasm_bindgen]
pub struct WasmEncryptor {
    core: EncryptorCore,
}

impl WasmEncryptor {
    /// An encryptor over the given hooks: the platform ones in release builds.
    pub fn create_with_hooks(
        profile: &WasmProfile,
        metadata: &WasmMetadataBuilder,
        document_format: &str,
        payload_processing_slice_size: u32,
        offloaded: bool,
        hooks: &mut dyn PlatformHooks,
    ) -> Result<WasmEncryptor, WasmError> {
        let options = build_options(document_format, payload_processing_slice_size)?;
        let profile = profile.shared_profile()?;
        let metadata = metadata.tree_builder().metadata(profile.limits())?;
        let core = EncryptorCore::create(&profile, metadata.as_ref(), &options, offloaded, hooks)?;
        Ok(Self { core })
    }

    /// The JavaScript-free encryptor.
    pub fn core_mut(&mut self) -> &mut EncryptorCore {
        &mut self.core
    }
}

#[wasm_bindgen]
impl WasmEncryptor {
    /// Step 1: an encryptor from a profile, metadata (a builder, possibly holding nothing), a document format
    /// (`"json"` or `"cbor"`), a processing slice size, and the ciphertext location. All the randomness of the
    /// cryptainer is drawn here from `crypto.getRandomValues`.
    pub fn create(
        profile: &WasmProfile,
        metadata: &WasmMetadataBuilder,
        document_format: &str,
        payload_processing_slice_size: u32,
        offloaded: bool,
    ) -> Result<WasmEncryptor, WasmError> {
        Self::create_with_hooks(
            profile,
            metadata,
            document_format,
            payload_processing_slice_size,
            offloaded,
            &mut JavaScriptPlatformHooks,
        )
    }

    /// Step 2: encrypt a chunk (a `Uint8Array`, read during the call only), returning the payload ciphertext
    /// bytes produced, in a new array (always empty with an inline ciphertext).
    pub fn encrypt_chunk(&mut self, chunk: JsValue) -> Result<Uint8Array, WasmError> {
        self.core.check_open()?;
        let chunk = match expect_uint8_array(chunk) {
            Ok(chunk) => chunk,
            Err(error) => {
                self.core.fail();
                return Err(error);
            }
        };
        let (output, written): (Uint8Array, usize) = self.core.encrypt_chunk(&chunk)?;
        if usize::try_from(output.length()).ok() == Some(written) {
            return Ok(output);
        }
        match javascript_subarray(&output, 0, written) {
            Ok(exact_output) => Ok(exact_output),
            Err(error) => {
                self.core.fail();
                Err(error)
            }
        }
    }

    /// End of step 2, step 3 and the serialization, at most once.
    pub fn finalize_cryptainer(&mut self) -> Result<WasmFinished, WasmError> {
        Ok(WasmFinished {
            outputs: self.core.finalize_cryptainer()?,
        })
    }

    /// Abandon the cryptainer and wipe its secrets, in any state. Idempotent.
    pub fn close(&mut self) {
        self.core.close();
    }
}

/// A finished cryptainer, serialized.
#[wasm_bindgen]
pub struct WasmFinished {
    outputs: FinishedOutputs,
}

#[wasm_bindgen]
impl WasmFinished {
    /// The payload ciphertext produced by finalization, in a new array (empty with an inline ciphertext).
    pub fn remaining_payload_ciphertext(&self) -> Result<Uint8Array, WasmError> {
        copy_to_new_javascript_array(&self.outputs.remaining_payload_ciphertext)
    }

    /// The serialized cryptainer, in a new array.
    pub fn cryptainer(&self) -> Result<Uint8Array, WasmError> {
        copy_to_new_javascript_array(&self.outputs.cryptainer)
    }

    /// The document format of the cryptainer, `"json"` or `"cbor"`.
    #[wasm_bindgen(getter)]
    pub fn document_format(&self) -> String {
        String::from(document_format_name(self.outputs.document_format))
    }
}

/// The lowercase cryptainer suffix of a document format, `".crypt.json"` or `".crypt.cbor"`.
#[wasm_bindgen]
pub fn cryptainer_suffix(document_format: &str) -> Result<String, WasmError> {
    parse_document_format(document_format)?
        .cryptainer_suffix()
        .map(String::from)
        .ok_or(WasmError::new(ErrorKind::UnsupportedFeature))
}

/// The suffix appended to a cryptainer file name to name its offloaded payload file, `".payload"`.
#[wasm_bindgen]
pub fn offloaded_payload_suffix() -> String {
    String::from(OFFLOADED_PAYLOAD_SUFFIX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::load_profile_from_bytes;
    use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample};

    fn profile() -> Rc<DeviceProfile> {
        load_profile_from_bytes(&device_profile_sample("corpus_2026_current_01"), 8, 64, 4096).unwrap()
    }

    fn create(offloaded: bool, format: &str) -> EncryptorCore {
        let options = build_options(format, 4096).unwrap();
        EncryptorCore::create(&profile(), None, &options, offloaded, &mut DeterministicHooks::new(7)).unwrap()
    }

    fn encrypt(core: &mut EncryptorCore, chunk: &[u8]) -> Result<Vec<u8>, WasmError> {
        let (mut output, written): (Vec<u8>, usize) = core.encrypt_chunk(chunk)?;
        output.truncate(written);
        Ok(output)
    }

    #[test]
    fn options_are_mapped() {
        assert_eq!(
            build_options("json", 4096).unwrap(),
            EncryptorOptions {
                document_format: DocumentFormat::ExtendedJson,
                ..EncryptorOptions::default()
            }
        );
        assert_eq!(build_options("cbor", 16).unwrap().document_format, DocumentFormat::Cbor);
        assert_eq!(
            build_options("xml", 4096).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        // The default of the library, with both formats built in, is the TypeScript default
        assert_eq!(DocumentFormat::BuildDefault.cryptainer_suffix(), Some(".crypt.json"));
        assert_eq!(document_format_name(DocumentFormat::BuildDefault), "json");
        for slice_size in [0, 8, 4095, 4100] {
            let options = build_options("json", slice_size).unwrap();
            let error = EncryptorCore::create(&profile(), None, &options, false, &mut DeterministicHooks::new(1))
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        }
        assert_eq!(cryptainer_suffix("cbor").unwrap(), ".crypt.cbor");
        assert_eq!(cryptainer_suffix("json").unwrap(), ".crypt.json");
        assert_eq!(offloaded_payload_suffix(), ".payload");
    }

    #[test]
    fn outputs_equal_those_of_the_library_whatever_the_pieces() {
        let payload: Vec<u8> = (0..(3 * CHUNK_PIECE_SIZE + 5))
            .map(|index| (index % 251) as u8)
            .collect();
        let options = build_options("cbor", 4096).unwrap();
        let mut expected_payload_ciphertext = Vec::new();
        let mut library_encryptor = CryptainerEncryptor::<Backend, _>::create_offloaded(
            &profile(),
            None,
            &options,
            &mut DeterministicHooks::new(7),
            &mut expected_payload_ciphertext,
        )
        .unwrap();
        library_encryptor.encrypt_chunk(&payload).unwrap();
        let mut expected_cryptainer = Vec::new();
        library_encryptor
            .finalize_cryptainer()
            .unwrap()
            .write_to(&mut expected_cryptainer)
            .unwrap();

        let mut core = create(true, "cbor");
        let mut payload_ciphertext = Vec::new();
        let mut submitted = 0;
        for chunk in [&payload[..1], &payload[1..17], &[][..], &payload[17..]] {
            let output = encrypt(&mut core, chunk).unwrap();
            submitted += chunk.len();
            payload_ciphertext.extend_from_slice(&output);
            assert!(payload_ciphertext.len() <= submitted);
            assert_eq!(
                payload_ciphertext[..],
                expected_payload_ciphertext[..payload_ciphertext.len()]
            );
        }
        let finished = core.finalize_cryptainer().unwrap();
        payload_ciphertext.extend_from_slice(&finished.remaining_payload_ciphertext);
        assert_eq!(payload_ciphertext, expected_payload_ciphertext);
        assert_eq!(finished.cryptainer, expected_cryptainer);
        assert_eq!(finished.document_format, DocumentFormat::Cbor);
    }

    #[test]
    fn inline_chunks_return_nothing() {
        let mut core = create(false, "json");
        assert!(encrypt(&mut core, &[5; 255]).unwrap().is_empty());
        let finished = core.finalize_cryptainer().unwrap();
        assert!(finished.remaining_payload_ciphertext.is_empty());
        assert!(finished.cryptainer.starts_with(b"{"));
    }

    #[test]
    fn states_are_enforced() {
        // After finalization
        let mut core = create(true, "json");
        core.finalize_cryptainer().unwrap();
        assert_eq!(encrypt(&mut core, b"x").unwrap_err().kind(), ErrorKind::WrongState);
        assert_eq!(core.finalize_cryptainer().unwrap_err().kind(), ErrorKind::WrongState);
        core.close();
        core.close();
        assert_eq!(core.check_open().unwrap_err().kind(), ErrorKind::WrongState);

        // After closing
        let mut core = create(true, "json");
        encrypt(&mut core, b"abc").unwrap();
        core.close();
        assert_eq!(encrypt(&mut core, b"x").unwrap_err().kind(), ErrorKind::WrongState);
        assert_eq!(core.finalize_cryptainer().unwrap_err().kind(), ErrorKind::WrongState);

        // After a failure: a chunk source that fails midway
        struct FailingSource;
        impl ChunkSource for FailingSource {
            fn chunk_length(&self) -> usize {
                2 * CHUNK_PIECE_SIZE
            }
            fn read_piece(&self, begin: usize, destination: &mut [u8]) -> Result<(), WasmError> {
                if begin == 0 {
                    destination.fill(1);
                    Ok(())
                } else {
                    Err(WasmError::new(ErrorKind::InvalidArgument))
                }
            }
        }
        let mut core = create(true, "json");
        let error = core.encrypt_chunk::<_, Vec<u8>>(&FailingSource).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert!(core.scratch.iter().all(|byte| *byte == 0));
        assert_eq!(encrypt(&mut core, b"x").unwrap_err().kind(), ErrorKind::WrongState);
        assert_eq!(core.finalize_cryptainer().unwrap_err().kind(), ErrorKind::WrongState);
        core.fail();
        core.close();
    }
}
