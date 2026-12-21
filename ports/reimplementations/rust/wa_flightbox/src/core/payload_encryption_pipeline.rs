// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Section 7.2 of the encryptor specification: payload chunks go through one cipher stream per payload cipher
//! layer, in internal slices that bound memory use. The CBC remainder of each node lives in its symmetric cipher
//! stream, which outputs whole blocks only; AES_EAX and CHACHA20_POLY1305 output as many bytes as they get.
//!
//! Scratch sizes: with S the slice size (a multiple of 16) and n nodes, a node receives at most S + 15 * n bytes
//! per slice and writes at most its input length + 15 bytes. At finalization, the bytes pending for a node are at
//! most 16 per previous node, and it outputs at most them + 15, then its final block of 16 bytes. Two blocks of
//! S + 16 * n bytes, used alternately as input and output, therefore suffice.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::core::flightbox_file_framing::{ChunkContentSink, write_chunk_header};
use crate::crypto_backend::{AEAD_TAG_SIZE, AES_BLOCK_SIZE, CryptoBackend};
use crate::encoding::buffered_sink_writer::sink_error_kind;
use crate::error::{Error, ErrorKind, Result};
use crate::platform_hooks::OutputSink;
use crate::primitives::symmetric_cipher_streams::SymmetricCipherStream;
use crate::primitives::symmetric_key_generation::Symkey;
use crate::primitives::try_zeroed_vec;

/// The default size of processing slices.
pub(crate) const DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE: usize = 4096;

struct PipelineNode<B: CryptoBackend> {
    stream: SymmetricCipherStream<B>,
    /// Set at finalization, except for AES_CBC. Not an `Option`, whose `None` may hold secrets copied from the stack
    tag: [u8; AEAD_TAG_SIZE],
    has_tag: bool,
}

pub(crate) struct PayloadEncryptionPipeline<B: CryptoBackend> {
    nodes: Vec<PipelineNode<B>>,
    slice_size: usize,
    /// Intermediate ciphertexts, wiped when dropped
    first_scratch_block: Zeroizing<Vec<u8>>,
    second_scratch_block: Zeroizing<Vec<u8>>,
}

fn write_to_sink(sink: &mut dyn OutputSink, bytes: &[u8]) -> Result<()> {
    // Out of memory (e.g. the inline ciphertext buffer) passes through
    sink.write(bytes).map_err(|error| Error::new(sink_error_kind(error)))
}

/// The pieces of one payload chunk, given by the caller of
/// [`CryptainerEncryptor::encrypt_chunk_in_pieces`](crate::CryptainerEncryptor::encrypt_chunk_in_pieces): each
/// piece is encrypted as soon as it is given, the chunk being the concatenation of the pieces.
pub struct ChunkPieces<'a> {
    encrypt_piece: &'a mut dyn FnMut(&[u8]) -> Result<()>,
    remaining_length: usize,
    /// The kind of the first failure of a piece, reported at the end of the chunk even if the caller ignored it
    failure_kind: Option<ErrorKind>,
}

impl<'a> ChunkPieces<'a> {
    fn new(encrypt_piece: &'a mut dyn FnMut(&[u8]) -> Result<()>, chunk_length: usize) -> Self {
        Self {
            encrypt_piece,
            remaining_length: chunk_length,
            failure_kind: None,
        }
    }

    /// Encrypt the next piece of the chunk, of any length (0 allowed). Errors: `ErrorKind::InvalidArgument` for
    /// pieces longer, together, than the chunk, and those of
    /// [`CryptainerEncryptor::encrypt_chunk`](crate::CryptainerEncryptor::encrypt_chunk); after an error, every
    /// later piece is refused with `ErrorKind::WrongState`.
    pub fn encrypt_piece(&mut self, piece: &[u8]) -> Result<()> {
        if self.failure_kind.is_some() {
            return Err(Error::new(ErrorKind::WrongState));
        }
        let result = match self.remaining_length.checked_sub(piece.len()) {
            Some(remaining_length) => {
                self.remaining_length = remaining_length;
                (self.encrypt_piece)(piece)
            }
            None => Err(Error::new(ErrorKind::InvalidArgument)),
        };
        if let Err(error) = &result {
            self.failure_kind = Some(error.kind());
        }
        result
    }

    /// The number of bytes of the chunk not given yet.
    pub fn remaining_length(&self) -> usize {
        self.remaining_length
    }

    /// The first failure of a piece, or `ErrorKind::InvalidArgument` when the pieces are shorter than the chunk.
    fn check_complete(&self) -> Result<()> {
        if let Some(failure_kind) = self.failure_kind {
            return Err(Error::new(failure_kind));
        }
        if self.remaining_length != 0 {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        Ok(())
    }
}

impl<B: CryptoBackend> PayloadEncryptionPipeline<B> {
    /// One cipher stream per payload symkey, in layer order. `slice_size` must be a multiple of 16, at least 16
    /// (`ErrorKind::InvalidArgument` otherwise).
    pub(crate) fn start(payload_symkeys: &[Symkey], slice_size: usize) -> Result<Self> {
        if payload_symkeys.is_empty() {
            return Err(Error::new(ErrorKind::InternalError));
        }
        if slice_size < AES_BLOCK_SIZE || !slice_size.is_multiple_of(AES_BLOCK_SIZE) {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let scratch_block_size = payload_symkeys
            .len()
            .checked_mul(AES_BLOCK_SIZE)
            .and_then(|extra_size| extra_size.checked_add(slice_size))
            .ok_or(ErrorKind::OutOfMemory)?;
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(payload_symkeys.len())
            .map_err(|_| ErrorKind::OutOfMemory)?;
        for payload_symkey in payload_symkeys {
            nodes.push(PipelineNode {
                stream: SymmetricCipherStream::start(payload_symkey)?,
                tag: [0; AEAD_TAG_SIZE],
                has_tag: false,
            });
        }
        Ok(Self {
            nodes,
            slice_size,
            first_scratch_block: Zeroizing::new(try_zeroed_vec(scratch_block_size)?),
            second_scratch_block: Zeroizing::new(try_zeroed_vec(scratch_block_size)?),
        })
    }

    /// One slice through every node, then to the sink.
    fn encrypt_slice(&mut self, slice: &[u8], sink: &mut dyn OutputSink) -> Result<()> {
        let mut input_block: &mut [u8] = &mut self.first_scratch_block;
        let mut output_block: &mut [u8] = &mut self.second_scratch_block;
        let mut length = slice.len();
        for (node_index, node) in self.nodes.iter_mut().enumerate() {
            if length == 0 {
                return Ok(()); // An AES_CBC node kept everything in its remainder: nothing to pass on
            }
            if node_index == 0 {
                length = node.stream.encrypt(slice, output_block)?;
            } else {
                core::mem::swap(&mut input_block, &mut output_block);
                let input = input_block.get(..length).ok_or(ErrorKind::InternalError)?;
                length = node.stream.encrypt(input, output_block)?;
            }
        }
        if length == 0 {
            return Ok(());
        }
        write_to_sink(sink, output_block.get(..length).ok_or(ErrorKind::InternalError)?)
    }

    /// Step 2: encrypt a payload chunk of any length, the ciphertext available so far going to `sink`.
    pub(crate) fn encrypt_chunk(&mut self, chunk: &[u8], sink: &mut dyn OutputSink) -> Result<()> {
        for slice in chunk.chunks(self.slice_size) {
            self.encrypt_slice(slice, sink)?;
        }
        Ok(())
    }

    /// The length of the ciphertext that [`Self::encrypt_chunk`] outputs for a chunk of `chunk_length` bytes, the
    /// output of each node being the input of the next one (section 11.1 of the flightbox file format
    /// specification).
    fn chunk_output_length(&self, chunk_length: usize) -> Result<usize> {
        self.nodes
            .iter()
            .try_fold(chunk_length, |length, node| node.stream.output_length(length))
    }

    /// The length of the ciphertext that [`Self::finalize`] outputs.
    fn final_output_length(&self) -> Result<usize> {
        self.nodes
            .iter()
            .try_fold(0, |length, node| node.stream.final_output_length(length))
    }

    /// Step 2 of a flightbox file: the ciphertext of the chunk goes to `sink` as one chunk item, header first, or
    /// nothing when there is none. The slices are streamed without a buffer of the chunk size.
    pub(crate) fn encrypt_chunk_framed(&mut self, chunk: &[u8], sink: &mut dyn OutputSink) -> Result<()> {
        let output_length = self.chunk_output_length(chunk.len())?;
        write_chunk_header(sink, output_length)?;
        let mut content_sink = ChunkContentSink::new(sink, output_length);
        let result = self.encrypt_chunk(chunk, &mut content_sink);
        content_sink.check_complete(result)
    }

    /// Step 2 for a chunk of `chunk_length` bytes given in pieces by `give_pieces`: the ciphertext goes to `sink`
    /// as [`Self::encrypt_chunk`] would send it for the whole chunk.
    pub(crate) fn encrypt_chunk_in_pieces<E: From<Error>>(
        &mut self,
        chunk_length: usize,
        sink: &mut dyn OutputSink,
        give_pieces: impl FnOnce(&mut ChunkPieces<'_>) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        let mut encrypt_piece = |piece: &[u8]| self.encrypt_chunk(piece, sink);
        let mut pieces = ChunkPieces::new(&mut encrypt_piece, chunk_length);
        give_pieces(&mut pieces)?;
        Ok(pieces.check_complete()?)
    }

    /// Step 2 of a flightbox file for a chunk given in pieces: as [`Self::encrypt_chunk_framed`], one chunk item
    /// holding the ciphertext of the whole chunk, its header computed from `chunk_length` before the first piece.
    pub(crate) fn encrypt_chunk_in_pieces_framed<E: From<Error>>(
        &mut self,
        chunk_length: usize,
        sink: &mut dyn OutputSink,
        give_pieces: impl FnOnce(&mut ChunkPieces<'_>) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        let output_length = self.chunk_output_length(chunk_length)?;
        write_chunk_header(sink, output_length)?;
        let mut content_sink = ChunkContentSink::new(sink, output_length);
        let result = self.encrypt_chunk_in_pieces(chunk_length, &mut content_sink, give_pieces);
        content_sink.check_complete(result)
    }

    /// End of step 2 for a flightbox file: as [`Self::finalize`], the last ciphertext going to `sink` as one
    /// chunk item.
    pub(crate) fn finalize_framed(&mut self, sink: &mut dyn OutputSink) -> Result<()> {
        let output_length = self.final_output_length()?;
        write_chunk_header(sink, output_length)?;
        let mut content_sink = ChunkContentSink::new(sink, output_length);
        let result = self.finalize(&mut content_sink);
        content_sink.check_complete(result)
    }

    /// End of step 2: `pending = b""; for node in nodes: pending = (node.encrypt(pending) if pending else b"") +
    /// node.finalize()`, then the last pending bytes go to `sink`. The tags of the nodes are kept for step 3.
    pub(crate) fn finalize(&mut self, sink: &mut dyn OutputSink) -> Result<()> {
        let mut pending_block: &mut [u8] = &mut self.first_scratch_block;
        let mut output_block: &mut [u8] = &mut self.second_scratch_block;
        let mut pending_length = 0usize;
        for node in self.nodes.iter_mut() {
            let mut output_length = 0;
            if pending_length > 0 {
                let pending = pending_block.get(..pending_length).ok_or(ErrorKind::InternalError)?;
                output_length = node.stream.encrypt(pending, output_block)?;
            }
            let mut final_block = [0u8; AES_BLOCK_SIZE];
            let (final_length, tag) = node.stream.finish(&mut final_block)?;
            if let Some(tag) = tag {
                node.tag = tag;
                node.has_tag = true;
            }
            let total_length = output_length
                .checked_add(final_length)
                .ok_or(ErrorKind::InternalError)?;
            // Excluded by the bound in the module comment
            let final_output = output_block
                .get_mut(output_length..total_length)
                .ok_or(ErrorKind::InternalError)?;
            final_output.copy_from_slice(final_block.get(..final_length).ok_or(ErrorKind::InternalError)?);
            pending_length = total_length;
            core::mem::swap(&mut pending_block, &mut output_block);
        }
        if pending_length == 0 {
            return Ok(());
        }
        write_to_sink(
            sink,
            pending_block.get(..pending_length).ok_or(ErrorKind::InternalError)?,
        )
    }

    /// The tags of the nodes after finalization, in layer order (`None` for AES_CBC).
    pub(crate) fn tags(&self) -> impl ExactSizeIterator<Item = Option<&[u8; AEAD_TAG_SIZE]>> {
        self.nodes.iter().map(|node| node.has_tag.then_some(&node.tag))
    }
}
