// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Framing of flightbox files (`docs/specifications/flightbox_file_format.md`, sections 1 to 4 and 11.1): the
//! label, the chunk headers in their shortest form, the check of the length announced by each header, and the
//! sizes of the documents.

use crate::crypto_backend::AEAD_TAG_SIZE;
use crate::encoding::buffered_sink_writer::sink_error_kind;
use crate::error::{Error, ErrorKind, Result};
use crate::platform_hooks::{OutputSink, SinkError};
use crate::primitives::symmetric_key_generation::SymmetricCipherAlgo;

/// The CBOR sequence label of RFC 9277: tag 55800, around the tag `0x57414353` (`WACS`), around the byte string
/// `BOR` (section 2).
pub(crate) const FLIGHTBOX_FILE_LABEL: [u8; 12] =
    [0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52];

/// The largest encoded size of a head or a tail (section 3).
pub(crate) const MAXIMUM_DOCUMENT_SIZE: usize = 16 * 1024 * 1024;

/// The encoded size of `{"tag": <16 bytes>}` minus that of null: `A1 63 74 61 67 50 <16 bytes>` replaces `F6`.
const TAGGED_PAYLOAD_MACS_EXTRA_SIZE: usize = 6 + AEAD_TAG_SIZE - 1;

const MAJOR_BYTES: u8 = 2 << 5;

/// Write the header of a chunk of `content_length` bytes, in its shortest form; nothing for an empty chunk, which
/// writers never write (section 4).
pub(crate) fn write_chunk_header(sink: &mut dyn OutputSink, content_length: usize) -> Result<()> {
    if content_length == 0 {
        return Ok(());
    }
    let argument = u64::try_from(content_length).map_err(|_| ErrorKind::InternalError)?;
    // The additional information of the initial byte, and the length of the argument that follows it
    let (additional_information, argument_length) = match argument {
        0..=23 => (argument as u8, 0),
        24..=0xFF => (24, 1),
        0x100..=0xFFFF => (25, 2),
        0x1_0000..=0xFFFF_FFFF => (26, 4),
        _ => (27, 8),
    };
    let argument_bytes = argument.to_be_bytes();
    let argument_start = argument_bytes
        .len()
        .checked_sub(argument_length)
        .ok_or(ErrorKind::InternalError)?;
    let header_length = argument_length.checked_add(1).ok_or(ErrorKind::InternalError)?;
    let mut header = [MAJOR_BYTES | additional_information, 0, 0, 0, 0, 0, 0, 0, 0];
    header
        .get_mut(1..header_length)
        .ok_or(ErrorKind::InternalError)?
        .copy_from_slice(argument_bytes.get(argument_start..).ok_or(ErrorKind::InternalError)?);
    let header = header.get(..header_length).ok_or(ErrorKind::InternalError)?;
    sink.write(header).map_err(|error| Error::new(sink_error_kind(error)))
}

/// The sink of the content of one chunk, whose length was announced by its header: it refuses the bytes beyond
/// that length, and [`Self::check_complete`] reports a content shorter or longer than announced as an internal
/// failure (section 11.1), in release builds too.
pub(crate) struct ChunkContentSink<'a> {
    sink: &'a mut dyn OutputSink,
    remaining_length: usize,
    has_overflowed: bool,
}

impl<'a> ChunkContentSink<'a> {
    pub(crate) fn new(sink: &'a mut dyn OutputSink, announced_length: usize) -> Self {
        Self {
            sink,
            remaining_length: announced_length,
            has_overflowed: false,
        }
    }

    /// The result of the encryption that wrote the content, turned into an internal failure when the content was
    /// not of the announced length. The error type is that of the encryption: an error of the library, or that of
    /// a caller giving a chunk in pieces.
    pub(crate) fn check_complete<E: From<Error>>(
        self,
        encryption_result: core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        if self.has_overflowed {
            return Err(Error::new(ErrorKind::InternalError).into());
        }
        encryption_result?;
        if self.remaining_length != 0 {
            return Err(Error::new(ErrorKind::InternalError).into());
        }
        Ok(())
    }
}

impl OutputSink for ChunkContentSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> core::result::Result<(), SinkError> {
        let Some(remaining_length) = self.remaining_length.checked_sub(bytes.len()) else {
            self.has_overflowed = true;
            return Err(SinkError::WriteFailure);
        };
        self.remaining_length = remaining_length;
        self.sink.write(bytes)
    }
}

/// A sink that only counts the bytes it receives, to size a document before writing it.
#[derive(Default)]
pub(crate) struct ByteCountingSink {
    pub(crate) byte_count: usize,
}

impl OutputSink for ByteCountingSink {
    fn write(&mut self, bytes: &[u8]) -> core::result::Result<(), SinkError> {
        self.byte_count = self.byte_count.saturating_add(bytes.len());
        Ok(())
    }
}

/// The encoded size of the tail of a cryptainer whose head has `head_size` bytes (section 11.1): `STARTED` becomes
/// `FINISHED` (1 byte more), and the `payload_macs` of each layer goes from null to `{}` (same size) for AES_CBC,
/// or to `{"tag": <16 bytes>}` (21 bytes more) for the other algorithms. The writers of the ports write no
/// signature, so no other late field changes.
pub(crate) fn flightbox_file_tail_size(
    head_size: usize,
    payload_cipher_algos: impl Iterator<Item = SymmetricCipherAlgo>,
) -> usize {
    let mut tail_size = head_size.saturating_add(1);
    for payload_cipher_algo in payload_cipher_algos {
        if payload_cipher_algo != SymmetricCipherAlgo::AesCbc {
            tail_size = tail_size.saturating_add(TAGGED_PAYLOAD_MACS_EXTRA_SIZE);
        }
    }
    tail_size
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn header_of(content_length: usize) -> Vec<u8> {
        let mut output = Vec::new();
        write_chunk_header(&mut output, content_length).unwrap();
        output
    }

    #[test]
    fn chunk_headers_are_in_their_shortest_form() {
        assert_eq!(header_of(0), b"");
        assert_eq!(header_of(1), [0x41]);
        assert_eq!(header_of(23), [0x57]);
        assert_eq!(header_of(24), [0x58, 24]);
        assert_eq!(header_of(255), [0x58, 0xFF]);
        assert_eq!(header_of(256), [0x59, 0x01, 0x00]);
        assert_eq!(header_of(1000), [0x59, 0x03, 0xE8]);
        assert_eq!(header_of(65535), [0x59, 0xFF, 0xFF]);
        assert_eq!(header_of(65536), [0x5A, 0, 1, 0, 0]);
        assert_eq!(header_of(0xFFFF_FFFF), [0x5A, 0xFF, 0xFF, 0xFF, 0xFF]);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(header_of(0x1_0000_0000), [0x5B, 0, 0, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn chunk_contents_of_another_length_are_internal_failures() {
        let mut output = Vec::new();
        let mut content_sink = ChunkContentSink::new(&mut output, 4);
        content_sink.write(b"abc").unwrap();
        assert_eq!(
            content_sink
                .check_complete(Ok::<(), Error>(()))
                .map_err(|error| error.kind()),
            Err(ErrorKind::InternalError)
        );

        let mut content_sink = ChunkContentSink::new(&mut output, 4);
        content_sink.write(b"abc").unwrap();
        assert_eq!(content_sink.write(b"de"), Err(SinkError::WriteFailure));
        let encryption_result = Err(Error::new(ErrorKind::SinkWriteFailure));
        assert_eq!(
            content_sink
                .check_complete(encryption_result)
                .map_err(|error| error.kind()),
            Err(ErrorKind::InternalError)
        );
        assert_eq!(
            output, b"abcabc",
            "the bytes beyond the announced length are not written"
        );

        let mut content_sink = ChunkContentSink::new(&mut output, 2);
        content_sink.write(b"fg").unwrap();
        assert!(content_sink.check_complete(Ok::<(), Error>(())).is_ok());
    }

    #[test]
    fn tail_size_follows_the_payload_macs_of_each_layer() {
        use SymmetricCipherAlgo::{AesCbc, AesEax, ChaCha20Poly1305};
        assert_eq!(flightbox_file_tail_size(100, [AesCbc].into_iter()), 101);
        assert_eq!(flightbox_file_tail_size(100, [AesEax].into_iter()), 122);
        assert_eq!(
            flightbox_file_tail_size(100, [AesCbc, ChaCha20Poly1305, AesEax].into_iter()),
            143
        );
    }
}
