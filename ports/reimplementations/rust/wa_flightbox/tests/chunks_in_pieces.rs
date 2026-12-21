// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Chunks given in pieces (`CryptainerEncryptor::encrypt_chunk_in_pieces`), as the bindings give the chunks they
//! copy window by window from the memory of another runtime: the outputs are those of the same chunks given whole,
//! in every layout, so that a flightbox file gets one chunk item per chunk call whatever the pieces; and a wrong
//! sequence of pieces fails the encryptor.

#![cfg(all(feature = "extended-json", feature = "wa-cbor"))]

use std::cell::RefCell;
use std::rc::Rc;

use wa_flightbox::{
    ChunkPieces, CommittingSink, CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions,
    Error, ErrorKind, OutputSink, SinkError, Value, decode_document_from_cbor, write_document,
};
use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

type Encryptor<S> = CryptainerEncryptor<RustCryptoBackend, S>;

const SEED: u64 = 33;

/// The `nested_all_layer_kinds` sample with the given payload cipher layers, each wrapping its key like the first
/// layer of the sample.
fn profile_with_payload_cipher_algos(payload_cipher_algos: &[&str]) -> DeviceProfile {
    let limits = EncryptorLimits::default();
    let mut tree = decode_document_from_cbor(&device_profile_sample("nested_all_layer_kinds"), &limits).unwrap();
    let layers = tree
        .as_map_mut()
        .and_then(|root| root.get_mut("cryptoconf"))
        .and_then(Value::as_map_mut)
        .and_then(|cryptoconf| cryptoconf.get_mut("payload_cipher_layers"))
        .and_then(Value::as_array_mut)
        .unwrap();
    let template = layers[0].clone();
    layers.clear();
    for payload_cipher_algo in payload_cipher_algos {
        let mut layer = template.clone();
        layer
            .as_map_mut()
            .unwrap()
            .set("payload_cipher_algo", *payload_cipher_algo);
        layers.push(layer);
    }
    let mut encoded = Vec::new();
    write_document(&tree, DocumentFormat::Cbor, &mut encoded).unwrap();
    DeviceProfile::load_from_cbor(&encoded, &limits).unwrap()
}

fn build_payload(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index * 11 + 5) as u8).collect()
}

fn options(document_format: DocumentFormat) -> EncryptorOptions {
    EncryptorOptions {
        document_format,
        payload_processing_slice_size: 48,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    Inline,
    Offloaded,
    FlightboxFile,
}

/// How the chunks of a run are given: whole, or in pieces of at most this many bytes.
#[derive(Clone, Copy, Debug)]
enum Giving {
    Whole,
    InPieces(usize),
}

/// A sink whose bytes the test reads between the calls of the encryptor owning it; its commits do nothing.
#[derive(Clone, Default)]
struct SharedSink(Rc<RefCell<Vec<u8>>>);

impl OutputSink for SharedSink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(())
    }
}

impl CommittingSink for SharedSink {
    fn commit(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

impl SharedSink {
    fn length(&self) -> usize {
        self.0.borrow().len()
    }
}

/// The outputs of a run: the sink length after the creation and after each chunk call, the sink bytes, and the
/// cryptainer.
#[derive(Debug, PartialEq, Eq)]
struct RunOutputs {
    sink_lengths: Vec<usize>,
    sink_bytes: Vec<u8>,
    cryptainer: Vec<u8>,
}

fn encrypt<S: OutputSink>(encryptor: &mut Encryptor<S>, chunk: &[u8], giving: Giving) {
    match giving {
        Giving::Whole => encryptor.encrypt_chunk(chunk).unwrap(),
        Giving::InPieces(piece_length) => encryptor
            .encrypt_chunk_in_pieces(chunk.len(), |pieces: &mut ChunkPieces<'_>| {
                for piece in chunk.chunks(piece_length) {
                    pieces.encrypt_piece(piece)?;
                }
                Ok::<(), Error>(())
            })
            .unwrap(),
    }
}

fn run(
    device_profile: &DeviceProfile,
    layout: Layout,
    document_format: DocumentFormat,
    chunks: &[&[u8]],
    giving: Giving,
) -> RunOutputs {
    let mut hooks = DeterministicHooks::new(SEED);
    let options = options(document_format);
    let sink = SharedSink::default();
    let mut sink_lengths = Vec::new();
    let finished = if layout == Layout::Inline {
        let mut encryptor = Encryptor::create_inline(device_profile, None, &options, &mut hooks).unwrap();
        for chunk in chunks {
            encrypt(&mut encryptor, chunk, giving);
        }
        encryptor.finalize_cryptainer().unwrap()
    } else {
        let mut encryptor = if layout == Layout::Offloaded {
            Encryptor::create_offloaded(device_profile, None, &options, &mut hooks, sink.clone()).unwrap()
        } else {
            Encryptor::create_flightbox_file(device_profile, None, &options, &mut hooks, sink.clone()).unwrap()
        };
        sink_lengths.push(sink.length());
        for chunk in chunks {
            encrypt(&mut encryptor, chunk, giving);
            sink_lengths.push(sink.length());
        }
        encryptor.finalize_cryptainer().unwrap()
    };
    let mut cryptainer = Vec::new();
    finished.write_to(&mut cryptainer).unwrap();
    let sink_bytes = sink.0.borrow().clone();
    RunOutputs {
        sink_lengths,
        sink_bytes,
        cryptainer,
    }
}

/// The number of chunk items of a flightbox file between `start` (after the head) and `end` (the tail).
fn chunk_item_count(file: &[u8], start: usize, end: usize) -> usize {
    let mut offset = start;
    let mut count = 0;
    while offset < end {
        let initial_byte = file[offset];
        assert_eq!(initial_byte >> 5, 2, "a byte string at offset {offset}");
        let (argument_length, content_length) = match initial_byte & 0x1F {
            additional_information @ 0..=23 => (0, usize::from(additional_information)),
            24 => (1, usize::from(file[offset + 1])),
            25 => (2, usize::from(u16::from_be_bytes([file[offset + 1], file[offset + 2]]))),
            26 => (
                4,
                u32::from_be_bytes(file[offset + 1..offset + 5].try_into().unwrap()) as usize,
            ),
            other => panic!("additional information {other}"),
        };
        offset += 1 + argument_length + content_length;
        count += 1;
    }
    assert_eq!(offset, end);
    count
}

/// Chunks of several lengths, given whole and in pieces of 1, 7, 16, 17 and 4096 bytes, through CBC, stream and
/// nested payload layers: same sink bytes and cryptainer in every layout, and one chunk item per non-empty chunk
/// output in a flightbox file.
#[test]
fn pieces_give_the_outputs_of_whole_chunks_in_every_layout() {
    let chunk_lengths = [0usize, 1, 15, 16, 17, 100, 4099, 10_000, 3];
    let payload = build_payload(chunk_lengths.iter().sum());
    let mut chunks = Vec::new();
    let mut offset = 0;
    for chunk_length in chunk_lengths {
        chunks.push(&payload[offset..offset + chunk_length]);
        offset += chunk_length;
    }
    for payload_cipher_algos in [
        &["AES_CBC"][..],
        &["CHACHA20_POLY1305"][..],
        &["AES_EAX", "AES_CBC", "CHACHA20_POLY1305"][..],
    ] {
        let device_profile = profile_with_payload_cipher_algos(payload_cipher_algos);
        for (layout, document_format) in [
            (Layout::Inline, DocumentFormat::ExtendedJson),
            (Layout::Inline, DocumentFormat::Cbor),
            (Layout::Offloaded, DocumentFormat::Cbor),
            (Layout::FlightboxFile, DocumentFormat::Cbor),
        ] {
            let reference = run(&device_profile, layout, document_format, &chunks, Giving::Whole);
            for piece_length in [1, 7, 16, 17, 4096] {
                let outputs = run(
                    &device_profile,
                    layout,
                    document_format,
                    &chunks,
                    Giving::InPieces(piece_length),
                );
                assert!(
                    outputs == reference,
                    "{payload_cipher_algos:?} {layout:?} {document_format:?}, pieces of {piece_length}"
                );
            }
            if layout == Layout::FlightboxFile {
                let offloaded = run(
                    &device_profile,
                    Layout::Offloaded,
                    DocumentFormat::Cbor,
                    &chunks,
                    Giving::Whole,
                );
                assert!(reference.sink_bytes.ends_with(&offloaded.cryptainer));
                // One chunk item per chunk call with an output, whatever the pieces
                for (call_index, lengths) in reference.sink_lengths.windows(2).enumerate() {
                    let item_count = chunk_item_count(&reference.sink_bytes, lengths[0], lengths[1]);
                    assert!(
                        item_count <= 1,
                        "{payload_cipher_algos:?}, call {call_index}: {item_count} items"
                    );
                    assert_eq!(item_count == 1, lengths[1] > lengths[0]);
                }
            }
        }
    }
}

/// A way of giving the pieces of a chunk of 20 bytes.
type PieceGiver = fn(&mut ChunkPieces<'_>) -> Result<(), Error>;

#[test]
fn a_wrong_sequence_of_pieces_fails_the_encryptor() {
    let device_profile = profile_with_payload_cipher_algos(&["AES_CBC", "CHACHA20_POLY1305"]);
    let options = options(DocumentFormat::Cbor);
    let failures: [(&str, PieceGiver, ErrorKind); 4] = [
        (
            "pieces longer than the chunk",
            |pieces| {
                pieces.encrypt_piece(&[1; 10])?;
                pieces.encrypt_piece(&[2; 11])
            },
            ErrorKind::InvalidArgument,
        ),
        (
            "pieces shorter than the chunk",
            |pieces| {
                assert_eq!(pieces.remaining_length(), 20);
                pieces.encrypt_piece(&[1; 19])?;
                assert_eq!(pieces.remaining_length(), 1);
                Ok(())
            },
            ErrorKind::InvalidArgument,
        ),
        (
            "an error of the caller",
            |pieces| {
                pieces.encrypt_piece(&[1; 5])?;
                Err(Error::new(ErrorKind::OutOfMemory))
            },
            ErrorKind::OutOfMemory,
        ),
        (
            "an error of a piece ignored by the caller",
            |pieces| {
                let _ = pieces.encrypt_piece(&[1; 21]);
                // Refused after the failure, the first error being the one reported
                assert_eq!(
                    pieces.encrypt_piece(&[1; 20]).unwrap_err().kind(),
                    ErrorKind::WrongState
                );
                Ok(())
            },
            ErrorKind::InvalidArgument,
        ),
    ];
    for (description, give_pieces, expected_kind) in failures {
        for layout in [Layout::Offloaded, Layout::FlightboxFile] {
            let mut sink_bytes = Vec::new();
            let mut hooks = DeterministicHooks::new(SEED);
            let mut encryptor = if layout == Layout::Offloaded {
                Encryptor::create_offloaded(&device_profile, None, &options, &mut hooks, &mut sink_bytes).unwrap()
            } else {
                Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut sink_bytes).unwrap()
            };
            let error = encryptor.encrypt_chunk_in_pieces(20, give_pieces).unwrap_err();
            assert_eq!(error.kind(), expected_kind, "{description}, {layout:?}");
            assert_eq!(
                encryptor.encrypt_chunk(b"next").unwrap_err().kind(),
                ErrorKind::WrongState,
                "{description}, {layout:?}"
            );
            assert_eq!(
                encryptor
                    .encrypt_chunk_in_pieces(0, |_: &mut ChunkPieces<'_>| Ok::<(), Error>(()))
                    .unwrap_err()
                    .kind(),
                ErrorKind::WrongState
            );
            assert_eq!(
                encryptor.finalize_cryptainer().unwrap_err().kind(),
                ErrorKind::WrongState,
                "{description}, {layout:?}"
            );
        }
    }
}
