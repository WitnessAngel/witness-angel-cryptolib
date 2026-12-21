// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Fuzz target of the flightbox file writer (`docs/specifications/flightbox_file_format.md`, section 11.1): random
//! chunk sequences are given to a flightbox file encryptor and to an offloaded WA-CBOR encryptor with the same
//! deterministic hooks. The file must be the label, a head, at most one shortest non-empty chunk item per chunk
//! call and at finalization, and a tail equal to the offloaded cryptainer, the chunks holding the offloaded payload
//! ciphertext; the head is committed inside the creation, the tail at finalization, and nothing else is.
//!
//! Input: a byte choosing the payload cipher layers, a byte choosing the processing slice size and the metadata, a
//! byte seeding the hooks, then little-endian 16-bit chunk lengths (at most 64 chunks, of at most 4096 bytes).

#![no_main]

use std::cell::RefCell;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wa_flightbox::{
    CommittingSink, CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions, Map,
    OutputSink, SinkError, Value, decode_document_from_cbor, write_document,
};
use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

const LABEL: [u8; 12] = [0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52];
const LAYER_COMBINATIONS: [&[&str]; 8] = [
    &["AES_CBC"],
    &["AES_EAX"],
    &["CHACHA20_POLY1305"],
    &["AES_CBC", "AES_CBC"],
    &["AES_CBC", "AES_EAX"],
    &["CHACHA20_POLY1305", "AES_CBC"],
    &["AES_EAX", "CHACHA20_POLY1305", "AES_CBC"],
    &["AES_CBC", "CHACHA20_POLY1305", "AES_EAX", "AES_CBC"],
];
const SLICE_SIZES: [usize; 4] = [16, 32, 48, 65536];
const MAXIMUM_CHUNK_COUNT: usize = 64;
const MAXIMUM_CHUNK_LENGTH: usize = 4096;

/// The profiles of the layer combinations, built once from the `nested_all_layer_kinds` sample.
fn profiles() -> &'static [DeviceProfile] {
    static PROFILES: OnceLock<Vec<DeviceProfile>> = OnceLock::new();
    PROFILES.get_or_init(|| {
        let limits = EncryptorLimits::default();
        let sample = decode_document_from_cbor(&device_profile_sample("nested_all_layer_kinds"), &limits).unwrap();
        LAYER_COMBINATIONS
            .iter()
            .map(|payload_cipher_algos| {
                let mut tree = sample.clone();
                let layers = tree
                    .as_map_mut()
                    .and_then(|root| root.get_mut("cryptoconf"))
                    .and_then(Value::as_map_mut)
                    .and_then(|cryptoconf| cryptoconf.get_mut("payload_cipher_layers"))
                    .and_then(Value::as_array_mut)
                    .unwrap();
                let template = layers[0].clone();
                layers.clear();
                for payload_cipher_algo in *payload_cipher_algos {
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
            })
            .collect()
    })
}

/// What the destination of the flightbox file received: its bytes, and where the commits happened.
#[derive(Default)]
struct Recording {
    bytes: Vec<u8>,
    commit_positions: Vec<usize>,
}

/// The destination of the flightbox file, its recording being read between the calls of the encryptor.
struct RecordingDestination<'a>(&'a RefCell<Recording>);

impl OutputSink for RecordingDestination<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.0.borrow_mut().bytes.extend_from_slice(bytes);
        Ok(())
    }
}

impl CommittingSink for RecordingDestination<'_> {
    fn commit(&mut self) -> Result<(), SinkError> {
        let mut recording = self.0.borrow_mut();
        let position = recording.bytes.len();
        recording.commit_positions.push(position);
        Ok(())
    }
}

/// The content of a chunk item that makes up `bytes` exactly, in its shortest non-empty form.
fn chunk_item_content(bytes: &[u8]) -> &[u8] {
    let (initial_byte, rest) = bytes.split_first().expect("a chunk item is not empty");
    assert_eq!(initial_byte >> 5, 2, "a chunk item is a byte string");
    let additional_information = initial_byte & 0x1F;
    let (length, argument_length) = match additional_information {
        0..=23 => (usize::from(additional_information), 0),
        24 => (usize::from(rest[0]), 1),
        25 => (usize::from(u16::from_be_bytes([rest[0], rest[1]])), 2),
        26 => (u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize, 4),
        _ => panic!("chunk header of additional information {additional_information}"),
    };
    let minimum_length = match argument_length {
        0 => 1,
        1 => 24,
        2 => 0x100,
        _ => 0x1_0000,
    };
    assert!(
        length >= minimum_length,
        "the chunk header of {length} bytes is the shortest one"
    );
    let content = &rest[argument_length..];
    assert_eq!(content.len(), length, "the chunk item holds the bytes of one call");
    content
}

/// The number of payload cipher layers that are not AES_CBC, whose `payload_macs` grow in the tail.
fn tagged_layer_count(combination_index: usize) -> usize {
    LAYER_COMBINATIONS[combination_index]
        .iter()
        .filter(|algo| **algo != "AES_CBC")
        .count()
}

fuzz_target!(|data: &[u8]| {
    let [combination_byte, options_byte, seed_byte, chunk_bytes @ ..] = data else {
        return;
    };
    let combination_index = usize::from(*combination_byte) % LAYER_COMBINATIONS.len();
    let profile = &profiles()[combination_index];
    let options = EncryptorOptions {
        document_format: DocumentFormat::Cbor,
        payload_processing_slice_size: SLICE_SIZES[usize::from(options_byte & 3)],
    };
    let metadata = (options_byte & 4 != 0)
        .then(|| Value::Map(Map::from_entries([("sequence", Value::from(i64::from(*seed_byte)))]).unwrap()));
    let chunk_lengths: Vec<usize> = chunk_bytes
        .chunks_exact(2)
        .take(MAXIMUM_CHUNK_COUNT)
        .map(|pair| usize::from(u16::from_le_bytes([pair[0], pair[1]])) % (MAXIMUM_CHUNK_LENGTH + 1))
        .collect();
    let payload: Vec<u8> = (0..chunk_lengths.iter().sum::<usize>())
        .map(|index| (index * 31 + usize::from(*seed_byte)) as u8)
        .collect();
    let hooks = DeterministicHooks::new(u64::from(*seed_byte));

    // The offloaded reference
    let mut payload_ciphertext = Vec::new();
    let mut offloaded_cryptainer = Vec::new();
    {
        let mut offloaded_hooks = hooks.clone();
        let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_offloaded(
            profile,
            metadata.as_ref(),
            &options,
            &mut offloaded_hooks,
            &mut payload_ciphertext,
        )
        .expect("the offloaded encryptor is created");
        let mut offset = 0;
        for length in &chunk_lengths {
            encryptor
                .encrypt_chunk(&payload[offset..offset + length])
                .expect("a chunk is encrypted");
            offset += length;
        }
        encryptor
            .finalize_cryptainer()
            .expect("the offloaded cryptainer is finalized")
            .write_to(&mut offloaded_cryptainer)
            .expect("the offloaded cryptainer is written");
    }

    // The flightbox file, its length recorded after each call
    let recording = RefCell::new(Recording::default());
    let mut flightbox_hooks = hooks.clone();
    let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_flightbox_file(
        profile,
        metadata.as_ref(),
        &options,
        &mut flightbox_hooks,
        RecordingDestination(&recording),
    )
    .expect("the flightbox file encryptor is created");
    let head_end = recording.borrow().bytes.len();
    let mut call_ends = Vec::new();
    let mut offset = 0;
    for length in &chunk_lengths {
        encryptor
            .encrypt_chunk(&payload[offset..offset + length])
            .expect("a chunk is encrypted");
        offset += length;
        call_ends.push(recording.borrow().bytes.len());
    }
    encryptor
        .finalize_cryptainer()
        .expect("the flightbox file is finalized");
    let recording = recording.into_inner();
    let file = &recording.bytes;

    // Label and head, committed by the creation; the tail, committed by the finalization
    assert_eq!(recording.commit_positions, [head_end, file.len()]);
    assert_eq!(file[..LABEL.len()], LABEL);
    let head = &file[LABEL.len()..head_end];
    decode_document_from_cbor(head, &EncryptorLimits::default()).expect("the head is WA-CBOR");
    let tail = &file[file.len() - offloaded_cryptainer.len()..];
    assert_eq!(tail, offloaded_cryptainer, "the tail is the offloaded cryptainer");
    assert_eq!(
        tail.len(),
        head.len() + 1 + 21 * tagged_layer_count(combination_index),
        "the tail size follows from the head size"
    );

    // At most one chunk item per call, and at finalization, holding the offloaded payload ciphertext
    let mut chunk_contents = Vec::new();
    let mut start = head_end;
    call_ends.push(file.len() - tail.len());
    for end in call_ends {
        assert!(end >= start);
        if end > start {
            chunk_contents.extend_from_slice(chunk_item_content(&file[start..end]));
        }
        start = end;
    }
    assert_eq!(chunk_contents, payload_ciphertext);
});
