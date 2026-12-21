// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The flightbox file writer (section 11.1 of `docs/specifications/flightbox_file_format.md`): the head derived
//! from the tail (assumption D4 of the OpenSpec change `generalize-flightbox-file-format`), the equivalence with
//! the offloaded WA-CBOR layout, one chunk item per call through every layer combination, the commit points, the
//! document format option, the size check, and the failed state, over a destination recording its events.
//!
//! The files are parsed here with a minimal CBOR item reader: wacryptolib's reader checks them in the
//! interoperability suite.

#![cfg(feature = "wa-cbor")]

use wa_flightbox::{
    CommittingSink, CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions, ErrorKind,
    FLIGHTBOX_FILE_SUFFIX, Map, OFFLOADED_PAYLOAD_SUFFIX, OutputSink, SinkError, TEMPORARY_FILE_SUFFIX, Value,
    decode_document_from_cbor, write_document,
};
use wa_flightbox_backend_conformance::test_support::{
    DeterministicHooks, device_profile_sample, items, read_document, text_field, vectors,
};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

type Encryptor<S> = CryptainerEncryptor<RustCryptoBackend, S>;

const LABEL: [u8; 12] = [0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52];
const MAXIMUM_DOCUMENT_SIZE: usize = 16 * 1024 * 1024;

// Destination recording its events

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Write(Vec<u8>),
    Commit,
}

/// A committing destination recording its writes and commits; the event of index `failing_event_index`, if any,
/// fails, as every later one.
#[derive(Debug, Default)]
struct RecordingDestination {
    events: Vec<Event>,
    failing_event_index: Option<usize>,
    event_count_after_failure: usize,
    has_failed: bool,
}

impl RecordingDestination {
    fn failing_at(failing_event_index: usize) -> Self {
        Self {
            failing_event_index: Some(failing_event_index),
            ..Self::default()
        }
    }

    fn record(&mut self, event: Event) -> Result<(), SinkError> {
        if self.has_failed {
            self.event_count_after_failure += 1;
            return Err(SinkError::WriteFailure);
        }
        if self.failing_event_index == Some(self.events.len()) {
            self.has_failed = true;
            return Err(SinkError::WriteFailure);
        }
        self.events.push(event);
        Ok(())
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for event in &self.events {
            if let Event::Write(written) = event {
                bytes.extend_from_slice(written);
            }
        }
        bytes
    }

    fn commit_count(&self) -> usize {
        self.events.iter().filter(|event| **event == Event::Commit).count()
    }
}

impl OutputSink for RecordingDestination {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.record(Event::Write(bytes.to_vec()))
    }
}

impl CommittingSink for RecordingDestination {
    fn commit(&mut self) -> Result<(), SinkError> {
        self.record(Event::Commit)
    }
}

// Minimal reader of CBOR items and flightbox files

/// Major type, argument and header length of the CBOR item at the start of `bytes` (definite lengths only).
fn read_cbor_head(bytes: &[u8]) -> (u8, u64, usize) {
    let major_type = bytes[0] >> 5;
    let additional_information = bytes[0] & 0x1F;
    let argument_length = match additional_information {
        0..=23 => return (major_type, u64::from(additional_information), 1),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => panic!("indefinite or reserved CBOR head {:#04x}", bytes[0]),
    };
    let argument = bytes[1..=argument_length]
        .iter()
        .fold(0u64, |argument, byte| (argument << 8) | u64::from(*byte));
    (major_type, argument, 1 + argument_length)
}

/// The encoded length of the CBOR item at the start of `bytes`.
fn cbor_item_length(bytes: &[u8]) -> usize {
    let (major_type, argument, header_length) = read_cbor_head(bytes);
    let nested_item_count = match major_type {
        0 | 1 | 7 => return header_length,
        2 | 3 => return header_length + argument as usize,
        4 => argument,
        5 => argument * 2,
        _ => 1, // A tag, around one item
    };
    (0..nested_item_count).fold(header_length, |offset, _| offset + cbor_item_length(&bytes[offset..]))
}

/// The shortest header of a byte string of `length` bytes.
fn shortest_byte_string_header(length: usize) -> Vec<u8> {
    let length = length as u64;
    match length {
        0..=23 => vec![0x40 | length as u8],
        24..=0xFF => vec![0x58, length as u8],
        0x100..=0xFFFF => [&[0x59][..], &(length as u16).to_be_bytes()].concat(),
        0x1_0000..=0xFFFF_FFFF => [&[0x5A][..], &(length as u32).to_be_bytes()].concat(),
        _ => [&[0x5B][..], &length.to_be_bytes()].concat(),
    }
}

/// The items of a flightbox file written by a port: the head, the chunk contents, and the tail if any.
#[derive(Debug)]
struct FlightboxFile {
    head: Vec<u8>,
    chunks: Vec<Vec<u8>>,
    tail: Option<Vec<u8>>,
}

impl FlightboxFile {
    fn ciphertext(&self) -> Vec<u8> {
        self.chunks.concat()
    }
}

/// Read the chunk items at the start of `bytes`, checking that their headers are in their shortest form and that
/// none is empty; returns their contents and the length read.
fn read_chunk_items(bytes: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let mut chunks = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() && bytes[offset] >> 5 == 2 {
        let (_, content_length, header_length) = read_cbor_head(&bytes[offset..]);
        let content_length = content_length as usize;
        assert_eq!(
            bytes[offset..offset + header_length],
            shortest_byte_string_header(content_length),
            "shortest chunk header at offset {offset}"
        );
        assert_ne!(content_length, 0, "empty chunk at offset {offset}");
        let content_start = offset + header_length;
        chunks.push(bytes[content_start..content_start + content_length].to_vec());
        offset = content_start + content_length;
    }
    (chunks, offset)
}

/// Parse a flightbox file of a port writer: the label, the head, chunk items, then at most the tail.
fn parse_flightbox_file(bytes: &[u8]) -> FlightboxFile {
    assert_eq!(bytes[..12], LABEL, "label");
    let head_length = cbor_item_length(&bytes[12..]);
    let head = bytes[12..12 + head_length].to_vec();
    assert_eq!(head[0] >> 5, 5, "the head is a map");
    let (chunks, chunks_length) = read_chunk_items(&bytes[12 + head_length..]);
    let rest = &bytes[12 + head_length + chunks_length..];
    let tail = if rest.is_empty() {
        None
    } else {
        assert_eq!(rest[0] >> 5, 5, "the tail is a map");
        assert_eq!(cbor_item_length(rest), rest.len(), "nothing after the tail");
        Some(rest.to_vec())
    };
    FlightboxFile { head, chunks, tail }
}

// Late fields (section 7 of the format specification)

fn reset_signature_entries(signature_entries: Option<&mut Value>) {
    for entry in signature_entries.and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(entry) = entry.as_map_mut() {
            entry.remove("payload_digest_value");
            entry.remove("payload_signature_struct");
        }
    }
}

/// The cryptainer with its late fields reset, as for a head.
fn reset_late_fields(cryptainer: &Value) -> Value {
    let mut reset = cryptainer.clone();
    let root = reset.as_map_mut().expect("a cryptainer map");
    root.set("cryptainer_state", "STARTED");
    for layer in root
        .get_mut("payload_cipher_layers")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if let Some(layer) = layer.as_map_mut() {
            layer.set("payload_macs", Value::Null);
            reset_signature_entries(layer.get_mut("payload_ciphertext_signatures"));
            reset_signature_entries(layer.get_mut("payload_signatures"));
        }
    }
    reset_signature_entries(root.get_mut("payload_plaintext_signatures"));
    reset
}

fn encode_wacbor(tree: &Value) -> Vec<u8> {
    let mut encoded = Vec::new();
    write_document(tree, DocumentFormat::Cbor, &mut encoded).unwrap();
    encoded
}

// Profiles, payloads and runs

fn load_sample(name: &str) -> DeviceProfile {
    DeviceProfile::load_from_cbor(&device_profile_sample(name), &EncryptorLimits::default())
        .unwrap_or_else(|error| panic!("sample {name}: {error}"))
}

fn valid_sample_names() -> Vec<String> {
    let samples = vectors::device_profile_samples();
    items(&samples)
        .iter()
        .filter(|sample| text_field(sample, "expected_status") == "WA_STATUS_OK")
        .map(|sample| text_field(sample, "name").to_string())
        .collect()
}

/// The `nested_all_layer_kinds` sample with the given payload cipher layers, each wrapping its key like the first
/// layer of the sample (one `ECIES_X25519` layer, quick to compute).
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
    DeviceProfile::load_from_cbor(&encode_wacbor(&tree), &limits).unwrap()
}

fn build_payload(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index * 7 + 3) as u8).collect()
}

/// `{"device_id": "fb-07", "sequence": 42}`
fn sample_metadata() -> Value {
    Value::Map(Map::from_entries([("device_id", Value::from("fb-07")), ("sequence", Value::from(42i64))]).unwrap())
}

fn options_with_slice_size(payload_processing_slice_size: usize) -> EncryptorOptions {
    EncryptorOptions {
        document_format: DocumentFormat::Cbor,
        payload_processing_slice_size,
    }
}

/// The chunks of `payload` given by `chunk_lengths`, the last one taking what is left.
fn split_payload<'a>(payload: &'a [u8], chunk_lengths: &[usize]) -> Vec<&'a [u8]> {
    let mut chunks = Vec::new();
    let mut offset = 0;
    for chunk_length in chunk_lengths {
        let end = (offset + chunk_length).min(payload.len());
        chunks.push(&payload[offset..end]);
        offset = end;
    }
    if offset < payload.len() {
        chunks.push(&payload[offset..]);
    }
    chunks
}

/// An offloaded WA-CBOR encryption, with the payload ciphertext length after each chunk call and after the
/// finalization.
struct OffloadedRun {
    cryptainer_bytes: Vec<u8>,
    payload_ciphertext: Vec<u8>,
    output_lengths: Vec<usize>,
    random_call_count: u64,
}

fn run_offloaded(
    device_profile: &DeviceProfile,
    metadata: Option<&Value>,
    options: &EncryptorOptions,
    seed: u64,
    chunks: &[&[u8]],
) -> OffloadedRun {
    let mut hooks = DeterministicHooks::new(seed);
    let mut payload_ciphertext = Vec::new();
    let mut encryptor =
        Encryptor::create_offloaded(device_profile, metadata, options, &mut hooks, &mut payload_ciphertext).unwrap();
    for chunk in chunks {
        encryptor.encrypt_chunk(chunk).unwrap();
    }
    let finished = encryptor.finalize_cryptainer().unwrap();
    let mut cryptainer_bytes = Vec::new();
    finished.write_to(&mut cryptainer_bytes).unwrap();
    OffloadedRun {
        cryptainer_bytes,
        payload_ciphertext,
        output_lengths: offloaded_output_lengths(device_profile, metadata, options, seed, chunks),
        random_call_count: hooks.random_call_count,
    }
}

/// A sink appending to a shared vector, so that the length written so far is readable during the encryption.
struct SharedSink<'a>(&'a std::cell::RefCell<Vec<u8>>);

impl OutputSink for SharedSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(())
    }
}

impl CommittingSink for SharedSink<'_> {
    fn commit(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

/// The number of payload ciphertext bytes that each chunk call, then the finalization, of an offloaded encryptor
/// outputs.
fn offloaded_output_lengths(
    device_profile: &DeviceProfile,
    metadata: Option<&Value>,
    options: &EncryptorOptions,
    seed: u64,
    chunks: &[&[u8]],
) -> Vec<usize> {
    let shared_output = std::cell::RefCell::new(Vec::new());
    let mut hooks = DeterministicHooks::new(seed);
    let mut encryptor = Encryptor::create_offloaded(
        device_profile,
        metadata,
        options,
        &mut hooks,
        SharedSink(&shared_output),
    )
    .unwrap();
    let mut output_lengths = Vec::new();
    let mut previous_total = 0;
    for chunk in chunks {
        encryptor.encrypt_chunk(chunk).unwrap();
        let total = shared_output.borrow().len();
        output_lengths.push(total - previous_total);
        previous_total = total;
    }
    encryptor.finalize_cryptainer().unwrap();
    output_lengths.push(shared_output.borrow().len() - previous_total);
    output_lengths
}

/// A flightbox file encryption, with the file bytes written by the creation, by each chunk call and by the
/// finalization.
struct FlightboxFileRun {
    file_bytes: Vec<u8>,
    bytes_per_call: Vec<Vec<u8>>,
    random_call_count: u64,
    finished_tail: Vec<u8>,
}

fn run_flightbox_file(
    device_profile: &DeviceProfile,
    metadata: Option<&Value>,
    options: &EncryptorOptions,
    seed: u64,
    chunks: &[&[u8]],
) -> FlightboxFileRun {
    let mut hooks = DeterministicHooks::new(seed);
    let mut destination = RecordingDestination::default();
    let mut bytes_per_call = Vec::new();
    let finished = {
        let mut encryptor =
            Encryptor::create_flightbox_file(device_profile, metadata, options, &mut hooks, &mut destination).unwrap();
        assert!(encryptor.is_flightbox_file());
        assert!(encryptor.is_offloaded());
        assert_eq!(encryptor.document_format(), DocumentFormat::Cbor);
        for chunk in chunks {
            encryptor.encrypt_chunk(chunk).unwrap();
        }
        encryptor.finalize_cryptainer().unwrap()
    };
    assert_eq!(finished.cryptainer_suffix(), FLIGHTBOX_FILE_SUFFIX);
    assert_eq!(finished.document_format(), DocumentFormat::Cbor);
    let mut finished_tail = Vec::new();
    finished.write_to(&mut finished_tail).unwrap();
    // The bytes written by each call, through a second run whose destination is readable between the calls
    let shared_output = std::cell::RefCell::new(Vec::new());
    let mut replay_hooks = DeterministicHooks::new(seed);
    let mut encryptor = Encryptor::create_flightbox_file(
        device_profile,
        metadata,
        options,
        &mut replay_hooks,
        SharedSink(&shared_output),
    )
    .unwrap();
    let mut previous_total = shared_output.borrow().len();
    bytes_per_call.push(shared_output.borrow().clone());
    for chunk in chunks {
        encryptor.encrypt_chunk(chunk).unwrap();
        let total = shared_output.borrow().len();
        bytes_per_call.push(shared_output.borrow()[previous_total..total].to_vec());
        previous_total = total;
    }
    encryptor.finalize_cryptainer().unwrap();
    bytes_per_call.push(shared_output.borrow()[previous_total..].to_vec());
    let file_bytes = destination.bytes();
    assert_eq!(
        *shared_output.borrow(),
        file_bytes,
        "same bytes through both destinations"
    );
    FlightboxFileRun {
        file_bytes,
        bytes_per_call,
        random_call_count: hooks.random_call_count,
        finished_tail,
    }
}

/// Check a flightbox file against the offloaded encryption of the same seed and chunks: equivalence, head
/// derived from the tail, one chunk item per call holding all its output.
fn check_against_offloaded(flightbox_file: &FlightboxFileRun, offloaded: &OffloadedRun, context: &str) {
    let parsed = parse_flightbox_file(&flightbox_file.file_bytes);
    let tail = parsed.tail.as_deref().expect("a finished file has a tail");
    assert!(
        tail == offloaded.cryptainer_bytes,
        "{context}: the tail is the .crypt.cbor document"
    );
    assert_eq!(
        flightbox_file.finished_tail, tail,
        "{context}: the finished cryptainer writes the tail"
    );
    assert!(
        parsed.ciphertext() == offloaded.payload_ciphertext,
        "{context}: the chunks are the .payload bytes"
    );
    assert_eq!(
        flightbox_file.random_call_count, offloaded.random_call_count,
        "{context}: same random draws"
    );
    // Assumption D4: the head is the reset tail, and the tail tree is the finished cryptainer
    let tail_tree = read_document(DocumentFormat::Cbor, tail);
    assert_eq!(
        tail_tree.get("cryptainer_state").and_then(Value::as_text),
        Some("FINISHED")
    );
    assert!(
        encode_wacbor(&reset_late_fields(&tail_tree)) == parsed.head,
        "{context}: the head is the tail with its late fields reset"
    );
    let head_tree = read_document(DocumentFormat::Cbor, &parsed.head);
    assert_eq!(
        head_tree.get("cryptainer_state").and_then(Value::as_text),
        Some("STARTED")
    );
    assert_eq!(
        head_tree
            .get("payload_ciphertext_struct")
            .and_then(|ciphertext_struct| ciphertext_struct.get("ciphertext_location"))
            .and_then(Value::as_text),
        Some("offloaded")
    );
    assert!(parsed.head.len() <= MAXIMUM_DOCUMENT_SIZE && tail.len() <= MAXIMUM_DOCUMENT_SIZE);
    // One chunk item per call, holding all the ciphertext of the call (none when there is none)
    let call_count = offloaded.output_lengths.len();
    assert_eq!(flightbox_file.bytes_per_call.len(), call_count + 1);
    assert_eq!(
        flightbox_file.bytes_per_call[0],
        [&LABEL[..], &parsed.head].concat(),
        "{context}: the creation writes the label and the head"
    );
    let mut ciphertext_offset = 0;
    for (call_index, output_length) in offloaded.output_lengths.iter().enumerate() {
        let call_bytes = &flightbox_file.bytes_per_call[call_index + 1];
        let call_bytes = if call_index + 1 == call_count {
            &call_bytes[..call_bytes.len() - tail.len()] // The finalization also writes the tail
        } else {
            &call_bytes[..]
        };
        let (chunks, chunks_length) = read_chunk_items(call_bytes);
        assert_eq!(
            chunks_length,
            call_bytes.len(),
            "{context}: call {call_index} writes chunk items only"
        );
        if *output_length == 0 {
            assert!(
                chunks.is_empty(),
                "{context}: call {call_index} outputs nothing, so writes no chunk"
            );
        } else {
            assert_eq!(chunks.len(), 1, "{context}: call {call_index} writes one chunk");
            assert_eq!(chunks[0].len(), *output_length, "{context}: call {call_index}");
            assert!(
                chunks[0] == offloaded.payload_ciphertext[ciphertext_offset..ciphertext_offset + output_length],
                "{context}: call {call_index}"
            );
        }
        ciphertext_offset += output_length;
    }
}

// Tests

#[test]
fn constants_and_options_of_flightbox_files() {
    assert_eq!(FLIGHTBOX_FILE_SUFFIX, ".flightbox");
    assert_eq!(TEMPORARY_FILE_SUFFIX, "~");
    assert_eq!(OFFLOADED_PAYLOAD_SUFFIX, ".payload");
    let device_profile = load_sample("minimal_rsa_authenticator");
    for document_format in [DocumentFormat::BuildDefault, DocumentFormat::Cbor] {
        let options = EncryptorOptions {
            document_format,
            ..EncryptorOptions::default()
        };
        let mut hooks = DeterministicHooks::new(3);
        let mut destination = RecordingDestination::default();
        let encryptor =
            Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination).unwrap();
        assert_eq!(encryptor.document_format(), DocumentFormat::Cbor, "{document_format:?}");
        assert!(encryptor.is_offloaded() && encryptor.is_flightbox_file());
    }
    // The other layouts are not flightbox files
    let mut hooks = DeterministicHooks::new(3);
    let inline = Encryptor::<wa_flightbox::NoPayloadSink>::create_inline(
        &device_profile,
        None,
        &EncryptorOptions::default(),
        &mut hooks,
    )
    .unwrap();
    assert!(!inline.is_flightbox_file() && !inline.is_offloaded());
    let offloaded = Encryptor::create_offloaded(
        &device_profile,
        None,
        &EncryptorOptions::default(),
        &mut hooks,
        Vec::new(),
    )
    .unwrap();
    assert!(!offloaded.is_flightbox_file() && offloaded.is_offloaded());
    assert_ne!(
        offloaded.finalize_cryptainer().unwrap().cryptainer_suffix(),
        FLIGHTBOX_FILE_SUFFIX
    );

    // An explicit Extended JSON is an invalid argument, refused before any random draw and any write
    {
        let options = EncryptorOptions {
            document_format: DocumentFormat::ExtendedJson,
            ..EncryptorOptions::default()
        };
        let mut hooks = DeterministicHooks::new(3);
        let mut destination = RecordingDestination::default();
        let error = Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination)
            .err()
            .expect("a refused creation");
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert_eq!(hooks.random_call_count, 0);
        assert!(destination.events.is_empty());
    }
    // The other options are checked as for the other layouts
    let options = EncryptorOptions {
        payload_processing_slice_size: 17,
        ..EncryptorOptions::default()
    };
    let mut hooks = DeterministicHooks::new(3);
    let mut destination = RecordingDestination::default();
    let error = Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination)
        .err()
        .expect("a refused creation");
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    assert_eq!(hooks.random_call_count, 0);
    assert!(destination.events.is_empty());
}

/// Task 2.1 (assumption D4) and the equivalence with the offloaded layout, over every valid sample profile, with
/// and without metadata.
#[test]
fn head_is_the_reset_tail_and_the_file_equals_the_offloaded_outputs_for_every_sample() {
    let payload = build_payload(10_000);
    let chunks = split_payload(&payload, &[4096, 4096]);
    let options = options_with_slice_size(EncryptorOptions::DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE);
    let metadata = sample_metadata();
    let sample_names = valid_sample_names();
    assert!(sample_names.iter().filter(|name| name.starts_with("corpus_")).count() >= 8);
    for sample_name in &sample_names {
        let device_profile = load_sample(sample_name);
        for (seed, metadata) in [(11u64, None), (12, Some(&metadata))] {
            let flightbox_file = run_flightbox_file(&device_profile, metadata, &options, seed, &chunks);
            let offloaded = run_offloaded(&device_profile, metadata, &options, seed, &chunks);
            check_against_offloaded(&flightbox_file, &offloaded, &format!("{sample_name}, seed {seed}"));
        }
    }
}

#[test]
fn block_cipher_outputs() {
    let device_profile = profile_with_payload_cipher_algos(&["AES_CBC"]);
    let payload = build_payload(1 + 15 + 16 + 17);
    let chunks = split_payload(&payload, &[1, 15, 16, 17]);
    let options = options_with_slice_size(4096);
    let flightbox_file = run_flightbox_file(&device_profile, None, &options, 5, &chunks);
    let parsed = parse_flightbox_file(&flightbox_file.file_bytes);
    assert_eq!(
        parsed.chunks.iter().map(Vec::len).collect::<Vec<_>>(),
        [16, 16, 16, 16],
        "four chunks of 16 bytes"
    );
    let chunk_counts: Vec<usize> = flightbox_file.bytes_per_call[1..5]
        .iter()
        .map(|call_bytes| read_chunk_items(call_bytes).0.len())
        .collect();
    assert_eq!(
        chunk_counts,
        [0, 1, 1, 1],
        "the call of 1 byte gives none, the next three one each"
    );
    let final_call_bytes = &flightbox_file.bytes_per_call[5];
    assert_eq!(final_call_bytes[..17], [&[0x50][..], &parsed.chunks[3]].concat());
    check_against_offloaded(
        &flightbox_file,
        &run_offloaded(&device_profile, None, &options, 5, &chunks),
        "block cipher outputs",
    );
}

/// Chunk calls of 0 to 64 bytes, then of pseudo-random sizes, through one or two layers of each payload cipher.
#[test]
fn every_layer_combination_and_chunk_size_gives_one_chunk_per_call() {
    let algos = ["AES_CBC", "AES_EAX", "CHACHA20_POLY1305"];
    let mut combinations: Vec<Vec<&str>> = algos.iter().map(|algo| vec![*algo]).collect();
    for first in algos {
        for second in algos {
            combinations.push(vec![first, second]);
        }
    }
    let mut chunk_lengths: Vec<usize> = (0..=64).collect();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..40 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk_lengths.push((state % 9000) as usize);
    }
    let payload = build_payload(chunk_lengths.iter().sum());
    let chunks = split_payload(&payload, &chunk_lengths);
    assert_eq!(chunks.len(), chunk_lengths.len());
    for combination in &combinations {
        let device_profile = profile_with_payload_cipher_algos(combination);
        let context = format!("layers {combination:?}");
        let reference_options = options_with_slice_size(4096);
        let flightbox_file = run_flightbox_file(&device_profile, None, &reference_options, 21, &chunks);
        let offloaded = run_offloaded(&device_profile, None, &reference_options, 21, &chunks);
        check_against_offloaded(&flightbox_file, &offloaded, &context);
        // The processing slice size does not change a byte of the file
        for slice_size in [16, 48, 65536] {
            let other = run_flightbox_file(&device_profile, None, &options_with_slice_size(slice_size), 21, &chunks);
            assert!(
                other.file_bytes == flightbox_file.file_bytes,
                "{context}: slice size {slice_size} gives the same file"
            );
        }
    }
}

#[test]
fn destination_events_of_a_recording() {
    let device_profile = load_sample("nested_all_layer_kinds");
    let payload = build_payload(10_000);
    let chunks = split_payload(&payload, &[4096, 4096]);
    assert_eq!(chunks.len(), 3);
    let options = options_with_slice_size(4096);
    let mut hooks = DeterministicHooks::new(8);
    let mut destination = RecordingDestination::default();
    let mut encryptor =
        Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination).unwrap();
    for chunk in &chunks {
        encryptor.encrypt_chunk(chunk).unwrap();
    }
    encryptor.finalize_cryptainer().unwrap();
    let events = &destination.events;
    let first_commit_index = events.iter().position(|event| *event == Event::Commit).unwrap();
    let creation_bytes = RecordingDestination {
        events: events[..first_commit_index].to_vec(),
        ..RecordingDestination::default()
    }
    .bytes();
    let parsed = parse_flightbox_file(&destination.bytes());
    assert_eq!(
        creation_bytes,
        [&LABEL[..], &parsed.head].concat(),
        "label and head, then a commit"
    );
    assert_eq!(
        destination.commit_count(),
        2,
        "one commit after the head, one after the tail"
    );
    assert_eq!(
        events.last(),
        Some(&Event::Commit),
        "the commit of the tail is the last event"
    );
    // AES_EAX then CHACHA20_POLY1305: stream ciphers, whose finalization outputs no ciphertext, hence no chunk
    assert_eq!(parsed.chunks.len(), 3, "one chunk per chunk call");
}

#[test]
fn head_committed_before_the_creation_returns() {
    let device_profile = load_sample("corpus_2026_current_01");
    let mut hooks = DeterministicHooks::new(8);
    let mut destination = RecordingDestination::default();
    let options = EncryptorOptions::default();
    let encryptor =
        Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination).unwrap();
    drop(encryptor);
    assert_eq!(destination.events.last(), Some(&Event::Commit));
    assert_eq!(destination.commit_count(), 1);
    let parsed = parse_flightbox_file(&destination.bytes());
    assert!(parsed.chunks.is_empty() && parsed.tail.is_none());
}

/// A failure at each write and commit of a recording: the call fails with the sink write failure kind, nothing
/// is written afterwards, and every later call fails with the wrong state kind.
#[test]
fn a_destination_failure_at_any_event_stops_the_recording() {
    let device_profile = load_sample("nested_all_layer_kinds");
    let payload = build_payload(10_000);
    let chunks = split_payload(&payload, &[4096, 4096]);
    let options = options_with_slice_size(4096);
    let mut reference = RecordingDestination::default();
    {
        let mut hooks = DeterministicHooks::new(9);
        let mut encryptor =
            Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut reference).unwrap();
        for chunk in &chunks {
            encryptor.encrypt_chunk(chunk).unwrap();
        }
        encryptor.finalize_cryptainer().unwrap();
    }
    let event_count = reference.events.len();
    let first_commit_index = reference
        .events
        .iter()
        .position(|event| *event == Event::Commit)
        .unwrap();
    for failing_event_index in 0..event_count {
        let mut hooks = DeterministicHooks::new(9);
        let mut destination = RecordingDestination::failing_at(failing_event_index);
        let context = format!("failure at event {failing_event_index} of {event_count}");
        match Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination) {
            Err(error) => {
                assert!(failing_event_index <= first_commit_index, "{context}");
                assert_eq!(error.kind(), ErrorKind::SinkWriteFailure, "{context}");
            }
            Ok(mut encryptor) => {
                assert!(failing_event_index > first_commit_index, "{context}");
                let mut failure = None;
                for chunk in &chunks {
                    let result = encryptor.encrypt_chunk(chunk);
                    match failure {
                        None => failure = result.err(),
                        Some(_) => assert_eq!(result.unwrap_err().kind(), ErrorKind::WrongState, "{context}"),
                    }
                }
                let result = encryptor.finalize_cryptainer();
                match failure {
                    None => assert_eq!(result.unwrap_err().kind(), ErrorKind::SinkWriteFailure, "{context}"),
                    Some(error) => {
                        assert_eq!(error.kind(), ErrorKind::SinkWriteFailure, "{context}");
                        assert_eq!(result.unwrap_err().kind(), ErrorKind::WrongState, "{context}");
                    }
                }
            }
        }
        assert_eq!(
            destination.event_count_after_failure, 0,
            "{context}: nothing after the failure"
        );
        assert_eq!(
            destination.events[..],
            reference.events[..failing_event_index],
            "{context}: a prefix of the file"
        );
    }
}

#[test]
fn commit_failure_at_creation() {
    let device_profile = load_sample("corpus_2026_current_01");
    let mut reference = RecordingDestination::default();
    let mut hooks = DeterministicHooks::new(4);
    drop(
        Encryptor::create_flightbox_file(
            &device_profile,
            None,
            &EncryptorOptions::default(),
            &mut hooks,
            &mut reference,
        )
        .unwrap(),
    );
    let commit_index = reference.events.len() - 1;
    let mut hooks = DeterministicHooks::new(4);
    let mut destination = RecordingDestination::failing_at(commit_index);
    let error = Encryptor::create_flightbox_file(
        &device_profile,
        None,
        &EncryptorOptions::default(),
        &mut hooks,
        &mut destination,
    )
    .err()
    .expect("no encryptor");
    assert_eq!(error.kind(), ErrorKind::SinkWriteFailure);
    assert_eq!(destination.event_count_after_failure, 0);
}

#[test]
fn destination_failing_mid_recording() {
    let device_profile = load_sample("corpus_2026_cbor_key_ciphertexts_03");
    let payload = build_payload(5 * 1000);
    let chunks = split_payload(&payload, &[1000; 5]);
    let options = options_with_slice_size(4096);
    let mut hooks = DeterministicHooks::new(10);
    // Each chunk call of 1000 bytes writes its chunk header, then one write of content
    let mut reference = RecordingDestination::default();
    {
        let mut encryptor =
            Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut reference).unwrap();
        for chunk in &chunks[..2] {
            encryptor.encrypt_chunk(chunk).unwrap();
        }
    }
    let third_chunk_index = reference.events.len();
    let mut hooks = DeterministicHooks::new(10);
    let mut destination = RecordingDestination::failing_at(third_chunk_index);
    let mut encryptor =
        Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination).unwrap();
    encryptor.encrypt_chunk(chunks[0]).unwrap();
    encryptor.encrypt_chunk(chunks[1]).unwrap();
    assert_eq!(
        encryptor.encrypt_chunk(chunks[2]).unwrap_err().kind(),
        ErrorKind::SinkWriteFailure
    );
    assert_eq!(
        encryptor.finalize_cryptainer().unwrap_err().kind(),
        ErrorKind::WrongState
    );
    assert_eq!(destination.event_count_after_failure, 0);
    assert_eq!(destination.commit_count(), 1);
}

/// An encryptor dropped mid-recording writes nothing more; the bytes so far are a file without a tail, whose
/// ciphertext is a prefix of the offloaded ciphertext.
#[test]
fn interrupted_recording() {
    let device_profile = load_sample("corpus_2026_cbor_key_ciphertexts_05");
    let payload = build_payload(5 * 777 + 100);
    let chunks = split_payload(&payload, &[777; 5]);
    let options = options_with_slice_size(4096);
    for chunk_call_count in [2, 5] {
        let mut hooks = DeterministicHooks::new(13);
        let mut destination = RecordingDestination::default();
        let mut encryptor =
            Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, &mut destination).unwrap();
        for chunk in &chunks[..chunk_call_count] {
            encryptor.encrypt_chunk(chunk).unwrap();
        }
        drop(encryptor);
        let event_count = destination.events.len();
        let parsed = parse_flightbox_file(&destination.bytes());
        assert!(parsed.tail.is_none(), "no tail");
        assert_eq!(destination.commit_count(), 1, "only the commit of the head");
        let offloaded = run_offloaded(&device_profile, None, &options, 13, &chunks);
        let ciphertext = parsed.ciphertext();
        assert!(!ciphertext.is_empty());
        assert!(
            offloaded.payload_ciphertext.starts_with(&ciphertext),
            "a prefix of the offloaded ciphertext"
        );
        assert_eq!(destination.events.len(), event_count);
    }
    // The drop itself writes nothing: the events of the destination stop at the last chunk call
    let shared_output = std::cell::RefCell::new(Vec::new());
    let mut hooks = DeterministicHooks::new(13);
    let mut encryptor =
        Encryptor::create_flightbox_file(&device_profile, None, &options, &mut hooks, SharedSink(&shared_output))
            .unwrap();
    encryptor.encrypt_chunk(chunks[0]).unwrap();
    encryptor.encrypt_chunk(chunks[1]).unwrap();
    let length_before_drop = shared_output.borrow().len();
    drop(encryptor);
    assert_eq!(shared_output.borrow().len(), length_before_drop);
}

#[test]
fn oversized_metadata_is_refused_before_any_write() {
    let device_profile = profile_with_payload_cipher_algos(&["AES_EAX"]);
    let metadata = Value::Map(Map::from_entries([("blob", Value::Bytes(vec![0x5A; MAXIMUM_DOCUMENT_SIZE]))]).unwrap());
    let mut hooks = DeterministicHooks::new(14);
    let mut destination = RecordingDestination::default();
    let error = Encryptor::create_flightbox_file(
        &device_profile,
        Some(&metadata),
        &EncryptorOptions::default(),
        &mut hooks,
        &mut destination,
    )
    .err()
    .expect("a refused creation");
    assert_eq!(error.kind(), ErrorKind::InvalidProfile);
    assert!(destination.events.is_empty(), "the destination received no byte");

    // Just under the limit, the same metadata gives a file
    let metadata = Value::Map(Map::from_entries([("blob", Value::Bytes(vec![0x5A; 1 << 20]))]).unwrap());
    let mut hooks = DeterministicHooks::new(14);
    let mut destination = RecordingDestination::default();
    let encryptor = Encryptor::create_flightbox_file(
        &device_profile,
        Some(&metadata),
        &EncryptorOptions::default(),
        &mut hooks,
        &mut destination,
    )
    .unwrap();
    encryptor.finalize_cryptainer().unwrap();
    let parsed = parse_flightbox_file(&destination.bytes());
    assert!(parsed.head.len() > 1 << 20);
}
