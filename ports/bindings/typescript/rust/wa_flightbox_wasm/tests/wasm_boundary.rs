// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The exports of the module under Node.js (tasks 4.2 to 4.9, 5.3, 5.4, 5.5 and 5.7): run by
//! `cargo test --release --target wasm32-unknown-unknown --features test-support`.

#![cfg(all(target_family = "wasm", feature = "test-support"))]

mod common;

use common::*;
use js_sys::{ArrayBuffer, Uint8Array};
use wa_flightbox::{
    CryptainerEncryptor, DocumentFormat, EncryptorLimits, EncryptorOptions, ErrorKind, FLIGHTBOX_FILE_SUFFIX, Map,
    OFFLOADED_PAYLOAD_SUFFIX, TEMPORARY_FILE_SUFFIX, Value, decode_document_from_cbor, write_document,
};
use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample, read_document};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;
use wa_flightbox_wasm::encryptor::{
    WasmEncryptor, cryptainer_suffix, flightbox_file_suffix, offloaded_payload_suffix, temporary_file_suffix,
};
use wa_flightbox_wasm::errors::WasmError;
use wa_flightbox_wasm::profile::WasmProfile;
use wa_flightbox_wasm::test_support::{
    create_deterministic_encryptor, create_deterministic_flightbox_file_encryptor, deterministic_random_draws,
};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

const SEED: u64 = 1234;
const START_TIME: u64 = DeterministicHooks::DEFAULT_TIME;

fn deterministic(profile: &WasmProfile, format: &str, offloaded: bool, seed: u64) -> WasmEncryptor {
    create_deterministic_encryptor(profile, &no_metadata(), format, 4096, offloaded, seed, START_TIME).unwrap()
}

fn kind(error: WasmError) -> ErrorKind {
    error.kind()
}

#[wasm_bindgen_test]
fn profiles_are_loaded_with_their_limits() {
    let profile = load_sample("corpus_2026_cbor_key_ciphertexts_05");
    assert_eq!(profile.cbor_nesting_depth().unwrap(), 64);
    let error = error_of(WasmProfile::load(
        sample_array("corpus_2026_current_01").into(),
        8,
        65,
        4096,
    ));
    assert_eq!(kind(error), ErrorKind::InvalidArgument);
    // Not a Uint8Array
    let error = error_of(WasmProfile::load(JsValue::from_str("profile"), 8, 64, 4096));
    assert_eq!(kind(error), ErrorKind::InvalidArgument);
}

#[wasm_bindgen_test]
fn chunks_of_the_wrong_type_are_refused() {
    let profile = load_sample("corpus_2026_current_01");
    let wrong_chunks: [JsValue; 4] = [
        ArrayBuffer::new(16).into(),
        js_sys::DataView::new(&ArrayBuffer::new(16), 0, 16).into(),
        js_sys::Uint16Array::new_with_length(8).into(),
        JsValue::from_str("payload"),
    ];
    for wrong_chunk in wrong_chunks {
        let mut encryptor = deterministic(&profile, "json", true, SEED);
        assert_eq!(
            kind(error_of(encryptor.encrypt_chunk(wrong_chunk))),
            ErrorKind::InvalidArgument
        );
        // The encryptor failed
        assert_eq!(
            kind(error_of(encryptor.encrypt_chunk(Uint8Array::new_with_length(1).into()))),
            ErrorKind::WrongState
        );
        assert_eq!(kind(error_of(encryptor.finalize_cryptainer())), ErrorKind::WrongState);
        encryptor.close();
    }
}

#[wasm_bindgen_test]
fn views_with_an_offset_give_the_viewed_bytes() {
    let profile = load_sample("corpus_2026_cbor_key_ciphertexts_05");
    let backing = pattern_array(1024 * 1024 + 4096, 3);
    let view = backing.subarray(1000, 1000 + 1024 * 1024);
    let fresh = Uint8Array::from(view.to_vec().as_slice());
    let from_view = run_encryptor(deterministic(&profile, "cbor", true, SEED), &view, &[0]);
    let from_fresh = run_encryptor(deterministic(&profile, "cbor", true, SEED), &fresh, &[0]);
    assert_eq!(from_view, from_fresh);
    assert!(from_view.payload_ciphertext.len() >= 1024 * 1024);
    // In 64 KiB pieces internally, or in odd chunks: the same bytes
    let in_chunks = run_encryptor(
        deterministic(&profile, "cbor", true, SEED),
        &fresh,
        &[65537, 3, 200_000],
    );
    assert_eq!(in_chunks, from_fresh);
}

#[wasm_bindgen_test]
fn suffixes_are_those_of_the_library() {
    assert_eq!(
        cryptainer_suffix("json").unwrap(),
        DocumentFormat::ExtendedJson.cryptainer_suffix().unwrap()
    );
    assert_eq!(
        cryptainer_suffix("cbor").unwrap(),
        DocumentFormat::Cbor.cryptainer_suffix().unwrap()
    );
    assert_eq!(kind(error_of(cryptainer_suffix("JSON"))), ErrorKind::InvalidArgument);
    assert_eq!(offloaded_payload_suffix(), OFFLOADED_PAYLOAD_SUFFIX);
}

#[wasm_bindgen_test]
fn the_clock_is_that_of_the_platform() {
    let before = now_milliseconds();
    let time = wa_flightbox_wasm::platform::unix_time_in_ten_thousandths_of_second().unwrap();
    let after = now_milliseconds();
    let time_in_milliseconds = time as f64 / 10.0;
    assert!(time_in_milliseconds >= before - 1000.0 && time_in_milliseconds <= after + 1000.0);
}

#[wasm_bindgen_test]
fn deterministic_runs_are_identical() {
    let profile = load_sample("nested_all_layer_kinds");
    let payload = pattern_array(10_007, 5);
    for format in ["json", "cbor"] {
        for offloaded in [false, true] {
            let first = run_encryptor(deterministic(&profile, format, offloaded, SEED), &payload, &[4099]);
            let second = run_encryptor(deterministic(&profile, format, offloaded, SEED), &payload, &[4099]);
            assert_eq!(first, second);
            let other_seed = run_encryptor(deterministic(&profile, format, offloaded, SEED + 1), &payload, &[4099]);
            assert_ne!(first, other_seed);
        }
    }
}

/// The payload ciphertext and cryptainer that the Rust library itself writes for the same randomness.
fn library_outputs(profile_name: &str, payload: &[u8], format: DocumentFormat, offloaded: bool) -> RunOutputs {
    let device_profile =
        wa_flightbox::DeviceProfile::load_from_cbor(&device_profile_sample(profile_name), &EncryptorLimits::default())
            .unwrap();
    let options = EncryptorOptions {
        document_format: format,
        ..EncryptorOptions::default()
    };
    let mut hooks = DeterministicHooks::new(SEED);
    hooks.unix_time_in_ten_thousandths_of_second = Some(START_TIME);
    let mut payload_ciphertext = Vec::new();
    let mut cryptainer = Vec::new();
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
    RunOutputs {
        payload_ciphertext,
        cryptainer,
    }
}

#[wasm_bindgen_test]
fn chunk_outputs_are_prefixes_of_the_library_ciphertext() {
    // AES_CBC with RSA_OAEP
    let profile_name = "corpus_2026_cbor_key_ciphertexts_01";
    let chunk_sizes = [1u32, 15, 16, 17, 4099];
    let total: u32 = chunk_sizes.iter().sum::<u32>() * 3;
    let payload = pattern_array(total, 9);
    let expected = library_outputs(profile_name, &payload.to_vec(), DocumentFormat::Cbor, true);

    let profile = load_sample(profile_name);
    let mut encryptor = deterministic(&profile, "cbor", true, SEED);
    let mut returned = Vec::new();
    let mut submitted = 0u32;
    for size in chunk_sizes.iter().cycle().take(chunk_sizes.len() * 3) {
        let chunk = payload.subarray(submitted, submitted + size);
        submitted += size;
        returned.extend_from_slice(&encryptor.encrypt_chunk(chunk.into()).unwrap().to_vec());
        assert!(returned.len() <= submitted as usize);
        assert_eq!(returned[..], expected.payload_ciphertext[..returned.len()]);
    }
    let finished = encryptor.finalize_cryptainer().unwrap();
    returned.extend_from_slice(&finished.remaining_payload_ciphertext().unwrap().to_vec());
    assert_eq!(returned, expected.payload_ciphertext);
    assert_eq!(finished.cryptainer().unwrap().to_vec(), expected.cryptainer);
}

/// Spec "Outputs of a flightbox file encryptor" (OpenSpec change `generalize-flightbox-file-format`): the head, the
/// chunk outputs, one chunk item at most each, and the remaining file bytes are the file of the library, and the
/// cryptainer is its tail.
#[wasm_bindgen_test]
fn flightbox_file_outputs_are_the_file_of_the_library() {
    assert_eq!(flightbox_file_suffix(), FLIGHTBOX_FILE_SUFFIX);
    assert_eq!(temporary_file_suffix(), TEMPORARY_FILE_SUFFIX);
    let profile_name = "corpus_2026_cbor_key_ciphertexts_01";
    // A chunk of several 64 KiB pieces, then smaller ones
    let chunk_sizes = [200_000u32, 1, 0, 17, 4099];
    let payload = pattern_array(chunk_sizes.iter().sum(), 11);
    let device_profile =
        wa_flightbox::DeviceProfile::load_from_cbor(&device_profile_sample(profile_name), &EncryptorLimits::default())
            .unwrap();
    let options = EncryptorOptions {
        document_format: DocumentFormat::Cbor,
        ..EncryptorOptions::default()
    };
    let mut hooks = DeterministicHooks::new(SEED);
    hooks.unix_time_in_ten_thousandths_of_second = Some(START_TIME);
    let mut library_file = Vec::new();
    let mut library_encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_flightbox_file(
        &device_profile,
        None,
        &options,
        &mut hooks,
        &mut library_file,
    )
    .unwrap();

    let profile = load_sample(profile_name);
    let mut encryptor =
        create_deterministic_flightbox_file_encryptor(&profile, &no_metadata(), 4096, SEED, START_TIME).unwrap();
    let mut file = encryptor.flightbox_file_head().unwrap().to_vec();
    let mut submitted = 0u32;
    for size in chunk_sizes {
        let chunk = payload.subarray(submitted, submitted + size);
        submitted += size;
        library_encryptor.encrypt_chunk(&chunk.to_vec()).unwrap();
        let output = encryptor.encrypt_chunk(chunk.into()).unwrap().to_vec();
        // Nothing, or one byte string whose content is the payload ciphertext of the chunk
        if let Some(initial_byte) = output.first() {
            assert_eq!(initial_byte >> 5, 2);
        }
        assert!(output.len() <= size as usize + 9);
        file.extend_from_slice(&output);
    }
    let finished = encryptor.finalize_cryptainer().unwrap();
    library_encryptor.finalize_cryptainer().unwrap();
    file.extend_from_slice(&finished.remaining_payload_ciphertext().unwrap().to_vec());
    assert_eq!(file, library_file);
    let cryptainer = finished.cryptainer().unwrap().to_vec();
    assert!(file.ends_with(&cryptainer));
    assert_eq!(finished.document_format(), "cbor");
    assert_eq!(kind(error_of(encryptor.flightbox_file_head())), ErrorKind::WrongState);
    // Only flightbox file encryptors have a head
    let mut offloaded = deterministic(&profile, "cbor", true, SEED);
    assert_eq!(
        kind(error_of(offloaded.flightbox_file_head())),
        ErrorKind::InvalidArgument
    );
    offloaded.close();
}

#[wasm_bindgen_test]
fn inline_cryptainers_hold_their_ciphertext() {
    let profile_name = "corpus_2026_cbor_key_ciphertexts_01";
    let payload = pattern_array(255, 11);
    let expected = library_outputs(profile_name, &payload.to_vec(), DocumentFormat::ExtendedJson, false);
    let profile = load_sample(profile_name);
    let mut encryptor = deterministic(&profile, "json", false, SEED);
    assert_eq!(encryptor.encrypt_chunk(payload.into()).unwrap().length(), 0);
    let finished = encryptor.finalize_cryptainer().unwrap();
    assert_eq!(finished.remaining_payload_ciphertext().unwrap().length(), 0);
    let cryptainer = finished.cryptainer().unwrap().to_vec();
    assert_eq!(cryptainer, expected.cryptainer);
    assert_eq!(finished.document_format(), "json");
    let tree = read_document(DocumentFormat::ExtendedJson, &cryptainer);
    let ciphertext_struct = tree.get("payload_ciphertext_struct").unwrap();
    assert_eq!(
        ciphertext_struct.get("ciphertext_location").and_then(Value::as_text),
        Some("inline")
    );
    assert!(
        ciphertext_struct
            .get("ciphertext_value")
            .and_then(Value::as_bytes)
            .unwrap()
            .len()
            >= 255
    );
}

fn key_ciphertext_of(tree: &Value) -> Vec<u8> {
    tree.get("payload_cipher_layers")
        .and_then(Value::as_array)
        .and_then(|layers| layers.first())
        .and_then(|layer| layer.get("key_ciphertext"))
        .and_then(Value::as_bytes)
        .unwrap()
        .to_vec()
}

#[wasm_bindgen_test]
fn platform_randomness_gives_fresh_secrets() {
    let profile = load_sample("corpus_2026_current_01");
    let payload = pattern_array(1000, 13);
    let run = || {
        let encryptor = WasmEncryptor::create(&profile, &no_metadata(), "json", 4096, true).unwrap();
        let outputs = run_encryptor(encryptor, &payload, &[0]);
        let tree = read_document(DocumentFormat::ExtendedJson, &outputs.cryptainer);
        (outputs, tree)
    };
    let (first_outputs, first_tree) = run();
    let (second_outputs, second_tree) = run();
    assert_ne!(first_tree.get("cryptainer_uid"), second_tree.get("cryptainer_uid"));
    assert_ne!(key_ciphertext_of(&first_tree), key_ciphertext_of(&second_tree));
    assert_ne!(first_outputs.payload_ciphertext, second_outputs.payload_ciphertext);
}

#[wasm_bindgen_test]
fn a_failing_generator_aborts_the_creation() {
    let profile = load_sample("corpus_2026_current_01");
    let restore = throwing_random_generator();
    let created = WasmEncryptor::create(&profile, &no_metadata(), "json", 4096, true);
    call(&restore);
    let error = error_of(created);
    assert_eq!(kind(error), ErrorKind::RandomnessFailure);
    // The generator is back
    assert!(WasmEncryptor::create(&profile, &no_metadata(), "json", 4096, true).is_ok());
}

/// `minimal_rsa_authenticator` with a second key cipher layer in its first payload layer, for a trustee that has
/// no public key entry.
fn profile_missing_its_second_key() -> Uint8Array {
    let limits = EncryptorLimits::default();
    let mut document = decode_document_from_cbor(&device_profile_sample("minimal_rsa_authenticator"), &limits).unwrap();
    let layers = document
        .as_map_mut()
        .and_then(|root| root.get_mut("cryptoconf"))
        .and_then(Value::as_map_mut)
        .and_then(|cryptoconf| cryptoconf.get_mut("payload_cipher_layers"))
        .and_then(Value::as_array_mut)
        .and_then(|layers| layers.first_mut())
        .and_then(Value::as_map_mut)
        .and_then(|layer| layer.get_mut("key_cipher_layers"))
        .and_then(Value::as_array_mut)
        .unwrap();
    let mut second_layer = layers[0].clone();
    let trustee: &mut Map = second_layer
        .as_map_mut()
        .and_then(|layer| layer.get_mut("key_cipher_trustee"))
        .and_then(Value::as_map_mut)
        .unwrap();
    assert_eq!(
        trustee.get("trustee_type").and_then(Value::as_text),
        Some("authenticator")
    );
    // Another authenticator, of which the profile has no key
    trustee.set("keystore_uid", Value::Uuid([0x0d; 16]));
    layers.push(second_layer);
    let mut cbor = Vec::new();
    write_document(&document, DocumentFormat::Cbor, &mut cbor).unwrap();
    Uint8Array::from(cbor.as_slice())
}

#[wasm_bindgen_test]
fn errors_carry_their_location() {
    let error = error_of(WasmProfile::load(profile_missing_its_second_key().into(), 8, 64, 4096));
    assert_eq!(error.kind(), ErrorKind::MissingPublicKey);
    assert_eq!(error.status_name(), "WA_STATUS_MISSING_PUBLIC_KEY");
    assert_eq!(error.description(), ErrorKind::MissingPublicKey.description());
    assert_eq!(
        error.location(),
        "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]"
    );
}

/// splitmix64, as the test drivers' generator.
struct Mutator(u64);

impl Mutator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    fn mutate(&mut self, original: &[u8]) -> Vec<u8> {
        let mut bytes = original.to_vec();
        for _ in 0..1 + self.below(4) {
            if bytes.is_empty() {
                bytes.push(0xa0);
            }
            let position = self.below(bytes.len());
            match self.below(6) {
                0 => bytes[position] ^= 1 << self.below(8),
                1 => bytes[position] = self.next() as u8,
                2 => {
                    bytes.remove(position);
                }
                3 => bytes.insert(position, self.next() as u8),
                4 => bytes.truncate(position),
                _ => {
                    bytes[position] = [0x00, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x7f, 0x9f, 0xbf, 0xff][self.below(11)]
                }
            }
        }
        bytes
    }
}

#[wasm_bindgen_test]
fn mutated_profiles_never_trap() {
    let samples = wa_flightbox_backend_conformance::test_support::vectors::device_profile_samples();
    let samples: Vec<Vec<u8>> = samples
        .as_array()
        .unwrap()
        .iter()
        .map(|sample| wa_flightbox_backend_conformance::test_support::hex_field(sample, "cbor"))
        .collect();
    let mut mutator = Mutator(20_261_122);
    let (mut accepted, mut rejected) = (0u32, 0u32);
    for _ in 0..10_000 {
        let original = &samples[mutator.below(samples.len())];
        let mutated = Uint8Array::from(mutator.mutate(original).as_slice());
        match WasmProfile::load(mutated.into(), 8, 64, 4096) {
            Ok(mut profile) => {
                accepted += 1;
                profile.close();
            }
            Err(error) => {
                assert!(error.status_name().starts_with("WA_STATUS_"));
                rejected += 1;
            }
        }
    }
    wasm_bindgen_test::console_log!("mutated profiles: {accepted} accepted, {rejected} rejected");
    assert_eq!(accepted + rejected, 10_000);
    assert!(rejected > 0);
}

/// Every byte string of a document tree.
fn collect_byte_strings(value: &Value, byte_strings: &mut Vec<Vec<u8>>) {
    match value {
        Value::Bytes(bytes) => byte_strings.push(bytes.clone()),
        Value::Array(items) => items.iter().for_each(|item| collect_byte_strings(item, byte_strings)),
        Value::Map(map) => map
            .iter()
            .for_each(|(_, item)| collect_byte_strings(item, byte_strings)),
        _ => {}
    }
}

#[wasm_bindgen_test]
fn only_public_data_is_returned() {
    for profile_name in [
        "nested_all_layer_kinds",
        "corpus_2026_current_05",
        "corpus_2026_cbor_key_ciphertexts_03",
        "corpus_2026_cbor_key_ciphertexts_04",
        "corpus_2026_cbor_key_ciphertexts_05",
    ] {
        let profile = load_sample(profile_name);
        for (format, document_format) in [("json", DocumentFormat::ExtendedJson), ("cbor", DocumentFormat::Cbor)] {
            for offloaded in [false, true] {
                let draws =
                    deterministic_random_draws(&profile, &no_metadata(), format, 4096, offloaded, SEED, START_TIME)
                        .unwrap();
                assert!(draws.length() >= 3, "{profile_name}: too few draws");
                let payload = pattern_array(5000, 17);
                let outputs = run_encryptor(deterministic(&profile, format, offloaded, SEED), &payload, &[1000]);
                let mut haystacks = vec![outputs.payload_ciphertext.clone(), outputs.cryptainer.clone()];
                collect_byte_strings(&read_document(document_format, &outputs.cryptainer), &mut haystacks);
                for haystack in &haystacks {
                    let haystack = Uint8Array::from(haystack.as_slice());
                    for draw in draws.iter() {
                        let draw = Uint8Array::from(draw);
                        assert!(draw.length() >= 12);
                        assert_eq!(
                            count_occurrences(&haystack, &draw),
                            0,
                            "{profile_name} {format} offloaded={offloaded}: a random draw is in the outputs"
                        );
                    }
                }
            }
        }
    }
}
