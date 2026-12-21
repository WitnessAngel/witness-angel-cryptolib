// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The golden parity cases of `ports/bindings/golden_parity_cases/cases.json` (design D16), made by the native Rust
//! test driver's `encrypt-cryptainer`, replayed through the C ABI of a test-support build with the deterministic entry
//! point: every case, at every chunk size of the case, gives the driver's cryptainer and payload ciphertext byte for
//! byte (tasks 3.5 and 3.7). The same runs check that no random value of 12 bytes or more drawn during the creation
//! appears in what the encryptor returns (spec scenario "Only public data returned").
//!
//! The flightbox file cases (OpenSpec change `generalize-flightbox-file-format`, design D11) are replayed twice: as
//! offloaded cases, and through `wa_ffi_test_encryptor_create_flightbox_file_deterministic`, whose outputs put end to
//! end give the expected file of the case (spec scenario "Deterministic flightbox file").

#![cfg(all(feature = "c-abi", feature = "test-support"))]
#![allow(unsafe_code, clippy::undocumented_unsafe_blocks, missing_docs)]

use std::ffi::{CStr, c_char};
use std::path::Path;
use std::ptr::{null, null_mut};

use serde_json::Value as Json;
use wa_flightbox_ffi::binding_core::encryptor::CryptainerLayout;
use wa_flightbox_ffi::binding_core::limits_and_options::{LimitValues, OptionValues};
use wa_flightbox_ffi::binding_core::loaded_profile::LoadedProfile;
use wa_flightbox_ffi::binding_core::test_support::deterministic_random_draws;
use wa_flightbox_ffi::c_abi::test_support::*;
use wa_flightbox_ffi::c_abi::*;

const BASE64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn decode_base64(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut accumulator = 0u32;
    let mut bit_count = 0;
    for character in text.bytes().filter(|character| *character != b'=') {
        let value = BASE64_ALPHABET
            .iter()
            .position(|candidate| *candidate == character)
            .expect("base64 text");
        accumulator = accumulator << 6 | value as u32;
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            bytes.push((accumulator >> bit_count) as u8);
        }
    }
    bytes
}

fn encode_base64(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len().is_multiple_of(3));
    bytes
        .chunks(3)
        .flat_map(|triple| {
            let group = u32::from(triple[0]) << 16 | u32::from(triple[1]) << 8 | u32::from(triple[2]);
            [18, 12, 6, 0].map(|shift| BASE64_ALPHABET[(group >> shift) as usize & 63])
        })
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn golden_cases() -> Vec<Json> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../golden_parity_cases/cases.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    match serde_json::from_str(&text).unwrap() {
        Json::Array(cases) => cases,
        _ => panic!("cases.json is not a list"),
    }
}

/// The fields of a case that a replay needs.
struct GoldenCase {
    name: String,
    profile_cbor: Vec<u8>,
    payload: Vec<u8>,
    chunk_sizes: Vec<usize>,
    metadata_cbor: Option<Vec<u8>>,
    document_format: u32,
    offloaded: bool,
    seed: u64,
    start_time: u64,
    cryptainer: Vec<u8>,
    payload_ciphertext: Vec<u8>,
    /// The expected flightbox file, for a flightbox file case.
    flightbox_file: Option<Vec<u8>>,
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex text"))
        .collect()
}

impl GoldenCase {
    fn from_json(case: &Json) -> Self {
        let text = |field: &str| case[field].as_str().unwrap_or_else(|| panic!("{field}")).to_owned();
        Self {
            name: text("name"),
            profile_cbor: decode_base64(&text("profile_cbor_base64")),
            payload: decode_base64(&text("payload_base64")),
            chunk_sizes: case["chunk_sizes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|size| size.as_u64().unwrap() as usize)
                .collect(),
            metadata_cbor: case["metadata_cbor_base64"].as_str().map(decode_base64),
            document_format: match case["document_format"].as_str().unwrap() {
                "json" => WA_FFI_DOCUMENT_FORMAT_EXTENDED_JSON,
                "cbor" => WA_FFI_DOCUMENT_FORMAT_CBOR,
                other => panic!("document format {other}"),
            },
            offloaded: case["offloaded"].as_bool().unwrap(),
            seed: case["seed"].as_u64().unwrap(),
            start_time: case["start_time"].as_u64().unwrap(),
            cryptainer: decode_base64(&text("cryptainer_base64")),
            payload_ciphertext: decode_base64(&text("payload_ciphertext_base64")),
            flightbox_file: case["flightbox_file_hex"].as_str().map(decode_hex),
        }
    }

    /// The layout of the creation that gives the outputs of the case.
    fn layout(&self) -> CryptainerLayout {
        if self.flightbox_file.is_some() {
            CryptainerLayout::FlightboxFile
        } else {
            CryptainerLayout::of_offloaded_flag(self.offloaded)
        }
    }

    fn options(&self) -> WaFfiEncryptorOptions {
        WaFfiEncryptorOptions {
            document_format: self.document_format,
            ..wa_ffi_default_encryptor_options()
        }
    }
}

fn location_text(location: &[c_char]) -> String {
    unsafe { CStr::from_ptr(location.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// Replay a case through the C ABI in chunks of `chunk_size` (0: the whole payload in one call): the payload
/// ciphertext and the cryptainer.
fn replay(profile: *const WaFfiProfile, case: &GoldenCase, chunk_size: usize) -> (Vec<u8>, Vec<u8>) {
    let mut location = [0 as c_char; 512];
    let mut encryptor = null_mut();
    let (metadata_pointer, metadata_length) = match &case.metadata_cbor {
        Some(metadata_cbor) => (metadata_cbor.as_ptr(), metadata_cbor.len()),
        None => (null(), 0),
    };
    let status = unsafe {
        wa_ffi_test_encryptor_create_deterministic(
            profile,
            metadata_pointer,
            metadata_length,
            case.metadata_cbor.is_some(),
            case.options(),
            case.offloaded,
            case.seed,
            case.start_time,
            &mut encryptor,
            location.as_mut_ptr(),
            location.len(),
        )
    };
    assert_eq!(
        status,
        WA_FFI_STATUS_OK,
        "{}: creation at {}",
        case.name,
        location_text(&location)
    );
    let chunk_size = if chunk_size == 0 {
        case.payload.len().max(1)
    } else {
        chunk_size
    };
    let mut payload_ciphertext = Vec::new();
    for chunk in case.payload.chunks(chunk_size) {
        let mut output = null();
        let mut output_length = 0;
        unsafe {
            assert_eq!(
                wa_ffi_encryptor_encrypt_chunk(encryptor, chunk.as_ptr(), chunk.len(), &mut output, &mut output_length),
                WA_FFI_STATUS_OK,
                "{}",
                case.name
            );
            if output_length > 0 {
                payload_ciphertext.extend_from_slice(std::slice::from_raw_parts(output, output_length));
            }
        }
    }
    let mut remaining = null();
    let mut remaining_length = 0;
    let mut cryptainer = null();
    let mut cryptainer_length = 0;
    let cryptainer = unsafe {
        assert_eq!(
            wa_ffi_encryptor_finalize_cryptainer(
                encryptor,
                &mut remaining,
                &mut remaining_length,
                &mut cryptainer,
                &mut cryptainer_length
            ),
            WA_FFI_STATUS_OK,
            "{}",
            case.name
        );
        if remaining_length > 0 {
            payload_ciphertext.extend_from_slice(std::slice::from_raw_parts(remaining, remaining_length));
        }
        let cryptainer = std::slice::from_raw_parts(cryptainer, cryptainer_length).to_vec();
        wa_ffi_encryptor_release(encryptor);
        cryptainer
    };
    (payload_ciphertext, cryptainer)
}

/// Replay a flightbox file case through the C ABI in chunks of `chunk_size` (0: the whole payload in one call): the
/// creation output, each chunk output (each empty or one chunk item), and the remaining file bytes, end to end;
/// with the cryptainer returned by finalization.
fn replay_flightbox_file(profile: *const WaFfiProfile, case: &GoldenCase, chunk_size: usize) -> (Vec<u8>, Vec<u8>) {
    let mut location = [0 as c_char; 512];
    let mut encryptor = null_mut();
    let (metadata_pointer, metadata_length) = match &case.metadata_cbor {
        Some(metadata_cbor) => (metadata_cbor.as_ptr(), metadata_cbor.len()),
        None => (null(), 0),
    };
    let mut file_head = null();
    let mut file_head_length = 0;
    let status = unsafe {
        wa_ffi_test_encryptor_create_flightbox_file_deterministic(
            profile,
            metadata_pointer,
            metadata_length,
            case.metadata_cbor.is_some(),
            case.options(),
            case.seed,
            case.start_time,
            &mut encryptor,
            &mut file_head,
            &mut file_head_length,
            location.as_mut_ptr(),
            location.len(),
        )
    };
    assert_eq!(
        status,
        WA_FFI_STATUS_OK,
        "{}: creation at {}",
        case.name,
        location_text(&location)
    );
    let mut file = unsafe { std::slice::from_raw_parts(file_head, file_head_length) }.to_vec();
    let chunk_size = if chunk_size == 0 {
        case.payload.len().max(1)
    } else {
        chunk_size
    };
    for chunk in case.payload.chunks(chunk_size) {
        let mut output = null();
        let mut output_length = 0;
        unsafe {
            assert_eq!(
                wa_ffi_encryptor_encrypt_chunk(encryptor, chunk.as_ptr(), chunk.len(), &mut output, &mut output_length),
                WA_FFI_STATUS_OK,
                "{}",
                case.name
            );
            if output_length > 0 {
                file.extend_from_slice(std::slice::from_raw_parts(output, output_length));
            }
        }
    }
    let mut remaining = null();
    let mut remaining_length = 0;
    let mut cryptainer = null();
    let mut cryptainer_length = 0;
    let cryptainer = unsafe {
        assert_eq!(
            wa_ffi_encryptor_finalize_cryptainer(
                encryptor,
                &mut remaining,
                &mut remaining_length,
                &mut cryptainer,
                &mut cryptainer_length
            ),
            WA_FFI_STATUS_OK,
            "{}",
            case.name
        );
        file.extend_from_slice(std::slice::from_raw_parts(remaining, remaining_length));
        let cryptainer = std::slice::from_raw_parts(cryptainer, cryptainer_length).to_vec();
        wa_ffi_encryptor_release(encryptor);
        cryptainer
    };
    (file, cryptainer)
}

fn load_profile(case: &GoldenCase) -> *mut WaFfiProfile {
    let mut profile = null_mut();
    let status = unsafe {
        wa_ffi_profile_load(
            case.profile_cbor.as_ptr(),
            case.profile_cbor.len(),
            wa_ffi_default_encryptor_limits(),
            &mut profile,
            null_mut(),
            0,
        )
    };
    assert_eq!(status, WA_FFI_STATUS_OK, "{}", case.name);
    profile
}

#[test]
fn every_golden_case_is_reproduced_byte_for_byte_at_every_chunk_size() {
    let cases = golden_cases();
    assert_eq!(cases.len(), 48 + 21);
    let mut replay_count = 0;
    let mut flightbox_file_replay_count = 0;
    for case in cases.iter().map(GoldenCase::from_json) {
        let profile = load_profile(&case);
        assert!(!case.chunk_sizes.is_empty());
        for &chunk_size in &case.chunk_sizes {
            let (payload_ciphertext, cryptainer) = replay(profile, &case, chunk_size);
            assert!(
                cryptainer == case.cryptainer,
                "{}, chunk size {chunk_size}: cryptainer differs",
                case.name
            );
            assert!(
                payload_ciphertext == case.payload_ciphertext,
                "{}, chunk size {chunk_size}: payload ciphertext differs",
                case.name
            );
            replay_count += 1;
            if let Some(expected_file) = &case.flightbox_file {
                let (file, cryptainer) = replay_flightbox_file(profile, &case, chunk_size);
                assert!(
                    file == *expected_file,
                    "{}, chunk size {chunk_size}: flightbox file differs",
                    case.name
                );
                // The cryptainer of a flightbox file encryptor is its tail, that of the offloaded run (design D4)
                assert!(cryptainer == case.cryptainer, "{}: tail differs", case.name);
                flightbox_file_replay_count += 1;
            }
        }
        unsafe { wa_ffi_profile_release(profile) };
    }
    assert_eq!(replay_count, 48 * 5 + 21);
    assert_eq!(flightbox_file_replay_count, 21);
}

#[test]
fn no_random_value_of_a_run_is_returned() {
    let mut searched_value_count = 0;
    for case in golden_cases().iter().map(GoldenCase::from_json) {
        let loaded_profile = LoadedProfile::load(&case.profile_cbor, LimitValues::default()).unwrap();
        let options = OptionValues {
            document_format: case.document_format,
            ..OptionValues::default()
        };
        let random_draws = deterministic_random_draws(
            &loaded_profile,
            case.metadata_cbor.as_deref(),
            options,
            case.layout(),
            case.seed,
            case.start_time,
        )
        .unwrap();
        let flightbox_file = case.flightbox_file.as_deref().unwrap_or_default();
        let outputs = [
            case.cryptainer.as_slice(),
            case.payload_ciphertext.as_slice(),
            flightbox_file,
        ];

        for random_value in random_draws.iter().filter(|value| value.len() >= 12) {
            // Raw, and as the base64 text of a value serialized on its own in Extended JSON
            for pattern in [random_value[..12].to_vec(), encode_base64(&random_value[..12])] {
                for output in outputs {
                    assert!(
                        !contains(output, &pattern),
                        "{}: a random value of {} bytes is in the outputs",
                        case.name,
                        random_value.len()
                    );
                }
            }
            searched_value_count += 1;
        }
    }
    assert!(searched_value_count > 48 * 2, "{searched_value_count} values searched");
}
