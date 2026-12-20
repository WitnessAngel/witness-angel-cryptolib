// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Same verdicts as the Rust library (task 5.2): every device profile sample is loaded, then each accepted one
//! encrypts a 10,007-byte payload in 4099-byte chunks, offloaded, in both formats, under the deterministic
//! generator. The host-target test computes these verdicts with the library built for the host and writes them to
//! the file named by `WA_NATIVE_PROFILE_VERDICTS`; the wasm32 test computes them through the module and compares.
//! The build script runs the first, then the second, with the same variable.

#![cfg(feature = "test-support")]

use serde_json::{Value as Json, json};
use wa_flightbox::crypto_backend::CryptoBackend;
use wa_flightbox_backend_conformance::test_support::{encode_hex, hex_field, vectors};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

const PAYLOAD_LENGTH: usize = 10_007;
const CHUNK_SIZE: usize = 4099;
const SEED: u64 = 42;
const START_TIME: u64 = 17_672_256_000_000;

fn payload() -> Vec<u8> {
    (0..PAYLOAD_LENGTH)
        .map(|index| (index * 7 + index / 251) as u8)
        .collect()
}

fn digest(bytes: &[u8]) -> String {
    encode_hex(&RustCryptoBackend::compute_sha256(&[bytes]).unwrap())
}

/// The samples, as (name, WA-CBOR bytes).
fn samples() -> Vec<(String, Vec<u8>)> {
    let samples = vectors::device_profile_samples();
    samples
        .as_array()
        .unwrap()
        .iter()
        .map(|sample| (sample["name"].as_str().unwrap().to_owned(), hex_field(sample, "cbor")))
        .collect()
}

/// The verdict of one sample: its status, its error location, and the digests of its outputs when accepted.
fn verdict(name: &str, status: &str, location: &str, outputs: Option<[(String, String); 2]>) -> Json {
    let outputs = outputs.map(|[json_outputs, cbor_outputs]| {
        json!({
            "json": {"cryptainer": json_outputs.0, "payload_ciphertext": json_outputs.1},
            "cbor": {"cryptainer": cbor_outputs.0, "payload_ciphertext": cbor_outputs.1},
        })
    });
    json!({"name": name, "status": status, "location": location, "outputs": outputs})
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn native_verdicts() {
    use wa_flightbox::{CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions};
    use wa_flightbox_backend_conformance::test_support::DeterministicHooks;

    let payload = payload();
    let mut verdicts = Vec::new();
    for (name, cbor) in samples() {
        match DeviceProfile::load_from_cbor(&cbor, &EncryptorLimits::default()) {
            Err(error) => verdicts.push(verdict(&name, error.kind().status_name(), error.location(), None)),
            Ok(profile) => {
                let outputs = [DocumentFormat::ExtendedJson, DocumentFormat::Cbor].map(|document_format| {
                    let options = EncryptorOptions {
                        document_format,
                        ..EncryptorOptions::default()
                    };
                    let mut hooks = DeterministicHooks::new(SEED);
                    hooks.unix_time_in_ten_thousandths_of_second = Some(START_TIME);
                    let mut payload_ciphertext = Vec::new();
                    let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_offloaded(
                        &profile,
                        None,
                        &options,
                        &mut hooks,
                        &mut payload_ciphertext,
                    )
                    .unwrap();
                    for chunk in payload.chunks(CHUNK_SIZE) {
                        encryptor.encrypt_chunk(chunk).unwrap();
                    }
                    let mut cryptainer = Vec::new();
                    encryptor
                        .finalize_cryptainer()
                        .unwrap()
                        .write_to(&mut cryptainer)
                        .unwrap();
                    (digest(&cryptainer), digest(&payload_ciphertext))
                });
                verdicts.push(verdict(&name, "WA_STATUS_OK", "", Some(outputs)));
            }
        }
    }
    assert_eq!(verdicts.len(), 146);
    if let Ok(path) = std::env::var("WA_NATIVE_PROFILE_VERDICTS") {
        std::fs::write(path, serde_json::to_string_pretty(&Json::Array(verdicts)).unwrap()).unwrap();
    }
}

#[cfg(target_family = "wasm")]
mod common;

#[cfg(target_family = "wasm")]
#[wasm_bindgen_test::wasm_bindgen_test]
fn verdicts_equal_those_of_the_native_library() {
    use common::{environment_variable, read_text_file, run_encryptor};
    use js_sys::Uint8Array;
    use wa_flightbox_wasm::metadata::WasmMetadataBuilder;
    use wa_flightbox_wasm::profile::WasmProfile;
    use wa_flightbox_wasm::test_support::create_deterministic_encryptor;

    let path = environment_variable("WA_NATIVE_PROFILE_VERDICTS").expect(
        "WA_NATIVE_PROFILE_VERDICTS must name the file written by the host-target test `native_verdicts` (run \
         `cargo test --features test-support --test profile_verdicts` first, with the same variable)",
    );
    let native: Json = serde_json::from_str(&read_text_file(&path)).unwrap();
    let payload = Uint8Array::from(payload().as_slice());
    let mut verdicts = Vec::new();
    let mut accepted_count = 0;
    for (name, cbor) in samples() {
        match WasmProfile::load(Uint8Array::from(cbor.as_slice()).into(), 8, 64, 4096) {
            Err(error) => verdicts.push(verdict(&name, &error.status_name(), &error.location(), None)),
            Ok(profile) => {
                accepted_count += 1;
                let outputs = ["json", "cbor"].map(|document_format| {
                    let encryptor = create_deterministic_encryptor(
                        &profile,
                        &WasmMetadataBuilder::new(),
                        document_format,
                        4096,
                        true,
                        SEED,
                        START_TIME,
                    )
                    .unwrap();
                    let outputs = run_encryptor(encryptor, &payload, &[CHUNK_SIZE as u32]);
                    (digest(&outputs.cryptainer), digest(&outputs.payload_ciphertext))
                });
                verdicts.push(verdict(&name, "WA_STATUS_OK", "", Some(outputs)));
            }
        }
    }
    assert_eq!(accepted_count, 20);
    let native = native.as_array().unwrap();
    assert_eq!(verdicts.len(), native.len());
    for (wasm_verdict, native_verdict) in verdicts.iter().zip(native) {
        assert_eq!(wasm_verdict, native_verdict);
    }
}
