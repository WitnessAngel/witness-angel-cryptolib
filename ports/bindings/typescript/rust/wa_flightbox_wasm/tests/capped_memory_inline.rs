// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Inline payload beyond the memory available (task 5.8): only in the test build whose linear memory is capped at
//! 64 MiB, which the build script makes with
//! `RUSTFLAGS="-C link-arg=--max-memory=67108864 --cfg wa_capped_linear_memory"` in a target directory of its own.

#![cfg(all(target_family = "wasm", wa_capped_linear_memory))]

mod common;

use common::*;
use wa_flightbox::ErrorKind;
use wa_flightbox_wasm::encryptor::WasmEncryptor;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn inline_exhaustion_is_an_error_not_a_trap() {
    let profile = load_sample("corpus_2026_current_01");
    let mut encryptor = WasmEncryptor::create(&profile, &no_metadata(), "cbor", 4096, false).unwrap();
    let chunk = pattern_array(1024 * 1024, 5);
    let mut failure = None;
    for _ in 0..100 {
        if let Err(error) = encryptor.encrypt_chunk(chunk.clone().into()) {
            failure = Some(error);
            break;
        }
    }
    let failure = match failure {
        Some(error) => error,
        None => error_of(encryptor.finalize_cryptainer()),
    };
    assert_eq!(failure.kind(), ErrorKind::OutOfMemory);
    encryptor.close();
    drop(encryptor);
    // The instance is still usable
    let mut other_profile = load_sample("corpus_2026_cbor_key_ciphertexts_05");
    other_profile.close();
    wasm_bindgen_test::console_log!(
        "capped memory: out-of-memory error, linear memory {} bytes",
        memory_size(&wasm_bindgen::memory())
    );
}
