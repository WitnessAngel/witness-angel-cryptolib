// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Secrets wiped after an abandoned encryptor (task 5.6), in an instance of its own: deterministic runs fed one
//! chunk and closed, then a search of the whole linear memory, from JavaScript, for every random draw of at least
//! 12 bytes of the runs (symkeys and sub-keys, IVs and nonces, Shamir coefficients, HPKE ephemeral scalars, ML-KEM
//! coins, OAEP seeds) and for windows of the chunk plaintext. The needles live in JavaScript arrays only, so that
//! the search cannot find them in linear memory by construction.

#![cfg(all(target_family = "wasm", feature = "test-support"))]

mod common;

use common::*;
use js_sys::Uint8Array;
use wa_flightbox_wasm::test_support::{create_deterministic_encryptor, deterministic_random_draws};
use wasm_bindgen_test::wasm_bindgen_test;

const START_TIME: u64 = 17_672_256_000_000;
const CHUNK_LENGTH: u32 = 20_000;
const WINDOW_LENGTH: u32 = 32;
const WINDOW_STEP: u32 = 64;

#[wasm_bindgen_test]
fn secrets_are_wiped_after_an_abandoned_encryptor() {
    let mut needles: Vec<(String, Uint8Array)> = Vec::new();
    let runs = [
        ("nested_all_layer_kinds", "json", true, 101u64),
        ("nested_all_layer_kinds", "cbor", false, 102),
        ("corpus_2026_current_05", "cbor", true, 103),
        ("corpus_2026_cbor_key_ciphertexts_03", "json", true, 104),
    ];
    for (run_index, (profile_name, format, offloaded, seed)) in runs.into_iter().enumerate() {
        let mut profile = load_sample(profile_name);
        let draws =
            deterministic_random_draws(&profile, &no_metadata(), format, 4096, offloaded, seed, START_TIME).unwrap();
        for (draw_index, draw) in draws.iter().enumerate() {
            let draw = Uint8Array::from(draw);
            let description = format!("{profile_name} {format}: draw {draw_index} of {} bytes", draw.length());
            needles.push((description, draw));
        }
        let chunk = pattern_array(CHUNK_LENGTH, 1000 + run_index as u32);
        let mut offset = 0;
        while offset + WINDOW_LENGTH <= CHUNK_LENGTH {
            needles.push((
                format!("{profile_name}: chunk plaintext at {offset}"),
                chunk.slice(offset, offset + WINDOW_LENGTH),
            ));
            offset += WINDOW_STEP;
        }
        let mut encryptor =
            create_deterministic_encryptor(&profile, &no_metadata(), format, 4096, offloaded, seed, START_TIME)
                .unwrap();
        encryptor.encrypt_chunk(chunk.into()).unwrap();
        encryptor.close();
        drop(encryptor);
        profile.close();
    }
    assert!(needles.len() > 4 * 300);

    let memory = memory_bytes(&wasm_bindgen::memory());
    let found: Vec<&str> = needles
        .iter()
        .filter(|(_, needle)| count_occurrences(&memory, needle) > 0)
        .map(|(description, _)| description.as_str())
        .collect();
    wasm_bindgen_test::console_log!(
        "memory scan: {} needles over {} bytes of linear memory, {} found",
        needles.len(),
        memory.length(),
        found.len()
    );
    assert!(found.is_empty(), "secrets left in linear memory: {found:?}");
}
