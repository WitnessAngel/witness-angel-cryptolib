// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The long recording of the spec "Bounded linear memory" (task 5.9): 1 GiB of payload fed to an offloaded
//! encryptor in chunks of a given size, in a fresh instance, then the size of linear memory.

use super::*;
use wa_flightbox_wasm::encryptor::WasmEncryptor;

/// The documented bound of linear memory for offloaded encryptors (README, "Memory").
pub const LINEAR_MEMORY_BOUND: f64 = 8.0 * 1024.0 * 1024.0;

/// The payload fed by the test.
pub const PAYLOAD_LENGTH: u64 = 1024 * 1024 * 1024;

/// Feed 1 GiB in chunks of `chunk_length` bytes, and return the linear memory size at the end, in bytes.
pub fn linear_memory_after_a_long_recording(chunk_length: u32) -> f64 {
    let profile = load_sample("corpus_2026_current_01");
    let mut encryptor = WasmEncryptor::create(&profile, &no_metadata(), "cbor", 4096, true).unwrap();
    let chunk = pattern_array(chunk_length, 77);
    let mut submitted = 0u64;
    let mut returned = 0u64;
    let started = now_milliseconds();
    while submitted < PAYLOAD_LENGTH {
        let output = encryptor.encrypt_chunk(chunk.clone().into()).unwrap();
        submitted += u64::from(chunk_length);
        returned += u64::from(output.length());
    }
    let finished = encryptor.finalize_cryptainer().unwrap();
    returned += u64::from(finished.remaining_payload_ciphertext().unwrap().length());
    let elapsed_seconds = (now_milliseconds() - started) / 1000.0;
    assert!(returned >= PAYLOAD_LENGTH);
    let size = memory_size(&wasm_bindgen::memory());
    wasm_bindgen_test::console_log!(
        "1 GiB in chunks of {chunk_length} bytes: {elapsed_seconds:.1} s ({:.1} MiB/s), linear memory {size} bytes",
        1024.0 / elapsed_seconds
    );
    size
}
