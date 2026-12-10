// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Secrets wiped after an abandoned encryptor (task 5.6), in an instance of its own: deterministic runs fed one
//! chunk and closed, each followed by a search of the whole linear memory, from JavaScript, for every random draw of
//! at least 12 bytes of the runs so far (symkeys and sub-keys, IVs and nonces, Shamir coefficients, HPKE ephemeral
//! scalars, ML-KEM coins, OAEP seeds) and for windows of the chunk plaintexts. The needles live in JavaScript arrays
//! only, so that the search cannot find them in linear memory by construction.
//!
//! A draw is searched whole and by each of its windows of 8 bytes: the allocator writes its free-list pointers over
//! the first 8 bytes of a freed block and the block size over its last 4, so that a secret freed unwiped in a block
//! of its own is not found whole (review of 2026-11-23). The search runs after each run because a later run
//! overwrites the shadow stack left by an earlier one. `the_scan_finds_deliberately_left_secrets` checks the search
//! itself. Derived forms of a secret (AES round keys, ChaCha20 states other than the key words) are not searched.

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
const DRAW_WINDOW_LENGTH: u32 = 8;
const DRAW_WINDOW_STEP: u32 = 4;

/// Bytes to search for in linear memory, from JavaScript.
struct Needle {
    description: String,
    bytes: Uint8Array,
    /// Also searched by each window of `DRAW_WINDOW_LENGTH` bytes, at steps of `DRAW_WINDOW_STEP`
    searched_by_windows: bool,
}

/// The descriptions of the needles found in linear memory, with the found window for a partial residue.
fn found_needles(needles: &[Needle]) -> Vec<String> {
    let memory = memory_bytes(&wasm_bindgen::memory());
    let memory_length = memory.length();
    assert!(memory_length > 0);
    let mut found = Vec::new();
    for needle in needles {
        if count_occurrences(&memory, &needle.bytes) > 0 {
            found.push(needle.description.clone());
            continue;
        }
        if !needle.searched_by_windows {
            continue;
        }
        let mut begin = 0;
        while begin + DRAW_WINDOW_LENGTH <= needle.bytes.length() {
            let end = begin + DRAW_WINDOW_LENGTH;
            if count_occurrences(&memory, &needle.bytes.subarray(begin, end)) > 0 {
                found.push(format!("{}, bytes {begin}..{end}", needle.description));
                break;
            }
            begin += DRAW_WINDOW_STEP;
        }
    }
    // The memory is a view: a growth during the search would have detached it, and the search found nothing
    assert_eq!(memory.length(), memory_length, "linear memory grew during the search");
    found
}

#[wasm_bindgen_test]
fn secrets_are_wiped_after_an_abandoned_encryptor() {
    let mut needles: Vec<Needle> = Vec::new();
    let mut found: Vec<String> = Vec::new();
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
            needles.push(Needle {
                description: format!("{profile_name} {format}: draw {draw_index} of {} bytes", draw.length()),
                bytes: draw,
                searched_by_windows: true,
            });
        }
        let chunk = pattern_array(CHUNK_LENGTH, 1000 + run_index as u32);
        let mut offset = 0;
        while offset + WINDOW_LENGTH <= CHUNK_LENGTH {
            needles.push(Needle {
                description: format!("{profile_name}: chunk plaintext at {offset}"),
                bytes: chunk.slice(offset, offset + WINDOW_LENGTH),
                searched_by_windows: false,
            });
            offset += WINDOW_STEP;
        }
        let mut encryptor =
            create_deterministic_encryptor(&profile, &no_metadata(), format, 4096, offloaded, seed, START_TIME)
                .unwrap();
        encryptor.encrypt_chunk(chunk.into()).unwrap();
        encryptor.close();
        drop(encryptor);
        profile.close();
        for description in found_needles(&needles) {
            if !found.iter().any(|earlier| earlier.starts_with(&description)) {
                found.push(format!("{description} (first found after run {run_index})"));
            }
        }
    }
    assert!(needles.len() > 4 * 300);
    wasm_bindgen_test::console_log!(
        "memory scan: {} needles over {} bytes of linear memory, {} found",
        needles.len(),
        memory_size(&wasm_bindgen::memory()),
        found.len()
    );
    assert!(found.is_empty(), "secrets left in linear memory: {found:?}");
}

#[inline(never)]
fn copy_to_stack_frame(needle: &Uint8Array) {
    let mut array = [0u8; 32];
    needle.copy_to(&mut array);
    core::hint::black_box(&array);
}

/// Free `bytes` while a block allocated after it stays live, so that the freed block goes to a free list instead
/// of merging into the top chunk; the guard is returned to be kept until the search.
#[inline(never)]
fn free_before_a_live_block(bytes: Vec<u8>) -> Vec<u8> {
    let guard = vec![1u8; 64];
    drop(bytes);
    guard
}

fn secret_needle(description: &str, length: u32, seed: u32) -> Needle {
    Needle {
        description: description.to_owned(),
        bytes: pattern_array(length, seed),
        searched_by_windows: true,
    }
}

fn assert_found(needle: &Needle) {
    let found = found_needles(core::slice::from_ref(needle));
    assert!(found.len() == 1, "not found: {}", needle.description);
}

fn assert_not_found(needle: &Needle) {
    let found = found_needles(core::slice::from_ref(needle));
    assert!(found.is_empty(), "left in linear memory: {}", needle.description);
}

/// The search finds secrets left in the places that the module does not wipe (a live block, a returned stack
/// frame), each searched right after it is left, and does not find bytes that were never written to linear memory.
/// The freed blocks, which the wiping allocator zeroes, hold none: the search there is the check of that allocator.
#[wasm_bindgen_test]
fn the_scan_finds_deliberately_left_secrets() {
    let mut guards = Vec::new();

    let freed_alone = secret_needle("key freed in a block of its own", 32, 9001);
    guards.push(free_before_a_live_block(freed_alone.bytes.to_vec()));
    assert_not_found(&freed_alone);

    let freed_inside = secret_needle("key freed inside a larger block", 32, 9002);
    let mut block = vec![0u8; 200];
    freed_inside.bytes.copy_to(&mut block[37..69]);
    guards.push(free_before_a_live_block(block));
    assert_not_found(&freed_inside);

    let grown = secret_needle("key in a buffer that was grown by reallocation", 32, 9007);
    let mut buffer = grown.bytes.to_vec();
    buffer.reserve(4096);
    guards.push(free_before_a_live_block(buffer));
    assert_not_found(&grown);

    let live = secret_needle("key in a live block", 32, 9003);
    let live_block = live.bytes.to_vec();
    assert_found(&live);

    let stack = secret_needle("key in a returned stack frame", 32, 9004);
    copy_to_stack_frame(&stack.bytes);
    assert_found(&stack);

    let plaintext = pattern_array(2048, 9005);
    guards.push(free_before_a_live_block(plaintext.to_vec()));
    assert_not_found(&Needle {
        description: "window of a freed plaintext".to_owned(),
        bytes: plaintext.slice(1024, 1024 + WINDOW_LENGTH),
        searched_by_windows: false,
    });

    let never_written = secret_needle("key never written to linear memory", 32, 9006);
    assert!(found_needles(core::slice::from_ref(&never_written)).is_empty());
    core::hint::black_box(&live_block);
    drop(guards);
}
