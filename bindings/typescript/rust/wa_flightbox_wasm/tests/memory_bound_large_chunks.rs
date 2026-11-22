// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Bounded linear memory, 1 GiB in 64 MiB chunks (task 5.9), in an instance of its own.

#![cfg(target_family = "wasm")]

mod common;

use common::memory_bound::*;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn linear_memory_stays_bounded_with_large_chunks() {
    assert!(linear_memory_after_a_long_recording(64 * 1024 * 1024) < LINEAR_MEMORY_BOUND);
}
