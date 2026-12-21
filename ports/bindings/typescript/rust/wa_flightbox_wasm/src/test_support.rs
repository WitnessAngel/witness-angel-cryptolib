// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Test builds only (cargo feature `test-support`, design D4): encryptors over the deterministic generator and
//! clock of the C and Rust test drivers, the draws of a run, and a way to provoke a trap. **The randomness of these
//! encryptors is predictable**: the release build checks refuse any artifact holding these exports.

use js_sys::Array;
use wa_flightbox_backend_conformance::test_support::DeterministicHooks;
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroize;

use crate::encryptor::{CryptainerLayout, WasmEncryptor};
use crate::errors::WasmError;
use crate::javascript_bytes::copy_to_new_javascript_array;
use crate::metadata::WasmMetadataBuilder;
use crate::profile::WasmProfile;

fn deterministic_hooks(seed: u64, start_time: u64) -> DeterministicHooks {
    let mut hooks = DeterministicHooks::new(seed);
    hooks.unix_time_in_ten_thousandths_of_second = Some(start_time);
    hooks
}

/// An encryptor whose randomness is the splitmix64 generator of the test drivers seeded with `seed`, and whose
/// clock starts at `start_time` (in 1/10000 s) and is incremented at each read, as with the drivers' `--seed` and
/// `--time`.
#[wasm_bindgen]
pub fn create_deterministic_encryptor(
    profile: &WasmProfile,
    metadata: &WasmMetadataBuilder,
    document_format: &str,
    payload_processing_slice_size: u32,
    offloaded: bool,
    seed: u64,
    start_time: u64,
) -> Result<WasmEncryptor, WasmError> {
    WasmEncryptor::create_with_hooks(
        profile,
        metadata,
        document_format,
        payload_processing_slice_size,
        CryptainerLayout::of_offloaded_flag(offloaded),
        &mut deterministic_hooks(seed, start_time),
    )
}

/// A flightbox file encryptor (WA-CBOR documents) over the same deterministic generator and clock as
/// [`create_deterministic_encryptor`], as with the drivers' `--output-flightbox`.
#[wasm_bindgen]
pub fn create_deterministic_flightbox_file_encryptor(
    profile: &WasmProfile,
    metadata: &WasmMetadataBuilder,
    payload_processing_slice_size: u32,
    seed: u64,
    start_time: u64,
) -> Result<WasmEncryptor, WasmError> {
    WasmEncryptor::create_with_hooks(
        profile,
        metadata,
        "cbor",
        payload_processing_slice_size,
        CryptainerLayout::FlightboxFile,
        &mut deterministic_hooks(seed, start_time),
    )
}

/// The random outputs of at least 12 bytes that [`create_deterministic_encryptor`] draws for the same arguments
/// (every draw of a cryptainer happens at creation), as new arrays: their copies in linear memory are wiped.
#[wasm_bindgen]
pub fn deterministic_random_draws(
    profile: &WasmProfile,
    metadata: &WasmMetadataBuilder,
    document_format: &str,
    payload_processing_slice_size: u32,
    offloaded: bool,
    seed: u64,
    start_time: u64,
) -> Result<Array, WasmError> {
    let mut hooks = deterministic_hooks(seed, start_time);
    hooks.recorded_outputs = Some(alloc::vec::Vec::new());
    let created = WasmEncryptor::create_with_hooks(
        profile,
        metadata,
        document_format,
        payload_processing_slice_size,
        CryptainerLayout::of_offloaded_flag(offloaded),
        &mut hooks,
    );
    let mut recorded_outputs = hooks.recorded_outputs.take().unwrap_or_default();
    let copied = (|| -> Result<Array, WasmError> {
        let mut encryptor = created?;
        encryptor.close();
        let draws = Array::new();
        for output in &recorded_outputs {
            draws.push(&copy_to_new_javascript_array(output)?.into());
        }
        Ok(draws)
    })();
    for output in &mut recorded_outputs {
        output.zeroize();
    }
    copied
}

#[wasm_bindgen]
impl WasmEncryptor {
    /// Make the next chunk call panic, which traps under `panic = "abort"`, as an infallible allocation failure
    /// inside the library would.
    pub fn trap_on_next_chunk(&mut self) {
        self.core_mut().trap_on_next_chunk = true;
    }
}
