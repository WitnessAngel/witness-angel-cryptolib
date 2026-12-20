// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! WebAssembly bindings of the Witness Angel flightbox encryptor, for the TypeScript package of
//! `ports/bindings/typescript/` (design D2 of the OpenSpec change `add-typescript-flightbox-wasm-bindings`).
//!
//! The crate exports, through `wasm-bindgen`, a device profile, a metadata builder, an encryptor and its finished
//! cryptainer, over the public API of `wa_flightbox` with its pure-Rust backend: it reimplements nothing of the
//! algorithm, the codecs or the cryptography. Every byte produced is returned to the caller, in new
//! `Uint8Array`s; no caller code runs during a call. Randomness comes from `crypto.getRandomValues` and the clock
//! from `Date.now()`; the `test-support` feature adds the deterministic generator of the test drivers.

#![deny(unsafe_code)]
// Faults of inputs are errors, never panics: a panic is a trap of the whole instance
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

extern crate alloc;

pub mod build_information;
pub mod encryptor;
pub mod errors;
pub mod javascript_bytes;
pub mod metadata;
pub mod platform;
pub mod profile;
pub mod stack_scrub;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod wiping_allocator;
