// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Native layer of the Java and Swift bindings of the Witness Angel flightbox encryptor (OpenSpec change
//! `add-java-swift-flightbox-bindings`, design D5).
//!
//! - [`binding_core`]: safe Rust over the public API of `wa_flightbox` with its pure-Rust backend; it reimplements
//!   nothing of the algorithm, the codecs or the cryptography.
//! - `c_abi` (cargo feature `c-abi`): the C ABI of `include/wa_flightbox_ffi.h`, used by the Swift layer.
//! - `jni_edge` (cargo feature `jni`): the native methods registered on `org.witnessangel.flightbox.NativeBridge`
//!   by `JNI_OnLoad`, used by the Java wrapper.
//!
//! `unsafe` code is allowed in the two edge modules only, each block stating why it is sound. Randomness and the
//! clock come from the operating system; the `test-support` feature adds the deterministic generator of the test
//! drivers, and is refused in release builds by `build_native_libraries.sh`.

#![deny(unsafe_code)]
// Faults of inputs are errors, never panics: the edges catch panics, but a panic poisons the encryptor
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod binding_core;

#[cfg(feature = "c-abi")]
#[allow(unsafe_code)]
pub mod c_abi;

#[cfg(feature = "jni")]
#[allow(unsafe_code)]
pub mod jni_edge;
